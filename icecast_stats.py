# -*- coding: utf-8 -*-
"""
Icecast / nginx statistics core for DiscoveryFM.
- Parses icecast access.log (connection durations) and nginx access logs (real client IPs).
- Correlates icecast entries masked by the proxy (192.168.0.15) to nginx entries by mount/time/bytes/UA.
- Geo resolution via ip-api.com batch API + SQLite cache.
- Aggregations: totals, by day/month/year/hour (arbitrary ranges), by IP, by mount, by geo, events.
- Pure-stdlib XLSX writer.
- Collector pulls remote logs over ssh (one-shot `collect_once`), used by web UI auto-collect thread.
"""
import gzip
import hashlib
import io
import json
import os
import re
import sqlite3
import subprocess
import sys
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta

try:
    import requests
except Exception:
    requests = None

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(BASE_DIR, "db", "stats.db")
SETTINGS_PATH = os.path.join(BASE_DIR, "settings.json")

MONTHS_RU = {
    1: "Январь", 2: "Февраль", 3: "Март", 4: "Апрель", 5: "Май", 6: "Июнь",
    7: "Июль", 8: "Август", 9: "Сентябрь", 10: "Октябрь", 11: "Ноябрь", 12: "Декабрь",
}

# ---------------------------------------------------------------------------
# Log parsing
# ---------------------------------------------------------------------------

ICECAST_PAT = ('^(\\S+) - - \\[(\\d{2}/\\w{3}/\\d{4}:\\d{2}:\\d{2}:\\d{2} [+-]\\d{4})\\] '
               '"(\\S+) (\\S+) HTTP/[\\d.]+" (\\d+) (\\d+) "([^"]*)" "([^"]*)" (\\d+)$')
ICECAST_RE = re.compile(ICECAST_PAT)

NGINX_DATA_PAT = ('^(\\S+) - (\\S+) \\[(\\d{2}/\\w{3}/\\d{4}:\\d{2}:\\d{2}:\\d{2} [+-]\\d{4})\\] '
                  '"(\\S+) (\\S+) HTTP/[\\d.]+" (\\d+) (\\d+) (\\d+) "([^"]*)" "([^"]*)"$')
NGINX_DATA_RE = re.compile(NGINX_DATA_PAT)

NGINX_STATS_PAT = ('^(\\S+) - (\\S+) \\[(\\d{2}/\\w{3}/\\d{4}:\\d{2}:\\d{2}:\\d{2} [+-]\\d{4})\\] '
                   '"(\\S+) (\\S+) HTTP/[\\d.]+" (\\d+) (\\d+) (\\d+(?:\\.\\d+)?) "([^"]*)"$')
NGINX_STATS_RE = re.compile(NGINX_STATS_PAT)

MONITOR_UA_RE = re.compile(
    r"AmplitudeAirplayMonitor|WARMMusic-engine|OnlineRed-PlaylistBot|OpenAirSongIndex"
    r"|MondoVibeScanner|Hello from Palo Alto|YandexBot|Googlebot|bingbot"
    r"|bot/|Bot/|Spider|spider|crawler|Crawler|scanner|Scanner|curl/|python-requests"
    r"|Go-HTTP-Client|HTTPie|PostmanRuntime|okhttp", re.IGNORECASE)

ADMIN_PATH_RE = re.compile(r"^/admin(/|$)")


def parse_dt(dt_str):
    try:
        return datetime.strptime(dt_str, "%d/%b/%Y:%H:%M:%S %z")
    except Exception:
        return None


def mount_of(path):
    if not path:
        return "-"
    m = re.match(r"^(/[^/?#]*)", path)
    return m.group(1) if m else "-"


def is_monitor(ua):
    return bool(MONITOR_UA_RE.search(ua or ""))


def is_stream_request(path):
    if not path or path == "/":
        return False
    p = path.split("?", 1)[0].split("#", 1)[0]
    if p in ("/", ""):
        return False
    if ADMIN_PATH_RE.match(p):
        return False
    if p in ("/status.xsl", "/status-json.xsl", "/listmounts.xsl", "/listclients.xsl",
             "/moveclients.xsl", "/updatemetadata.xsl", "/killsource.xsl", "/stats.xsl",
             "/style.css", "/favicon.ico", "/logo.png", "/web/", "/admin/"):
        return False
    low = p.lower()
    if low.endswith((".xsl", ".css", ".png", ".ico", ".js", ".svg", ".json", ".txt", ".html", ".htm",
                     ".xspf", ".m3u", ".m3u8", ".pls", ".jpg", ".jpeg", ".gif", ".xml", ".php")):
        return False
    return True


def _ev(source, ts, ip, method, path, status, bytes_s, dur_sec, ua, real_ip=None, matched=0):
    return {
        "source": source,
        "ts": ts,
        "ip": ip,
        "real_ip": real_ip if real_ip is not None else ip,
        "method": method,
        "path": path,
        "mount": mount_of(path),
        "status": int(status),
        "bytes": int(bytes_s),
        "dur_sec": int(float(dur_sec)),
        "ua": ua,
        "is_monitor": is_monitor(ua),
        "is_stream": is_stream_request(path),
        "matched": int(matched),
    }


def parse_icecast_line(line):
    m = ICECAST_RE.match(line)
    if not m:
        return None
    ip, dt_s, method, path, status, bytes_s, referer, ua, dur_s = m.groups()
    dt = parse_dt(dt_s)
    if dt is None:
        return None
    return _ev("icecast", dt, ip, method, path, status, bytes_s, dur_s, ua)


def parse_nginx_data_line(line):
    m = NGINX_DATA_RE.match(line)
    if not m:
        return None
    ip, user, dt_s, method, path, status, bytes_s, req_len, referer, ua = m.groups()
    dt = parse_dt(dt_s)
    if dt is None:
        return None
    return _ev("nginx_data", dt, ip, method, path, status, bytes_s, "0", ua)


def parse_nginx_stats_line(line):
    m = NGINX_STATS_RE.match(line)
    if not m:
        return None
    ip, user, dt_s, method, path, status, bytes_s, req_time_s, ua = m.groups()
    dt = parse_dt(dt_s)
    if dt is None:
        return None
    return _ev("nginx_stats", dt, ip, method, path, status, bytes_s, req_time_s, ua, matched=1)


def parse_line(line):
    if not line:
        return None
    for fn in (parse_icecast_line, parse_nginx_stats_line, parse_nginx_data_line):
        r = fn(line)
        if r:
            return r
    return None


PARSER_FN = {"icecast": parse_icecast_line, "nginx_stats": parse_nginx_stats_line,
             "nginx_data": parse_nginx_data_line, "any": parse_line}

# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------

DEFAULT_SETTINGS = {
    "listen_host": "0.0.0.0",
    "listen_port": 8190,
    "collect_interval_min": 5,
    "retention_days": 730,
    "geo_provider": "ip-api.com",
    "geo_batch_url": "http://ip-api.com/batch",
    "include_monitors": False,
    "mounts": ["/discovery256.mp3", "/discovery128.mp3", "/discovery"],
    "proxy_ip": "192.168.0.15",
    "kh_cutover_ts": "",
    "nginx_stats_start_ts": "",
    "live_url": "http://127.0.0.1:8000",
    "icecast_admin_user": "admin",
    "icecast_admin_password": "",
    "icecast": {
        "host": "192.168.0.150",
        "user": "discovery",
        "key": r"C:\Users\DgekStr\.ssh\id_ed25519_dgekpass150",
        "logdir": "/var/log/icecast2",
        "access_log": "access.log",
    },
    "nginx_proxy": {
        "host": "192.168.0.15",
        "user": "root",
        "key": "",
        "logdir": "/var/log/nginx",
        "stats_log": "stream.discoveryfm.ru-stats.log",
        "data_log": "stream.discoveryfm.ru-data.log",
    },
    "users": {
        "admin": {"password": "", "role": "admin", "name": "Администратор", "token": ""},
        "user": {"password": "", "role": "user", "name": "Пользователь", "token": ""},
    },
}


def load_settings():
    if os.path.exists(SETTINGS_PATH):
        try:
            with io.open(SETTINGS_PATH, "r", encoding="utf-8-sig") as f:
                s = json.load(f)
        except Exception:
            s = {}
        merged = json.loads(json.dumps(DEFAULT_SETTINGS))
        for k, v in s.items():
            if isinstance(v, dict) and isinstance(merged.get(k), dict):
                merged[k].update(v)
            else:
                merged[k] = v
        for k in ("listen_port", "collect_interval_min", "retention_days"):
            try:
                merged[k] = int(merged.get(k))
            except Exception:
                merged[k] = int(DEFAULT_SETTINGS[k])
        if not isinstance(merged.get("mounts"), list):
            merged["mounts"] = [m.strip() for m in str(merged.get("mounts") or "").split(",") if m.strip()]
        return merged
    return json.loads(json.dumps(DEFAULT_SETTINGS))


def save_settings(s):
    with io.open(SETTINGS_PATH, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=2)


def hash_pw(pw):
    return hashlib.sha256(("discoveryfm-stats|" + pw).encode("utf-8")).hexdigest()


def check_auth(login, password, settings=None):
    settings = settings or load_settings()
    u = settings.get("users", {}).get(login)
    if not u:
        return None
    if u.get("password") == hash_pw(password):
        return u
    return None


def ensure_tokens():
    s = load_settings()
    changed = False
    for login, u in s.get("users", {}).items():
        if not u.get("token"):
            u["token"] = hashlib.sha256(
                ("tok|" + login + "|" + u.get("password", "") + "|" + str(time.time())).encode("utf-8")).hexdigest()
            changed = True
    if changed:
        save_settings(s)
    return s


# ---------------------------------------------------------------------------
# Remote log collection
# ---------------------------------------------------------------------------

def ssh_cmd(settings, host_key, cmd, timeout=240):
    cfg = settings["icecast"] if host_key == "icecast" else settings["nginx_proxy"]
    key = cfg.get("key") or ""
    user = cfg["user"]
    host = cfg["host"]
    args = ["ssh", "-o", "StrictHostKeyChecking=accept-new", "-o", "ConnectTimeout=20",
            "-o", "BatchMode=yes", "-o", "PasswordAuthentication=no"]
    if key and os.path.exists(key):
        args += ["-i", key]
    args += [user + "@" + host, cmd]
    try:
        p = subprocess.run(args, capture_output=True, text=True, timeout=timeout,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if p.returncode != 0:
            return None, (p.stderr or p.stdout or "").strip()
        return p.stdout, None
    except Exception as e:
        return None, str(e)


def _is_local(cfg):
    return (cfg.get("host") or "").lower() in ("local", "localhost", "127.0.0.1", "::1")


def read_remote_log_lines(settings, host_key, log_path):
    cfg = settings["icecast"] if host_key == "icecast" else settings["nginx_proxy"]
    if _is_local(cfg):
        try:
            if log_path.endswith(".gz"):
                with gzip.open(log_path, "rt", encoding="utf-8", errors="replace") as f:
                    return f.read().splitlines()
            with io.open(log_path, "r", encoding="utf-8", errors="replace") as f:
                return f.read().splitlines()
        except Exception:
            return []
    if log_path.endswith(".gz"):
        cmd = "gzip -dc " + log_path + " 2>/dev/null"
    else:
        cmd = "cat " + log_path + " 2>/dev/null"
    out, err = ssh_cmd(settings, host_key, cmd)
    if err or out is None:
        return []
    return out.splitlines()


def list_remote_files(settings, host_key, logdir, pattern):
    cfg = settings["icecast"] if host_key == "icecast" else settings["nginx_proxy"]
    if _is_local(cfg):
        import glob as _glob
        try:
            return sorted(_glob.glob(logdir + "/" + pattern))
        except Exception:
            return []
    cmd = "ls -1 " + logdir + "/" + pattern + " 2>/dev/null"
    out, err = ssh_cmd(settings, host_key, cmd)
    if err or not out:
        return []
    return [ln.strip() for ln in out.splitlines() if ln.strip()]


def _abs_remote(path_or_name, logdir):
    if path_or_name.startswith("/"):
        return path_or_name
    return logdir + "/" + path_or_name


# ---------------------------------------------------------------------------
# DB
# ---------------------------------------------------------------------------

def db_connect():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    con = sqlite3.connect(DB_PATH, timeout=30)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA foreign_keys=ON")
    return con


def init_db(con):
    con.executescript("""
        CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT,
            ts TEXT,
            ip TEXT,
            real_ip TEXT,
            method TEXT,
            path TEXT,
            mount TEXT,
            status INTEGER,
            bytes INTEGER,
            dur_sec INTEGER DEFAULT 0,
            ua TEXT,
            is_monitor INTEGER DEFAULT 0,
            is_stream INTEGER DEFAULT 0,
            is_aggregator INTEGER DEFAULT 0,
            matched INTEGER DEFAULT 0,
            country TEXT DEFAULT '',
            city TEXT DEFAULT '',
            lat REAL DEFAULT NULL,
            lon REAL DEFAULT NULL,
            line_hash TEXT UNIQUE
        );
        CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
        CREATE INDEX IF NOT EXISTS idx_events_mount ON events(mount);
        CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
        CREATE INDEX IF NOT EXISTS idx_events_real_ip ON events(real_ip);
        CREATE INDEX IF NOT EXISTS idx_events_mount_ts ON events(mount, ts);
        CREATE INDEX IF NOT EXISTS idx_events_source_ip ON events(source, ip);

        CREATE TABLE IF NOT EXISTS geo_cache(
            ip TEXT PRIMARY KEY,
            country TEXT DEFAULT '',
            city TEXT DEFAULT '',
            lat REAL DEFAULT NULL,
            lon REAL DEFAULT NULL,
            updated TEXT
        );

        CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE IF NOT EXISTS collect_log(id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT, msg TEXT);
    """)
    con.commit()
    # Migration: is_aggregator flag (non-browser UA = possible aggregator/relay) + backfill.
    try:
        cols = [r[1] for r in con.execute("PRAGMA table_info(events)").fetchall()]
        if "is_aggregator" not in cols:
            con.execute("ALTER TABLE events ADD COLUMN is_aggregator INTEGER DEFAULT 0")
            uas = [r[0] for r in con.execute("SELECT DISTINCT ua FROM events").fetchall()]
            con.execute("CREATE TEMP TABLE IF NOT EXISTS _ua_flag(ua TEXT PRIMARY KEY, flag INTEGER)")
            for ua in uas:
                flag = 0 if classify_listener_ua(ua or "") else 1
                con.execute("INSERT OR REPLACE INTO _ua_flag(ua, flag) VALUES(?,?)", (ua, flag))
            con.execute("UPDATE events SET is_aggregator = COALESCE((SELECT flag FROM _ua_flag WHERE _ua_flag.ua IS events.ua), 1)")
            con.execute("DROP TABLE IF EXISTS _ua_flag")
            con.commit()
    except Exception:
        pass


def store_meta(con, key, value):
    con.execute("INSERT OR REPLACE INTO meta(key,value) VALUES(?,?)", (key, str(value)))
    con.commit()


def get_meta(con, key, default=None):
    r = con.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
    return r["value"] if r else default


def hash_line(source, ts, ip, path, bytes_s):
    h = hashlib.md5((source + "|" + ts + "|" + ip + "|" + path + "|" + str(bytes_s)).encode("utf-8")).hexdigest()
    return h


def insert_event(con, ev):
    if ev is None or not ev.get("ts"):
        return False
    ts = ev["ts"].strftime("%Y-%m-%d %H:%M:%S")
    h = hash_line(ev["source"], ts, ev["ip"], ev["path"], ev["bytes"])
    try:
        is_agg = 0 if classify_listener_ua(ev.get("ua") or "") else 1
        con.execute(
            "INSERT OR IGNORE INTO events(source,ts,ip,real_ip,method,path,mount,status,bytes,"
            "dur_sec,ua,is_monitor,is_stream,is_aggregator,matched,line_hash) "
            "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (ev["source"], ts, ev["ip"], ev.get("real_ip") or ev["ip"], ev.get("method"),
             ev["path"], ev["mount"], ev["status"], ev["bytes"], ev.get("dur_sec", 0),
             ev.get("ua"), int(ev.get("is_monitor", 0)), int(ev.get("is_stream", 0)),
             is_agg, int(ev.get("matched", 0)), h))
        return True
    except Exception:
        return False


def insert_events(con, evs):
    n = 0
    for ev in evs:
        if insert_event(con, ev):
            n += 1
    return n


# ---------------------------------------------------------------------------
# Geo resolution
# ---------------------------------------------------------------------------

def is_public_ip(ip):
    if not ip:
        return False
    if ip in ("-", "127.0.0.1", "::1"):
        return False
    parts = ip.split(".")
    if len(parts) == 4 and parts[0].isdigit():
        n = int(parts[0])
        if n == 10 or n == 127:
            return False
        if n == 172 and len(parts) > 1 and parts[1].isdigit() and 16 <= int(parts[1]) <= 31:
            return False
        if n == 192 and len(parts) > 1 and parts[1] == "168":
            return False
        if n == 169 and len(parts) > 1 and parts[1] == "254":
            return False
    return True


def _http_post_json(url, chunk, timeout=15):
    """POST JSON without external deps (requests if available, urllib otherwise)."""
    payload = json.dumps(chunk).encode("utf-8")
    if requests is not None:
        resp = requests.post(url, data=payload, timeout=timeout,
                             headers={"Content-Type": "application/json"})
        if resp.status_code != 200:
            return None
        return resp.json()
    import urllib.request
    req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        if getattr(resp, "status", 200) != 200:
            return None
        return json.loads(resp.read().decode("utf-8", errors="replace"))


def resolve_geo_batch(con, ips, settings=None):
    settings = settings or load_settings()
    need = [ip for ip in set(ips) if is_public_ip(ip)]
    if not need:
        return
    have = set()
    rows = con.execute("SELECT ip FROM geo_cache WHERE ip IN (%s)" % ",".join("?" * len(need)), need).fetchall()
    for r in rows:
        have.add(r["ip"])
    missing = [ip for ip in need if ip not in have]
    if not missing:
        return
    url = settings.get("geo_batch_url") or "http://ip-api.com/batch"
    batch_size = 90
    for i in range(0, len(missing), batch_size):
        chunk = missing[i:i + batch_size]
        try:
            data = _http_post_json(url, chunk, timeout=15)
            if not isinstance(data, list):
                break
            now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            for j, item in enumerate(data):
                ip = chunk[j]
                if not isinstance(item, dict) or item.get("status") != "success":
                    continue
                con.execute("INSERT OR REPLACE INTO geo_cache(ip,country,city,lat,lon,updated) VALUES(?,?,?,?,?,?)",
                            (ip, item.get("country") or "", item.get("city") or "", item.get("lat"), item.get("lon"), now))
            con.commit()
        except Exception:
            break


def attach_geo(con):
    """Bulk-fill events.country/city/lat/lon from geo_cache (JOIN by real_ip).
    Safety: an event is updated only when its IP is already cached (country non-empty),
    otherwise unresolved rows (private IPs, unknown) would stick at the head of a LIMIT
    and block all later rows forever (old bug: only first 20000 empty rows were scanned)."""
    try:
        cur = con.execute(
            "UPDATE events SET country=g.country, city=g.city, lat=g.lat, lon=g.lon "
            "FROM geo_cache g WHERE events.real_ip=g.ip AND events.country='' AND g.country<>''")
        con.commit()
        return cur.rowcount if cur.rowcount and cur.rowcount > 0 else 0
    except Exception:
        pass
    # fallback for SQLite < 3.33 (no UPDATE ... FROM): batched JOIN
    updated = 0
    try:
        while True:
            rows = con.execute(
                "SELECT e.id id, g.country country, g.city city, g.lat lat, g.lon lon "
                "FROM events e JOIN geo_cache g ON g.ip=e.real_ip "
                "WHERE e.country='' AND g.country<>'' LIMIT 20000").fetchall()
            if not rows:
                break
            con.executemany("UPDATE events SET country=?,city=?,lat=?,lon=? WHERE id=?",
                            [(r["country"] or "", r["city"] or "", r["lat"], r["lon"], r["id"]) for r in rows])
            con.commit()
            updated += len(rows)
    except Exception:
        pass
    return updated


# ---------------------------------------------------------------------------
# Correlation: recover real IP for icecast entries masked by proxy
# ---------------------------------------------------------------------------

def _ts_to_epoch(ts):
    try:
        y = int(ts[0:4]); mo = int(ts[5:7]); d = int(ts[8:10])
        h = int(ts[11:13]); mi = int(ts[14:16]); s = int(ts[17:19])
        return datetime(y, mo, d, h, mi, s).timestamp()
    except Exception:
        return None


def correlate_real_ips(con, settings, max_rows=400000):
    """Recover real client IPs for icecast rows masked by the proxy (192.168.0.15).
    Historical rows (before Icecast knew X-Forwarded-For) are matched against nginx
    access rows by same mount + time proximity + same User-Agent; at access-log
    time both servers write the entry when the connection ends, so timestamps align.
    """
    proxy_ip = settings.get("proxy_ip") or "192.168.0.15"
    rows = con.execute(
        "SELECT id, ts, mount, bytes, ua FROM events WHERE source='icecast' AND ip=? AND matched=0 AND dur_sec>=5 "
        "ORDER BY id DESC LIMIT ?", (proxy_ip, max_rows)).fetchall()
    if not rows:
        return 0
    cand_rows = con.execute(
        "SELECT ts, mount, bytes, ua, real_ip FROM events "
        "WHERE source IN ('nginx_stats','nginx_data') AND is_stream=1 "
        "AND real_ip<>'' AND real_ip<>?", (proxy_ip,)).fetchall()
    if not cand_rows:
        return 0
    by_mount = defaultdict(list)
    for c in cand_rows:
        e = _ts_to_epoch(c["ts"])
        if e is None:
            continue
        by_mount[c["mount"]].append((e, dict(c)))
    for v in by_mount.values():
        v.sort(key=lambda x: x[0])
    updated = 0
    for r in rows:
        rts = _ts_to_epoch(r["ts"])
        if rts is None:
            continue
        pool = by_mount.get(r["mount"]) or []
        best = None
        best_score = None
        lo = rts - 180
        hi = rts + 180
        rua = r["ua"] or ""
        for e, c in pool:
            if e < lo:
                continue
            if e > hi:
                break
            if rua and c["ua"] and r["ua"] != c["ua"]:
                continue  # different client programme — not the same listener
            d = abs(e - rts)
            score = float(d)
            if rua and c["ua"] and r["ua"] == c["ua"]:
                score -= 120
            if r["bytes"] and c["bytes"] and r["bytes"] > 65536 and c["bytes"] > 65536:
                ratio = min(r["bytes"], c["bytes"]) / max(r["bytes"], c["bytes"])
                if ratio > 0.5:
                    score -= 60
            if best_score is None or score < best_score:
                best_score = score
                best = c
        if best and best_score < 90:
            con.execute("UPDATE events SET real_ip=?, matched=1 WHERE id=?", (best["real_ip"], r["id"]))
            updated += 1
            if updated % 5000 == 0:
                con.commit()
    con.commit()
    return updated


# ---------------------------------------------------------------------------
# Aggregations
# ---------------------------------------------------------------------------

def _where(filters, settings):
    where = ["is_monitor=0", "is_stream=1", "status=200"]
    params = []
    if filters.get("include_monitors") or settings.get("include_monitors"):
        where[0] = "is_monitor>=0"
    # Canonical session source: icecast access.log (every listener connection, with duration).
    # nginx rows are auxiliary only: they carry real client IPs used to recover masked icecast rows.
    where.append("source='icecast'")
    allowed_mounts = [m for m in (settings.get("mounts") or []) if m]
    requested = filters.get("mounts") or []
    if allowed_mounts:
        eff = [m for m in requested if m in allowed_mounts] if requested else list(allowed_mounts)
    else:
        eff = list(requested)
    if eff:
        where.append("mount IN (%s)" % ",".join("?" * len(eff)))
        params += eff
    elif requested or allowed_mounts:
        where.append("1=0")
    if filters.get("date_from"):
        where.append("ts >= ?")
        params.append(filters["date_from"] + " 00:00:00")
    if filters.get("date_to"):
        where.append("ts <= ?")
        params.append(filters["date_to"] + " 23:59:59")
    if filters.get("ip"):
        iq = "%" + filters["ip"].strip() + "%"
        where.append("(ip LIKE ? OR real_ip LIKE ?)")
        params += [iq, iq]
    if filters.get("country"):
        where.append("country LIKE ?")
        params.append("%" + filters["country"].strip() + "%")
    if filters.get("city"):
        where.append("city LIKE ?")
        params.append("%" + filters["city"].strip() + "%")
    if filters.get("ua"):
        where.append("ua LIKE ?")
        params.append("%" + filters["ua"].strip() + "%")
    ck = (filters.get("client_kind") or "").strip()
    if ck == "agg":
        where.append("is_aggregator=1")
    elif ck == "browser":
        where.append("is_aggregator=0")
    if filters.get("hide_proxy_ips", True):
        p = settings.get("proxy_ip") or "192.168.0.15"
        where.append("real_ip <> ?")
        params.append(p)
    return " AND ".join(where), params


def query_totals(con, filters, settings):
    sql, params = _where(filters, settings)
    row = con.execute("SELECT COUNT(*) c, COALESCE(SUM(dur_sec),0) s, COALESCE(SUM(bytes),0) b, "
                      "COALESCE(SUM(is_aggregator),0) a FROM events WHERE " + sql, params).fetchone()
    return {"sessions": row["c"], "listen_seconds": int(row["s"] or 0), "bytes": int(row["b"] or 0),
            "aggregator_sessions": int(row["a"] or 0)}


def query_by_period(con, filters, settings, period):
    expr = {"year": "strftime('%Y', ts)", "month": "strftime('%Y-%m', ts)",
            "hour": "strftime('%Y-%m-%dT%H', ts)"}.get(period, "strftime('%Y-%m-%d', ts)")
    sql, params = _where(filters, settings)
    q = ("SELECT " + expr + " k, COUNT(*) c, COALESCE(SUM(dur_sec),0) s, COALESCE(SUM(bytes),0) b, "
         "COALESCE(SUM(is_aggregator),0) a, "
         "COALESCE(SUM(CASE WHEN is_aggregator=1 THEN dur_sec ELSE 0 END),0) a_s, "
         "COALESCE(SUM(CASE WHEN is_aggregator=1 THEN bytes ELSE 0 END),0) a_b "
         "FROM events WHERE " + sql + " GROUP BY k ORDER BY k")
    rows = con.execute(q, params).fetchall()
    return [{"key": r["k"], "sessions": r["c"], "listen_seconds": int(r["s"] or 0), "bytes": int(r["b"] or 0),
             "aggregator_sessions": int(r["a"] or 0), "aggregator_seconds": int(r["a_s"] or 0),
             "aggregator_bytes": int(r["a_b"] or 0), "browser_sessions": r["c"] - int(r["a"] or 0)} for r in rows]


def query_by_ip(con, filters, settings):
    sql, params = _where(filters, settings)
    having_parts = []
    having_params = []
    def num(key):
        try:
            return float(filters.get(key))
        except Exception:
            return None
    v = num("sessions_min")
    if v is not None:
        having_parts.append("COUNT(*) >= ?"); having_params.append(v)
    v = num("sessions_max")
    if v is not None:
        having_parts.append("COUNT(*) <= ?"); having_params.append(v)
    v = num("listen_min")
    if v is not None:
        having_parts.append("COALESCE(SUM(dur_sec),0) >= ?"); having_params.append(v)
    v = num("listen_max")
    if v is not None:
        having_parts.append("COALESCE(SUM(dur_sec),0) <= ?"); having_params.append(v)
    for key, expr in (("first_from", "MIN(ts) >= ?"), ("first_to", "MIN(ts) <= ?"),
                      ("last_from", "MAX(ts) >= ?"), ("last_to", "MAX(ts) <= ?")):
        val = (filters.get(key) or "").strip()
        if val:
            having_parts.append(expr); having_params.append(val)
            if key in ("first_to", "last_to") and len(val) == 10:
                having_params[-1] = val + " 23:59:59"
    having_sql = (" HAVING " + " AND ".join(having_parts)) if having_parts else ""
    q = ("SELECT real_ip ip, country, city, COUNT(*) c, COALESCE(SUM(dur_sec),0) s, "
         "COALESCE(SUM(bytes),0) b, MIN(ts) first_seen, MAX(ts) last_seen, "
         "COALESCE(SUM(is_aggregator),0) a, "
         "COALESCE(SUM(CASE WHEN is_aggregator=1 THEN dur_sec ELSE 0 END),0) a_s FROM events "
         "WHERE " + sql + " GROUP BY real_ip" + having_sql + " ORDER BY s DESC, c DESC")
    rows = con.execute(q, params + having_params).fetchall()
    out = []
    for r in rows:
        a = int(r["a"] or 0)
        if a == 0:
            ctype = "browser"
        elif a >= r["c"]:
            ctype = "aggregator"
        else:
            ctype = "mixed"
        out.append({"ip": r["ip"], "country": r["country"] or "", "city": r["city"] or "",
                    "sessions": r["c"], "listen_seconds": int(r["s"] or 0),
                    "bytes": int(r["b"] or 0), "first_seen": r["first_seen"], "last_seen": r["last_seen"],
                    "aggregator_sessions": a, "aggregator_seconds": int(r["a_s"] or 0),
                    "browser_sessions": r["c"] - a, "client_type": ctype,
                    "aggregator_label": "Возможно Агрегатор" if ctype == "aggregator" else ("Смешанный" if ctype == "mixed" else "")})
    return out


def query_by_mount(con, filters, settings):
    sql, params = _where(filters, settings)
    q = ("SELECT mount m, COUNT(*) c, COALESCE(SUM(dur_sec),0) s, COALESCE(SUM(bytes),0) b, "
         "COALESCE(SUM(is_aggregator),0) a "
         "FROM events WHERE " + sql + " GROUP BY m ORDER BY s DESC")
    rows = con.execute(q, params).fetchall()
    return [{"mount": r["m"], "sessions": r["c"], "listen_seconds": int(r["s"] or 0), "bytes": int(r["b"] or 0),
             "aggregator_sessions": int(r["a"] or 0)} for r in rows]


def query_by_ip_day(con, filters, settings):
    sql, params = _where(filters, settings)
    q = ("SELECT real_ip ip, country, city, strftime('%Y-%m-%d', ts) d, COUNT(*) c, "
         "COALESCE(SUM(dur_sec),0) s, COALESCE(SUM(bytes),0) b, COALESCE(SUM(is_aggregator),0) a "
         "FROM events "
         "WHERE " + sql + " GROUP BY ip, d ORDER BY d, s DESC")
    rows = con.execute(q, params).fetchall()
    out = []
    for r in rows:
        a = int(r["a"] or 0)
        ctype = "browser" if a == 0 else ("aggregator" if a >= r["c"] else "mixed")
        out.append({"ip": r["ip"], "country": r["country"] or "", "city": r["city"] or "",
                    "day": r["d"], "sessions": r["c"], "listen_seconds": int(r["s"] or 0), "bytes": int(r["b"] or 0),
                    "aggregator_sessions": a, "browser_sessions": r["c"] - a, "client_type": ctype})
    return out


EV_SORT_MAP = {"ts": "ts", "ip": "ip", "real_ip": "real_ip", "mount": "mount",
               "client": "is_aggregator", "status": "status", "bytes": "bytes",
               "dur_sec": "dur_sec", "country": "country", "city": "city", "ua": "ua"}


def query_events(con, filters, settings, limit=5000, sort=None, direction="desc"):
    sql, params = _where(filters, settings)
    ex = []
    ep = []

    def s(k):
        return (filters.get(k) or "").strip()

    def num(k):
        v = s(k)
        if v == "":
            return None
        try:
            return float(v)
        except Exception:
            return None

    if s("ev_ts_from"):
        ex.append("ts >= ?")
        ep.append(s("ev_ts_from"))
    if s("ev_ts_to"):
        ex.append("ts <= ?")
        ep.append(s("ev_ts_to"))
    for k, col in (("ev_ip", "ip"), ("ev_real_ip", "real_ip"), ("ev_mount", "mount"),
                   ("ev_country", "country"), ("ev_city", "city"), ("ev_ua", "ua")):
        v = s(k)
        if v:
            ex.append(col + " LIKE ?")
            ep.append("%" + v + "%")
    if s("ev_client") == "agg":
        ex.append("is_aggregator=1")
    elif s("ev_client") == "browser":
        ex.append("is_aggregator=0")
    if s("ev_status"):
        st = s("ev_status")
        if st.isdigit():
            ex.append("status = ?")
            ep.append(int(st))
        else:
            ex.append("CAST(status AS TEXT) LIKE ?")
            ep.append("%" + st + "%")
    v = num("ev_bytes_min")
    if v is not None:
        ex.append("bytes >= ?")
        ep.append(v)
    v = num("ev_bytes_max")
    if v is not None:
        ex.append("bytes <= ?")
        ep.append(v)
    v = num("ev_dur_min")
    if v is not None:
        ex.append("dur_sec >= ?")
        ep.append(v)
    v = num("ev_dur_max")
    if v is not None:
        ex.append("dur_sec <= ?")
        ep.append(v)
    if ex:
        sql = sql + " AND " + " AND ".join(ex)
    col = EV_SORT_MAP.get(sort or "", "ts")
    d = "ASC" if (direction or "").lower() == "asc" else "DESC"
    order = col + " " + d + ("" if col == "ts" else ", ts DESC")
    rows = con.execute(
        "SELECT ts, ip, real_ip, mount, status, bytes, dur_sec, country, city, ua, is_aggregator "
        "FROM events WHERE " + sql + " ORDER BY " + order + " LIMIT ?", params + ep + [limit]).fetchall()
    return [dict(r) for r in rows]


def query_geo_summary(con, filters, settings):
    sql, params = _where(filters, settings)
    rows = con.execute("SELECT country, city, COUNT(*) c, COALESCE(SUM(dur_sec),0) s "
                       "FROM events WHERE " + sql + " AND country<>'' GROUP BY country, city ORDER BY s DESC LIMIT 200", params).fetchall()
    return [{"country": r["country"], "city": r["city"], "sessions": r["c"], "listen_seconds": int(r["s"] or 0)} for r in rows]


_JUNK_MOUNT_SQL = ("mount<>'-' AND length(mount)<=48 AND mount NOT LIKE '/.%' AND mount NOT LIKE '%\\%%' ESCAPE '\\' "
                   "AND mount NOT LIKE '%=%' AND mount NOT LIKE '%{%' AND mount NOT LIKE '%\"%' "
                   "AND mount NOT LIKE '% %' AND mount NOT LIKE '%?%' "
                   "AND lower(mount) NOT LIKE '%.xspf' AND lower(mount) NOT LIKE '%.m3u' "
                   "AND lower(mount) NOT LIKE '%.pls' AND lower(mount) NOT LIKE '%.xsl' "
                   "AND lower(mount) NOT LIKE '%status%' AND lower(mount) NOT LIKE '%admin%' "
                   "AND lower(mount) NOT LIKE '%.html' AND lower(mount) NOT LIKE '%.js' "
                   "AND lower(mount) NOT LIKE '%.css' AND lower(mount) NOT LIKE '%.php' "
                   "AND lower(mount) NOT LIKE '%favicon%' AND lower(mount) NOT LIKE '%robot%'")


def get_mounts(con, settings=None):
    """Mounts shown in the statistics UI: configured whitelist (settings.mounts) or all detected."""
    settings = settings or load_settings()
    allowed = [m for m in (settings.get("mounts") or []) if m]
    if allowed:
        return allowed
    rows = con.execute("SELECT DISTINCT mount FROM events WHERE is_stream=1 AND " + _JUNK_MOUNT_SQL + " ORDER BY mount").fetchall()
    return [r["mount"] for r in rows]


def list_all_mounts(con, settings=None):
    """Real stream mounts ever seen (for the admin settings checkbox list):
    configured whitelist + mounts with actual listening time (scanner paths and
    playlist/status requests have dur=0 and are excluded)."""
    settings = settings or load_settings()
    allowed = [m for m in (settings.get("mounts") or []) if m]
    rows = con.execute(
        "SELECT mount FROM events WHERE is_stream=1 AND " + _JUNK_MOUNT_SQL +
        " GROUP BY mount HAVING COALESCE(SUM(dur_sec),0) >= 60 ORDER BY mount").fetchall()
    out = list(dict.fromkeys(allowed + [r["mount"] for r in rows]))
    return out


def _http_get(url, timeout=8, user=None, password=None):
    import urllib.request
    import base64 as _b64
    req = urllib.request.Request(url)
    if user is not None:
        tok = _b64.b64encode((str(user) + ":" + str(password or "")).encode("utf-8")).decode("ascii")
        req.add_header("Authorization", "Basic " + tok)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def _live_base(settings):
    url = (settings.get("live_url") or "").strip().rstrip("/")
    if url:
        return url
    host = ((settings.get("icecast") or {}).get("host") or "127.0.0.1").strip()
    if host.lower() in ("local", "localhost", "0.0.0.0"):
        host = "127.0.0.1"
    return "http://" + host + ":8000"


# Listener UA classification for "Слушают сейчас".
# Browser engines keep their usual Mozilla/<engine> UA; everything else (backend
# fetchers like Go-http-client, native players, TVs, bots/monitors) is treated as
# a possible relay/aggregator (it usually fetches the stream for re-broadcasting).
BROWSER_ENGINE_RE = re.compile(
    r"chrome/|crios/|firefox/|fxios/|safari|edg/|edga/|edgios/|opr/|opera|yabrowser/|yandex|vivaldi"
    r"|samsungbrowser|ucbrowser|huaweibrowser|miuibrowser|puffin", re.IGNORECASE)
STRONG_NON_BROWSER_RE = re.compile(
    r"bot|crawl|spider|slurp|scrapy|python|curl/|wget|go-http-client|okhttp|libwww|headless|phantom"
    r"|monitor|scanner|playlist|icecast|lavf|ffmpeg|libav|vlc|exoplayer|dunehd|kodi|xbmc|winamp|foobar"
    r"|tunein|simpleradio|rad\.io|radiogarden|mytuner|sonos|roku|gstreamer|mplayer|mpv|httpclient"
    r"|java/|node-fetch|axios|http\.rb|python-requests|aiohttp|httpx|postman|insomnia", re.IGNORECASE)


def classify_listener_ua(ua):
    """True = looks like a real web browser; False = non-browser client (possible aggregator)."""
    u = (ua or "").strip()
    low = u.lower()
    if not low:
        return False
    return ("mozilla/" in low) and bool(BROWSER_ENGINE_RE.search(u)) and not STRONG_NON_BROWSER_RE.search(u)


def fetch_live_listeners(settings, con):
    """Current listeners ("Слушают сейчас") straight from Icecast:
    status-json.xsl (mounts/counts) + admin/listclients XML (IP, UA, Connected seconds),
    geo enriched from the geo_cache (missing IPs resolved via ip-api batch)."""
    import xml.etree.ElementTree as ET
    from urllib.parse import urlparse, quote
    base = _live_base(settings)
    raw = _http_get(base + "/status-json.xsl")
    data = json.loads(raw)
    ic = data.get("icestats") or {}
    src = ic.get("source")
    if src is None:
        sources = []
    elif isinstance(src, list):
        sources = src
    else:
        sources = [src]
    mounts = []
    for s in sources:
        if not isinstance(s, dict):
            continue
        m = urlparse(s.get("listenurl") or "").path
        if not m:
            continue
        mounts.append({"mount": m, "listeners": int(s.get("listeners") or 0)})
    allowed = [m for m in (settings.get("mounts") or []) if m]
    if allowed:
        mounts = [x for x in mounts if x["mount"] in allowed]
    mounts.sort(key=lambda x: (-x["listeners"], x["mount"]))
    admin_user = settings.get("icecast_admin_user") or ""
    admin_pass = settings.get("icecast_admin_password") or ""
    listeners = []
    now_ts = time.time()
    auth_error = False
    for mi in mounts:
        if mi["listeners"] <= 0:
            continue
        try:
            x = _http_get(base + "/admin/listclients?mount=" + quote(mi["mount"], safe="/"),
                          user=admin_user, password=admin_pass)
            root = ET.fromstring(x)
        except Exception as e:
            if "401" in str(e) or "403" in str(e):
                auth_error = True
            continue
        for l in root.iter("listener"):
            def g(tag):
                e = l.find(tag)
                return (e.text or "").strip() if e is not None and e.text else ""
            ip = g("IP")
            ua = g("UserAgent")
            conn = g("Connected")
            lid = g("ID")
            try:
                conn_s = int(float(conn))
            except Exception:
                conn_s = 0
            started = datetime.fromtimestamp(now_ts - conn_s)
            is_browser = classify_listener_ua(ua)
            listeners.append({"id": lid, "mount": mi["mount"], "ip": ip, "ua": ua,
                              "connected_sec": conn_s, "started_at": started.strftime("%Y-%m-%d %H:%M:%S"),
                              "country": "", "city": "",
                              "client_type": "browser" if is_browser else "aggregator",
                              "aggregator": (not is_browser),
                              "aggregator_label": "" if is_browser else "Возможно Агрегатор"})
    try:
        ips = [l["ip"] for l in listeners if l["ip"]]
        resolve_geo_batch(con, ips, settings)
        geo = {r["ip"]: r for r in con.execute("SELECT ip,country,city FROM geo_cache").fetchall()}
    except Exception:
        geo = {}
    for l in listeners:
        g = geo.get(l["ip"])
        if g:
            l["country"] = g["country"] or ""
            l["city"] = g["city"] or ""
    return {"generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total": len(listeners), "mounts": mounts, "listeners": listeners,
            "total_aggregators": sum(1 for l in listeners if l.get("aggregator")),
            "auth_error": auth_error}


# ---------------------------------------------------------------------------
# XLSX writer (pure stdlib)
# ---------------------------------------------------------------------------

def _xesc(v):
    if v is None:
        return ""
    s = str(v)
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return s


def build_xlsx(sheets):
    from zipfile import ZipFile, ZIP_DEFLATED
    buf = io.BytesIO()
    with ZipFile(buf, "w", ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
                   '<Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                   '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>'
                   '</Types>')
        z.writestr("_rels/.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/>'
                   '</Relationships>')
        sheets_xml = "".join('<sheet name="' + str(t)[:31] + '" sheetId="' + str(i + 1) + '" r:id="rId' + str(i + 1) + '"/>'
                             for i, (t, h, rows) in enumerate(sheets))
        z.writestr("xl/workbook.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
                   '<sheets>' + sheets_xml + '</sheets></workbook>')
        rels = ['<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/>',
                '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>']
        z.writestr("xl/_rels/workbook.xml.rels",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' + "".join(rels) + '</Relationships>')
        z.writestr("xl/styles.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                   '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font>'
                   '<font><b/><sz val="11"/><name val="Calibri"/></font></fonts>'
                   '<fills count="2"><fill><patternFill patternType="none"/></fill>'
                   '<fill><patternFill patternType="solid"><fgColor rgb="FFD9E1F2"/></patternFill></fill></fills>'
                   '<borders count="1"><border><left/><right/><top/><bottom/></border></borders>'
                   '<cellStyleXfs count="1"><xf/></cellStyleXfs>'
                   '<cellXfs count="3"><xf xfId="0"/><xf xfId="0" fontId="1" fillId="1" applyFont="1" applyFill="1"/>'
                   '<xf xfId="0" applyBorder="1" borderId="0"/></cellXfs>'
                   '</styleSheet>')
        body = []
        for title, headers, rows in sheets:
            rn = len(body) + 1
            body.append('<row r="' + str(rn) + '"><c r="A' + str(rn) + '" t="inlineStr" s="1"><is><t>' + _xesc(title) + '</t></is></c></row>')
            rn = len(body) + 1
            body.append('<row r="' + str(rn) + '">' + "".join('<c r="' + chr(65 + i) + str(rn) + '" s="1"><v>' + str(i) + '</v></c>' for i in range(len(headers))) + "</row>")
            rn = len(body) + 1
            body.append('<row r="' + str(rn) + '">' + "".join('<c r="' + chr(65 + i) + str(rn) + '" t="inlineStr" s="2"><is><t>' + _xesc(headers[i]) + '</t></is></c>' for i in range(len(headers))) + "</row>")
            for row in rows:
                rn = len(body) + 1
                cells = "".join('<c r="' + chr(65 + i) + str(rn) + '" t="inlineStr"><is><t>' + _xesc(v) + '</t></is></c>' for i, v in enumerate(row))
                body.append('<row r="' + str(rn) + '">' + cells + "</row>")
        z.writestr("xl/worksheets/sheet1.xml",
                   '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                   '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                   '<sheetData>' + "".join(body) + "</sheetData></worksheet>")
    return buf.getvalue()


def fmt_sec(sec):
    sec = int(sec or 0)
    h, rem = divmod(sec, 3600)
    m, s = divmod(rem, 60)
    if h:
        return "%d ч %d мин" % (h, m)
    if m:
        return "%d мин %d c" % (m, s)
    return "%d c" % s


# ---------------------------------------------------------------------------
# Collection pipeline
# ---------------------------------------------------------------------------

def collect_once(settings, con=None, log_cb=None):
    def note(msg):
        if log_cb:
            log_cb(msg)
        try:
            con.execute("INSERT INTO collect_log(ts,msg) VALUES(?,?)", (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), str(msg)))
            con.commit()
        except Exception:
            pass

    con = con or db_connect()
    init_db(con)
    t0 = time.time()
    added = 0

    def ingest(host_key, log_path, parser_name):
        nonlocal added
        lines = read_remote_log_lines(settings, host_key, log_path)
        if not lines:
            return 0
        fn = PARSER_FN.get(parser_name, parse_line)
        evs = [fn(ln) for ln in lines]
        evs = [e for e in evs if e]
        n = insert_events(con, evs)
        added += n
        note("%s %s: строк %d, новых %d" % (host_key, log_path.split("/")[-1], len(lines), n))
        return n

    ic = settings["icecast"]
    try:
        ic_files = list_remote_files(settings, "icecast", ic["logdir"], "access.log*")
    except Exception as e:
        ic_files = []
        note("icecast list error: %s" % e)
    for fname in ic_files:
        ingest("icecast", _abs_remote(fname, ic["logdir"]), "icecast")

    ng = settings["nginx_proxy"]
    if ng.get("stats_log"):
        ingest("nginx_proxy", _abs_remote(ng["stats_log"], ng["logdir"]), "nginx_stats")
    if ng.get("data_log"):
        ingest("nginx_proxy", _abs_remote(ng["data_log"], ng["logdir"]), "nginx_data")
    try:
        gz_files = list_remote_files(settings, "nginx_proxy", ng["logdir"], "stream.discoveryfm.ru*.gz")
    except Exception:
        gz_files = []
    seen = {ng.get("stats_log") or "", ng.get("data_log") or ""}
    for fname in gz_files:
        base = fname.split("/")[-1]
        seen.add(base)
        ingest("nginx_proxy", _abs_remote(fname, ng["logdir"]), "any")
    # plain rotated logs (e.g. stream.discoveryfm.ru-data.log.1, dated archives)
    try:
        all_files = list_remote_files(settings, "nginx_proxy", ng["logdir"], "stream.discoveryfm.ru*")
    except Exception:
        all_files = []
    for fname in all_files:
        base = fname.split("/")[-1]
        if base in seen or base.endswith(".gz"):
            continue
        ingest("nginx_proxy", _abs_remote(fname, ng["logdir"]), "any")

    try:
        corr = correlate_real_ips(con, settings)
        note("корреляция IP: обновлено записей %d" % corr)
    except Exception as e:
        note("correlation error: %s" % e)

    try:
        rows = con.execute("SELECT DISTINCT real_ip FROM events WHERE real_ip<>'' AND real_ip IS NOT NULL").fetchall()
        need = [r["real_ip"] for r in rows if r["real_ip"] not in set(
            x["ip"] for x in con.execute("SELECT ip FROM geo_cache").fetchall())]
        resolve_geo_batch(con, need, settings)
        att = attach_geo(con)
        note("гео: привязано записей %d" % att)
    except Exception as e:
        note("geo error: %s" % e)

    try:
        rd = int(settings.get("retention_days") or 730)
        con.execute("DELETE FROM events WHERE ts < ?", ((datetime.now() - timedelta(days=rd)).strftime("%Y-%m-%d"),))
        con.execute("DELETE FROM collect_log WHERE ts < ?", ((datetime.now() - timedelta(days=30)).strftime("%Y-%m-%d"),))
        con.commit()
    except Exception as e:
        note("retention error: %s" % e)

    store_meta(con, "last_collect", datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    note("сбор завершён за %.1f c, новых событий: %d" % (time.time() - t0, added))
    return added


if __name__ == "__main__":
    s = load_settings()
    c = db_connect()
    init_db(c)
    print("collecting...")
    collect_once(s, c, print)
    print("done")
