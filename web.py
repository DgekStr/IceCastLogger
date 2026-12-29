# -*- coding: utf-8 -*-
"""
Web UI for Icecast stats.
Pure stdlib http.server. Serves index.html + JSON API + XLSX export.
Auth: admin / user roles (tokens persisted in settings.json).
"""
import io
import json
import os
import re
import sqlite3
import sys
import threading
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import icecast_stats as stats

BASE_DIR = stats.BASE_DIR
SETTINGS_PATH = os.path.join(BASE_DIR, "settings.json")
INDEX_HTML = os.path.join(BASE_DIR, "index.html")

COOKIE_NAME = "discovery_stats_token"

# Known crawlers / SEO bots / headless scrapers. curl/python-requests are NOT blocked
# (they are used for monitoring and tests), only crawler-like agents.
BOT_RE = re.compile(
    r"googlebot|googleother|adsbot|bingbot|bingpreview|msnbot|yandex(bot|images|video|media|favicons|sitelinks|additional|renderresources)"
    r"|mail\.ru_bot|duckduckbot|baiduspider|sogou|exabot|applebot|amazonbot|petalbot|bytespider"
    r"|gptbot|chatgpt-user|oai-searchbot|claudebot|claude-web|anthropic-ai|ccbot|cohere-ai|perplexitybot"
    r"|ahrefsbot|semrushbot|mj12bot|dotbot|blexbot|dataforseo|megaindex|seznambot|qwantify|yisouspider"
    r"|facebookexternalhit|twitterbot|linkedinbot|telegrambot|slackbot|discordbot|pinterestbot|vkshare|whatsapp"
    r"|scrapy|httrack|wget|curlbot|crawler|spider|slurp|headlesschrome|phantomjs|screaming frog", re.IGNORECASE)

ROBOTS_BODY = ("User-agent: *\n"
               "Disallow: /\n"
               "User-agent: Googlebot\nDisallow: /\n"
               "User-agent: YandexBot\nDisallow: /\n"
               "User-agent: Bingbot\nDisallow: /\n").encode("utf-8")

_re_lock = threading.Lock()


def load_settings():
    return stats.load_settings()


def _save_settings(s):
    with io.open(SETTINGS_PATH, "w", encoding="utf-8") as f:
        json.dump(s, f, ensure_ascii=False, indent=2)


def user_by_token(token):
    s = load_settings()
    for login, u in s.get("users", {}).items():
        if u.get("token") == token:
            return {"login": login, "role": u.get("role", "user"), "name": u.get("name", login)}
    return None


def ensure_tokens():
    s = load_settings()
    changed = False
    for login, u in s.get("users", {}).items():
        if not u.get("token"):
            u["token"] = stats.hashlib.sha256(
                f"tok|{login}|{u.get('password','')}|{time.time()}".encode("utf-8")).hexdigest()
            changed = True
    if changed:
        _save_settings(s)
    return s


def require_auth(handler):
    cookie = handler.headers.get("Cookie", "")
    m = re.search(rf"{COOKIE_NAME}=([^;]+)", cookie)
    if not m:
        return None
    return user_by_token(m.group(1))


def json_resp(handler, obj, status=200):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


def _filters_from_qs(qs):
    mounts = qs.get("mount", [])
    if isinstance(mounts, list) and mounts and isinstance(mounts[0], str) and mounts[0]:
        mounts = [m for m in mounts if m]
    else:
        mounts = None
    def s(key):
        return (qs.get(key, [""])[0] or "").strip()
    def i(key):
        v = s(key)
        return int(v) if v.lstrip("-").isdigit() else None
    def mins_to_sec(key):
        try:
            return int(float(s(key)) * 60)
        except Exception:
            return None
    res = {
        "mounts": mounts,
        "date_from": s("date_from"),
        "date_to": s("date_to"),
        "ip": s("ip"),
        "city": s("city"),
        "country": s("country"),
        "ua": s("ua"),
        "sessions_min": i("sessions_min"),
        "sessions_max": i("sessions_max"),
        "listen_min": mins_to_sec("listen_min"),
        "listen_max": mins_to_sec("listen_max"),
        "first_from": s("first_from"),
        "first_to": s("first_to"),
        "last_from": s("last_from"),
        "last_to": s("last_to"),
        "include_monitors": s("include_monitors").lower() in ("1", "true", "yes", "on"),
        "hide_proxy_ips": s("hide_proxy_ips").lower() in ("1", "true", "yes", "on"),
        "client_kind": s("client_kind"),
    }
    for k in ("ev_ts_from", "ev_ts_to", "ev_ip", "ev_real_ip", "ev_mount", "ev_client",
              "ev_status", "ev_bytes_min", "ev_bytes_max", "ev_dur_min", "ev_dur_max",
              "ev_country", "ev_city", "ev_ua"):
        res[k] = s(k)
    return res


def handle_api(handler, path, qs):
    user = require_auth(handler)
    settings = load_settings()
    if path == "login":
        try:
            length = int(handler.headers.get("Content-Length") or 0)
        except Exception:
            length = 0
        body = handler.rfile.read(length) if length else b""
        try:
            data = json.loads(body.decode("utf-8") or "{}")
        except Exception:
            data = {}
        login = (data.get("login") or "").strip()
        password = (data.get("password") or "")
        u = stats.check_auth(login, password, settings)
        if not u:
            # also accept token stored
            s2 = load_settings()
            uu = s2.get("users", {}).get(login)
            if uu and uu.get("password") == stats.hash_pw(password):
                u = uu
        if not u:
            json_resp(handler, {"ok": False, "error": "Неверный логин/пароль"}, 401)
            return
        token = u.get("token") or ""
        if not token:
            s3 = load_settings()
            s3["users"][login]["token"] = stats.hashlib.sha256(
                f"tok2|{login}|{stats.hash_pw(password)}|{time.time()}".encode("utf-8")).hexdigest()
            _save_settings(s3)
            token = s3["users"][login]["token"]
        body = json.dumps({"ok": True, "user": {"login": login, "role": u.get("role", "user"),
                                               "name": u.get("name", login)}}).encode("utf-8")
        handler.send_response(200)
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        handler.send_header("Content-Length", str(len(body)))
        handler.send_header("Set-Cookie", f"{COOKIE_NAME}={token}; Path=/; HttpOnly; SameSite=Lax")
        handler.end_headers()
        handler.wfile.write(body)
        return

    if path == "logout":
        handler.send_response(200)
        handler.send_header("Set-Cookie", f"{COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
        handler.send_header("Content-Type", "application/json; charset=utf-8")
        b = json.dumps({"ok": True}).encode("utf-8")
        handler.send_header("Content-Length", str(len(b)))
        handler.end_headers()
        handler.wfile.write(b)
        return

    if path in ("status",):
        con = stats.db_connect()
        stats.init_db(con)
        mounts = stats.get_mounts(con)
        json_resp(handler, {"ok": True, "server_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                            "mounts": mounts, "user": user})
        con.close()
        return

    if not user:
        json_resp(handler, {"ok": False, "error": "Требуется авторизация"}, 401)
        return

    if path == "settings":
        if not user or user.get("role") != "admin":
            json_resp(handler, {"ok": False, "error": "Нет доступа"}, 403)
            return
        s = load_settings()
        safe = dict(s)
        safe["users"] = {k: {"login": k, "role": v.get("role"), "name": v.get("name")}
                         for k, v in s.get("users", {}).items()}
        json_resp(handler, {"ok": True, "settings": safe})
        return

    if path == "user_action":
        if not user or user.get("role") != "admin":
            json_resp(handler, {"ok": False, "error": "Нет доступа"}, 403)
            return
        try:
            length = int(handler.headers.get("Content-Length") or 0)
        except Exception:
            length = 0
        data = {}
        if length:
            try:
                data = json.loads(handler.rfile.read(length).decode("utf-8"))
            except Exception:
                data = {}
        action = (data.get("action") or "").strip()
        login = (data.get("login") or "").strip()
        s = load_settings()
        users = s.setdefault("users", {})
        if action == "add":
            if not login or not login.replace("_", "").replace("-", "").replace(".", "").isalnum():
                json_resp(handler, {"ok": False, "error": "Логин: латиница/цифры/._- (без пробелов)"}, 400)
                return
            if login in users:
                json_resp(handler, {"ok": False, "error": "Пользователь уже существует"}, 400)
                return
            pw = data.get("password") or ""
            if not pw:
                json_resp(handler, {"ok": False, "error": "Пароль обязателен"}, 400)
                return
            users[login] = {"password": stats.hash_pw(pw), "role": data.get("role") if data.get("role") in ("admin", "user") else "user",
                            "name": data.get("name") or login, "token": ""}
            _save_settings(s)
            json_resp(handler, {"ok": True, "msg": "Пользователь добавлен"})
            return
        if action == "update":
            if login not in users:
                json_resp(handler, {"ok": False, "error": "Пользователь не найден"}, 404)
                return
            u = users[login]
            if "name" in data and data["name"]:
                u["name"] = data["name"]
            if "role" in data and data["role"] in ("admin", "user"):
                if login == "admin" and data["role"] != "admin":
                    json_resp(handler, {"ok": False, "error": "Нельзя снять роль admin с admin"}, 400)
                    return
                u["role"] = data["role"]
            pw = data.get("password") or ""
            if pw:
                u["password"] = stats.hash_pw(pw)
                u["token"] = ""  # invalidate sessions
            _save_settings(s)
            json_resp(handler, {"ok": True, "msg": "Пользователь обновлён"})
            return
        if action == "delete":
            if login not in users:
                json_resp(handler, {"ok": False, "error": "Пользователь не найден"}, 404)
                return
            if login == user.get("login"):
                json_resp(handler, {"ok": False, "error": "Нельзя удалить самого себя"}, 400)
                return
            admins = [k for k, v in users.items() if v.get("role") == "admin"]
            if users[login].get("role") == "admin" and len(admins) <= 1:
                json_resp(handler, {"ok": False, "error": "Нельзя удалить последнего администратора"}, 400)
                return
            del users[login]
            _save_settings(s)
            json_resp(handler, {"ok": True, "msg": "Пользователь удалён"})
            return
        json_resp(handler, {"ok": False, "error": "Неизвестное действие"}, 400)
        return

    if path == "save_settings":
        if not user or user.get("role") != "admin":
            json_resp(handler, {"ok": False, "error": "Нет доступа"}, 403)
            return
        try:
            length = int(handler.headers.get("Content-Length") or 0)
        except Exception:
            length = 0
        data = {}
        if length:
            try:
                data = json.loads(handler.rfile.read(length).decode("utf-8"))
            except Exception:
                data = {}
        s = load_settings()
        if "users" in data:
            # allow admin to change name/role/password (password stored hashed)
            new_users = data["users"]
            merged = s.get("users", {})
            for login, u in new_users.items():
                if login not in merged:
                    merged[login] = {"password": stats.hash_pw(""), "role": "user", "name": login, "token": ""}
                if isinstance(u, dict):
                    if u.get("password") and not u["password"].startswith("sha256:") and u["password"] != merged[login].get("password"):
                        merged[login]["password"] = stats.hash_pw(u["password"])
                    if "name" in u:
                        merged[login]["name"] = u["name"]
                    if "role" in u:
                        merged[login]["role"] = u["role"]
            s["users"] = merged
        for k in ("collect_interval_min", "retention_days", "include_monitors", "geo_provider", "geo_batch_url",
                  "listen_host", "listen_port", "proxy_ip", "mounts", "live_url",
                  "icecast_admin_user", "icecast_admin_password"):
            if k in data:
                s[k] = data[k]
        for k in ("icecast", "nginx_proxy"):
            if k in data and isinstance(data[k], dict):
                s[k].update(data[k])
        for k in ("listen_port", "collect_interval_min", "retention_days"):
            try:
                s[k] = int(s.get(k))
            except Exception:
                pass
        if not isinstance(s.get("mounts"), list):
            s["mounts"] = [m.strip() for m in str(s.get("mounts") or "").split(",") if m.strip()]
        _save_settings(s)
        json_resp(handler, {"ok": True})
        return

    con = stats.db_connect()
    stats.init_db(con)
    filters = _filters_from_qs(qs)

    if path == "now":
        try:
            data = stats.fetch_live_listeners(settings, con)
            con.close()
            payload = {"ok": True}
            payload.update(data)
            json_resp(handler, payload)
        except Exception as e:
            try:
                con.close()
            except Exception:
                pass
            json_resp(handler, {"ok": False, "error": "Нет связи с Icecast: " + str(e)}, 502)
        return

    if path == "totals":
        t = stats.query_totals(con, filters, settings)
        con.close()
        json_resp(handler, {"ok": True, "data": t})
        return
    if path == "by_period":
        period = qs.get("period", ["day"])[0]
        if period not in ("day", "month", "year", "hour"):
            period = "day"
        rows = stats.query_by_period(con, filters, settings, period)
        con.close()
        json_resp(handler, {"ok": True, "period": period, "rows": rows})
        return
    if path == "by_mount":
        rows = stats.query_by_mount(con, filters, settings)
        con.close()
        json_resp(handler, {"ok": True, "rows": rows})
        return
    if path == "by_ip":
        rows = stats.query_by_ip(con, filters, settings)
        con.close()
        json_resp(handler, {"ok": True, "rows": rows})
        return
    if path == "by_ip_day":
        rows = stats.query_by_ip_day(con, filters, settings)
        con.close()
        json_resp(handler, {"ok": True, "rows": rows})
        return
    if path == "geo":
        rows = stats.query_geo_summary(con, filters, settings)
        con.close()
        json_resp(handler, {"ok": True, "rows": rows})
        return
    if path == "events":
        try:
            limit = int(qs.get("limit", ["2000"])[0] or 2000)
        except Exception:
            limit = 2000
        limit = max(1, min(limit, 50000))
        sort = qs.get("sort", ["ts"])[0]
        direction = qs.get("dir", ["desc"])[0]
        rows = stats.query_events(con, filters, settings, limit, sort, direction)
        con.close()
        json_resp(handler, {"ok": True, "rows": rows, "limit": limit, "sort": sort, "dir": direction})
        return
    if path == "mounts":
        allowed = stats.get_mounts(con, settings)
        con.close()
        json_resp(handler, {"ok": True, "mounts": allowed})
        return
    if path == "all_mounts":
        if not user or user.get("role") != "admin":
            con.close()
            json_resp(handler, {"ok": False, "error": "Нет доступа"}, 403)
            return
        rows = stats.list_all_mounts(con, settings)
        con.close()
        json_resp(handler, {"ok": True, "mounts": rows, "selected": settings.get("mounts") or []})
        return
    if path == "collect_log":
        rows = con.execute("SELECT ts, msg FROM collect_log ORDER BY id DESC LIMIT 80").fetchall()
        con.close()
        json_resp(handler, {"ok": True, "rows": [dict(r) for r in rows]})
        return
    if path == "collect":
        if not user or user.get("role") != "admin":
            con.close()
            json_resp(handler, {"ok": False, "error": "Нет доступа"}, 403)
            return
        s = load_settings()

        def run():
            try:
                c = stats.db_connect()
                stats.init_db(c)
                stats.collect_once(s, c, None)
                c.close()
            except Exception as e:
                try:
                    c2 = stats.db_connect()
                    c2.execute("INSERT INTO collect_log(ts,msg) VALUES(?,?)",
                               (datetime.now().strftime("%Y-%m-%d %H:%M:%S"), f"ошибка сбора: {e}"))
                    c2.commit()
                    c2.close()
                except Exception:
                    pass

        threading.Thread(target=run, daemon=True).start()
        con.close()
        json_resp(handler, {"ok": True, "msg": "Сбор запущен в фоне"})
        return

    if path == "export":
        s = load_settings()
        f = _filters_from_qs(qs)
        con = stats.db_connect()
        stats.init_db(con)
        totals = stats.query_totals(con, f, s)
        by_day = stats.query_by_period(con, f, s, "day")
        by_month = stats.query_by_period(con, f, s, "month")
        by_year = stats.query_by_period(con, f, s, "year")
        by_mount = stats.query_by_mount(con, f, s)
        by_ip = stats.query_by_ip(con, f, s)
        by_geo = stats.query_geo_summary(con, f, s)
        events = stats.query_events(con, f, s, 20000)
        con.close()

        def fmt_sec(sec):
            sec = int(sec or 0)
            h, rem = divmod(sec, 3600)
            m, s = divmod(rem, 60)
            if h:
                return f"{h} ч {m} мин"
            if m:
                return f"{m} мин {s} с"
            return f"{s} с"

        sheets = []
        sheets.append(("Сводка", ["Показатель", "Значение"], [
            ["Сессий (заходов слушателей)", totals["sessions"]],
            ["в т.ч. 🔁 возможно агрегаторы", totals.get("aggregator_sessions", 0)],
            ["Уникальных IP", len(set(r["ip"] for r in by_ip))],
            ["Суммарное время прослушивания", fmt_sec(totals["listen_seconds"])],
            ["Трафик, байт", totals["bytes"]],
        ]))
        sheets.append(("По дням", ["День", "Сессий", "🔁 Агрегаторы (сессий)", "Агрегаторы (время)", "Время прослушивания", "Трафик"],
                       [[r["key"], r["sessions"], r.get("aggregator_sessions", 0), fmt_sec(r.get("aggregator_seconds", 0)),
                         fmt_sec(r["listen_seconds"]), r["bytes"]] for r in by_day]))
        sheets.append(("По месяцам", ["Месяц", "Сессий", "🔁 Агрегаторы (сессий)", "Время прослушивания", "Трафик"],
                       [[r["key"], r["sessions"], r.get("aggregator_sessions", 0), fmt_sec(r["listen_seconds"]), r["bytes"]] for r in by_month]))
        sheets.append(("По годам", ["Год", "Сессий", "🔁 Агрегаторы (сессий)", "Время прослушивания", "Трафик"],
                       [[r["key"], r["sessions"], r.get("aggregator_sessions", 0), fmt_sec(r["listen_seconds"]), r["bytes"]] for r in by_year]))
        sheets.append(("По потокам", ["Поток", "Сессий", "🔁 Агрегаторы (сессий)", "Время прослушивания", "Трафик"],
                       [[r["mount"], r["sessions"], r.get("aggregator_sessions", 0), fmt_sec(r["listen_seconds"]), r["bytes"]] for r in by_mount]))
        ct_label = {"aggregator": "Возможно Агрегатор", "mixed": "Смешанный", "browser": "Браузер"}
        sheets.append(("По IP", ["IP", "Страна", "Город", "Клиент", "Сессий", "🔁 Агрегаторов (сессий)", "Агрегаторов (время)", "Время прослушивания", "Первый заход", "Последний заход"],
                       [[r["ip"], r["country"], r["city"], ct_label.get(r.get("client_type"), ""), r["sessions"],
                         r.get("aggregator_sessions", 0), fmt_sec(r.get("aggregator_seconds", 0)),
                         fmt_sec(r["listen_seconds"]), r["first_seen"], r["last_seen"]] for r in by_ip]))
        sheets.append(("По гео", ["Страна", "Город", "Сессий", "Время прослушивания"],
                       [[r["country"], r["city"], r["sessions"], fmt_sec(r["listen_seconds"])] for r in by_geo]))
        sheets.append(("События", ["Время", "IP", "Реальный IP", "Поток", "Клиент", "Статус", "Байты", "Длит., с", "Страна", "Город", "UA"],
                       [[r["ts"], r["ip"], r["real_ip"], r["mount"],
                         "Возможно Агрегатор" if r.get("is_aggregator") else "Браузер",
                         r["status"], r["bytes"], r["dur_sec"], r["country"], r["city"], r["ua"][:120]] for r in events]))
        xlsx = stats.build_xlsx(sheets)
        handler.send_response(200)
        handler.send_header("Content-Type", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
        handler.send_header("Content-Disposition", 'attachment; filename="discoveryfm_stats.xlsx"')
        handler.send_header("Content-Length", str(len(xlsx)))
        handler.end_headers()
        handler.wfile.write(xlsx)
        return

    json_resp(handler, {"ok": False, "error": "unknown action"}, 404)


class Handler(BaseHTTPRequestHandler):
    server_version = "IceCastLogger/1.0.1"

    def end_headers(self):
        # never index / archive / cache the service pages or API responses
        self.send_header("X-Robots-Tag", "noindex, nofollow, noarchive, nosnippet, noimageindex")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        super().end_headers()

    def _block_bot(self, path):
        if path == "/robots.txt":
            return False
        ua = self.headers.get("User-Agent", "") or ""
        if BOT_RE.search(ua):
            body = b"403 Forbidden: bots are not allowed"
            self.send_response(403)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return True
        return False

    def _send_file(self, path, content_type):
        if not os.path.exists(path):
            self.send_error(404)
            return
        with io.open(path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if self._block_bot(path):
            return
        if path == "/robots.txt":
            body = ROBOTS_BODY
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/":
            return self._send_file(INDEX_HTML, "text/html; charset=utf-8")
        if path == "/index.html":
            return self._send_file(INDEX_HTML, "text/html; charset=utf-8")
        if path == "/favicon.ico":
            ico = os.path.join(BASE_DIR, "favicon.ico")
            if os.path.exists(ico):
                return self._send_file(ico, "image/x-icon")
            return self._send_file(os.path.join(BASE_DIR, "favicon.svg"), "image/svg+xml")
        if path == "/favicon.svg":
            return self._send_file(os.path.join(BASE_DIR, "favicon.svg"), "image/svg+xml")
        if path == "/logo.svg":
            return self._send_file(os.path.join(BASE_DIR, "logo.svg"), "image/svg+xml")
        if path == "/logo-mark.svg":
            return self._send_file(os.path.join(BASE_DIR, "logo-mark.svg"), "image/svg+xml")
        if path == "/logo.png":
            return self._send_file(os.path.join(BASE_DIR, "docs", "logo.png"), "image/png")
        if path.startswith("/api/"):
            return handle_api(self, path[len("/api/"):].split("?")[0], parse_qs(parsed.query))
        self.send_error(404)

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path
        if self._block_bot(path):
            return
        if path.startswith("/api/"):
            return handle_api(self, path[len("/api/"):].split("?")[0], parse_qs(parsed.query))
        self.send_error(404)

    def log_message(self, fmt, *args):
        pass


def _collect_loop():
    while True:
        try:
            s = load_settings()
            c = stats.db_connect()
            stats.init_db(c)
            stats.collect_once(s, c, print)
            c.close()
        except Exception as e:
            print("collect thread error:", e)
        try:
            mins = int((load_settings().get("collect_interval_min") or 5))
        except Exception:
            mins = 5
        time.sleep(max(60, mins * 60))


def run_server():
    ensure_tokens()
    s = load_settings()
    host = s.get("listen_host") or "0.0.0.0"
    port = int(s.get("listen_port") or 8190)
    threading.Thread(target=_collect_loop, daemon=True).start()
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"DiscoveryFM stats server: http://{host}:{port}/")
    print("Auto-collect interval: %d min" % (s.get("collect_interval_min") or 5))
    httpd.serve_forever()


if __name__ == "__main__":
    run_server()
