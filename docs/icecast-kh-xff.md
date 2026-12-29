# Правка реальных IP в самом Icecast (Icecast-kh + X-Forwarded-For)

## Проблема

`/admin/listclients.xsl` показывал `192.168.0.15` — IP nginx-прокси вместо адреса слушателя.

Причины:

1. Прокси на `192.168.0.15` (nginx) уже передавал `X-Real-IP` / `X-Forwarded-For`,
   но **Icecast 2.4.4 не умеет читать эти заголовки** (в бинарнике нет поддержки) —
   он записывал IP TCP-соединения, то есть прокси.
2. Часть слушателей приходит на `:8000`/`:8444` через `stream {}`-прокси nginx
   (TCP, без HTTP-заголовков) — там XFF передать нельзя, пока трафик идёт TCP-прокси.

## Решение

На `192.168.0.150` установлен **Icecast-kh** (ветка karlheyes/icecast-kh, версия
`2.4.0-kh23-0-g3415a45`) — совместим с конфигом 2.4 и умеет `<x-forwarded-for>`.

Сборка:

```bash
sudo apt-get install -y build-essential libxslt1-dev libxml2-dev libogg-dev libvorbis-dev \
   libcurl4-openssl-dev libssl-dev pkg-config git
sudo git clone --depth 1 https://github.com/karlheyes/icecast-kh.git /opt/icecast-kh-src
cd /opt/icecast-kh-src
sudo ./configure --prefix=/opt/icecast-kh
sudo make -j4 && sudo make install
```

Установка вместо системного бинарника (с бэкапом):

```bash
sudo cp -n /usr/bin/icecast2 /usr/bin/icecast2-2.4.4.bak
sudo cp -n /etc/icecast2/icecast.xml /etc/icecast2/icecast.xml.bak-before-kh
sudo install -m 755 /opt/icecast-kh/bin/icecast /usr/bin/icecast2
```

В `/etc/icecast2/icecast.xml` в секцию `<paths>` добавлен доверенный прокси:

```xml
<paths>
    <x-forwarded-for>192.168.0.15</x-forwarded-for>
    ...
</paths>
```

Затем `sudo systemctl restart icecast2`.

`X-Forwarded-For` применяется только к соединениям **от доверенного IP** `192.168.0.15`,
поэтому подменить адрес снаружи нельзя.

## Проверка

```bash
curl -sk -u admin:PASS "https://stream.discoveryfm.ru/admin/listclients.xsl?mount=/discovery256.mp3" \
  | grep -oE '<td>[0-9a-fA-F.:]+</td>' | head
# должны быть реальные IP клиентов, без 192.168.0.15
```

После установки на всех 8 маунтах строк с `192.168.0.15` не осталось.

## Что ещё сделано (прокси `192.168.0.15`)

- Для сайта `stream.discoveryfm.ru` nginx уже проксирует HTTP с
  `proxy_set_header X-Real-IP $remote_addr; proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`
  — после обновления Icecast он читает XFF и показывает реальные IP.
- Добавлен отдельный access-лог для статистики:
  `/etc/nginx/conf.d/icecast-stats.conf` — `log_format icecaststats` (реальный IP + `$request_time`),
  и `access_log .../stream.discoveryfm.ru-stats.log icecaststats;` в `sites-available/stream.discoveryfm.ru`.
- Сайт `stat.discoveryfm.ru` (HTTPS на .15) проксируется на Apache `.150:80`,
  vhost которого отдаёт нашему сервису (`ProxyPass / http://127.0.0.1:8190/`).

## Исторические данные статистики

Наш сервис статистики после обновления берёт сессии из `icecast access.log` (там теперь
реальные IP от XFF и длительности). Для строк до обновления (IP = `192.168.0.15`)
выполняется корреляция с историческими логами nginx по потоку/времени/User-Agent,
восстанавливая реальный IP.
