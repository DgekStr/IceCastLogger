# Deploy — IceCastLogger 1.0.0b

## Файлы

| Файл | Назначение |
|---|---|
| `apache/stat.discoveryfm.ru.conf` | vhost Apache на 192.168.0.150, `ProxyPass / http://127.0.0.1:8190/`. **Важно:** использовать `<VirtualHost *>`, как у остальных сайтов на .150; с `<VirtualHost *:80>` Apache выделяет отдельную группу порта 80 и начинает отдавать этот vhost вместо discoveryfm.ru |
| `nginx/stat.discoveryfm.ru.conf` | сайт на прокси 192.168.0.15: HTTPS → Apache .150:80, сертификат Let's Encrypt |
| `nginx/icecast-stats.conf` | `log_format icecaststats` с реальным IP + `$request_time` |
| `systemd/icecastlogger.service` | systemd-юнит для сервиса на .150 |
| `settings.linux.example.json` / `../settings.example.json` | пример конфигурации (пароли по умолчанию — сменить!) |

## Прод (.150)

```bash
# сервис: /home/discovery/icecast-stats  (web.py, icecast_stats.py, index.html, settings.json, db/stats.db)
cd /home/discovery/icecast-stats
nohup python3 -u web.py > service.log 2>&1 &

# Apache vhost
sudo a2enmod proxy proxy_http
sudo cp stat.discoveryfm.ru.conf /etc/apache2/sites-available/
sudo a2ensite stat.discoveryfm.ru.conf
sudo apache2ctl configtest && sudo systemctl reload apache2

# systemd (когда нужен автозапуск вместо nohup)
sudo cp systemd/icecastlogger.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now icecastlogger
```

## Прокси (.15)

```bash
sudo cp icecast-stats.conf /etc/nginx/conf.d/
# в /etc/nginx/sites-available/stream.discoveryfm.ru добавить:
#   access_log /var/log/nginx/stream.discoveryfm.ru-stats.log icecaststats;
sudo nginx -t && sudo systemctl reload nginx
```

## Icecast-kh (X-Forwarded-For)

См. `docs/icecast-kh-xff.md` — сборка и `<x-forwarded-for>192.168.0.15</x-forwarded-for>` в `<paths>`,
замена `/usr/bin/icecast2` с бэкапом, перезапуск `icecast2`.

## Настройки

`settings.json` из `settings.example.json` (не коммитится в git — содержит хэши и токены).
Для .150: `icecast.host = "local"`, nginx-логи — по SSH `root@192.168.0.15` с ключом
`/home/discovery/.ssh/id_ed25519_stats` (публичная часть добавлена в `/root/.ssh/authorized_keys` на .15).

