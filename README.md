# IceCastLogger

<img src="docs/logo.png" width="110" alt="IceCastLogger logo" align="right">

Логотип — коллаж в стиле сервиса: фирменный знак DiscoveryFM (кольцо из трёх дуг с точками из брендбука «Открытие 92,5 fm») в лаймовом градиенте на тёмном тайле с радиоволнами и фиолетовым свечением (`logo.svg`, `favicon.svg`, `favicon.ico`, `docs/logo.png`).

**Сервис статистики слушателей Icecast** — собирает данные из логов Icecast и nginx-прокси, показывает реальные IP и гео, время прослушивания, потоки, разрезы по дням/месяцам/годам/произвольно, экспорт в XLS.

Версия: **1.0.1** · Разработка: [focuslens.dev](https://focuslens.dev/)

![Дашборд — тёмная тема](docs/screenshots/01-dashboard-dark.png)

## Возможности

- **Статистика по потокам**: сессии (заходы слушателей), суммарное время прослушивания, трафик, уникальные IP.
- **Выбор потоков для статистики**: в «Настройках» чекбоксами отмечаются потоки, которые учитываются и показываются в статистике (по умолчанию `/discovery256.mp3`, `/discovery128.mp3`, `/discovery`). Плейлисты `.m3u/.xspf`, `/status-json.xsl` и служебные пути в статистику не попадают.
- **Favicon** (SVG + ICO, радиоволны в фирменном лаймовом стиле).
- **«Слушают сейчас»** — живой блок: общее число слушателей и по потокам (обновление каждые 30 с); клик открывает подробную таблицу: IP, страна, город, поток, время подключения, время прослушивания, User-Agent — с фильтрами по столбцам, сортировкой и кнопкой обновления. Данные берутся напрямую из Icecast (`status-json.xsl` + `admin/listclients`).
- **Идентификация агрегаторов/ретрансляторов** в «Слушают сейчас»: по User-Agent клиенты делятся на браузеры и не-браузеры (Go-http-client, SimpleRadio, Lavf/ffmpeg, Icecast-релей, телевизоры/плееры, боты-мониторы). Не-браузерные подсвечиваются строкой и бейджем **🔁 «Возможно Агрегатор»**, есть фильтр «Клиент: все / Возможно Агрегатор / Браузер», сортировка и счётчик в блоке и в подвале таблицы.
- **Подсветка агрегаторов в исторической статистике**: у каждой сессии в SQLite хранится признак `is_aggregator` (по UA, бэкфилл для старых событий). В **«По дням»** — колонка **🔁 Агрегаторы** (число и доля) + подсветка дней, где все сессии агрегаторские; в **«По IP»** и **«IP × дни»** — колонка **«Клиент»** (🔁 Возможно Агрегатор / 🔁+🌐 Смешанный / 🌐 Браузер) с янтарной подсветкой строк; в детализации дня — по IP и по потокам; в «Событиях» — колонка «Клиент». Глобальный фильтр **«Клиент (по User-Agent)»** (все / только агрегаторы / только браузеры) работает для всех отчётов; в таблице IP есть фильтр столбца «Клиент». XLSX-экспорт дополнен колонками агрегаторов.
- **«События»**: фильтры по всем столбцам (время, IP/реальный IP, поток, клиент, статус, байты, длительность, страна, город, UA) и сортировка кликом по заголовкам — серверные; лимит строк 500/2000/10000/50000.
- **Закреплённое меню**: шапка и панель вкладок остаются на экране при прокрутке (sticky), на мобильных вкладки листаются горизонтально.
- **Мобильная версия**: адаптивные сетки (карточки 2 колонки, фильтры сворачиваются кнопкой «Фильтры ▾»), скроллируемые таблицы, увеличенные поля ввода, компактная шапка.
- **Защита от ботов и индексации**: `/robots.txt` с `Disallow: /`, `<meta name="robots" content="noindex…">`, заголовок `X-Robots-Tag: noindex, nofollow, noarchive, nosnippet, noimageindex` на всех ответах, блокировка известных поисковых/SEO-ботов по User-Agent (403). `curl`/мониторинг не блокируются.
- **Реальные IP слушателей** даже за nginx-прокси (X-Forwarded-For + Icecast-kh), гео по IP (ip-api.com, кэш в SQLite): страна/город, координаты.
- **Разрезы**: по дням, месяцам, годам, произвольно (по часам за выбранный период); «IP × дни».
- **По IP**: все данные суммируются по IP (сессии, время, первый/последний заход, потоки, гео).
- **Фильтры**: период, потоки (мультивыбор, пусто = все), IP, страна, город, User-Agent; по каждому столбцу таблицы IP (мин/макс сессий и времени, первый/последний заход).
- **Кликабельные дни**: нажатие на строку дня открывает статистику прослушивания за выбранный день (по IP и по потокам).
- **Зебра-таблицы** и сортировка кликом по заголовкам; по умолчанию — по дате.
- **Экспорт XLSX** по текущим фильтрам (сводка, дни, месяцы, годы, потоки, IP, гео, события) — без внешних библиотек.
- **Авторизация**: роли `admin` / `user`; настройки — только администратору.
- **Управление пользователями**: добавление, редактирование (имя, роль, пароль), удаление.
- **Настройки источников данных**: хосты/пользователи/SSH-ключи, каталоги и имена логов Icecast/nginx, IP прокси, список потоков, интервал сбора, срок хранения, гео-провайдер, порт, «мониторы/боты».
- **Тёмная / светлая тема** (стиль MIKOcfg: Manrope + Unbounded, лаймовый акцент, pill-меню), выбор хранится в браузере.

## Скриншоты

| Тёмная тема | Светлая тема |
|---|---|
| ![dark](docs/screenshots/01-dashboard-dark.png) | ![light](docs/screenshots/02-dashboard-light.png) |

| Детализация дня (клик по дню) | IP: фильтры по столбцам |
|---|---|
| ![day](docs/screenshots/03-day-detail.png) | ![ip](docs/screenshots/04-ip-column-filters.png) |

| IP × дни | По потокам |
|---|---|
| ![ipday](docs/screenshots/05-ip-by-days.png) | ![mounts](docs/screenshots/08-mounts.png) |

| Настройки (тёмная) | Настройки (светлая) |
|---|---|
| ![settings](docs/screenshots/06-settings.png) | ![settings light](docs/screenshots/07-settings-light.png) |

![geo](docs/screenshots/09-geo.png)

### Мобильная версия

| Дашборд | «Слушают сейчас» | Липкое меню при прокрутке |
|---|---|---|
| ![mobile](docs/screenshots/11-mobile-dashboard.png) | ![now](docs/screenshots/12-mobile-now.png) | ![sticky](docs/screenshots/14-mobile-sticky.png) |

| «Слушают сейчас» | Настройки (новые поля Icecast API) |
|---|---|
| ![now](docs/screenshots/10-now-listening.png) | ![settings](docs/screenshots/06-settings.png) |


## Архитектура

```
                  ┌──────────────────────────────┐
  слушатели ──► nginx (.15)  ──►  Icecast (.150) ──► access.log (реальный IP через XFF)
                  │  stream.discoveryfm.ru          │
                  │  stream.discoveryfm.ru-stats.log (реальный IP + request_time)
                  │  stream.discoveryfm.ru-data.log  (история, реальный IP)
                  ▼
        IceCastLogger (web.py + icecast_stats.py, Python 3, только stdlib)
                  │  парсеры логов → SQLite (events, geo_cache)
                  │  корреляция старых строк: icecast-маска ↔ nginx реальный IP
                  │  гео: ip-api.com batch + кэш
                  ▼
        Веб-интерфейс (index.html, SPA) — API /api/*, XLSX экспорт
                  ▲
        Apache (.150) ──► stat.discoveryfm.ru (nginx .15 → Apache → 127.0.0.1:8190)
```

### Источники данных

| Источник | Что даёт |
|---|---|
| Icecast `access.log` (и ротации `.gz`, `.old`) | каждая сессия слушателя: время, поток, IP, UA, **длительность**, байты |
| nginx `stream.discoveryfm.ru-stats.log` | реальный IP + `$request_time` (длительность на стороне прокси) |
| nginx `stream.discoveryfm.ru-data.log*` | исторические реальные IP (без длительности) |
| ip-api.com `/batch` | страна/город/координаты по IP, результат кэшируется в SQLite |

Сессии считаются по логу Icecast (канонический источник — есть длительность и все соединения).
Строки nginx используются для восстановления реального IP у исторических записей Icecast,
замаскированных прокси (корреляция по потоку, времени и User-Agent). Гео-данные берутся
из ip-api.com и кэшируются; при отсутствии сети статистика продолжает работать.

**Мониторы и боты** (AmplitudeAirplayMonitor, OnlineRed-PlaylistBot, WARMMusic-engine,
MondoVibeScanner, поисковые/сканеры и т.п.) помечаются при разборе и по умолчанию
исключаются; галка «включать мониторы/боты» показывает их снова.

## Быстрый старт (Windows / Linux)

Требуется Python 3.8+ (используется только стандартная библиотека; `requests` — опционально,
для гео есть резерв на `urllib`).

```bash
mkdir icecast-stats && cd icecast-stats
# скопировать icecast_stats.py, web.py, index.html, settings.example.json → settings.json
python3 web.py            # сервис на http://0.0.0.0:8190/
```

Windows: `run_service.bat` (запуск), `install_service.ps1` — регистрация задачи в планировщике
(от имени администратора).

В репозитории **нет паролей и их хэшей**: в `settings.example.json` пароли пользователей `admin` и `user` пустые (с пустым паролем войти нельзя).
Перед первым запуском задайте свой стойкий пароль: сгенерируйте SHA-256 хэш и впишите его в `settings.json` → `users.<логин>.password`:

```bash
python3 -c "import icecast_stats as s; print(s.hash_pw('ваш-стойкий-пароль'))"
```

Либо (если сервис уже запущен и вы вошли как администратор) смените пароль в разделе «Настройки → Пользователи».

Сбор запускается автоматически при старте и повторяется каждые `collect_interval_min` минут.

## Настройки (`settings.json`)

| Ключ | Описание |
|---|---|
| `listen_host`, `listen_port` | адрес и порт веб-сервиса (по умолчанию `0.0.0.0:8190`) |
| `collect_interval_min` | интервал сбора логов, минут |
| `retention_days` | сколько дней хранить события |
| `icecast.host/user/key/logdir/access_log` | параметры SSH и путь к `access.log` Icecast; `host: "local"` — читать локально (для .150) |
| `nginx_proxy.host/user/key/logdir/stats_log/data_log` | параметры SSH и имена логов nginx-прокси |
| `proxy_ip` | IP прокси, который скрывается при «скрывать IP прокси» |
| `live_url` | URL Icecast для «Слушают сейчас» (например `http://127.0.0.1:8000`) |
| `icecast_admin_user`, `icecast_admin_password` | админ Icecast для `admin/listclients` (живые слушатели) |
| `mounts` | потоки, учитываемые в статистике (белый список; UI настроек — чекбоксы) |
| `geo_batch_url` | URL батч-API гео (по умолчанию ip-api.com) |
| `include_monitors` | учитывать мониторы/боты по умолчанию |
| `users` | пользователи: `password` — SHA-256 хэш, `role` — `admin`/`user`, `token` |

Все эти параметры (кроме пароля-хэша и токена) можно менять из UI: **Настройки** (только админ).

## HTTP API

Все эндпоинты (кроме `status`, `login`, `logout`) требуют cookie сессии
(`discovery_stats_token`), выдаваемый `POST /api/login`.

| Метод | Назначение |
|---|---|
| `GET /` | веб-интерфейс |
| `GET /api/status` | статус сервиса, список потоков, текущий пользователь |
| `POST /api/login` `{login,password}` | вход |
| `GET /api/logout` | выход |
| `GET /api/now` | живые слушатели: IP, гео, город, поток, время подключения/прослушивания, UA |
| `GET /api/totals` | итоги по фильтрам |
| `GET /api/by_period?period=day\|month\|year\|hour` | разрез по периодам |
| `GET /api/by_ip` | сводка по IP (фильтры: `ip,country,city,sessions_min,sessions_max,listen_min,listen_max,first_from,first_to,last_from,last_to`) |
| `GET /api/by_ip_day` | IP × дни |
| `GET /api/by_mount` | по потокам |
| `GET /api/geo` | по страна/город |
| `GET /api/events` | детальные события (до `limit`) |
| `GET /api/mounts` | список потоков для статистики (выбранные в настройках) |
| `GET /api/all_mounts` | все реальные потоки для чекбоксов настроек (админ) |
| `GET /api/settings` | настройки (админ) |
| `POST /api/save_settings` | сохранить настройки (админ) |
| `POST /api/user_action` `{action:add\|update\|delete,...}` | управление пользователями (админ) |
| `POST /api/collect` | запустить сбор (админ) |
| `GET /api/collect_log` | журнал сбора |
| `GET /api/export?...` | экспорт XLSX по текущим фильтрам |

Общие параметры фильтров: `date_from`, `date_to`, `mount` (можно несколько), `ip`, `country`,
`city`, `ua`, `sessions_min`, `sessions_max`, `listen_min`/`listen_max` (в минутах),
`first_from/first_to`, `last_from/last_to` (даты), `include_monitors=1`, `hide_proxy_ips=1`.

## Деплой

### Linux (прод, пример — наш .150)

```bash
# каталог сервиса
sudo mkdir -p /home/discovery/icecast-stats && cd /home/discovery/icecast-stats
# положить icecast_stats.py web.py index.html settings.json (из settings.example.json)
nohup python3 -u web.py > service.log 2>&1 &
# для автозапуска: deploy/systemd/icecastlogger.service
```

- `deploy/systemd/icecastlogger.service` — systemd-юнит (user `discovery`, каталог `/home/discovery/icecast-stats`).
- `deploy/apache/stat.discoveryfm.ru.conf` — vhost Apache на .150:
  `ProxyPass / http://127.0.0.1:8190/` (нужны модули `proxy`, `proxy_http`, `a2enmod proxy proxy_http`).
- `deploy/nginx/stat.discoveryfm.ru.conf` — сайт на прокси `.15`: HTTPS → Apache `.150:80`.
- `deploy/nginx/icecast-stats.conf` — `log_format icecaststats` (реальный IP + `$request_time`)
  и строка `access_log /var/log/nginx/stream.discoveryfm.ru-stats.log icecaststats;` в сайте
  `stream.discoveryfm.ru`.
- **Icecast за прокси**: для реальных IP в админке Icecast нужен Icecast с поддержкой X-Forwarded-For
  (Icecast 2.5+ или Icecast-kh с `<x-forwarded-for>IP_прокси</x-forwarded-for>` в `<paths>`) —
  подробности в [docs/icecast-kh-xff.md](docs/icecast-kh-xff.md).

### Наш прод

- `https://stat.discoveryfm.ru/` — веб-интерфейс (nginx .15 → Apache .150 → 127.0.0.1:8190).
- Сервис: `/home/discovery/icecast-stats` на `192.168.0.150`, база `db/stats.db`.
- Источники: локальный `/var/log/icecast2/access.log` и логи nginx на `192.168.0.15` по SSH
  (ключ `/home/discovery/.ssh/id_ed25519_stats`).
- Icecast на .150 обновлён на **Icecast-kh** (`2.4.0-kh23`) с `<x-forwarded-for>192.168.0.15</x-forwarded-for>`,
  резервные копии — `/usr/bin/icecast2-2.4.4.bak`, `/etc/icecast2/icecast.xml.bak-before-kh`.

## Тесты

```bash
python3 -m py_compile icecast_stats.py web.py
# быстрый smoke: запуск, вход, /api/status, /api/by_period
```

## Лицензия

MIT. © 2026 DiscoveryFM · Разработка: [focuslens.dev](https://focuslens.dev/)
