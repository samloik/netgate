# Решения и заметки по netgate

## Зачем проект

Пользователь: «проект, который руководит узлами соединения через впн или нет — для связи,
и все проекты в будущем будут работать через них, чтобы не настраивать связь для каждого».

Сейчас каждый проект прописывает прокси сам (video-clipper — `socks5://127.0.0.1:10808`
в config.json), узлы вбиты руками в `/usr/local/etc/xray/config.json`, здоровья никто
не ведёт. Отсюда «волны»: один узел мёртв, второй в bot-check, третий то работает, то нет.

## Решения (согласованы с пользователем)

- **A1** — управляющий слой над xray (xray остаётся «мотором»), не свой прокси на Python
  и не просто библиотека.
- **B1** — узлы в ручном `nodes.json` на старте; импорт из ссылки `vless://` и из
  действующего конфига xray.
- **C1** — первая версия: инвентарь + проверка здоровья + маршруты по доменам + единый
  порт + API.
- Имя проекта: **netgate**, каталог `~/programs/netgate`, репозиторий публичный,
  рабочие данные (`nodes.json`, `routes.json`) — в `~/.config/netgate` и вне git.

## Архитектура

- Data plane — xray. Входы: socks `0.0.0.0:10808`, http `0.0.0.0:10809` (единый адрес для
  проектов), плюс `127.0.0.1:111NN` на каждый включённый узел (проверка и прицельное
  использование). Sniffing `http/tls/quic` на общих входах — маршрут по домену даже когда
  клиент прислал IP.
- Пул из одного тега → `outboundTag`; из нескольких → `balancerTag` с `leastPing` и
  `burstObservatory`. `direct` — общий outbound `freedom`, может входить в пул.
- Root-действия (запись `/usr/local/etc/xray`, перезапуск) — отдельно, шаг 2: менеджер
  работает от alex и пишет `xray.json`, применяет root-хелпер (path-unit), с `xray -test`
  и откатом.

## Применение (шаг 2)

- Менеджер от alex пишет `~/.config/netgate/xray.json`; `netgate-apply.path` (PathChanged)
  запускает `netgate-apply.service` → `/usr/local/sbin/netgate-apply.py`.
- Хелпер: белый список полей (только log/inbounds/outbounds/routing/burstObservatory;
  журнал принудительно `/var/log/xray/{access,error}.log`; протоколы vless/socks/freedom/
  blackhole; входы socks/http, порт 1024–65535, listen 0.0.0.0/127.0.0.1; ссылки правил
  на существующие outbound/balancer) → `xray -test` → бэкап
  `/usr/local/etc/xray/config.json.netgate-bak` → установка → `systemctl restart xray` →
  `is-active` до 5 с; при сбое — возврат бэкапа и перезапуск.
- Результат (`ok`, `sha`, `message`, `at`) — в `/var/lib/netgate/apply.json` (0644);
  `netgate apply` сверяет sha и ждёт до 30 с, `netgate doctor` показывает отставание.
- `netgate xray render` пишет `xray.preview.json` и НЕ будит хелпер (иначе «просто
  посмотреть» молча применяло бы конфиг).
- Установка: `sudo bash scripts/install-root.sh` (кладёт хелпер, пишет оба юнита с
  подставленным `$HOME` пользователя, `daemon-reload`, `enable --now netgate-apply.path`).

## Здоровье (шаг 3)

- `netgate check` — curl через socks `127.0.0.1:111NN` (порт берётся из действующего
  конфига xray, inbound `node-<tag>`) на HTTPS-URL (`health_url`, по умолчанию
  `https://www.gstatic.com/generate_204`; `--url` или `node.probe` перекрывают).
  ok = curl rc 0 и HTTP 2xx/3xx; таймаут по умолчанию 10 с.
- `health.json` — `{nodes: {tag: {ok, seconds, status, error, at}}}`; `dead_nodes` считает
  мёртвыми только свежие записи (TTL 30 мин), старое «мёртв» не выкидывает узел навсегда.
- `render(..., dead)` фильтрует пулы: мёртвый/выключенный узел выпадает из selector и
  `outboundTag`-пула; правило с опустевшим пулом не ставится (трафик уходит в default).
  Outbound и порт узла остаются в конфиге — поэтому мёртвого продолжают проверять и он
  сам возвращается. Если умер весь default-пул — берём его как есть (без выключенных),
  НЕ подменяем на `direct`: трафик не должен молча уходить в обход VPN.
- `netgate check --apply` применяет конфиг только если sha изменился; user-таймер
  `netgate-check.timer` (OnUnitActiveSec=180s) делает это каждые 3 минуты.
- Живой замер 20.12.2026: `proxy-1-de` — `curl (28) timed out` за 10 с (мёртв),
  `proxy-2-us` 204 · 0.82 с, `proxy-3-youtube` 204 · 0.93 с; `--apply` — «конфиг не
  изменился» (мёртвый в пулы не входил).
- Ограничение: probe ловит мёртвый узел/обрыв/TLS, но НЕ ловит YouTube bot-check
  (на прижатом узле `youtube.com` и `gstatic` отдают 204/200). Для этого нужен отдельный
  `yt-dlp`-probe — это следующий возможный шаг, не сделан.

## Эскиз API (шаг 4)

- `GET /health` → `{ok: true}`; `GET /status` → узлы, пулы, последние проверки;
- `POST /check` → перепроверить узлы сейчас; `GET /nodes`, `POST /nodes`, `DELETE /nodes/<tag>`;
- `GET /route`, `POST /route` → правила; порт слушать на `0.0.0.0` (требование пользователя
  — доступ с других машин локальной сети), доступ по ключу.

## Известное состояние (на 20.12.2026)

- `proxy-1-de` — мёртв (TLS handshake timeout ~120 с), `proxy-2-us` — bot-check за ~7 с,
  `proxy-3-youtube` — работает волнами (на нём закреплён YouTube).
- video-clipper по-прежнему читает `socks5://127.0.0.1:10808` из своего config.json;
  после шага 2 адрес останется тем же, менять проект не придётся.
