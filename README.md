# netgate

Узлы соединения (VPN / без VPN) для всех проектов: один инвентарь, маршруты по доменам,
один локальный прокси-вход. Проекты знают только адрес входа и ничего — об узлах.

```
        проекты (video-clipper, боты, Hermes, …)
                     │  socks5://127.0.0.1:10808 · http://127.0.0.1:10809
                     ▼
              ┌──────────────┐        nodes.json + routes.json
              │     xray     │◄────── (инвентарь и правила)
              └──────┬───────┘
      YouTube │      │ остальное            ┌──────────────────┐
   ┌──────────▼──┐   ▼                      │  netgate (CLI/API)│
   │  proxy-3-yt │  пул по умолчанию        │  генерирует конфиг│
   └─────────────┘  (leastPing)             └───────────────────┘
```

## Что уже есть (шаги 1–4)

- `nodes.json` — инвентарь узлов: `vless` (Reality/TLS), `socks`, `direct`. Импорт из
  действующего конфига xray и из ссылки `vless://…`.
- `routes.json` — правила «домены → пул тегов»; `direct` в пуле значит «без VPN».
- Генератор конфига xray: socks 10808 + http 10809 (единый вход, sniffing SNI/Host),
  отдельный socks-порт `127.0.0.1:111NN` на каждый включённый узел (для проверок и
  прицельного использования), балансировщики `leastPing` для пулов из нескольких узлов.
- Проверка результата через `xray -test`.
- CLI: `init`, `status`, `nodes …`, `routes …`, `xray render --check`, `doctor`.
- **Применение через root-хелпер** (`netgate apply`): менеджер от alex пишет
  `~/.config/netgate/xray.json`; systemd (path-unit `netgate-apply.path`) запускает
  `/usr/local/sbin/netgate-apply.py`, который пропускает конфиг через белый список полей
  (журнал — только `/var/log/xray/*`, протоколы — vless/socks/freedom/blackhole, входы —
  socks/http на портах ≥1024), гоняет `xray -test`, делает бэкап, ставит конфиг,
  перезапускает xray и при сбое откатывается на прошлый. Результат — в
  `/var/lib/netgate/apply.json` (его читают `netgate apply` и `netgate doctor`).
- `xray render` пишет только `xray.preview.json` и ничего не применяет.
- **Здоровье узлов** (`netgate check`): настоящий HTTPS-запрос через socks-порт узла
  (`111NN`), состояние в `health.json` (запись старше 30 мин не приговор). Мёртвый узел
  выпадает из пулов при следующем рендере, его outbound и порт остаются — поэтому его
  продолжают проверять, и после успешной проверки он сам возвращается в пул.
  `netgate check --apply` переприменяет конфиг, только если он изменился.
  `netgate install-timer` ставит user-таймер `netgate-check.timer` (каждые 3 минуты).
  Свой URL проверки — `--url`, у узла — поле `probe`, общий — `health_url` в `config.json`.
- **HTTP API** (`netgate serve`, слушает `0.0.0.0:8790`): всё за ключом
  `Authorization: Bearer <api.key>` (файл `~/.config/netgate/api.key`, hex, 0600,
  создаётся сам), без ключа — только `GET /health`. Маршруты:
  `GET /status`, `GET|POST /nodes`, `PATCH|DELETE /nodes/<tag>`,
  `GET|POST /routes`, `DELETE /routes/<name>`, `POST /routes/default`,
  `POST /check {"apply": bool}`, `POST /apply`, `GET /proxy.env`.
- **`proxy.env`** — `netgate env --write` (и `GET /proxy.env`) пишет
  `~/.config/netgate/proxy.env`: `ALL_PROXY=socks5h://127.0.0.1:10808`,
  `HTTPS_PROXY/HTTP_PROXY=http://127.0.0.1:10809`, `NO_PROXY=127.0.0.1,localhost,::1`.
  Проекту достаточно `source ~/.config/netgate/proxy.env` или адреса входа.
- User-юнит API: `netgate install-api` (порт 8790, `Restart=always`).

Чего ещё нет: YouTube-осведомлённый probe (bot-check общим HTTPS-запросом не виден),
починка падения бота видео-клипера на перезапуске xray, перевод новых проектов с
собственных конфигов узлов на netgate.

## Быстрый старт

```bash
cd ~/programs/netgate
make setup
make check

.venv/bin/netgate init                       # ~/.config/netgate: config/nodes/routes
.venv/bin/netgate nodes import-xray --routes # забрать узлы из /usr/local/etc/xray/config.json
.venv/bin/netgate status
.venv/bin/netgate nodes add 'vless://uuid@host:443?security=reality&sni=…&pbk=…&fp=firefox#Имя'
.venv/bin/netgate routes add youtube --domains youtube.com,youtu.be --pool proxy-3-youtube
.venv/bin/netgate routes default proxy-2-us,proxy-3-youtube,direct
.venv/bin/netgate xray render --check        # xray.preview.json + проверка, ничего не применяет
.venv/bin/netgate doctor

# один раз (root): хелпер применения + path-unit
sudo bash scripts/install-root.sh
.venv/bin/netgate apply                      # записать xray.json и дождаться ответа хелпера

.venv/bin/netgate check                      # проверить узлы HTTPS-запросом через их порты
.venv/bin/netgate check --apply              # то же + переприменить, если пулы изменились
.venv/bin/netgate install-timer              # user-таймер: check --apply каждые 3 минуты

.venv/bin/netgate env --write                # ~/.config/netgate/proxy.env для проектов
.venv/bin/netgate install-api                # user-юнит API на 0.0.0.0:8790
curl -s http://127.0.0.1:8790/health         # без ключа
curl -s -H "Authorization: Bearer $(cat ~/.config/netgate/api.key)" http://127.0.0.1:8790/status
```

Другой каталог состояния: `--state-dir DIR` или `NETGATE_STATE_DIR=DIR`.

## Каталоги

| путь | что |
|---|---|
| `src/netgate/nodes.py` | модель узла, разбор `vless://`, конвертация в outbound xray |
| `src/netgate/routes.py` | маршруты: домены → пул, хранение |
| `src/netgate/importer.py` | импорт узлов и маршрутов из конфига xray |
| `src/netgate/xrayconf.py` | сборка конфига xray, `xray -test` |
| `src/netgate/apply.py` | запись `xray.json`, ожидание ответа root-хелпера |
| `src/netgate/health.py` | проверка узла HTTPS через его порт, `health.json`, `dead_nodes` |
| `src/netgate/api.py` | HTTP API на stdlib (`ThreadingHTTPServer`), ключ `api.key` |
| `src/netgate/proxyenv.py` | текст и запись `proxy.env` |
| `src/netgate/timer.py` | user-юниты `netgate-check.{service,timer}`, `netgate-api.service` |
| `scripts/netgate-apply.py` | root-хелпер: белый список → `xray -test` → бэкап → установка → перезапуск → откат |
| `scripts/install-root.sh` | установка хелпера и `netgate-apply.{path,service}` (один раз, root) |
| `src/netgate/config.py` | пути и порты, `config.json` в каталоге состояния |
| `src/netgate/cli.py` | CLI на argparse |
| `tests/` | pytest, CLI проверяется в процессе (`main([...])`) |

## Ограничения хоста

- xray на хосте 26.3.27, действующий конфиг `/usr/local/etc/xray/config.json` (root).
  Пока netgate его только читает; применение — шаг 2.
- `nodes.json` содержит UUID и publicKey узлов — в публичный репозиторий не попадает
  (`.gitignore`), живёт в `~/.config/netgate`.
- ffmpeg не умеет SOCKS5: для него нужен http-вход 10809 или HTTP-мост до socks.
