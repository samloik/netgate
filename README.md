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

## Что уже есть (шаг 1)

- `nodes.json` — инвентарь узлов: `vless` (Reality/TLS), `socks`, `direct`. Импорт из
  действующего конфига xray и из ссылки `vless://…`.
- `routes.json` — правила «домены → пул тегов»; `direct` в пуле значит «без VPN».
- Генератор конфига xray: socks 10808 + http 10809 (единый вход, sniffing SNI/Host),
  отдельный socks-порт `127.0.0.1:111NN` на каждый включённый узел (для проверок и
  прицельного использования), балансировщики `leastPing` для пулов из нескольких узлов.
- Проверка результата через `xray -test`.
- CLI: `init`, `status`, `nodes …`, `routes …`, `xray render --check`, `doctor`.

Чего ещё нет (следующие шаги): применение конфига на систему (root-хелпер и path-unit),
проверка здоровья узлов реальным запросом, HTTP API, перевод проектов на netgate.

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
.venv/bin/netgate xray render --check        # записать ~/.config/netgate/xray.json и проверить
.venv/bin/netgate doctor
```

Другой каталог состояния: `--state-dir DIR` или `NETGATE_STATE_DIR=DIR`.

## Каталоги

| путь | что |
|---|---|
| `src/netgate/nodes.py` | модель узла, разбор `vless://`, конвертация в outbound xray |
| `src/netgate/routes.py` | маршруты: домены → пул, хранение |
| `src/netgate/importer.py` | импорт узлов и маршрутов из конфига xray |
| `src/netgate/xrayconf.py` | сборка конфига xray, `xray -test` |
| `src/netgate/config.py` | пути и порты, `config.json` в каталоге состояния |
| `src/netgate/cli.py` | CLI на argparse |
| `tests/` | pytest, CLI проверяется в процессе (`main([...])`) |

## Ограничения хоста

- xray на хосте 26.3.27, действующий конфиг `/usr/local/etc/xray/config.json` (root).
  Пока netgate его только читает; применение — шаг 2.
- `nodes.json` содержит UUID и publicKey узлов — в публичный репозиторий не попадает
  (`.gitignore`), живёт в `~/.config/netgate`.
- ffmpeg не умеет SOCKS5: для него нужен http-вход 10809 или HTTP-мост до socks.
