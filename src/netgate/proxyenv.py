"""proxy.env: один файл с адресами прокси, который читают проекты.

Адрес входа не меняется никогда (socks 10808, http 10809), меняются узлы и
маршруты внутри netgate. Поэтому проекту достаточно source ~/.config/netgate/proxy.env
или прочитать эти переменные из своего конфига.
"""

from __future__ import annotations

from pathlib import Path

from .config import Config


def env_text(cfg: Config) -> str:
    socks = f"socks5h://127.0.0.1:{cfg.socks_port}"
    http = f"http://127.0.0.1:{cfg.http_port}"
    lines = [
        "# netgate: единый прокси-вход для проектов (файл пишет netgate, не править руками)",
        f"export ALL_PROXY={socks}",
        f"export HTTPS_PROXY={http}",
        f"export HTTP_PROXY={http}",
        f"export https_proxy={http}",
        f"export http_proxy={http}",
        "export NO_PROXY=127.0.0.1,localhost,::1",
        "export no_proxy=127.0.0.1,localhost,::1",
    ]
    return "\n".join(lines) + "\n"


def env_file(cfg: Config) -> Path:
    return cfg.state_dir / "proxy.env"


def write_proxy_env(cfg: Config) -> Path:
    path = env_file(cfg)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(env_text(cfg), encoding="utf-8")
    tmp.replace(path)
    return path
