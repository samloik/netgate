"""Применение конфига: менеджер пишет xray.json, root-хелпер его ставит и проверяет.

Менеджер работает от alex и root не трогает: он кладёт собранный конфиг в
~/.config/netgate/xray.json, systemd (netgate-apply.path → netgate-apply.service)
запускает /usr/local/sbin/netgate-apply.py, тот проверяет, ставит, перезапускает
xray с откатом при сбое и пишет результат в /var/lib/netgate/apply.json.
"""

from __future__ import annotations

import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from .config import Config
from .nodes import Node
from .routes import Routes
from .xrayconf import render_json

HELPER = Path("/usr/local/sbin/netgate-apply.py")
PATH_UNIT = Path("/etc/systemd/system/netgate-apply.path")
RESULT_PATH = Path("/var/lib/netgate/apply.json")

NOT_INSTALLED = (
    "root-хелпер не установлен — один раз выполни: sudo bash scripts/install-root.sh"
)


@dataclass
class ApplyResult:
    ok: bool
    message: str
    sha: str = ""
    installed: bool = True


def helper_installed() -> bool:
    return HELPER.is_file() and PATH_UNIT.is_file()


def last_result(path: Path | None = None) -> dict | None:
    """Последняя запись хелпера (None — её нет или она битая)."""
    target = path or RESULT_PATH
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def apply_config(
    cfg: Config,
    nodes: list[Node],
    routes: Routes,
    wait: bool = True,
    timeout: float = 30.0,
    after_write: Callable[[str], None] | None = None,
    sleep=time.sleep,
    clock=time.monotonic,
    dead: set[str] | None = None,
) -> ApplyResult:
    """Собрать, записать xray.json и дождаться ответа root-хелпера."""
    text = render_json(cfg, nodes, routes, dead)
    sha = sha256_text(text)
    if not helper_installed():
        return ApplyResult(ok=False, message=NOT_INSTALLED, sha=sha, installed=False)

    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    tmp = cfg.render_file.with_name(cfg.render_file.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(cfg.render_file)
    if after_write is not None:
        after_write(sha)
    if not wait:
        return ApplyResult(
            ok=True,
            message=(
                f"записано в {cfg.render_file}; хелпер применит в фоне — "
                "проверь netgate doctor"
            ),
            sha=sha,
        )

    deadline = clock() + timeout
    while True:
        entry = last_result()
        if entry and entry.get("sha") == sha:
            return ApplyResult(
                ok=bool(entry.get("ok")),
                message=str(entry.get("message") or ""),
                sha=sha,
            )
        if clock() >= deadline:
            return ApplyResult(
                ok=False,
                message=(
                    f"хелпер не ответил за {timeout:.0f} с — смотри "
                    "journalctl -u netgate-apply -n 20"
                ),
                sha=sha,
            )
        sleep(0.5)
