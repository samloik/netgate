"""Пользовательский systemd-таймер: `netgate check --apply` каждые N минут.

Root не нужен: check только измеряет и пишет health.json, а применяет конфиг
root-хелпер через path-unit. Таймер живёт в ~/.config/systemd/user/.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

USER_UNITS = Path("~/.config/systemd/user")


def netgate_bin() -> str:
    """Путь к netgate из того же окружения, что и запущенный процесс."""
    candidate = Path(sys.executable).parent / "netgate"
    return str(candidate) if candidate.is_file() else "netgate"


def unit_texts(binary: str, interval_sec: int) -> dict[str, str]:
    service = (
        "[Unit]\n"
        "Description=netgate: проверка здоровья узлов и переприменение конфига\n"
        "After=network-online.target\n\n"
        "[Service]\n"
        "Type=oneshot\n"
        f"ExecStart={binary} check --apply\n"
    )
    timer = (
        "[Unit]\n"
        "Description=netgate: проверка здоровья узлов\n\n"
        "[Timer]\n"
        "OnBootSec=2min\n"
        f"OnUnitActiveSec={interval_sec}s\n"
        "AccuracySec=30s\n"
        "Persistent=false\n\n"
        "[Install]\n"
        "WantedBy=timers.target\n"
    )
    return {"netgate-check.service": service, "netgate-check.timer": timer}


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def install_timer(
    interval_sec: int = 180,
    binary: str | None = None,
    units_dir: Path | None = None,
    runner=_run,
) -> tuple[bool, str]:
    """Записать юниты и включить таймер. Возвращает (ок, вывод)."""
    directory = (units_dir or USER_UNITS).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    for name, text in unit_texts(binary or netgate_bin(), interval_sec).items():
        (directory / name).write_text(text, encoding="utf-8")
    for args in (["daemon-reload"], ["enable", "--now", "netgate-check.timer"]):
        proc = runner(["systemctl", "--user", *args])
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:300]
            return False, f"systemctl --user {' '.join(args)}: {detail}"
    return True, str(directory)


def api_unit_text(binary: str, host: str, port: int) -> str:
    return (
        "[Unit]\n"
        "Description=netgate: HTTP API (узлы, маршруты, здоровье)\n"
        "After=network-online.target\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        f"ExecStart={binary} serve --host {host} --port {port}\n"
        "Restart=always\n"
        "RestartSec=3\n\n"
        "[Install]\n"
        "WantedBy=default.target\n"
    )


def install_api(
    host: str = "0.0.0.0",
    port: int = 8790,
    binary: str | None = None,
    units_dir: Path | None = None,
    runner=_run,
) -> tuple[bool, str]:
    """Записать и включить user-юнит netgate-api.service. Возвращает (ок, путь)."""
    directory = (units_dir or USER_UNITS).expanduser()
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / "netgate-api.service"
    path.write_text(api_unit_text(binary or netgate_bin(), host, port), encoding="utf-8")
    for args in (["daemon-reload"], ["enable", "--now", "netgate-api.service"]):
        proc = runner(["systemctl", "--user", *args])
        if proc.returncode != 0:
            detail = (proc.stderr or proc.stdout or "").strip()[:300]
            return False, f"systemctl --user {' '.join(args)}: {detail}"
    return True, str(path)
