"""Здоровье узлов: настоящий HTTPS-запрос через socks-порт узла и запись состояния.

Живой узел отвечает 2xx/3xx; мёртвый — таймаут, обрыв TLS или ошибка прокси.
Состояние живёт в `health.json` рядом с `nodes.json`; запись старше HEALTH_TTL
не считается приговором — устаревшее «мёртв» не должно навсегда выкинуть узел.
"""

from __future__ import annotations

import json
import subprocess
import time
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

HEALTH_TTL = 1800.0  # 30 минут
OK_MIN, OK_MAX = 200, 400


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=60)


def probe_node(
    port: int,
    url: str,
    timeout: float = 10.0,
    runner: Callable[[list[str]], subprocess.CompletedProcess] | None = None,
) -> dict:
    """Сходить на url через socks5 127.0.0.1:port. Результат — запись health."""
    runner = runner or _run
    cmd = [
        "curl", "-sS",
        "--socks5-hostname", f"127.0.0.1:{port}",
        "--max-time", f"{timeout:.0f}",
        "-o", "/dev/null",
        "-w", "%{http_code} %{time_total}",
        url,
    ]
    entry: dict = {"ok": False, "seconds": 0.0, "status": None, "error": "", "url": url}
    try:
        proc = runner(cmd)
    except FileNotFoundError:
        entry["error"] = "нет curl"
        return entry
    except subprocess.TimeoutExpired:
        entry["error"] = f"таймаут {timeout:.0f} с"
        return entry
    out = (proc.stdout or "").strip()
    parts = out.split()
    if len(parts) == 2:
        try:
            entry["status"] = int(parts[0])
            entry["seconds"] = round(float(parts[1]), 3)
        except ValueError:
            pass
    if proc.returncode != 0:
        entry["error"] = (proc.stderr or "").strip()[:160] or f"curl rc={proc.returncode}"
        return entry
    status = entry["status"]
    if status is None:
        entry["error"] = "curl не вернул код ответа"
    elif OK_MIN <= status < OK_MAX:
        entry["ok"] = True
    else:
        entry["error"] = f"HTTP {status}"
    return entry


def _parse_ts(value: object) -> float | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value).timestamp()
    except ValueError:
        return None


def node_ports(active: dict | None) -> dict[str, int]:
    """Порты узлов из конфига xray: inbound с тегом node-<tag>."""
    ports: dict[str, int] = {}
    for inbound in (active or {}).get("inbounds") or []:
        tag = str(inbound.get("tag") or "")
        if tag.startswith("node-"):
            ports[tag[len("node-"):]] = int(inbound.get("port") or 0)
    return ports


def load_health(path: Path) -> dict[str, dict]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    nodes = data.get("nodes") if isinstance(data, dict) else None
    return nodes if isinstance(nodes, dict) else {}


def save_health(path: Path, entries: dict[str, dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"updated": _now_iso(), "nodes": entries}
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    tmp.replace(path)


def _now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def record(entries: dict[str, dict], tag: str, probe: dict) -> dict[str, dict]:
    """Вернуть новые записи health с обновлённой записью тега."""
    updated = dict(entries)
    updated[tag] = {
        "ok": bool(probe.get("ok")),
        "seconds": float(probe.get("seconds") or 0.0),
        "status": probe.get("status"),
        "error": str(probe.get("error") or ""),
        "at": _now_iso(),
    }
    return updated


def dead_nodes(
    entries: dict[str, dict], now: float | None = None, ttl: float = HEALTH_TTL
) -> set[str]:
    """Теги, про которые свежая запись говорит «не отвечает»."""
    now = time.time() if now is None else now
    dead: set[str] = set()
    for tag, entry in entries.items():
        if not isinstance(entry, dict) or entry.get("ok"):
            continue
        at = _parse_ts(entry.get("at"))
        if at is None or now - at <= ttl:
            dead.add(tag)
    return dead
