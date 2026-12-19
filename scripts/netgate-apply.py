#!/usr/bin/env python3
"""netgate-apply — root-хелпер: проверить, установить и применить конфиг xray.

Запускается systemd (netgate-apply.path → netgate-apply.service) при изменении
xray.json, который пишет netgate. Порядок: белый список полей → xray -test →
бэкап → установка → перезапуск xray → проверка, что поднялся; при сбое — откат.
Результат пишется в /var/lib/netgate/apply.json (его читает `netgate apply`).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

ALLOWED_TOP = {"log", "inbounds", "outbounds", "routing", "burstObservatory"}
ALLOWED_INBOUND = {"socks", "http"}
ALLOWED_OUTBOUND = {"vless", "socks", "freedom", "blackhole"}
ALLOWED_LISTEN = {"0.0.0.0", "127.0.0.1", ""}
# Пути журналов задаёт сам хелпер: менеджер от alex не выбирает, куда root пишет.
LOG = {
    "loglevel": "warning",
    "access": "/var/log/xray/access.log",
    "error": "/var/log/xray/error.log",
}


class ApplyError(RuntimeError):
    """Конфиг не прошёл проверку или применение не удалось."""


def sanitize(config: dict) -> dict:
    """Пропустить только то, что netgate реально генерирует; журнал — свой."""
    if not isinstance(config, dict):
        raise ApplyError("конфиг должен быть JSON-объектом")
    extra = set(config) - ALLOWED_TOP
    if extra:
        raise ApplyError(f"лишние разделы в конфиге: {', '.join(sorted(extra))}")
    for key in ("inbounds", "outbounds", "routing"):
        if key not in config:
            raise ApplyError(f"в конфиге нет раздела {key}")
    inbounds = config["inbounds"]
    if not isinstance(inbounds, list) or not inbounds:
        raise ApplyError("inbounds пуст")
    in_tags: set[str] = set()
    for inbound in inbounds:
        if not isinstance(inbound, dict):
            raise ApplyError("inbound не объект")
        tag = str(inbound.get("tag") or "")
        if not tag:
            raise ApplyError("у inbound нет тега")
        if tag in in_tags:
            raise ApplyError(f"тег inbound {tag} повторяется")
        in_tags.add(tag)
        protocol = inbound.get("protocol")
        if protocol not in ALLOWED_INBOUND:
            raise ApplyError(f"inbound {tag}: протокол {protocol} не разрешён")
        port = inbound.get("port")
        if not isinstance(port, int) or not (1024 <= port <= 65535):
            raise ApplyError(f"inbound {tag}: порт {port} не разрешён (нужен 1024–65535)")
        if str(inbound.get("listen") or "") not in ALLOWED_LISTEN:
            raise ApplyError(f"inbound {tag}: listen {inbound.get('listen')} не разрешён")
    outbounds = config["outbounds"]
    if not isinstance(outbounds, list) or not outbounds:
        raise ApplyError("outbounds пуст")
    out_tags: set[str] = set()
    for outbound in outbounds:
        if not isinstance(outbound, dict):
            raise ApplyError("outbound не объект")
        tag = str(outbound.get("tag") or "")
        if not tag:
            raise ApplyError("у outbound нет тега")
        if tag in out_tags:
            raise ApplyError(f"тег outbound {tag} повторяется")
        out_tags.add(tag)
        if outbound.get("protocol") not in ALLOWED_OUTBOUND:
            raise ApplyError(f"outbound {tag}: протокол {outbound.get('protocol')} не разрешён")
    routing = config["routing"]
    if not isinstance(routing, dict) or not isinstance(routing.get("rules"), list):
        raise ApplyError("routing.rules должен быть списком")
    balancers = {str(b.get("tag")) for b in routing.get("balancers") or [] if isinstance(b, dict)}
    for balancer in routing.get("balancers") or []:
        for tag in balancer.get("selector") or []:
            if tag not in out_tags:
                raise ApplyError(f"балансировщик {balancer.get('tag')}: нет узла {tag}")
    for rule in routing["rules"]:
        if not isinstance(rule, dict):
            raise ApplyError("правило маршрутизации не объект")
        if rule.get("outboundTag") and rule["outboundTag"] not in out_tags:
            raise ApplyError(f"правило ссылается на неизвестный outbound {rule['outboundTag']}")
        if rule.get("balancerTag") and rule["balancerTag"] not in balancers:
            raise ApplyError(
                f"правило ссылается на неизвестный балансировщик {rule['balancerTag']}"
            )
    clean = dict(config)
    clean["log"] = dict(LOG)
    return clean


def _run(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def _active(systemctl: str, service: str, runner, wait: float, sleep) -> bool:
    deadline = time.monotonic() + wait
    while True:
        if runner([systemctl, "is-active", "--quiet", service]).returncode == 0:
            return True
        if time.monotonic() >= deadline:
            return False
        sleep(0.5)


def write_result(result_path: Path, ok: bool, sha: str, message: str) -> None:
    result_path.parent.mkdir(parents=True, exist_ok=True)
    data = {
        "ok": ok,
        "sha": sha,
        "message": message,
        "at": datetime.now().astimezone().isoformat(timespec="seconds"),
    }
    tmp = result_path.with_name(result_path.name + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o644)
    tmp.replace(result_path)


def apply(
    request: Path,
    target: Path,
    backup: Path,
    result_path: Path,
    xray: str = "xray",
    systemctl: str = "systemctl",
    service: str = "xray",
    runner=_run,
    wait: float = 5.0,
    sleep=time.sleep,
) -> bool:
    """Применить request → target. Возвращает True, если xray поднялся на новом."""
    sha = hashlib.sha256(request.read_bytes()).hexdigest() if request.is_file() else ""
    ok = False
    message = ""
    installed = False
    try:
        if not request.is_file():
            raise ApplyError(f"нет файла конфига: {request}")
        raw = json.loads(request.read_text(encoding="utf-8"))
        config = sanitize(raw)
        target.parent.mkdir(parents=True, exist_ok=True)
        staged = target.with_name(target.name + ".netgate-new.json")
        staged.write_text(
            json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        os.chmod(staged, 0o644)
        result = runner([xray, "-test", "-config", str(staged)])
        if result.returncode != 0:
            staged.unlink(missing_ok=True)
            detail = (result.stderr or result.stdout or "").strip()[:400]
            raise ApplyError(f"xray -test не принял конфиг: {detail}")
        if target.is_file():
            shutil.copy2(target, backup)
        os.replace(staged, target)
        installed = True
        restarted = runner([systemctl, "restart", service])
        if restarted.returncode != 0:
            detail = (restarted.stderr or restarted.stdout or "").strip()[:200]
            raise ApplyError(f"перезапуск {service} вернул {restarted.returncode}: {detail}")
        if not _active(systemctl, service, runner, wait, sleep):
            raise ApplyError(f"сервис {service} не поднялся после перезапуска")
        ok = True
        message = "конфиг применён, xray перезапущен"
    except Exception as exc:  # noqa: BLE001 - причина уходит в результат и журнал
        message = str(exc)
        if installed and backup.is_file():
            try:
                shutil.copy2(backup, target)
                runner([systemctl, "restart", service])
                message += "; откатился на прошлый конфиг"
            except Exception as rollback_exc:  # noqa: BLE001
                message += f"; откат не удался: {rollback_exc}"
    write_result(result_path, ok, sha, message)
    return ok


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", required=True, help="xray.json, который пишет netgate")
    parser.add_argument("--target", default="/usr/local/etc/xray/config.json")
    parser.add_argument("--backup", default="/usr/local/etc/xray/config.json.netgate-bak")
    parser.add_argument("--result", default="/var/lib/netgate/apply.json")
    parser.add_argument("--xray", default="xray")
    parser.add_argument("--systemctl", default="systemctl")
    parser.add_argument("--service", default="xray")
    args = parser.parse_args(argv)
    ok = apply(
        request=Path(args.config),
        target=Path(args.target),
        backup=Path(args.backup),
        result_path=Path(args.result),
        xray=args.xray,
        systemctl=args.systemctl,
        service=args.service,
    )
    print("netgate-apply:", "OK" if ok else "ОШИБКА")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
