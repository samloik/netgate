"""Генерация конфига xray из узлов и маршрутов.

Что получается:
- socks 0.0.0.0:<socks_port> и http 0.0.0.0:<http_port> — единый вход для
  проектов; домен определяется по SNI/Host и уходит на нужный пул;
- по socks-входу 127.0.0.1:<node_port> на каждый включённый узел — для
  проверки здоровья и для проектов, которым нужен конкретный узел;
- балансировщики leastPing для пулов из нескольких узлов + наблюдатель,
  который их и измеряет;
- «direct» — общий outbound freedom (выход без VPN).
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .config import Config
from .nodes import Node, to_xray_outbound
from .routes import DIRECT, Routes

SNIFFING = {
    "enabled": True,
    "destOverride": ["http", "tls", "quic"],
    "routeOnly": False,
}


class RenderError(ValueError):
    """Узлы и маршруты не сходятся — конфиг собирать не из чего."""


def enabled_nodes(nodes: list[Node]) -> list[Node]:
    return [n for n in nodes if n.enabled and n.kind != "direct"]


def node_port(cfg: Config, nodes: list[Node], tag: str) -> int | None:
    """Локальный socks-порт конкретного узла (None — узла нет или он выключен)."""
    for index, node in enumerate(enabled_nodes(nodes)):
        if node.tag == tag:
            return cfg.node_port_base + index
    return None


def check_refs(nodes: list[Node], routes: Routes) -> None:
    # Сверяем с инвентарём целиком: выключенный или мёртвый узел в пуле — не
    # опечатка (его отфильтрует render), а вот незнакомый тег — ошибка.
    known = {n.tag for n in nodes if n.kind != "direct"} | {DIRECT}
    for route in routes.rules:
        for tag in route.pool:
            if tag not in known:
                raise RenderError(f"маршрут {route.name}: узла «{tag}» нет среди включённых")
    for tag in routes.default:
        if tag not in known:
            raise RenderError(f"пул по умолчанию: узла «{tag}» нет среди включённых")


def render(cfg: Config, nodes: list[Node], routes: Routes, dead: set[str] | None = None) -> dict:
    dead = set(dead or ())
    check_refs(nodes, routes)
    active = enabled_nodes(nodes)
    tags = [n.tag for n in active]

    def usable(pool: list[str]) -> list[str]:
        """Кто из пула реально может работать: включён, существует и не мёртв."""
        return [t for t in pool if t == DIRECT or (t in tags and t not in dead)]

    inbounds: list[dict] = [
        {
            "tag": "socks-in",
            "listen": "0.0.0.0",
            "port": cfg.socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
            "sniffing": SNIFFING,
        },
        {
            "tag": "http-in",
            "listen": "0.0.0.0",
            "port": cfg.http_port,
            "protocol": "http",
            "settings": {"timeout": 0},
            "sniffing": SNIFFING,
        },
    ]
    for index, node in enumerate(active):
        inbounds.append(
            {
                "tag": f"node-{node.tag}",
                "listen": "127.0.0.1",
                "port": cfg.node_port_base + index,
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        )

    outbounds = [to_xray_outbound(n) for n in active]
    outbounds.append({"tag": DIRECT, "protocol": "freedom"})

    rules: list[dict] = []
    for node in active:
        rules.append(
            {
                "type": "field",
                "inboundTag": [f"node-{node.tag}"],
                "outboundTag": node.tag,
            }
        )

    balancers: list[dict] = []
    used_balancers: set[str] = set()

    def target(name: str, pool: list[str]) -> tuple[str, str]:
        if len(pool) == 1:
            return ("outboundTag", pool[0])
        balancer_tag = f"pool-{name}"
        if balancer_tag not in used_balancers:
            used_balancers.add(balancer_tag)
            balancers.append(
                {
                    "tag": balancer_tag,
                    "selector": list(pool),
                    "strategy": {"type": "leastPing"},
                }
            )
        return ("balancerTag", balancer_tag)

    for route in routes.rules:
        pool = usable(route.pool)
        if not pool:
            # Весь пул выключен или мёртв: правило не ставим, трафик уйдёт в default.
            continue
        key, value = target(route.name, pool)
        rules.append({"type": "field", "domain": route.domains, key: value})
    default_pool = usable(routes.default)
    if not default_pool:
        # Все узлы пула по умолчанию мертвы: не подменяем их на direct молча,
        # а отдаём пул как есть (без несуществующих/выключенных) — пусть xray
        # пробует, а не выпускает трафик в обход VPN.
        default_pool = [t for t in routes.default if t == DIRECT or t in tags] or [DIRECT]
    key, value = target("default", default_pool)
    rules.append({"type": "field", "network": "tcp,udp", key: value})

    config: dict = {
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": rules},
    }
    if balancers:
        config["routing"]["balancers"] = balancers
        config["burstObservatory"] = {
            "subjectSelector": tags,
            "pingConfig": {
                "destination": cfg.probe_url,
                "connectivity": cfg.probe_url,
                "interval": "30s",
                "sampling": 2,
                "timeout": "5s",
            },
        }
    return config


def render_json(
    cfg: Config, nodes: list[Node], routes: Routes, dead: set[str] | None = None
) -> str:
    return (
        json.dumps(render(cfg, nodes, routes, dead), ensure_ascii=False, indent=2) + "\n"
    )


def validate_config(cfg: Config, config: dict) -> tuple[bool, str]:
    """Прогнать конфиг через `xray -test`. Возвращает (ок, вывод)."""
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    path = cfg.state_dir / "xray.test.json"
    path.write_text(json.dumps(config, ensure_ascii=False, indent=2), encoding="utf-8")
    try:
        proc = subprocess.run(
            [cfg.xray_bin, "-test", "-config", str(path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
    except FileNotFoundError:
        return False, f"нет бинарника xray: {cfg.xray_bin}"
    except subprocess.TimeoutExpired:
        return False, "xray -test не уложился в 30 с"
    finally:
        path.unlink(missing_ok=True)
    return proc.returncode == 0, (proc.stderr or proc.stdout or "").strip()


def active_config(cfg: Config) -> dict | None:
    """Действующий системный конфиг xray (None — не читается)."""
    try:
        return json.loads(Path(cfg.xray_config).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
