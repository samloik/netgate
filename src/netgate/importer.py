"""Импорт узлов и маршрутов из действующего конфига xray.

Позволяет один раз забрать то, что уже настроено руками (VLESS-узлы, правило
YouTube, пул по умолчанию), и дальше вести это в nodes.json / routes.json.
"""

from __future__ import annotations

from .nodes import Node, from_xray_outbound
from .routes import DIRECT, Route, Routes, normalize_domain


class ImportErrorXray(ValueError):
    """В конфиге xray не нашлось того, что ждём."""


def import_from_xray(config: dict) -> tuple[list[Node], Routes]:
    if not isinstance(config, dict) or not config.get("outbounds"):
        raise ImportErrorXray("в конфиге xray нет outbounds")
    nodes: list[Node] = []
    for outbound in config["outbounds"]:
        try:
            node = from_xray_outbound(outbound, existing=nodes)
        except ValueError:
            continue
        if node is not None:
            nodes.append(node)
    if not nodes:
        raise ImportErrorXray("в конфиге xray нет ни одного узла (vless/socks)")

    by_tag = {n.tag: n for n in nodes}
    routing = config.get("routing") or {}
    balancers = {
        b.get("tag"): list(b.get("selector") or []) for b in routing.get("balancers") or []
    }

    def pool_of(rule: dict) -> list[str]:
        if rule.get("outboundTag"):
            tag = str(rule["outboundTag"])
            return [tag] if tag in by_tag or tag == DIRECT else []
        if rule.get("balancerTag"):
            selector = balancers.get(rule["balancerTag"]) or []
            return [t for t in selector if t in by_tag]
        return []

    rules_: list[Route] = []
    default: list[str] = []
    for rule in routing.get("rules") or []:
        pool = pool_of(rule)
        if not pool:
            continue
        domains = [normalize_domain(str(d)) for d in (rule.get("domain") or [])]
        if domains:
            rules_.append(Route(name=_route_name(domains, rules_), domains=domains, pool=pool))
        elif rule.get("inboundTag"):
            default = pool
    if not default:
        default = [DIRECT]
    # Каждый узел попадает в пул по умолчанию, если явного пула нет.
    if default == [DIRECT]:
        default = [n.tag for n in nodes]
    return nodes, Routes(rules=rules_, default=default)


def _route_name(domains: list[str], existing: list[Route]) -> str:
    first = domains[0].split(":", 1)[-1]
    base = first.split(".")[0] if "." in first else first
    base = "".join(ch for ch in base if ch.isalnum() or ch == "-").lower() or "route"
    name = base
    taken = {r.name for r in existing}
    n = 1
    while name in taken:
        n += 1
        name = f"{base}-{n}"
    return name
