"""Маршруты по доменам: какому пулу узлов отдавать трафик.

Правило — домены + пул тегов. Пул из одного тега идёт прямо в outbound,
из нескольких — в балансировщик xray (leastPing). «direct» в пуле означает
выход без VPN (общий outbound freedom).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

DIRECT = "direct"


@dataclass
class Route:
    name: str
    domains: list[str] = field(default_factory=list)
    pool: list[str] = field(default_factory=lambda: [DIRECT])

    def to_dict(self) -> dict:
        return {"name": self.name, "domains": self.domains, "pool": self.pool}

    @classmethod
    def from_dict(cls, data: dict) -> Route:
        name = str(data.get("name") or "").strip()
        if not name:
            raise ValueError("у маршрута нет имени")
        domains = [normalize_domain(str(d)) for d in (data.get("domains") or []) if str(d).strip()]
        if not domains:
            raise ValueError(f"у маршрута {name} нет доменов")
        pool = [str(t) for t in (data.get("pool") or []) if str(t).strip()]
        if not pool:
            raise ValueError(f"у маршрута {name} пустой пул")
        return cls(name=name, domains=domains, pool=pool)


@dataclass
class Routes:
    rules: list[Route] = field(default_factory=list)
    default: list[str] = field(default_factory=lambda: [DIRECT])

    def to_dict(self) -> dict:
        return {"rules": [r.to_dict() for r in self.rules], "default": self.default}

    @classmethod
    def from_dict(cls, data: dict) -> Routes:
        rules = [Route.from_dict(item) for item in (data.get("rules") or [])]
        default = [str(t) for t in (data.get("default") or []) if str(t).strip()] or [DIRECT]
        names = [r.name for r in rules]
        if len(names) != len(set(names)):
            raise ValueError("имена маршрутов повторяются")
        return cls(rules=rules, default=default)

    def rule(self, name: str) -> Route | None:
        return next((r for r in self.rules if r.name == name), None)

    def add(self, route: Route) -> None:
        if self.rule(route.name):
            raise ValueError(f"маршрут {route.name} уже есть")
        self.rules.append(route)

    def remove(self, name: str) -> bool:
        before = len(self.rules)
        self.rules = [r for r in self.rules if r.name != name]
        return len(self.rules) != before


def normalize_domain(entry: str) -> str:
    """«youtube.com» → «domain:youtube.com»; готовые префиксы xray — как есть."""
    entry = entry.strip()
    for prefix in ("domain:", "full:", "regexp:", "geosite:", "keyword:"):
        if entry.startswith(prefix):
            return entry
    return f"domain:{entry}"


def load_routes(path: Path) -> Routes:
    if not path.is_file():
        return Routes()
    return Routes.from_dict(json.loads(path.read_text(encoding="utf-8")))


def save_routes(path: Path, routes: Routes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(routes.to_dict(), ensure_ascii=False, indent=2) + "\n"
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
