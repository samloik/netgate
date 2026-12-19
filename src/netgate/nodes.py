"""Модель узла соединения: vless (Reality/TLS), socks или direct (без VPN).

Узел живёт в nodes.json и превращается в outbound xray. Импорт из
действующего конфига xray и из ссылки vless:// — два способа пополнить
список без ручного набора полей.
"""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit

KINDS = ("vless", "socks", "direct")
TAG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")


def slug(text: str) -> str:
    """Тег из произвольной строки: латиница/цифры, дефисы."""
    text = unicodedata.normalize("NFKD", text).encode("ascii", "ignore").decode()
    text = re.sub(r"[^a-zA-Z0-9]+", "-", text).strip("-").lower()
    return text[:32] or "node"


@dataclass
class Node:
    tag: str
    kind: str = "vless"
    address: str = ""
    port: int = 443
    uuid: str = ""
    flow: str = "xtls-rprx-vision"
    security: str = "reality"
    sni: str = ""
    fingerprint: str = "firefox"
    public_key: str = ""
    short_id: str = ""
    spider_x: str = "/"
    network: str = "tcp"
    name: str = ""
    groups: list[str] = field(default_factory=list)
    enabled: bool = True
    # Свой URL проверки для этого узла (пусто — общий probe_url из конфига).
    probe: str = ""

    def validate(self) -> None:
        if not TAG_RE.match(self.tag):
            raise ValueError(
                f"тег «{self.tag}» не годится: латиница, цифры, дефис, до 32 символов"
            )
        if self.kind not in KINDS:
            raise ValueError(f"неизвестный вид узла «{self.kind}»: можно {', '.join(KINDS)}")
        if self.kind == "direct":
            return
        if not self.address:
            raise ValueError(f"у узла {self.tag} нет адреса")
        if not (0 < int(self.port) < 65536):
            raise ValueError(f"у узла {self.tag} странный порт: {self.port}")
        if self.kind == "vless":
            if not self.uuid:
                raise ValueError(f"у vless-узла {self.tag} нет uuid")
            if self.security == "reality" and not self.public_key:
                raise ValueError(f"у reality-узла {self.tag} нет publicKey")
            if self.security not in ("reality", "tls", "none"):
                raise ValueError(f"у узла {self.tag} неизвестна защита «{self.security}»")

    def to_dict(self) -> dict:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict) -> Node:
        known = {f for f in cls.__dataclass_fields__}
        payload = {k: v for k, v in data.items() if k in known}
        payload.setdefault("tag", "node")
        payload["port"] = int(payload.get("port") or 443)
        payload["groups"] = list(payload.get("groups") or [])
        node = cls(**payload)
        node.validate()
        return node


def parse_vless(uri: str, tag: str | None = None, name: str | None = None) -> Node:
    """Разобрать ссылку vless://uuid@host:port?...#название в узел."""
    uri = uri.strip()
    if not uri.startswith("vless://"):
        raise ValueError("ожидалась ссылка vless://…")
    parts = urlsplit(uri)
    if not parts.username or not parts.hostname:
        raise ValueError("в ссылке нет uuid или адреса сервера")
    query = {k: v[0] for k, v in parse_qs(parts.query).items()}
    title = name if name is not None else unquote(parts.fragment or "")
    node = Node(
        tag=tag or slug(title or parts.hostname),
        kind="vless",
        address=parts.hostname,
        port=int(parts.port or 443),
        uuid=unquote(parts.username),
        flow=query.get("flow", ""),
        security=query.get("security", "none"),
        sni=query.get("sni", ""),
        fingerprint=query.get("fp", "firefox"),
        public_key=query.get("pbk", ""),
        short_id=query.get("sid", ""),
        spider_x=query.get("spx", "/"),
        network=query.get("type", "tcp"),
        name=title,
    )
    node.validate()
    return node


def to_xray_outbound(node: Node) -> dict:
    """Outbound xray для узла (direct не сюда — он общий)."""
    if node.kind == "vless":
        stream: dict = {"network": node.network, "security": node.security}
        if node.security == "reality":
            stream["realitySettings"] = {
                "serverName": node.sni,
                "fingerprint": node.fingerprint,
                "publicKey": node.public_key,
                "shortId": node.short_id,
                "spiderX": node.spider_x,
            }
        elif node.security == "tls" and node.sni:
            stream["tlsSettings"] = {
                "serverName": node.sni,
                "fingerprint": node.fingerprint,
            }
        return {
            "tag": node.tag,
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": node.address,
                        "port": int(node.port),
                        "users": [
                            {
                                "id": node.uuid,
                                "flow": node.flow,
                                "encryption": "none",
                            }
                        ],
                    }
                ]
            },
            "streamSettings": stream,
        }
    if node.kind == "socks":
        return {
            "tag": node.tag,
            "protocol": "socks",
            "settings": {"servers": [{"address": node.address, "port": int(node.port)}]},
        }
    raise ValueError(f"узел {node.tag} вида {node.kind} не превращается в outbound")


def from_xray_outbound(outbound: dict, existing: list[Node] | None = None) -> Node | None:
    """Узел из outbound действующего конфига xray. None — не узел (direct/block)."""
    protocol = outbound.get("protocol")
    tag = str(outbound.get("tag") or "")
    if protocol == "freedom":
        return None
    if tag in {n.tag for n in existing or []}:
        return None
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}
    if protocol == "vless":
        vnext = (settings.get("vnext") or [{}])[0]
        user = (vnext.get("users") or [{}])[0]
        reality = stream.get("realitySettings") or {}
        tls = stream.get("tlsSettings") or {}
        node = Node(
            tag=tag or slug(str(vnext.get("address") or "node")),
            kind="vless",
            address=str(vnext.get("address") or ""),
            port=int(vnext.get("port") or 443),
            uuid=str(user.get("id") or ""),
            flow=str(user.get("flow") or ""),
            security=str(stream.get("security") or "none"),
            sni=str(reality.get("serverName") or tls.get("serverName") or ""),
            fingerprint=str(reality.get("fingerprint") or "firefox"),
            public_key=str(reality.get("publicKey") or ""),
            short_id=str(reality.get("shortId") or ""),
            spider_x=str(reality.get("spiderX") or "/"),
            network=str(stream.get("network") or "tcp"),
        )
    elif protocol == "socks":
        server = (settings.get("servers") or [{}])[0]
        node = Node(
            tag=tag or slug(str(server.get("address") or "socks")),
            kind="socks",
            address=str(server.get("address") or ""),
            port=int(server.get("port") or 1080),
        )
    else:
        raise ValueError(f"outbound {tag}: протокол {protocol} не поддерживается")
    node.validate()
    return node


def load_nodes(path: Path) -> list[Node]:
    if not path.is_file():
        return []
    data = json.loads(path.read_text(encoding="utf-8"))
    items = data.get("nodes", data) if isinstance(data, dict) else data
    seen: set[str] = set()
    for item in items:
        tag = str(item.get("tag") or "")
        if tag in seen:
            raise ValueError(f"тег {tag} встречается дважды в {path}")
        seen.add(tag)
    return [Node.from_dict(item) for item in items]


def save_nodes(path: Path, nodes: list[Node]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps(
        {"nodes": [n.to_dict() for n in nodes]}, ensure_ascii=False, indent=2
    ) + "\n"
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)


def free_tag(base: str, taken: set[str]) -> str:
    """Свободный тег: если base занят — base-2, base-3, …"""
    tag = base
    n = 1
    while tag in taken:
        n += 1
        tag = f"{base[:28]}-{n}"
    return tag
