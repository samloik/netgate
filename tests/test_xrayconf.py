"""Генерация конфига xray: входы, пулы, маршруты, проверка `xray -test`."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from netgate.config import Config
from netgate.importer import import_from_xray
from netgate.nodes import Node
from netgate.routes import Route, Routes
from netgate.xrayconf import RenderError, node_port, render, validate_config


def make_cfg(tmp_path: Path) -> Config:
    return Config(state_dir=tmp_path / "state")


def node(tag: str, address: str = "node.example.app") -> Node:
    return Node(
        tag=tag,
        address=address,
        uuid="11111111-2222-3333-4444-555555555555",
        public_key="SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
        sni="example.com",
    )


def test_main_inbounds_and_sniffing(tmp_path):
    cfg = make_cfg(tmp_path)
    config = render(cfg, [node("a")], Routes())
    inbounds = {i["tag"]: i for i in config["inbounds"]}
    assert inbounds["socks-in"]["port"] == 10808
    assert inbounds["socks-in"]["listen"] == "0.0.0.0"
    assert inbounds["socks-in"]["sniffing"]["enabled"] is True
    assert "tls" in inbounds["socks-in"]["sniffing"]["destOverride"]
    assert inbounds["http-in"]["protocol"] == "http"
    assert inbounds["http-in"]["port"] == 10809
    assert inbounds["node-a"]["port"] == 11101
    assert inbounds["node-a"]["listen"] == "127.0.0.1"


def test_disabled_nodes_are_skipped_and_ports_are_contiguous(tmp_path):
    cfg = make_cfg(tmp_path)
    nodes = [node("a"), Node(tag="off", kind="direct", enabled=False), node("b")]
    config = render(cfg, nodes, Routes())
    tags = [i["tag"] for i in config["inbounds"]]
    assert "node-a" in tags and "node-b" in tags and "node-off" not in tags
    assert node_port(cfg, nodes, "a") == 11101
    assert node_port(cfg, nodes, "b") == 11102
    assert node_port(cfg, nodes, "off") is None
    assert [o["tag"] for o in config["outbounds"]] == ["a", "b", "direct"]


def test_routing_order_and_direct_default(tmp_path):
    cfg = make_cfg(tmp_path)
    routes = Routes(rules=[Route(name="youtube", domains=["domain:youtube.com"], pool=["yt"])])
    config = render(cfg, [node("yt"), node("other")], routes)
    rules = config["routing"]["rules"]
    assert rules[0] == {"type": "field", "inboundTag": ["node-yt"], "outboundTag": "yt"}
    assert rules[2] == {
        "type": "field",
        "domain": ["domain:youtube.com"],
        "outboundTag": "yt",
    }
    assert rules[-1] == {"type": "field", "network": "tcp,udp", "outboundTag": "direct"}
    assert "balancers" not in config["routing"]
    assert "burstObservatory" not in config


def test_multi_node_pool_gets_balancer_and_observatory(tmp_path):
    cfg = make_cfg(tmp_path)
    routes = Routes(default=["a", "b"])
    config = render(cfg, [node("a"), node("b")], routes)
    balancers = config["routing"]["balancers"]
    assert balancers == [
        {"tag": "pool-default", "selector": ["a", "b"], "strategy": {"type": "leastPing"}}
    ]
    assert config["routing"]["rules"][-1]["balancerTag"] == "pool-default"
    obs = config["burstObservatory"]
    assert obs["subjectSelector"] == ["a", "b"]
    assert obs["pingConfig"]["destination"] == cfg.probe_url


def test_direct_may_share_a_pool_with_nodes():
    cfg = Config(state_dir=Path("/nonexistent"))
    routes = Routes(default=["direct", "a"])
    config = render(cfg, [node("a")], routes)
    assert config["routing"]["balancers"][0]["selector"] == ["direct", "a"]


def test_unknown_pool_tag_is_render_error(tmp_path):
    cfg = make_cfg(tmp_path)
    with pytest.raises(RenderError, match="нет среди включённых"):
        render(cfg, [node("a")], Routes(rules=[Route(name="r", domains=["x.com"], pool=["ghost"])]))
    with pytest.raises(RenderError, match="по умолчанию"):
        render(cfg, [node("a")], Routes(default=["ghost"]))


def test_render_accepts_existing_xray(tmp_path):
    if not shutil.which("xray"):
        pytest.skip("xray не установлен")
    cfg = make_cfg(tmp_path)
    routes = Routes(
        rules=[Route(name="youtube", domains=["domain:youtube.com"], pool=["yt"])],
        default=["yt"],
    )
    ok, output = validate_config(cfg, render(cfg, [node("yt")], routes))
    assert ok, output


ACTIVE = {
    "outbounds": [
        {
            "tag": "proxy-1-de",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "bridge.example.app",
                        "port": 443,
                        "users": [
                            {"id": "u", "flow": "xtls-rprx-vision", "encryption": "none"}
                        ],
                    }
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": "example.com",
                    "fingerprint": "firefox",
                    "publicKey": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
                    "shortId": "",
                    "spiderX": "/",
                },
            },
        },
        {
            "tag": "proxy-3-youtube",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "youtube.example.app",
                        "port": 443,
                        "users": [
                            {"id": "u", "flow": "xtls-rprx-vision", "encryption": "none"}
                        ],
                    }
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": "example.com",
                    "fingerprint": "firefox",
                    "publicKey": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
                    "shortId": "",
                    "spiderX": "/",
                },
            },
        },
        {"tag": "direct", "protocol": "freedom"},
    ],
    "routing": {
        "rules": [
            {
                "type": "field",
                "domain": ["domain:youtube.com", "domain:youtu.be"],
                "outboundTag": "proxy-3-youtube",
            },
            {
                "type": "field",
                "inboundTag": ["test-socks"],
                "balancerTag": "proxy-balancer",
            },
        ],
        "balancers": [
            {
                "tag": "proxy-balancer",
                "selector": ["proxy-1-de", "proxy-3-youtube"],
                "strategy": {"type": "leastPing"},
            }
        ],
    },
}


def test_import_from_xray_restores_nodes_and_routes():
    nodes, routes = import_from_xray(ACTIVE)
    assert [n.tag for n in nodes] == ["proxy-1-de", "proxy-3-youtube"]
    assert nodes[0].address == "bridge.example.app"
    assert nodes[0].public_key.startswith("SbVK")
    assert [(r.name, r.domains, r.pool) for r in routes.rules] == [
        ("youtube", ["domain:youtube.com", "domain:youtu.be"], ["proxy-3-youtube"])
    ]
    assert routes.default == ["proxy-1-de", "proxy-3-youtube"]


def test_import_without_nodes_fails():
    with pytest.raises(ValueError, match="нет ни одного узла"):
        import_from_xray({"outbounds": [{"tag": "direct", "protocol": "freedom"}]})
    with pytest.raises(ValueError, match="нет outbounds"):
        import_from_xray({})


def test_import_then_render_roundtrip(tmp_path):
    nodes, routes = import_from_xray(ACTIVE)
    cfg = make_cfg(tmp_path)
    config = render(cfg, nodes, routes)
    assert [o["tag"] for o in config["outbounds"]] == ["proxy-1-de", "proxy-3-youtube", "direct"]
    json.dumps(config)


def test_dead_node_is_dropped_from_pool(tmp_path):
    cfg = make_cfg(tmp_path)
    nodes = [node("a"), node("b")]
    config = render(cfg, nodes, Routes(default=["a", "b"]), dead={"b"})
    assert config["routing"]["rules"][-1] == {
        "type": "field", "network": "tcp,udp", "outboundTag": "a",
    }
    assert "balancers" not in config["routing"]
    # узел остаётся в конфиге со своим портом: его продолжают проверять
    assert [o["tag"] for o in config["outbounds"]] == ["a", "b", "direct"]
    assert node_port(cfg, nodes, "b") == 11102


def test_dead_node_removed_from_balancer(tmp_path):
    cfg = make_cfg(tmp_path)
    nodes = [node("a"), node("b"), node("c")]
    config = render(cfg, nodes, Routes(default=["a", "b", "c"]), dead={"b"})
    assert config["routing"]["balancers"][0]["selector"] == ["a", "c"]


def test_dead_rule_pool_is_skipped_and_falls_to_default(tmp_path):
    cfg = make_cfg(tmp_path)
    routes = Routes(
        rules=[Route(name="youtube", domains=["domain:youtube.com"], pool=["yt"])],
        default=["yt", "us"],
    )
    nodes = [node("yt"), node("us")]
    config = render(cfg, nodes, routes, dead={"yt"})
    assert all(r.get("domain") != ["domain:youtube.com"] for r in config["routing"]["rules"])
    assert config["routing"]["rules"][-1]["outboundTag"] == "us"


def test_disabled_node_in_pool_is_filtered_not_error(tmp_path):
    cfg = make_cfg(tmp_path)
    nodes = [node("a"), node("b")]
    nodes[1].enabled = False
    config = render(cfg, nodes, Routes(default=["a", "b"]))
    assert config["routing"]["rules"][-1] == {
        "type": "field", "network": "tcp,udp", "outboundTag": "a",
    }


def test_all_default_dead_keeps_nodes_instead_of_leaking_direct(tmp_path):
    cfg = make_cfg(tmp_path)
    config = render(cfg, [node("a"), node("b")], Routes(default=["a", "b"]), dead={"a", "b"})
    assert config["routing"]["rules"][-1]["balancerTag"] == "pool-default"
    assert config["routing"]["balancers"][0]["selector"] == ["a", "b"]
