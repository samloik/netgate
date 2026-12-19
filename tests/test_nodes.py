"""Модель узлов: разбор vless-ссылки, конвертация в outbound xray, хранение."""

from __future__ import annotations

import pytest

from netgate.nodes import (
    Node,
    free_tag,
    from_xray_outbound,
    load_nodes,
    parse_vless,
    save_nodes,
    slug,
    to_xray_outbound,
)

LINK = (
    "vless://11111111-2222-3333-4444-555555555555@youtube.example.app:443"
    "?type=tcp&encryption=none&flow=xtls-rprx-vision&security=reality"
    "&sni=example.com&fp=firefox&pbk=PUBKEY123&sid=ab12&spx=%2F#YouTube%20узел"
)


def test_parse_vless_reads_all_fields():
    node = parse_vless(LINK)
    assert node.kind == "vless"
    assert node.address == "youtube.example.app"
    assert node.port == 443
    assert node.uuid == "11111111-2222-3333-4444-555555555555"
    assert node.flow == "xtls-rprx-vision"
    assert node.security == "reality"
    assert node.sni == "example.com"
    assert node.fingerprint == "firefox"
    assert node.public_key == "PUBKEY123"
    assert node.short_id == "ab12"
    assert node.spider_x == "/"
    assert node.name == "YouTube узел"
    assert node.tag == "youtube"


def test_parse_vless_explicit_tag_and_bad_input():
    node = parse_vless(LINK, tag="proxy-9", name="")
    assert node.tag == "proxy-9"
    assert node.name == ""
    with pytest.raises(ValueError, match="vless://"):
        parse_vless("https://example.com")
    with pytest.raises(ValueError, match="uuid"):
        parse_vless("vless://@example.com:443")


def test_validate_rejects_incomplete_node():
    with pytest.raises(ValueError, match="тег"):
        Node(tag="Плохой Тег", address="a", uuid="u", public_key="k").validate()
    with pytest.raises(ValueError, match="uuid"):
        Node(tag="ok", address="a").validate()
    with pytest.raises(ValueError, match="publicKey"):
        Node(tag="ok", address="a", uuid="u", security="reality").validate()
    with pytest.raises(ValueError, match="вид"):
        Node(tag="ok", kind="wireguard").validate()


def test_outbound_roundtrip():
    node = parse_vless(LINK, tag="proxy-3-youtube")
    outbound = to_xray_outbound(node)
    assert outbound["tag"] == "proxy-3-youtube"
    vnext = outbound["settings"]["vnext"][0]
    assert vnext["address"] == "youtube.example.app"
    assert vnext["users"][0]["flow"] == "xtls-rprx-vision"
    assert outbound["streamSettings"]["realitySettings"]["publicKey"] == "PUBKEY123"
    back = from_xray_outbound(outbound)
    assert back.tag == node.tag
    assert back.address == node.address
    assert back.uuid == node.uuid
    assert back.security == "reality"
    assert back.sni == node.sni
    assert back.public_key == node.public_key
    assert back.short_id == node.short_id
    assert back.fingerprint == node.fingerprint


def test_from_xray_skips_freedom_and_duplicates():
    nodes = [Node(tag="a", address="h", uuid="u", public_key="k")]
    assert from_xray_outbound({"tag": "direct", "protocol": "freedom"}) is None
    dup = to_xray_outbound(nodes[0])
    assert from_xray_outbound(dup, existing=nodes) is None


def test_socks_outbound_from_xray():
    node = from_xray_outbound(
        {
            "tag": "tor",
            "protocol": "socks",
            "settings": {"servers": [{"address": "127.0.0.1", "port": 9050}]},
        }
    )
    assert node is not None and node.kind == "socks"
    assert node.address == "127.0.0.1" and node.port == 9050
    assert to_xray_outbound(node)["protocol"] == "socks"


def test_save_and_load_nodes(tmp_path):
    path = tmp_path / "nodes.json"
    nodes = [
        parse_vless(LINK, tag="a"),
        Node(tag="direct-1", kind="direct", enabled=False, groups=["youtube"]),
    ]
    save_nodes(path, nodes)
    loaded = load_nodes(path)
    assert [n.tag for n in loaded] == ["a", "direct-1"]
    assert loaded[1].groups == ["youtube"] and loaded[1].enabled is False
    assert loaded[0].public_key == "PUBKEY123"


def test_load_nodes_rejects_duplicate_tags(tmp_path):
    path = tmp_path / "nodes.json"
    path.write_text('{"nodes": [{"tag": "a"}, {"tag": "a"}]}', encoding="utf-8")
    with pytest.raises(ValueError, match="дважды"):
        load_nodes(path)


def test_load_nodes_missing_file_is_empty(tmp_path):
    assert load_nodes(tmp_path / "нет.json") == []


def test_free_tag_and_slug():
    assert free_tag("youtube", {"youtube"}) == "youtube-2"
    assert free_tag("youtube", {"youtube", "youtube-2"}) == "youtube-3"
    assert slug("Мой узел 01") == "01"
    assert slug("   ") == "node"
