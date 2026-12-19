"""HTTP API netgate: ключ, статус, узлы, маршруты, check, apply, proxy.env."""

from __future__ import annotations

import json
import threading
import urllib.error
import urllib.request

import pytest

from netgate import api as api_module
from netgate import apply as apply_module
from netgate import health, proxyenv
from netgate.config import Config
from netgate.nodes import Node, load_nodes, save_nodes
from netgate.routes import Route, Routes, load_routes, save_routes

NODE = Node(
    tag="yt",
    address="youtube.example.app",
    uuid="11111111-2222-3333-4444-555555555555",
    public_key="SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
    sni="example.com",
)
LINK = (
    "vless://11111111-2222-3333-4444-555555555555@youtube.example.app:443"
    "?type=tcp&encryption=none&flow=xtls-rprx-vision&security=reality"
    "&sni=example.com&fp=firefox&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc#new-node"
)


@pytest.fixture
def server(tmp_path):
    state = tmp_path / "state"
    state.mkdir()
    cfg = Config(state_dir=state)
    cfg.save()
    save_nodes(cfg.nodes_file, [NODE])
    save_routes(
        cfg.routes_file,
        Routes(
            rules=[Route(name="youtube", domains=["domain:youtube.com"], pool=["yt"])],
            default=["yt"],
        ),
    )
    active = tmp_path / "active.json"
    active.write_text(
        json.dumps({"inbounds": [{"tag": "node-yt", "port": 11101, "protocol": "socks"}]}),
        encoding="utf-8",
    )
    cfg.xray_config = active
    httpd = api_module.create_server(cfg, host="127.0.0.1", port=0)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    try:
        yield httpd, cfg
    finally:
        httpd.shutdown()
        httpd.server_close()


def call(httpd, cfg, method, path, body=None, auth=True):
    url = f"http://127.0.0.1:{httpd.server_address[1]}{path}"
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if auth:
        req.add_header("Authorization", f"Bearer {api_module.api_key(cfg)}")
    if data is not None:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def test_api_key_file_is_created_private(server):
    _, cfg = server
    path = cfg.state_dir / "api.key"
    assert path.is_file()
    assert path.stat().st_mode & 0o777 == 0o600
    key = path.read_text(encoding="utf-8").strip()
    assert len(key) == 48
    assert api_module.api_key(cfg) == key


def test_health_open_and_everything_else_behind_key(server):
    httpd, cfg = server
    code, raw = call(httpd, cfg, "GET", "/health", auth=False)
    assert code == 200 and json.loads(raw)["ok"] is True
    code, raw = call(httpd, cfg, "GET", "/status", auth=False)
    assert code == 401 and "Bearer" in raw
    code, raw = call(httpd, cfg, "GET", "/status", auth=True)
    payload = json.loads(raw)
    assert code == 200
    assert payload["proxy"]["socks"] == "127.0.0.1:10808"
    assert [n["tag"] for n in payload["nodes"]] == ["yt"]
    assert payload["routes"]["rules"][0]["name"] == "youtube"
    assert payload["in_sync"] is False


def test_status_shows_dead_from_health(server):
    httpd, cfg = server
    entries = health.record({}, "yt", {"ok": False, "error": "таймаут"})
    health.save_health(cfg.health_file, entries)
    code, raw = call(httpd, cfg, "GET", "/status")
    payload = json.loads(raw)
    assert code == 200 and payload["dead"] == ["yt"]
    assert payload["nodes"][0]["dead"] is True


def test_get_nodes_routes_and_proxy_env(server):
    httpd, cfg = server
    code, raw = call(httpd, cfg, "GET", "/nodes")
    assert code == 200 and json.loads(raw)["nodes"][0]["tag"] == "yt"
    code, raw = call(httpd, cfg, "GET", "/routes")
    assert code == 200 and json.loads(raw)["default"] == ["yt"]
    code, raw = call(httpd, cfg, "GET", "/proxy.env")
    assert code == 200
    assert "ALL_PROXY=socks5h://127.0.0.1:10808" in raw
    assert "HTTPS_PROXY=http://127.0.0.1:10809" in raw
    assert (cfg.state_dir / "proxy.env").is_file()


def test_post_node_adds_and_rejects_duplicates(server):
    httpd, cfg = server
    code, raw = call(httpd, cfg, "POST", "/nodes", {"uri": LINK, "groups": ["youtube"]})
    assert code == 201
    assert json.loads(raw)["node"]["tag"] == "new-node"
    assert [n.tag for n in load_nodes(cfg.nodes_file)] == ["yt", "new-node"]
    code, raw = call(httpd, cfg, "POST", "/nodes", {"uri": LINK})
    assert code == 409 and "занят" in raw
    code, raw = call(httpd, cfg, "POST", "/nodes", {"uri": "http://bad"})
    assert code == 400
    code, raw = call(httpd, cfg, "POST", "/nodes", {"nothing": 1})
    assert code == 400


def test_patch_and_delete_node(server):
    httpd, cfg = server
    code, raw = call(httpd, cfg, "PATCH", "/nodes/yt", {"enabled": False, "probe": "https://x/"})
    assert code == 200
    node = load_nodes(cfg.nodes_file)[0]
    assert node.enabled is False and node.probe == "https://x/"
    code, raw = call(httpd, cfg, "PATCH", "/nodes/ghost", {"enabled": False})
    assert code == 404
    code, raw = call(httpd, cfg, "DELETE", "/nodes/yt")
    assert code == 200 and load_nodes(cfg.nodes_file) == []
    code, raw = call(httpd, cfg, "DELETE", "/nodes/yt")
    assert code == 404


def test_routes_add_default_delete(server):
    httpd, cfg = server
    code, raw = call(
        httpd, cfg, "POST", "/routes",
        {"name": "telegram", "domains": ["telegram.org", "t.me"], "pool": ["yt"]},
    )
    assert code == 201
    routes = load_routes(cfg.routes_file)
    assert routes.rule("telegram").domains == ["domain:telegram.org", "domain:t.me"]
    code, raw = call(httpd, cfg, "POST", "/routes/default", {"pool": ["yt", "direct"]})
    assert code == 200 and load_routes(cfg.routes_file).default == ["yt", "direct"]
    code, raw = call(httpd, cfg, "POST", "/routes/default", {"pool": []})
    assert code == 400
    code, raw = call(httpd, cfg, "DELETE", "/routes/telegram")
    assert code == 200 and load_routes(cfg.routes_file).rule("telegram") is None
    code, raw = call(httpd, cfg, "DELETE", "/routes/telegram")
    assert code == 404


def test_check_runs_probe_and_saves_health(server, monkeypatch):
    httpd, cfg = server

    def fake_probe(port, url, timeout=10.0):
        assert port == 11101
        return {"ok": False, "seconds": 10.0, "status": None, "error": "таймаут", "url": url}

    monkeypatch.setattr(health, "probe_node", fake_probe)
    code, raw = call(httpd, cfg, "POST", "/check", {})
    payload = json.loads(raw)
    assert code == 200
    assert payload["dead"] == ["yt"]
    assert payload["results"]["yt"]["error"] == "таймаут"
    assert health.load_health(cfg.health_file)["yt"]["ok"] is False


def test_check_apply_only_when_config_changed(server, monkeypatch):
    httpd, cfg = server
    monkeypatch.setattr(
        health,
        "probe_node",
        lambda port, url, timeout=10.0: {
            "ok": False, "seconds": 1.0, "status": None, "error": "таймаут", "url": url,
        },
    )
    monkeypatch.setattr(apply_module, "last_result", lambda: None)
    called = {}

    def fake_apply(cfg_, nodes, routes, dead=None, **kw):
        called["dead"] = dead
        return apply_module.ApplyResult(ok=True, message="конфиг применён", sha="abc")

    monkeypatch.setattr(apply_module, "apply_config", fake_apply)
    code, raw = call(httpd, cfg, "POST", "/check", {"apply": True})
    payload = json.loads(raw)
    assert code == 200 and payload["apply"]["ok"] is True
    assert called["dead"] == {"yt"}


def test_apply_endpoint_ok_and_failure(server, monkeypatch):
    httpd, cfg = server
    monkeypatch.setattr(
        apply_module,
        "apply_config",
        lambda *a, **kw: apply_module.ApplyResult(ok=True, message="применён", sha="s1"),
    )
    code, raw = call(httpd, cfg, "POST", "/apply", {})
    assert code == 200 and json.loads(raw)["sha"] == "s1"
    monkeypatch.setattr(
        apply_module,
        "apply_config",
        lambda *a, **kw: apply_module.ApplyResult(ok=False, message="хелпер молчит", sha="s2"),
    )
    code, raw = call(httpd, cfg, "POST", "/apply", {})
    assert code == 502 and "хелпер молчит" in raw


def test_unknown_paths_and_bad_json(server):
    httpd, cfg = server
    assert call(httpd, cfg, "GET", "/nope")[0] == 404
    assert call(httpd, cfg, "POST", "/nope", {})[0] == 404
    url = f"http://127.0.0.1:{httpd.server_address[1]}/nodes"
    req = urllib.request.Request(url, data=b"{not json", method="POST")
    req.add_header("Authorization", f"Bearer {api_module.api_key(cfg)}")
    with pytest.raises(urllib.error.HTTPError) as err:
        urllib.request.urlopen(req, timeout=5)
    assert err.value.code == 400


def test_proxyenv_text_and_write(tmp_path):
    cfg = Config(state_dir=tmp_path / "state")
    text = proxyenv.env_text(cfg)
    assert "export ALL_PROXY=socks5h://127.0.0.1:10808" in text
    assert "NO_PROXY=127.0.0.1,localhost,::1" in text
    path = proxyenv.write_proxy_env(cfg)
    assert path.is_file() and path.read_text(encoding="utf-8") == text
