"""CLI netgate: init, узлы, маршруты, рендер и doctor — в процессе, без subprocess."""

from __future__ import annotations

import json
import shutil

import pytest

from netgate.cli import main

LINK = (
    "vless://11111111-2222-3333-4444-555555555555@youtube.example.app:443"
    "?type=tcp&encryption=none&flow=xtls-rprx-vision&security=reality"
    "&sni=example.com&fp=firefox&pbk=SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc&sid=ab12&spx=%2F#YouTube"
)

ACTIVE = {
    "outbounds": [
        {
            "tag": "proxy-3-youtube",
            "protocol": "vless",
            "settings": {
                "vnext": [
                    {
                        "address": "youtube.example.app",
                        "port": 443,
                        "users": [{"id": "u", "flow": "xtls-rprx-vision"}],
                    }
                ]
            },
            "streamSettings": {
                "network": "tcp",
                "security": "reality",
                "realitySettings": {
                    "serverName": "example.com",
                    "publicKey": "SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
                },
            },
        },
        {"tag": "direct", "protocol": "freedom"},
    ],
    "routing": {
        "rules": [
            {
                "type": "field",
                "domain": ["domain:youtube.com"],
                "outboundTag": "proxy-3-youtube",
            },
            {"type": "field", "inboundTag": ["test-socks"], "outboundTag": "proxy-3-youtube"},
        ]
    },
}


def run(state, *args):
    return main(["--state-dir", str(state), *args])


def test_init_creates_state(tmp_path, capsys):
    state = tmp_path / "state"
    assert run(state, "init") == 0
    assert (state / "config.json").is_file()
    assert (state / "nodes.json").is_file()
    assert (state / "routes.json").is_file()
    assert "каталог состояния" in capsys.readouterr().out
    # повторный init ничего не затирает
    assert run(state, "init") == 0


def test_status_on_empty_state(tmp_path, capsys):
    run(tmp_path / "state", "init")
    assert run(tmp_path / "state", "status") == 0
    out = capsys.readouterr().out
    assert "узлы: пусто" in out
    assert "socks 0.0.0.0:10808" in out


def test_nodes_add_list_disable_remove(tmp_path, capsys):
    state = tmp_path / "state"
    run(state, "init")
    assert run(state, "nodes", "add", LINK, "--group", "youtube,fast") == 0
    out = capsys.readouterr().out
    assert "добавлен узел youtube" in out
    data = json.loads((state / "nodes.json").read_text(encoding="utf-8"))
    assert data["nodes"][0]["groups"] == ["youtube", "fast"]
    assert data["nodes"][0]["public_key"].startswith("SbVK")

    assert run(state, "nodes", "list") == 0
    assert "youtube" in capsys.readouterr().out

    assert run(state, "nodes", "add", LINK) == 1
    assert "уже занят" in capsys.readouterr().err

    assert run(state, "nodes", "disable", "youtube") == 0
    saved = json.loads((state / "nodes.json").read_text(encoding="utf-8"))
    assert saved["nodes"][0]["enabled"] is False
    assert run(state, "nodes", "enable", "youtube") == 0

    assert run(state, "nodes", "rm", "youtube") == 0
    assert json.loads((state / "nodes.json").read_text(encoding="utf-8"))["nodes"] == []
    assert run(state, "nodes", "rm", "youtube") == 1


def test_nodes_add_rejects_garbage(tmp_path, capsys):
    state = tmp_path / "state"
    run(state, "init")
    assert run(state, "nodes", "add", "http://example.com") == 1
    assert "не разобралась" in capsys.readouterr().err


def test_import_xray_writes_nodes_and_routes(tmp_path, capsys):
    state = tmp_path / "state"
    run(state, "init")
    src = tmp_path / "active.json"
    src.write_text(json.dumps(ACTIVE), encoding="utf-8")
    assert run(state, "nodes", "import-xray", "--path", str(src)) == 0
    out = capsys.readouterr().out
    assert "импортировано узлов: 1" in out
    nodes = json.loads((state / "nodes.json").read_text(encoding="utf-8"))["nodes"]
    assert [n["tag"] for n in nodes] == ["proxy-3-youtube"]
    routes = json.loads((state / "routes.json").read_text(encoding="utf-8"))
    assert routes["rules"][0]["name"] == "youtube"
    assert routes["default"] == ["proxy-3-youtube"]
    # повторный импорт не дублирует
    assert run(state, "nodes", "import-xray", "--path", str(src)) == 0
    assert "импортировано узлов: 0" in capsys.readouterr().out


def test_routes_add_rm_default(tmp_path, capsys):
    state = tmp_path / "state"
    run(state, "init")
    run(state, "nodes", "add", LINK, "--tag", "yt")
    assert (
        run(
            state, "routes", "add", "youtube",
            "--domains", "youtube.com,youtu.be", "--pool", "yt",
        )
        == 0
    )
    assert run(state, "routes", "add", "youtube", "--domains", "x.com", "--pool", "yt") == 1
    assert "уже есть" in capsys.readouterr().err
    assert run(state, "routes", "default", "yt") == 0
    assert run(state, "routes", "list") == 0
    out = capsys.readouterr().out
    assert "domain:youtube.com" in out and "по умолчанию: yt" in out
    assert run(state, "routes", "rm", "youtube") == 0
    assert run(state, "routes", "rm", "youtube") == 1


def test_render_print_and_file(tmp_path, capsys):
    state = tmp_path / "state"
    run(state, "init")
    run(state, "nodes", "add", LINK, "--tag", "yt")
    run(state, "routes", "default", "yt")
    capsys.readouterr()
    assert run(state, "xray", "render", "--print") == 0
    printed = json.loads(capsys.readouterr().out)
    assert printed["inbounds"][0]["port"] == 10808
    assert run(state, "xray", "render") == 0
    assert "конфиг записан" in capsys.readouterr().out
    written = json.loads((state / "xray.preview.json").read_text(encoding="utf-8"))
    assert written["routing"]["rules"][-1]["outboundTag"] == "yt"
    assert not (state / "xray.json").exists()  # render не становится запросом на применение


def test_render_fails_on_unknown_pool(tmp_path, capsys):
    state = tmp_path / "state"
    run(state, "init")
    run(state, "nodes", "add", LINK, "--tag", "yt")
    run(state, "routes", "default", "ghost")
    assert run(state, "xray", "render") == 1
    assert "нет среди включённых" in capsys.readouterr().err


@pytest.mark.skipif(not shutil.which("xray"), reason="xray не установлен")
def test_render_check_and_doctor(tmp_path, capsys, monkeypatch):
    from netgate import apply as apply_module
    from netgate.config import load_config
    from netgate.nodes import load_nodes
    from netgate.routes import load_routes
    from netgate.xrayconf import render_json

    state = tmp_path / "state"
    run(state, "init")
    run(state, "nodes", "add", LINK, "--tag", "yt")
    run(state, "routes", "default", "yt")
    assert run(state, "xray", "render", "--check") == 0
    assert "Configuration OK" in capsys.readouterr().out

    cfg = load_config(state)
    wanted = apply_module.sha256_text(
        render_json(cfg, load_nodes(cfg.nodes_file), load_routes(cfg.routes_file))
    )
    monkeypatch.setattr(apply_module, "helper_installed", lambda: True)
    monkeypatch.setattr(
        apply_module, "last_result", lambda: {"ok": True, "sha": wanted, "at": "сейчас"}
    )
    assert run(state, "doctor") == 0
    assert "без замечаний" in capsys.readouterr().out


def _write_state_config(state, active_path):
    (state / "config.json").write_text(
        json.dumps({"xray_config": str(active_path)}), encoding="utf-8"
    )


def _write_active(path, ports):
    inbounds = [{"tag": "socks-in", "port": 10808, "protocol": "socks", "listen": "0.0.0.0"}]
    inbounds += [
        {"tag": f"node-{tag}", "port": port, "protocol": "socks", "listen": "127.0.0.1"}
        for tag, port in ports.items()
    ]
    path.write_text(json.dumps({"inbounds": inbounds}), encoding="utf-8")


def test_check_probes_through_node_ports_and_saves_health(tmp_path, capsys, monkeypatch):
    from netgate import health

    state = tmp_path / "state"
    run(state, "init")
    run(state, "nodes", "add", LINK, "--tag", "yt")
    run(state, "nodes", "add", LINK, "--tag", "us")
    active = tmp_path / "active.json"
    _write_active(active, {"yt": 11101, "us": 11102})
    _write_state_config(state, active)

    seen = {}

    def fake_probe(port, url, timeout=10.0):
        seen[port] = url
        if port == 11102:
            return {"ok": False, "seconds": 10.0, "status": None, "error": "таймаут", "url": url}
        return {"ok": True, "seconds": 0.6, "status": 204, "error": "", "url": url}

    monkeypatch.setattr(health, "probe_node", fake_probe)
    assert run(state, "check") == 0
    out = capsys.readouterr().out
    assert "ok    yt" in out and "МЁРТВ us" in out and "мёртвые: us" in out
    assert set(seen) == {11101, 11102}
    saved = json.loads((state / "health.json").read_text(encoding="utf-8"))
    assert saved["nodes"]["yt"]["ok"] is True
    assert saved["nodes"]["us"]["ok"] is False

    assert run(state, "status") == 0
    out = capsys.readouterr().out
    assert "us" in out and "мёртв" in out


def test_check_without_node_ports_asks_to_apply(tmp_path, capsys):
    state = tmp_path / "state"
    run(state, "init")
    run(state, "nodes", "add", LINK, "--tag", "yt")
    active = tmp_path / "active.json"
    _write_active(active, {})
    _write_state_config(state, active)
    assert run(state, "check") == 2
    assert "сначала netgate apply" in capsys.readouterr().err


def test_check_unknown_tag_is_error(tmp_path, capsys):
    state = tmp_path / "state"
    run(state, "init")
    run(state, "nodes", "add", LINK, "--tag", "yt")
    assert run(state, "check", "--tag", "ghost") == 1
    assert "нет таких узлов" in capsys.readouterr().err


def test_check_apply_passes_dead_to_apply(tmp_path, capsys, monkeypatch):
    from netgate import apply as apply_module
    from netgate import health

    state = tmp_path / "state"
    run(state, "init")
    run(state, "nodes", "add", LINK, "--tag", "yt")
    active = tmp_path / "active.json"
    _write_active(active, {"yt": 11101})
    _write_state_config(state, active)
    monkeypatch.setattr(
        health,
        "probe_node",
        lambda port, url, timeout=10.0: {
            "ok": False, "seconds": 1.0, "status": 599, "error": "HTTP 599", "url": url,
        },
    )
    monkeypatch.setattr(apply_module, "last_result", lambda: None)
    called = {}

    def fake_apply(cfg, nodes, routes, dead=None, **kw):
        called["dead"] = dead
        return apply_module.ApplyResult(ok=True, message="конфиг применён", sha="abc123")

    monkeypatch.setattr(apply_module, "apply_config", fake_apply)
    assert run(state, "check", "--apply") == 0
    out = capsys.readouterr().out
    assert called["dead"] == {"yt"}
    assert "конфиг применён" in out


def test_check_apply_skips_when_config_unchanged(tmp_path, capsys, monkeypatch):
    from netgate import apply as apply_module
    from netgate import health
    from netgate.config import load_config
    from netgate.nodes import load_nodes
    from netgate.routes import load_routes
    from netgate.xrayconf import render_json

    state = tmp_path / "state"
    run(state, "init")
    run(state, "nodes", "add", LINK, "--tag", "yt")
    active = tmp_path / "active.json"
    _write_active(active, {"yt": 11101})
    _write_state_config(state, active)
    monkeypatch.setattr(
        health,
        "probe_node",
        lambda port, url, timeout=10.0: {
            "ok": False, "seconds": 1.0, "status": None, "error": "таймаут", "url": url,
        },
    )
    cfg = load_config(state)
    wanted = apply_module.sha256_text(
        render_json(cfg, load_nodes(cfg.nodes_file), load_routes(cfg.routes_file), {"yt"})
    )
    monkeypatch.setattr(apply_module, "last_result", lambda: {"ok": True, "sha": wanted})

    def boom(*args, **kwargs):
        raise AssertionError("apply не должен вызываться")

    monkeypatch.setattr(apply_module, "apply_config", boom)
    assert run(state, "check", "--apply") == 0
    assert "не изменился" in capsys.readouterr().out


def test_install_timer_cli(tmp_path, capsys, monkeypatch):
    from netgate import timer

    state = tmp_path / "state"
    run(state, "init")
    monkeypatch.setattr(timer, "install_timer", lambda interval_sec=180: (True, "/tmp/units"))
    assert run(state, "install-timer", "--interval", "60") == 0
    out = capsys.readouterr().out
    assert "таймер установлен" in out and "каждые 60 с" in out
