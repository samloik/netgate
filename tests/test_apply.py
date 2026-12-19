"""Применение конфига: root-хелпер (scripts/netgate-apply.py) и менеджерская часть."""

from __future__ import annotations

import hashlib
import importlib.util
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from netgate import apply as apply_module
from netgate.config import Config, load_config
from netgate.nodes import Node, load_nodes
from netgate.routes import Route, Routes, load_routes, save_routes
from netgate.xrayconf import RenderError, render

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "netgate-apply.py"


def load_helper():
    spec = importlib.util.spec_from_file_location("netgate_apply_script", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


helper = load_helper()


def make_node(tag: str = "yt") -> Node:
    return Node(
        tag=tag,
        address="youtube.example.app",
        uuid="11111111-2222-3333-4444-555555555555",
        public_key="SbVKOEMjK0sIlbwg4akyBg5mL5KZwwB-ed4eEE7YnRc",
        sni="example.com",
    )


def make_config(tmp_path: Path) -> dict:
    cfg = Config(state_dir=tmp_path / "state")
    routes = Routes(rules=[Route(name="youtube", domains=["domain:youtube.com"], pool=["yt"])])
    return render(cfg, [make_node()], routes)


class FakeRunner:
    def __init__(self, rc: dict[str, int] | None = None, active: bool = True):
        self.calls: list[list[str]] = []
        self.rc = rc or {}
        self.active = active

    def __call__(self, cmd: list[str]):
        self.calls.append(cmd)
        key = cmd[1] if len(cmd) > 1 else cmd[0]
        if key == "is-active":
            return SimpleNamespace(returncode=0 if self.active else 3, stdout="", stderr="")
        code = self.rc.get(key, 0)
        stderr = "Configuration OK." if key == "-test" and code == 0 else ""
        if code:
            stderr = "ошибка разбора конфига"
        return SimpleNamespace(returncode=code, stdout="", stderr=stderr)

    def keys(self) -> list[str]:
        return [cmd[1] if len(cmd) > 1 else cmd[0] for cmd in self.calls]


def test_sanitize_accepts_rendered_config_and_forces_log(tmp_path):
    config = make_config(tmp_path)
    clean = helper.sanitize(config)
    assert clean["log"] == helper.LOG
    assert config["log"] != helper.LOG  # исходный dict не меняем
    assert [i["port"] for i in clean["inbounds"]][:2] == [10808, 10809]


@pytest.mark.parametrize(
    ("mutate", "match"),
    [
        (lambda c: c.update({"dns": {"servers": []}}), "лишние разделы"),
        (lambda c: c["inbounds"][0].update({"protocol": "dokodemo-door"}), "не разрешён"),
        (lambda c: c["inbounds"][0].update({"port": 80}), "порт"),
        (lambda c: c["inbounds"][0].update({"listen": "192.168.1.5"}), "listen"),
        (lambda c: c["outbounds"][0].update({"protocol": "wireguard"}), "не разрешён"),
        (
            lambda c: c["routing"]["rules"][0].update({"outboundTag": "ghost"}),
            "неизвестный outbound",
        ),
        (lambda c: c["routing"]["rules"].append({"type": "field", "balancerTag": "nope"}),
         "неизвестный балансировщик"),
        (lambda c: c["outbounds"][1].update({"tag": c["outbounds"][0]["tag"]}), "повторяется"),
    ],
)
def test_sanitize_rejects_what_netgate_never_generates(tmp_path, mutate, match):
    config = make_config(tmp_path)
    mutate(config)
    with pytest.raises(helper.ApplyError, match=match):
        helper.sanitize(config)


def test_apply_happy_path(tmp_path):
    request = tmp_path / "xray.json"
    request.write_text(json.dumps(make_config(tmp_path)), encoding="utf-8")
    target = tmp_path / "etc" / "config.json"
    backup = tmp_path / "etc" / "config.json.bak"
    result = tmp_path / "var" / "apply.json"
    target.parent.mkdir(parents=True)
    target.write_text('{"old": true}', encoding="utf-8")
    runner = FakeRunner()
    ok = helper.apply(
        request, target, backup, result, xray="xray", systemctl="systemctl", runner=runner
    )
    assert ok is True
    assert runner.keys() == ["-test", "restart", "is-active"]
    assert json.loads(target.read_text(encoding="utf-8"))["log"] == helper.LOG
    assert json.loads(backup.read_text(encoding="utf-8")) == {"old": True}
    saved = json.loads(result.read_text(encoding="utf-8"))
    assert saved["ok"] is True
    assert saved["sha"] == hashlib.sha256(request.read_bytes()).hexdigest()
    assert "перезапущен" in saved["message"]
    assert not (target.parent / "config.json.netgate-new.json").exists()


def test_apply_rejects_config_before_touching_target(tmp_path):
    request = tmp_path / "xray.json"
    request.write_text(
        '{"inbounds": [], "outbounds": [], "routing": {"rules": []}}', encoding="utf-8"
    )
    target = tmp_path / "config.json"
    target.write_text("keep", encoding="utf-8")
    result = tmp_path / "apply.json"
    runner = FakeRunner()
    ok = helper.apply(
        request, target, tmp_path / "bak", result, xray="xray", systemctl="systemctl", runner=runner
    )
    assert ok is False
    assert target.read_text(encoding="utf-8") == "keep"
    assert runner.calls == []
    saved = json.loads(result.read_text(encoding="utf-8"))
    assert saved["ok"] is False and "inbounds" in saved["message"]


def test_xray_test_failure_keeps_old_config(tmp_path):
    request = tmp_path / "xray.json"
    request.write_text(json.dumps(make_config(tmp_path)), encoding="utf-8")
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    result = tmp_path / "apply.json"
    runner = FakeRunner({"-test": 1})
    ok = helper.apply(
        request, target, tmp_path / "bak", result, xray="xray", systemctl="systemctl", runner=runner
    )
    assert ok is False
    assert target.read_text(encoding="utf-8") == '{"old": true}'
    assert "restart" not in runner.keys()
    assert "xray -test не принял" in json.loads(result.read_text(encoding="utf-8"))["message"]
    assert not (target.parent / "config.json.netgate-new.json").exists()


def test_failed_restart_rolls_back(tmp_path):
    request = tmp_path / "xray.json"
    request.write_text(json.dumps(make_config(tmp_path)), encoding="utf-8")
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    result = tmp_path / "apply.json"
    runner = FakeRunner({"restart": 1})
    ok = helper.apply(
        request,
        target,
        tmp_path / "bak",
        result,
        xray="xray",
        systemctl="systemctl",
        runner=runner,
        wait=0,
        sleep=lambda _: None,
    )
    assert ok is False
    assert target.read_text(encoding="utf-8") == '{"old": true}'
    assert runner.keys().count("restart") == 2
    message = json.loads(result.read_text(encoding="utf-8"))["message"]
    assert "откатился" in message


def test_service_not_active_rolls_back(tmp_path):
    request = tmp_path / "xray.json"
    request.write_text(json.dumps(make_config(tmp_path)), encoding="utf-8")
    target = tmp_path / "config.json"
    target.write_text('{"old": true}', encoding="utf-8")
    result = tmp_path / "apply.json"
    runner = FakeRunner(active=False)
    ok = helper.apply(
        request,
        target,
        tmp_path / "bak",
        result,
        xray="xray",
        systemctl="systemctl",
        runner=runner,
        wait=0,
        sleep=lambda _: None,
    )
    assert ok is False
    assert "не поднялся" in json.loads(result.read_text(encoding="utf-8"))["message"]
    assert target.read_text(encoding="utf-8") == '{"old": true}'


def test_result_file_is_world_readable(tmp_path):
    path = tmp_path / "apply.json"
    helper.write_result(path, True, "abc", "ок")
    assert path.stat().st_mode & 0o777 == 0o644
    assert json.loads(path.read_text(encoding="utf-8"))["sha"] == "abc"


# --- менеджерская часть -----------------------------------------------------


@pytest.fixture
def installed(monkeypatch, tmp_path):
    helper_path = tmp_path / "netgate-apply.py"
    unit_path = tmp_path / "netgate-apply.path"
    helper_path.write_text("", encoding="utf-8")
    unit_path.write_text("", encoding="utf-8")
    result_path = tmp_path / "apply.json"
    monkeypatch.setattr(apply_module, "HELPER", helper_path)
    monkeypatch.setattr(apply_module, "PATH_UNIT", unit_path)
    monkeypatch.setattr(apply_module, "RESULT_PATH", result_path)
    return result_path


def fake_clock():
    now = {"t": 0.0}

    def clock():
        now["t"] += 1.0
        return now["t"]

    return clock


def test_apply_without_helper_explains_how_to_install(tmp_path, monkeypatch):
    monkeypatch.setattr(apply_module, "HELPER", tmp_path / "нет")
    monkeypatch.setattr(apply_module, "PATH_UNIT", tmp_path / "нет.path")
    cfg = Config(state_dir=tmp_path / "state")
    result = apply_module.apply_config(cfg, [make_node()], Routes())
    assert result.ok is False and result.installed is False
    assert "install-root.sh" in result.message


def test_apply_waits_for_matching_result(tmp_path, installed):
    cfg = Config(state_dir=tmp_path / "state")
    seen: list[str] = []

    def fake_helper(sha: str) -> None:
        seen.append(sha)
        installed.write_text(
            json.dumps({"ok": True, "sha": sha, "message": "применён"}),
            encoding="utf-8",
        )

    result = apply_module.apply_config(
        cfg, [make_node()], Routes(), after_write=fake_helper, timeout=5, sleep=lambda _: None
    )
    assert result.ok is True and result.message == "применён"
    assert seen == [apply_module.sha256_text(cfg.render_file.read_text(encoding="utf-8"))]
    assert result.sha == seen[0]


def test_apply_times_out_on_stale_result(tmp_path, installed):
    cfg = Config(state_dir=tmp_path / "state")
    installed.write_text(
        json.dumps({"ok": True, "sha": "чужой", "message": "старое"}), encoding="utf-8"
    )
    result = apply_module.apply_config(
        cfg, [make_node()], Routes(), timeout=3, sleep=lambda _: None, clock=fake_clock()
    )
    assert result.ok is False
    assert "не ответил" in result.message


def test_apply_no_wait_only_writes_file(tmp_path, installed):
    cfg = Config(state_dir=tmp_path / "state")
    result = apply_module.apply_config(cfg, [make_node()], Routes(), wait=False)
    assert result.ok is True and "записано" in result.message
    assert cfg.render_file.is_file()
    assert not installed.exists()


def test_apply_rejects_bad_pool_before_writing(tmp_path, installed):
    cfg = Config(state_dir=tmp_path / "state")
    routes = Routes(rules=[Route(name="r", domains=["x.com"], pool=["ghost"])])
    with pytest.raises(RenderError):
        apply_module.apply_config(cfg, [make_node()], routes)
    assert not cfg.render_file.exists()


def test_cli_apply_and_doctor_after_success(tmp_path, installed, capsys):
    state = tmp_path / "state"
    state.mkdir()
    cfg = Config(state_dir=state)
    cfg.save()
    from netgate.cli import main
    from netgate.nodes import save_nodes

    save_nodes(cfg.nodes_file, [make_node()])
    save_routes(cfg.routes_file, Routes(default=["yt"]))

    def fake_helper(sha: str) -> None:
        installed.write_text(
            json.dumps({"ok": True, "sha": sha, "message": "конфиг применён",
                        "at": "2026-12-20T06:00:00+10:00"}),
            encoding="utf-8",
        )

    original = apply_module.apply_config

    def patched(*args, **kwargs):
        kwargs["after_write"] = fake_helper
        kwargs["sleep"] = lambda _: None
        return original(*args, **kwargs)

    import netgate.cli as cli_module

    cli_module.apply_module.apply_config = patched
    try:
        assert main(["--state-dir", str(state), "apply"]) == 0
        out = capsys.readouterr().out
        assert "конфиг применён" in out and "sha256:" in out
        assert main(["--state-dir", str(state), "doctor"]) == 0
        assert "без замечаний" in capsys.readouterr().out
    finally:
        cli_module.apply_module.apply_config = original

    loaded = load_config(state)
    assert [n.tag for n in load_nodes(loaded.nodes_file)] == ["yt"]
    assert load_routes(loaded.routes_file).default == ["yt"]
    assert json.loads(installed.read_text(encoding="utf-8"))["ok"] is True
