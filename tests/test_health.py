"""Здоровье узлов и user-таймер: разбор ответа curl, health.json, dead_nodes, юниты."""

from __future__ import annotations

import json
from types import SimpleNamespace

from netgate import health, timer


def fake_proc(rc=0, out="", err=""):
    return SimpleNamespace(returncode=rc, stdout=out, stderr=err)


def test_probe_ok_parses_status_and_seconds():
    seen = {}

    def runner(cmd):
        seen["cmd"] = cmd
        return fake_proc(0, "204 0.753539\n")

    entry = health.probe_node(11103, "https://www.gstatic.com/generate_204", runner=runner)
    assert entry["ok"] is True
    assert entry["status"] == 204 and entry["seconds"] == 0.754
    cmd = seen["cmd"]
    assert "--socks5-hostname" in cmd and "127.0.0.1:11103" in cmd
    assert cmd[-1] == "https://www.gstatic.com/generate_204"


def test_probe_curl_failure_is_dead_with_reason():
    entry = health.probe_node(
        11101, "https://x/", runner=lambda cmd: fake_proc(28, "", "curl: (28) Operation timed out")
    )
    assert entry["ok"] is False
    assert "Operation timed out" in entry["error"]


def test_probe_http_500_is_not_ok():
    entry = health.probe_node(11102, "https://x/", runner=lambda cmd: fake_proc(0, "500 0.2"))
    assert entry["ok"] is False and entry["status"] == 500 and entry["error"] == "HTTP 500"


def test_probe_missing_curl_and_timeout():
    def no_curl(cmd):
        raise FileNotFoundError("curl")

    assert health.probe_node(1, "u", runner=no_curl)["error"] == "нет curl"

    def timeout(cmd):
        raise health.subprocess.TimeoutExpired(cmd, 10)

    assert "таймаут" in health.probe_node(1, "u", runner=timeout)["error"]


def test_record_and_roundtrip(tmp_path):
    path = tmp_path / "health.json"
    entries = health.load_health(path)
    assert entries == {}
    entries = health.record(entries, "yt", {"ok": True, "seconds": 0.5, "status": 204, "error": ""})
    entries = health.record(entries, "de", {"ok": False, "seconds": 10.0, "status": None,
                                           "error": "таймаут 10 с"})
    health.save_health(path, entries)
    loaded = health.load_health(path)
    assert set(loaded) == {"yt", "de"}
    assert loaded["yt"]["ok"] is True and loaded["de"]["error"] == "таймаут 10 с"
    assert loaded["yt"]["at"]
    assert json.loads(path.read_text(encoding="utf-8"))["nodes"] == loaded


def test_dead_nodes_respects_ttl_and_ok():
    fresh = health.record({}, "a", {"ok": False, "error": "x"})
    alive = health.record({}, "b", {"ok": True, "status": 204})
    assert health.dead_nodes({**fresh, **alive}) == {"a"}
    old = {"a": {**fresh["a"], "at": "2020-01-01T00:00:00+00:00"}}
    assert health.dead_nodes(old) == set()  # старое «мёртв» не приговор
    broken = {"a": {"ok": False, "at": "не дата"}}
    assert health.dead_nodes(broken) == {"a"}


def test_timer_units_contain_command_and_interval():
    texts = timer.unit_texts("/opt/netgate", 180)
    service = texts["netgate-check.service"]
    assert "ExecStart=/opt/netgate check --apply" in service
    assert "OnUnitActiveSec=180s" in texts["netgate-check.timer"]
    assert "WantedBy=timers.target" in texts["netgate-check.timer"]


def test_install_timer_writes_units_and_enables(tmp_path):
    calls: list[list[str]] = []

    def runner(cmd):
        calls.append(cmd)
        return fake_proc(0)

    ok, detail = timer.install_timer(180, binary="/bin/netgate", units_dir=tmp_path, runner=runner)
    assert ok is True and detail == str(tmp_path)
    assert (tmp_path / "netgate-check.service").is_file()
    assert (tmp_path / "netgate-check.timer").is_file()
    assert calls == [
        ["systemctl", "--user", "daemon-reload"],
        ["systemctl", "--user", "enable", "--now", "netgate-check.timer"],
    ]


def test_install_timer_reports_systemctl_failure(tmp_path):
    ok, detail = timer.install_timer(
        units_dir=tmp_path, runner=lambda cmd: fake_proc(1, "", "Failed to connect to bus")
    )
    assert ok is False and "Failed to connect" in detail
