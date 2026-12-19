"""Маршруты: нормализация доменов, хранение, правка."""

from __future__ import annotations

import pytest

from netgate.routes import Route, Routes, load_routes, normalize_domain, save_routes


def test_normalize_domain_adds_domain_prefix():
    assert normalize_domain("youtube.com") == "domain:youtube.com"
    assert normalize_domain("domain:youtu.be") == "domain:youtu.be"
    assert normalize_domain("full:api.example.com") == "full:api.example.com"
    assert normalize_domain(" geosite:telegram ") == "geosite:telegram"


def test_route_requires_name_domains_pool():
    with pytest.raises(ValueError, match="имени"):
        Route.from_dict({"domains": ["a.com"], "pool": ["x"]})
    with pytest.raises(ValueError, match="доменов"):
        Route.from_dict({"name": "r", "domains": [], "pool": ["x"]})
    with pytest.raises(ValueError, match="пустой пул"):
        Route.from_dict({"name": "r", "domains": ["a.com"], "pool": []})


def test_routes_roundtrip(tmp_path):
    path = tmp_path / "routes.json"
    routes = Routes(
        rules=[Route(name="youtube", domains=["domain:youtube.com"], pool=["yt"])],
        default=["a", "b"],
    )
    save_routes(path, routes)
    loaded = load_routes(path)
    assert loaded.to_dict() == routes.to_dict()
    assert loaded.rule("youtube").pool == ["yt"]
    assert loaded.rule("нет") is None


def test_add_and_remove_route():
    routes = Routes()
    routes.add(Route(name="yt", domains=["domain:youtube.com"], pool=["yt"]))
    with pytest.raises(ValueError, match="уже есть"):
        routes.add(Route(name="yt", domains=["domain:youtu.be"], pool=["yt"]))
    assert routes.remove("yt") is True
    assert routes.remove("yt") is False


def test_duplicate_route_names_rejected():
    with pytest.raises(ValueError, match="повторяются"):
        Routes.from_dict(
            {
                "rules": [
                    {"name": "a", "domains": ["x.com"], "pool": ["p"]},
                    {"name": "a", "domains": ["y.com"], "pool": ["p"]},
                ]
            }
        )


def test_missing_routes_file_gives_empty_routes(tmp_path):
    routes = load_routes(tmp_path / "нет.json")
    assert routes.rules == [] and routes.default == ["direct"]
