"""HTTP API netgate: статус, узлы, маршруты, проверка и применение — за ключом.

Слушает 0.0.0.0 (доступ с других машин локальной сети), как остальные сервисы
хоста. Ключ — `Authorization: Bearer <api.key>`; файл `api.key` создаётся сам
при первом старте (hex, 0600). Без ключа отвечает только `/health`.
"""

from __future__ import annotations

import json
import logging
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

from . import __version__, health
from . import apply as apply_module
from .config import Config
from .nodes import Node, load_nodes, parse_vless, save_nodes
from .proxyenv import env_text, write_proxy_env
from .routes import Route, load_routes, normalize_domain, save_routes
from .xrayconf import RenderError, active_config, render_json

log = logging.getLogger("netgate.api")

DEFAULT_HOST = "0.0.0.0"
DEFAULT_PORT = 8790
MAX_BODY = 1_000_000


def api_key(cfg: Config) -> str:
    """Ключ API: читается из state_dir/api.key, при отсутствии создаётся."""
    path = cfg.state_dir / "api.key"
    if path.is_file():
        key = path.read_text(encoding="utf-8").strip()
        if key:
            return key
    key = secrets.token_hex(24)
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    path.write_text(key + "\n", encoding="utf-8")
    path.chmod(0o600)
    return key


def _status_payload(cfg: Config) -> dict:
    nodes = load_nodes(cfg.nodes_file)
    routes = load_routes(cfg.routes_file)
    entries = health.load_health(cfg.health_file)
    dead = health.dead_nodes(entries)
    last = apply_module.last_result() or {}
    wanted = apply_module.sha256_text(render_json(cfg, nodes, routes, dead))
    return {
        "ok": True,
        "version": __version__,
        "state_dir": str(cfg.state_dir),
        "proxy": {"socks": f"127.0.0.1:{cfg.socks_port}", "http": f"127.0.0.1:{cfg.http_port}"},
        "nodes": [
            {**node.to_dict(), "dead": node.tag in dead, "health": entries.get(node.tag)}
            for node in nodes
        ],
        "routes": routes.to_dict(),
        "dead": sorted(dead),
        "applied": last,
        "in_sync": bool(last) and last.get("sha") == wanted,
    }


def run_check(cfg: Config, tags: list[str] | None = None, url: str | None = None) -> dict:
    """Прогнать health-проверку и сохранить health.json. Возвращает итог."""
    nodes = load_nodes(cfg.nodes_file)
    entries = health.load_health(cfg.health_file)
    targets = [n for n in nodes if n.enabled and n.kind != "direct"]
    if tags:
        wanted = set(tags)
        unknown = sorted(wanted - {n.tag for n in nodes})
        if unknown:
            raise ValueError(f"нет таких узлов: {', '.join(unknown)}")
        targets = [n for n in targets if n.tag in wanted]
    ports = health.node_ports(active_config(cfg))
    missing = [n.tag for n in targets if n.tag not in ports]
    if missing:
        raise RuntimeError(
            "в действующем конфиге xray нет портов узлов: "
            f"{', '.join(missing)} — сначала netgate apply"
        )
    results: dict[str, dict] = {}
    for node in targets:
        probe = health.probe_node(ports[node.tag], url or node.probe or cfg.health_url)
        entries = health.record(entries, node.tag, probe)
        health.save_health(cfg.health_file, entries)
        results[node.tag] = probe
    return {"results": results, "dead": sorted(health.dead_nodes(entries))}


class Handler(BaseHTTPRequestHandler):
    server_version = f"netgate/{__version__}"
    protocol_version = "HTTP/1.1"

    @property
    def cfg(self) -> Config:
        return self.server.cfg  # type: ignore[attr-defined]

    def log_message(self, fmt: str, *args: object) -> None:  # noqa: A003
        log.info("%s %s", self.address_string(), fmt % args)

    def _send(self, code: int, payload: object, ctype: str = "application/json") -> None:
        if isinstance(payload, bytes):
            body = payload
        elif isinstance(payload, str):
            body = payload.encode("utf-8")
        else:
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", f"{ctype}; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, code: int, message: str) -> None:
        self._send(code, {"ok": False, "error": message})

    def _path(self) -> str:
        return urlparse(self.path).path.rstrip("/") or "/"

    def _authorized(self) -> bool:
        if self._path() == "/health":
            return True
        header = self.headers.get("Authorization", "")
        return header == f"Bearer {api_key(self.cfg)}"

    def _body(self) -> dict:
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_BODY:
            raise ValueError("слишком большой запрос")
        raw = self.rfile.read(length) if length else b"{}"
        try:
            data = json.loads(raw.decode("utf-8") or "{}")
        except ValueError as exc:
            raise ValueError(f"тело не JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("ожидался JSON-объект")
        return data

    def _guard(self, handler) -> None:
        if not self._authorized():
            self._error(401, "нужен заголовок Authorization: Bearer <ключ из api.key>")
            return
        try:
            handler()
        except ValueError as exc:
            self._error(400, str(exc))
        except RenderError as exc:
            self._error(400, f"конфиг не собрался: {exc}")
        except RuntimeError as exc:
            self._error(409, str(exc))
        except Exception as exc:  # noqa: BLE001 - клиент должен получить ответ, а не обрыв
            log.exception("ошибка обработчика %s %s", self.command, self.path)
            self._error(500, f"внутренняя ошибка: {exc}")

    # --- GET ---------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802
        self._guard(self._handle_get)

    def _handle_get(self) -> None:
        path = self._path()
        cfg = self.cfg
        if path == "/health":
            last = apply_module.last_result() or {}
            self._send(200, {"ok": True, "version": __version__, "applied": bool(last.get("ok"))})
        elif path == "/status":
            self._send(200, _status_payload(cfg))
        elif path == "/nodes":
            nodes = load_nodes(cfg.nodes_file)
            dead = health.dead_nodes(health.load_health(cfg.health_file))
            self._send(
                200,
                {"nodes": [n.to_dict() for n in nodes], "dead": sorted(dead)},
            )
        elif path == "/routes":
            self._send(200, load_routes(cfg.routes_file).to_dict())
        elif path == "/proxy.env":
            write_proxy_env(cfg)
            self._send(200, env_text(cfg), ctype="text/plain")
        else:
            self._error(404, f"нет такого пути: {path}")

    # --- POST --------------------------------------------------------------

    def do_POST(self) -> None:  # noqa: N802
        self._guard(self._handle_post)

    def _handle_post(self) -> None:
        path = self._path()
        cfg = self.cfg
        body = self._body()
        if path == "/nodes":
            self._add_node(body)
        elif path == "/routes":
            routes = load_routes(cfg.routes_file)
            domains = [normalize_domain(str(d)) for d in body.get("domains") or []]
            pool = [str(t) for t in body.get("pool") or []]
            routes.add(Route(name=str(body.get("name") or ""), domains=domains, pool=pool))
            save_routes(cfg.routes_file, routes)
            self._send(201, routes.to_dict())
        elif path == "/routes/default":
            routes = load_routes(cfg.routes_file)
            pool = [str(t) for t in body.get("pool") or []]
            if not pool:
                raise ValueError("пустой пул")
            routes.default = pool
            save_routes(cfg.routes_file, routes)
            self._send(200, routes.to_dict())
        elif path == "/check":
            result = run_check(cfg, body.get("tags") or None, body.get("url") or None)
            if body.get("apply"):
                nodes = load_nodes(cfg.nodes_file)
                routes = load_routes(cfg.routes_file)
                dead = set(result["dead"])
                text = render_json(cfg, nodes, routes, dead)
                last = apply_module.last_result() or {}
                if last.get("sha") == apply_module.sha256_text(text):
                    result["apply"] = {"ok": True, "message": "конфиг не изменился"}
                else:
                    applied = apply_module.apply_config(cfg, nodes, routes, dead=dead)
                    result["apply"] = {
                        "ok": applied.ok, "message": applied.message, "sha": applied.sha,
                    }
            self._send(200, result)
        elif path == "/apply":
            nodes = load_nodes(cfg.nodes_file)
            routes = load_routes(cfg.routes_file)
            dead = health.dead_nodes(health.load_health(cfg.health_file))
            applied = apply_module.apply_config(cfg, nodes, routes, dead=dead)
            self._send(
                200 if applied.ok else 502,
                {"ok": applied.ok, "message": applied.message, "sha": applied.sha},
            )
        else:
            self._error(404, f"нет такого пути: {path}")

    def _add_node(self, body: dict) -> None:
        cfg = self.cfg
        nodes = load_nodes(cfg.nodes_file)
        taken = {n.tag for n in nodes}
        if body.get("uri"):
            node = parse_vless(str(body["uri"]), tag=body.get("tag") or None,
                               name=body.get("name") if "name" in body else None)
        elif isinstance(body.get("node"), dict):
            node = Node.from_dict(body["node"])
        else:
            raise ValueError("нужен либо uri, либо node")
        if node.tag in taken:
            raise RuntimeError(f"тег {node.tag} уже занят")
        if body.get("groups"):
            node.groups = [str(g) for g in body["groups"]]
        nodes.append(node)
        save_nodes(cfg.nodes_file, nodes)
        self._send(201, {"ok": True, "node": node.to_dict()})

    # --- PATCH / DELETE ----------------------------------------------------

    def do_PATCH(self) -> None:  # noqa: N802
        self._guard(self._handle_patch)

    def _handle_patch(self) -> None:
        path = self._path()
        cfg = self.cfg
        if not path.startswith("/nodes/"):
            self._error(404, f"нет такого пути: {path}")
            return
        tag = path[len("/nodes/"):]
        nodes = load_nodes(cfg.nodes_file)
        target = next((n for n in nodes if n.tag == tag), None)
        if target is None:
            self._error(404, f"узла {tag} нет")
            return
        body = self._body()
        if "enabled" in body:
            target.enabled = bool(body["enabled"])
        if "probe" in body:
            target.probe = str(body["probe"] or "")
        if "groups" in body:
            target.groups = [str(g) for g in body["groups"] or []]
        target.validate()
        save_nodes(cfg.nodes_file, nodes)
        self._send(200, {"ok": True, "node": target.to_dict()})

    def do_DELETE(self) -> None:  # noqa: N802
        self._guard(self._handle_delete)

    def _handle_delete(self) -> None:
        path = self._path()
        cfg = self.cfg
        if path.startswith("/nodes/"):
            tag = path[len("/nodes/"):]
            nodes = load_nodes(cfg.nodes_file)
            kept = [n for n in nodes if n.tag != tag]
            if len(kept) == len(nodes):
                self._error(404, f"узла {tag} нет")
                return
            save_nodes(cfg.nodes_file, kept)
            self._send(200, {"ok": True, "removed": tag})
        elif path.startswith("/routes/"):
            name = path[len("/routes/"):]
            routes = load_routes(cfg.routes_file)
            if not routes.remove(name):
                self._error(404, f"маршрута {name} нет")
                return
            save_routes(cfg.routes_file, routes)
            self._send(200, {"ok": True, "removed": name})
        else:
            self._error(404, f"нет такого пути: {path}")


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, address: tuple[str, int], cfg: Config):
        self.cfg = cfg
        super().__init__(address, Handler)


def create_server(cfg: Config, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> Server:
    api_key(cfg)
    write_proxy_env(cfg)
    return Server((host, port), cfg)


def serve(cfg: Config, host: str = DEFAULT_HOST, port: int = DEFAULT_PORT) -> None:
    server = create_server(cfg, host, port)
    log.info("netgate api на http://%s:%d · ключ в %s", host, port, cfg.state_dir / "api.key")
    try:
        server.serve_forever()
    finally:
        server.server_close()
