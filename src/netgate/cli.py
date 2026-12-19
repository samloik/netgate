"""CLI netgate: инвентарь узлов, маршруты, генерация и проверка конфига xray."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, health, proxyenv, timer
from . import api as api_module
from . import apply as apply_module
from .config import Config, load_config
from .importer import ImportErrorXray, import_from_xray
from .nodes import load_nodes, parse_vless, save_nodes
from .routes import Route, Routes, load_routes, normalize_domain, save_routes
from .xrayconf import (
    RenderError,
    active_config,
    render,
    render_json,
    validate_config,
)


def _err(text: str) -> None:
    print(text, file=sys.stderr, flush=True)


def cmd_init(cfg: Config, args: argparse.Namespace) -> int:
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    if not cfg.config_file.exists():
        cfg.save()
    if not cfg.nodes_file.exists():
        save_nodes(cfg.nodes_file, [])
    if not cfg.routes_file.exists():
        save_routes(cfg.routes_file, Routes())
    print(f"каталог состояния: {cfg.state_dir}")
    print(f"  узлы:      {cfg.nodes_file}")
    print(f"  маршруты:  {cfg.routes_file}")
    print(f"  конфиг:    {cfg.config_file}")
    return 0


def cmd_status(cfg: Config, args: argparse.Namespace) -> int:
    nodes = load_nodes(cfg.nodes_file)
    routes = load_routes(cfg.routes_file)
    print(f"netgate {__version__} · {cfg.state_dir}")
    print(f"единый вход: socks 0.0.0.0:{cfg.socks_port} · http 0.0.0.0:{cfg.http_port}")
    if not nodes:
        print("узлы: пусто — добавь ссылкой: netgate nodes add 'vless://…'")
    else:
        print(f"узлы ({len(nodes)}):")
        dead = _dead(cfg)
        for node in nodes:
            mark = "+" if node.enabled else "-"
            where = "direct (без VPN)" if node.kind == "direct" else f"{node.address}:{node.port}"
            groups = f" · {', '.join(node.groups)}" if node.groups else ""
            sick = " · мёртв" if node.tag in dead else ""
            print(f"  {mark} {node.tag:<22} {node.kind:<7} {where}{groups}{sick}")
    if not routes.rules:
        print("маршруты: правил нет")
    else:
        for route in routes.rules:
            print(f"  {route.name}: {', '.join(route.domains)} → {', '.join(route.pool)}")
    print(f"  по умолчанию: {', '.join(routes.default)}")
    return 0


def cmd_nodes_list(cfg: Config, args: argparse.Namespace) -> int:
    nodes = load_nodes(cfg.nodes_file)
    if not nodes:
        print("узлов нет")
        return 0
    for node in nodes:
        state = "вкл" if node.enabled else "выкл"
        print(f"{node.tag}\t{node.kind}\t{node.address}:{node.port}\t{state}")
    return 0


def cmd_nodes_add(cfg: Config, args: argparse.Namespace) -> int:
    nodes = load_nodes(cfg.nodes_file)
    try:
        node = parse_vless(args.uri, tag=args.tag, name=args.name)
    except ValueError as exc:
        _err(f"ссылка не разобралась: {exc}")
        return 1
    taken = {n.tag for n in nodes}
    if node.tag in taken:
        _err(f"тег {node.tag} уже занят — укажи --tag или убери старый узел")
        return 1
    if args.group:
        node.groups = [g.strip() for g in args.group.split(",") if g.strip()]
    nodes.append(node)
    save_nodes(cfg.nodes_file, nodes)
    print(f"добавлен узел {node.tag}: {node.address}:{node.port}")
    return 0


def cmd_nodes_rm(cfg: Config, args: argparse.Namespace) -> int:
    nodes = load_nodes(cfg.nodes_file)
    kept = [n for n in nodes if n.tag != args.tag]
    if len(kept) == len(nodes):
        _err(f"узла {args.tag} нет")
        return 1
    save_nodes(cfg.nodes_file, kept)
    print(f"удалён узел {args.tag}")
    return 0


def cmd_nodes_toggle(cfg: Config, args: argparse.Namespace) -> int:
    nodes = load_nodes(cfg.nodes_file)
    for node in nodes:
        if node.tag == args.tag:
            node.enabled = args.enabled
            save_nodes(cfg.nodes_file, nodes)
            print(f"узел {node.tag} {'включён' if node.enabled else 'выключен'}")
            return 0
    _err(f"узла {args.tag} нет")
    return 1


def cmd_nodes_import(cfg: Config, args: argparse.Namespace) -> int:
    path = Path(args.path).expanduser() if args.path else cfg.xray_config
    try:
        data = active_config(cfg) if path == cfg.xray_config else _read_json(path)
    except (OSError, ValueError) as exc:
        _err(f"не читается {path}: {exc}")
        return 2
    if data is None:
        _err(f"не читается {path}")
        return 2
    try:
        imported, routes = import_from_xray(data)
    except ImportErrorXray as exc:
        _err(str(exc))
        return 1
    nodes = load_nodes(cfg.nodes_file)
    taken = {n.tag for n in nodes}
    added = 0
    for node in imported:
        if node.tag in taken:
            continue
        nodes.append(node)
        added += 1
    save_nodes(cfg.nodes_file, nodes)
    print(f"импортировано узлов: {added} (всего {len(nodes)})")
    if args.routes or not load_routes(cfg.routes_file).rules:
        save_routes(cfg.routes_file, routes)
        print(f"маршрутов: {len(routes.rules)}, по умолчанию: {', '.join(routes.default)}")
    return 0


def _read_json(path: Path) -> dict:
    import json

    return json.loads(path.read_text(encoding="utf-8"))


def cmd_routes_list(cfg: Config, args: argparse.Namespace) -> int:
    routes = load_routes(cfg.routes_file)
    for route in routes.rules:
        print(f"{route.name}: {', '.join(route.domains)} → {', '.join(route.pool)}")
    print(f"по умолчанию: {', '.join(routes.default)}")
    return 0


def cmd_routes_add(cfg: Config, args: argparse.Namespace) -> int:
    routes = load_routes(cfg.routes_file)
    domains = [normalize_domain(d) for d in args.domains.split(",") if d.strip()]
    pool = [t.strip() for t in args.pool.split(",") if t.strip()]
    if not domains or not pool:
        _err("нужны и домены, и пул: --domains youtube.com,... --pool proxy-3-youtube")
        return 1
    try:
        routes.add(Route(name=args.name, domains=domains, pool=pool))
    except ValueError as exc:
        _err(str(exc))
        return 1
    save_routes(cfg.routes_file, routes)
    print(f"маршрут {args.name}: {', '.join(domains)} → {', '.join(pool)}")
    return 0


def cmd_routes_rm(cfg: Config, args: argparse.Namespace) -> int:
    routes = load_routes(cfg.routes_file)
    if not routes.remove(args.name):
        _err(f"маршрута {args.name} нет")
        return 1
    save_routes(cfg.routes_file, routes)
    print(f"удалён маршрут {args.name}")
    return 0


def cmd_routes_default(cfg: Config, args: argparse.Namespace) -> int:
    routes = load_routes(cfg.routes_file)
    pool = [t.strip() for t in args.pool.split(",") if t.strip()]
    if not pool:
        _err("пустой пул")
        return 1
    routes.default = pool
    save_routes(cfg.routes_file, routes)
    print(f"по умолчанию: {', '.join(pool)}")
    return 0


def cmd_xray_render(cfg: Config, args: argparse.Namespace) -> int:
    nodes = load_nodes(cfg.nodes_file)
    routes = load_routes(cfg.routes_file)
    try:
        config = render(cfg, nodes, routes)
    except RenderError as exc:
        _err(f"конфиг не собрался: {exc}")
        return 1
    if args.print:
        print(render_json(cfg, nodes, routes), end="")
        return 0
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    tmp = cfg.preview_file.with_name(cfg.preview_file.name + ".tmp")
    tmp.write_text(render_json(cfg, nodes, routes), encoding="utf-8")
    tmp.replace(cfg.preview_file)
    print(f"конфиг записан: {cfg.preview_file}")
    if args.check:
        ok, output = validate_config(cfg, config)
        if not ok:
            _err(f"xray -test не принял конфиг:\n{output}")
            return 1
        print("xray -test: Configuration OK")
    return 0


def _dead(cfg: Config) -> set[str]:
    """Мёртвые узлы по свежим записям health.json (пусто — ещё не проверяли)."""
    return health.dead_nodes(health.load_health(cfg.health_file))


def cmd_apply(cfg: Config, args: argparse.Namespace) -> int:
    nodes = load_nodes(cfg.nodes_file)
    routes = load_routes(cfg.routes_file)
    try:
        result = apply_module.apply_config(
            cfg,
            nodes,
            routes,
            wait=not args.no_wait,
            timeout=args.timeout,
            dead=_dead(cfg),
        )
    except RenderError as exc:
        _err(f"конфиг не собрался: {exc}")
        return 1
    print(result.message)
    if result.ok:
        print(f"sha256: {result.sha[:12]}")
    return 0 if result.ok else 1


def cmd_doctor(cfg: Config, args: argparse.Namespace) -> int:
    problems = 0
    print(f"каталог состояния: {cfg.state_dir}")
    if not cfg.state_dir.is_dir():
        print("  · каталога нет — выполни netgate init")
        problems += 1
    nodes = load_nodes(cfg.nodes_file)
    routes = load_routes(cfg.routes_file)
    dead = _dead(cfg)
    print(f"  · узлов: {len(nodes)} (включено {sum(1 for n in nodes if n.enabled)})")
    print(f"  · маршрутов: {len(routes.rules)}, по умолчанию: {', '.join(routes.default)}")
    if dead:
        print(f"  · мёртвые по health: {', '.join(sorted(dead))}")
    if not Path(cfg.xray_bin).is_file():
        print(f"  · нет бинарника xray: {cfg.xray_bin}")
        problems += 1
    try:
        config = render(cfg, nodes, routes, dead)
    except RenderError as exc:
        print(f"  · конфиг не собирается: {exc}")
        problems += 1
        return 2
    if Path(cfg.xray_bin).is_file():
        ok, output = validate_config(cfg, config)
        print(f"  · xray -test: {'OK' if ok else output[:300]}")
        problems += 0 if ok else 1
    if not apply_module.helper_installed():
        print("  · root-хелпер не установлен: sudo bash scripts/install-root.sh")
        problems += 1
    else:
        last = apply_module.last_result()
        wanted = apply_module.sha256_text(render_json(cfg, nodes, routes, dead))
        if not last:
            print("  · применение: ещё не было — netgate apply")
            problems += 1
        elif last.get("sha") != wanted:
            print("  · применение: действующий xray отстаёт от собранного — netgate apply")
            problems += 1
        elif not last.get("ok"):
            print(f"  · применение: последняя попытка не удалась ({last.get('at')}): "
                  f"{last.get('message')}")
            problems += 1
        else:
            print(f"  · применение: OK · {last.get('at')} · sha {str(last.get('sha'))[:12]}")
    active = active_config(cfg)
    if active is not None:
        print(f"  · действующий конфиг: {cfg.xray_config}")
    print("итог: без замечаний" if problems == 0 else f"итог: замечаний {problems}")
    return 0 if problems == 0 else 1


def _node_ports(cfg: Config) -> dict[str, int]:
    """Порты узлов из действующего конфига xray (inbound с тегом node-<tag>)."""
    return health.node_ports(active_config(cfg))


def cmd_check(cfg: Config, args: argparse.Namespace) -> int:
    nodes = load_nodes(cfg.nodes_file)
    routes = load_routes(cfg.routes_file)
    entries = health.load_health(cfg.health_file)
    targets = [n for n in nodes if n.enabled and n.kind != "direct"]
    if args.tag:
        wanted = set(args.tag)
        unknown = wanted - {n.tag for n in nodes}
        if unknown:
            _err(f"нет таких узлов: {', '.join(sorted(unknown))}")
            return 1
        targets = [n for n in targets if n.tag in wanted]
    if not targets:
        print("проверять нечего: нет включённых узлов")
        return 0
    ports = _node_ports(cfg)
    missing = [n.tag for n in targets if n.tag not in ports]
    if missing:
        _err(
            "в действующем конфиге xray нет портов узлов: "
            f"{', '.join(missing)} — сначала netgate apply"
        )
        return 2
    print(f"проверка узлов: {len(targets)} · {args.url or cfg.health_url}")
    for node in targets:
        url = args.url or node.probe or cfg.health_url
        probe = health.probe_node(ports[node.tag], url, timeout=args.timeout)
        entries = health.record(entries, node.tag, probe)
        health.save_health(cfg.health_file, entries)
        if probe["ok"]:
            print(f"  ok    {node.tag:<22} :{ports[node.tag]}  "
                  f"{probe['status']} · {probe['seconds']:.2f} с")
        else:
            print(f"  МЁРТВ {node.tag:<22} :{ports[node.tag]}  {probe['error'] or '-'}")
    dead = health.dead_nodes(entries)
    if dead:
        print(f"мёртвые: {', '.join(sorted(dead))}")
    if args.apply:
        text = render_json(cfg, nodes, routes, dead)
        last = apply_module.last_result()
        if last and last.get("sha") == apply_module.sha256_text(text):
            print("конфиг не изменился — применять нечего")
            return 0
        result = apply_module.apply_config(cfg, nodes, routes, dead=dead)
        print(result.message)
        print(f"sha256: {result.sha[:12]}")
        return 0 if result.ok else 1
    return 0


def cmd_install_timer(cfg: Config, args: argparse.Namespace) -> int:
    ok, detail = timer.install_timer(interval_sec=args.interval)
    if not ok:
        _err(detail)
        return 1
    print(f"таймер установлен: {detail}")
    print(f"  netgate-check.timer → netgate check --apply каждые {args.interval} с")
    return 0


def cmd_serve(cfg: Config, args: argparse.Namespace) -> int:
    import logging

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    key = api_module.api_key(cfg)
    print(
        f"netgate api: http://{args.host}:{args.port} · ключ: {cfg.state_dir / 'api.key'}",
        flush=True,
    )
    print(f"  Authorization: Bearer {key[:4]}…{key[-4:]}", flush=True)
    api_module.serve(cfg, host=args.host, port=args.port)
    return 0


def cmd_install_api(cfg: Config, args: argparse.Namespace) -> int:
    ok, detail = timer.install_api(host=args.host, port=args.port)
    if not ok:
        _err(detail)
        return 1
    print(f"API-юнит установлен: {detail}")
    print(f"  http://{args.host}:{args.port} · ключ: {cfg.state_dir / 'api.key'}")
    return 0


def cmd_env(cfg: Config, args: argparse.Namespace) -> int:
    if args.write:
        path = proxyenv.write_proxy_env(cfg)
        print(f"записан: {path}")
        return 0
    print(proxyenv.env_text(cfg), end="")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="netgate", description=__doc__)
    parser.add_argument(
        "--state-dir", default=None, help="каталог состояния (по умолчанию ~/.config/netgate)"
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init").set_defaults(func=cmd_init)
    sub.add_parser("status").set_defaults(func=cmd_status)
    sub.add_parser("doctor").set_defaults(func=cmd_doctor)

    apply_p = sub.add_parser("apply", help="применить конфиг через root-хелпер")
    apply_p.add_argument("--timeout", type=float, default=30.0)
    apply_p.add_argument("--no-wait", action="store_true", help="только записать xray.json")
    apply_p.set_defaults(func=cmd_apply)

    check_p = sub.add_parser("check", help="проверить узлы HTTPS-запросом через их порты")
    check_p.add_argument("--tag", action="append", default=[], help="только эти узлы")
    check_p.add_argument("--url", default=None, help="свой URL проверки")
    check_p.add_argument("--timeout", type=float, default=10.0)
    check_p.add_argument(
        "--apply", action="store_true", help="переприменить конфиг, если здоровье сменило пулы"
    )
    check_p.set_defaults(func=cmd_check)

    timer_p = sub.add_parser("install-timer", help="user-таймер netgate check --apply")
    timer_p.add_argument("--interval", type=int, default=180, help="секунды между проверками")
    timer_p.set_defaults(func=cmd_install_timer)

    serve_p = sub.add_parser("serve", help="HTTP API (узлы, маршруты, здоровье)")
    serve_p.add_argument("--host", default=api_module.DEFAULT_HOST)
    serve_p.add_argument("--port", type=int, default=api_module.DEFAULT_PORT)
    serve_p.set_defaults(func=cmd_serve)

    api_p = sub.add_parser("install-api", help="user-юнит netgate-api.service")
    api_p.add_argument("--host", default=api_module.DEFAULT_HOST)
    api_p.add_argument("--port", type=int, default=api_module.DEFAULT_PORT)
    api_p.set_defaults(func=cmd_install_api)

    env_p = sub.add_parser("env", help="переменные прокси для проектов")
    env_p.add_argument(
        "--write", action="store_true", help="записать proxy.env в каталог состояния"
    )
    env_p.set_defaults(func=cmd_env)

    nodes_p = sub.add_parser("nodes", help="инвентарь узлов")
    nodes_sub = nodes_p.add_subparsers(dest="nodes_command", required=True)
    nodes_sub.add_parser("list").set_defaults(func=cmd_nodes_list)

    add_p = nodes_sub.add_parser("add")
    add_p.add_argument("uri")
    add_p.add_argument("--tag", default=None)
    add_p.add_argument("--name", default=None)
    add_p.add_argument("--group", default="")
    add_p.set_defaults(func=cmd_nodes_add)

    rm_p = nodes_sub.add_parser("rm")
    rm_p.add_argument("tag")
    rm_p.set_defaults(func=cmd_nodes_rm)

    for word, enabled in (("enable", True), ("disable", False)):
        t_p = nodes_sub.add_parser(word)
        t_p.add_argument("tag")
        t_p.set_defaults(func=cmd_nodes_toggle, enabled=enabled)

    imp_p = nodes_sub.add_parser("import-xray")
    imp_p.add_argument("--path", default=None)
    imp_p.add_argument(
        "--routes", action="store_true", help="перезаписать маршруты импортированными"
    )
    imp_p.set_defaults(func=cmd_nodes_import)

    routes_p = sub.add_parser("routes", help="маршруты по доменам")
    routes_sub = routes_p.add_subparsers(dest="routes_command", required=True)
    routes_sub.add_parser("list").set_defaults(func=cmd_routes_list)

    ra = routes_sub.add_parser("add")
    ra.add_argument("name")
    ra.add_argument("--domains", required=True)
    ra.add_argument("--pool", required=True)
    ra.set_defaults(func=cmd_routes_add)

    rr = routes_sub.add_parser("rm")
    rr.add_argument("name")
    rr.set_defaults(func=cmd_routes_rm)

    rd = routes_sub.add_parser("default")
    rd.add_argument("pool", help="теги через запятую, direct — без VPN")
    rd.set_defaults(func=cmd_routes_default)

    xray_p = sub.add_parser("xray", help="конфиг xray")
    xray_sub = xray_p.add_subparsers(dest="xray_command", required=True)
    ren = xray_sub.add_parser("render")
    ren.add_argument("--print", action="store_true")
    ren.add_argument("--check", action="store_true", help="проверить через xray -test")
    ren.set_defaults(func=cmd_xray_render)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    cfg = load_config(args.state_dir)
    try:
        return int(args.func(cfg, args))
    except RenderError as exc:
        _err(str(exc))
        return 1
    except ValueError as exc:
        _err(f"ошибка данных: {exc}")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
