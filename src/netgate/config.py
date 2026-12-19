"""Настройки netgate: где лежат узлы и маршруты, куда пишется конфиг xray."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from pathlib import Path

DEFAULT_STATE_DIR = "~/.config/netgate"

# Адрес, которым xray проверяет живой узел в балансировщике. Это не
# пользовательский запрос — обычный generate_204 по IP, без DNS.
DEFAULT_PROBE_URL = "http://142.251.150.119/generate_204"
# Адрес для `netgate check`: HTTPS, чтобы проверять и TLS-рукопожатие через узел.
DEFAULT_HEALTH_URL = "https://www.gstatic.com/generate_204"


@dataclass
class Config:
    state_dir: Path
    xray_bin: str = "/usr/local/bin/xray"
    # Действующий системный конфиг xray — только читаем (для импорта и сверки).
    xray_config: Path = Path("/usr/local/etc/xray/config.json")
    socks_port: int = 10808
    http_port: int = 10809
    node_port_base: int = 11101
    probe_url: str = DEFAULT_PROBE_URL
    health_url: str = DEFAULT_HEALTH_URL

    @property
    def config_file(self) -> Path:
        return self.state_dir / "config.json"

    @property
    def nodes_file(self) -> Path:
        return self.state_dir / "nodes.json"

    @property
    def routes_file(self) -> Path:
        return self.state_dir / "routes.json"

    @property
    def render_file(self) -> Path:
        """Запрос на применение: его изменение будит root-хелпер (path-unit)."""
        return self.state_dir / "xray.json"

    @property
    def preview_file(self) -> Path:
        """Результат `xray render`: только посмотреть/проверить, никого не будит."""
        return self.state_dir / "xray.preview.json"

    @property
    def health_file(self) -> Path:
        return self.state_dir / "health.json"

    def save(self) -> None:
        self.state_dir.mkdir(parents=True, exist_ok=True)
        data = {
            "xray_bin": self.xray_bin,
            "xray_config": str(self.xray_config),
            "socks_port": self.socks_port,
            "http_port": self.http_port,
            "node_port_base": self.node_port_base,
            "probe_url": self.probe_url,
            "health_url": self.health_url,
        }
        _atomic_write(self.config_file, json.dumps(data, ensure_ascii=False, indent=2) + "\n")


def load_config(state_dir: str | Path | None = None) -> Config:
    """Собрать настройки: умолчания + config.json из каталога состояния.

    Каталог можно задать аргументом или переменной NETGATE_STATE_DIR —
    тестам и второму экземпляру не нужен доступ к рабочему.
    """
    raw_dir = state_dir or os.environ.get("NETGATE_STATE_DIR") or DEFAULT_STATE_DIR
    root = Path(raw_dir).expanduser()
    cfg = Config(state_dir=root)
    if cfg.config_file.is_file():
        try:
            data = json.loads(cfg.config_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            data = {}
        for key in (
            "xray_bin", "socks_port", "http_port", "node_port_base", "probe_url", "health_url"
        ):
            if data.get(key):
                setattr(cfg, key, data[key])
        if data.get("xray_config"):
            cfg.xray_config = Path(str(data["xray_config"]))
    return cfg


def _atomic_write(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(text, encoding="utf-8")
    tmp.replace(path)
