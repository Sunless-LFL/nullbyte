"""YAML-based configuration loader with sensible defaults."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml

DEFAULT_CONFIG: dict[str, Any] = {
    "database": {
        "path": "nullbyte.db",
    },
    "detection": {
        "brute_force": {
            "threshold": 10,
            "window_seconds": 60,
        },
        "brute_force_windows": {
            "threshold": 10,
            "window_seconds": 60,
        },
        "port_scan": {
            "threshold": 20,
            "window_seconds": 30,
        },
        "geo_ip": {
            "enabled": False,
            "timeout_seconds": 5,
        },
    },
    "reporting": {
        "max_findings_display": 100,
        "default_severity": "LOW",
    },
    "logging": {
        "level": "WARNING",
    },
}

_config: dict[str, Any] | None = None


def load_config(config_path: Path | None = None) -> dict[str, Any]:
    """Load config from YAML file, falling back to defaults for missing keys."""
    global _config

    if _config is not None:
        return _config

    config = _deep_copy(DEFAULT_CONFIG)

    search_paths = [
        config_path,
        Path("nullbyte.yml"),
        Path("nullbyte.yaml"),
        Path.home() / ".nullbyte" / "config.yml",
    ]

    for path in search_paths:
        if path and path.exists():
            with open(path, "r", encoding="utf-8") as f:
                user_config = yaml.safe_load(f) or {}
            config = _deep_merge(config, user_config)
            break

    _config = config
    return _config


def get(key: str, default: Any = None) -> Any:
    """Retrieve a config value by dot-notation key (e.g. 'detection.brute_force.threshold')."""
    cfg = load_config()
    parts = key.split(".")
    node: Any = cfg
    for part in parts:
        if not isinstance(node, dict):
            return default
        node = node.get(part)
        if node is None:
            return default
    return node


def reset() -> None:
    """Reset cached config (useful in tests)."""
    global _config
    _config = None


def _deep_copy(obj: Any) -> Any:
    import copy
    return copy.deepcopy(obj)


def _deep_merge(base: dict, override: dict) -> dict:
    result = dict(base)
    for key, val in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(val, dict):
            result[key] = _deep_merge(result[key], val)
        else:
            result[key] = val
    return result
