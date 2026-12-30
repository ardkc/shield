"""Safe local persistence for placeholder-to-secret mappings."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict

DEFAULT_MAP_PATH = Path(".shield_map.json")
STORE_VERSION = 1


@dataclass
class MappingStore:
    """In-memory representation of a local shield mapping file."""

    version: int = STORE_VERSION
    mappings: Dict[str, str] = field(default_factory=dict)
    counters: Dict[str, int] = field(default_factory=dict)


def load_store(path: Path = DEFAULT_MAP_PATH) -> MappingStore:
    """Load an existing mapping file, or return an empty store if missing."""
    path = Path(path)
    if not path.exists():
        return MappingStore()

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Mapping file '{path}' is not valid JSON: {exc}") from exc

    if not isinstance(raw, dict):
        raise ValueError(f"Mapping file '{path}' must contain a JSON object.")

    mappings = raw.get("mappings", {})
    counters = raw.get("counters", {})
    version = raw.get("version", STORE_VERSION)

    if not isinstance(mappings, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in mappings.items()
    ):
        raise ValueError(f"Mapping file '{path}' has invalid 'mappings' data.")

    if not isinstance(counters, dict) or not all(
        isinstance(k, str) and isinstance(v, int) for k, v in counters.items()
    ):
        raise ValueError(f"Mapping file '{path}' has invalid 'counters' data.")

    if not isinstance(version, int):
        raise ValueError(f"Mapping file '{path}' has invalid 'version' value.")

    return MappingStore(version=version, mappings=dict(mappings), counters=dict(counters))


def save_store(store: MappingStore, path: Path = DEFAULT_MAP_PATH) -> None:
    """Atomically write the mapping file with restrictive permissions."""
    path = Path(path)
    parent = path.parent if str(path.parent) else Path(".")
    parent.mkdir(parents=True, exist_ok=True)

    payload = {
        "version": store.version,
        "mappings": store.mappings,
        "counters": store.counters,
    }

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=parent,
            prefix=".shield_tmp_",
            suffix=".json",
            delete=False,
        ) as tmp_file:
            tmp_path = Path(tmp_file.name)
            json.dump(payload, tmp_file, indent=2, ensure_ascii=False, sort_keys=True)
            tmp_file.write("\n")
            tmp_file.flush()
            os.fsync(tmp_file.fileno())

        if os.name == "posix":
            os.chmod(tmp_path, 0o600)

        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def clear_store(path: Path = DEFAULT_MAP_PATH) -> bool:
    """Delete the mapping file if it exists. Return True if a file was removed."""
    path = Path(path)
    if not path.exists():
        return False
    path.unlink()
    return True
