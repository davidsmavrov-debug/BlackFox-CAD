# SPDX-License-Identifier: GPL-3.0-only
"""Bundled sections and manually registered native profile folders."""
import json
import os
import tempfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from core.extensions import user_plugins_dir
from core.scene import Scene
from formats.igz import save_scene

from .geometry import expand_ring, read_section, section_group

PACKAGE = Path(__file__).parent
KEY = "blackfox_profile_builder"


def data_path():
    return Path(user_plugins_dir()).parent / "BlackFox Profile Builder"


def save_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temp = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as file:
            json.dump(value, file, ensure_ascii=False, indent=2)
        os.replace(temp, path)
    finally:
        Path(temp).unlink(missing_ok=True)


def safe_name(value):
    name = value.strip()
    if (not name or name.endswith((".", " ")) or any(c in name for c in r'<>:"/\|?*')
            or any(ord(c) < 32 for c in name)
            or name.split(".")[0].upper() in (
                "CON", "PRN", "AUX", "NUL",
                *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10)),
            )):
        raise ValueError("Enter a name that can be used as a local filename.")
    return name


@lru_cache(maxsize=1)
def builtin_data():
    legacy = PACKAGE / "Sections.json"
    old = json.loads(legacy.read_text(encoding="utf-8")) if legacy.is_file() else {}
    european = json.loads((PACKAGE / "European.json").read_text(encoding="utf-8"))
    return old, european


@dataclass(frozen=True)
class Entry:
    name: str
    library: str
    specs: list | None = None
    path: Path | None = None
    standard: str = ""
    area_mm2: float | None = None

    def section(self):
        if self.path is not None:
            return read_section(self.path)
        return [expand_ring(spec) for spec in self.specs], self.specs[0][0] == "open"


class Catalog:
    def __init__(self, base=None):
        self.base = Path(base) if base is not None else data_path()
        self.settings = self.base / "Libraries.json"
        self.folders = []
        self.reload()

    def reload(self):
        values = json.loads(self.settings.read_text(encoding="utf-8")) if self.settings.is_file() else []
        self.folders = list(dict.fromkeys(Path(value).resolve() for value in values))

    def register(self, path):
        self.reload()
        path = Path(path).resolve()
        if not path.is_dir():
            raise ValueError("Choose an existing folder.")
        if path not in self.folders:
            self.folders.append(path)
            save_json(self.settings, [str(folder) for folder in self.folders])
        return path

    def unregister(self, path):
        self.reload()
        path = Path(path).resolve()
        if path in self.folders:
            self.folders.remove(path)
            save_json(self.settings, [str(folder) for folder in self.folders])

    def entries(self, library):
        old, european = builtin_data()
        if isinstance(library, Path):
            return [Entry(path.stem, library.name, path=path)
                    for path in library.iterdir() if path.is_file() and path.suffix.lower() == ".igz"
                    and not path.name.startswith(".")] if library.is_dir() else []
        if library[0] == "europe":
            series = european[library[1]]
            return [Entry(name, library[1], info["rings"], standard=series["standard"],
                          area_mm2=info["area_mm2"])
                    for name, info in series["profiles"].items()]
        return [Entry(name, library[1], spec) for name, spec in old[library[1]].items()]

    def libraries(self):
        old, european = builtin_data()
        return ([("europe", name) for name in sorted(european)]
                + [("legacy", name) for name in sorted(old, key=str.casefold)] + self.folders)

    def save_profile(self, library, name, rings, open_section, replace=False):
        self.reload()
        library = Path(library).resolve()
        if library not in self.folders or not library.is_dir():
            raise ValueError("Add the destination folder to the catalog first.")
        path = library / (safe_name(name) + ".igz")
        if path.exists() and not replace:
            raise FileExistsError(path)
        write_profile(path, name, rings, open_section)
        return path


def write_profile(path, name, rings, open_section):
    scene = Scene()
    scene.groups.append(section_group(name, rings, open_section))
    save_scene(scene, path)
