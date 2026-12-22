# SPDX-License-Identifier: GPL-3.0-only
"""Bundled sections and manually registered native profile folders."""
import json
import os
import re
import tempfile
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from core.extensions import user_plugins_dir
from core.scene import Scene
from formats.igz import save_scene

from .geometry import expand_ring, read_section, ring_bounds, section_area, section_group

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


def natural_key(name):
    """Sort numbered labels and decimal dimensions numerically, not lexically."""
    return tuple((1, float(part)) if re.fullmatch(r"\d+(?:\.\d+)?|\.\d+", part)
                 else (0, part.casefold())
                 for part in re.split(r"(\d+(?:\.\d+)?|\.\d+)", name))


def metal_family(family):
    """Built-in regional steel families and simple solid round/square stock."""
    return family.startswith(("AISC ", "AU-Steel-", "AU-Purlins", "British ", "German ")) or family in (
        "Circles Imperial", "Circles Metric", "Squares Imperial", "Squares Metric")


def inch_token(token, thickness=False):
    fractions = {"12": .5, "14": .25, "18": .125, "34": .75, "38": .375,
                 "58": .625, "78": .875, "316": 3/16, "516": 5/16,
                 "716": 7/16, "916": 9/16}
    pieces = token.split("-")
    if len(pieces) == 2:
        return float(pieces[0]) + fractions[pieces[1]]
    if thickness and token in fractions:
        return fractions[token]
    return float(token)


def profile_order(family, name, spec):
    # Numbered decorative profiles and timber use their original designations.
    # Structural metal profiles are ordered by envelope and then section area.
    if not metal_family(family) or family.startswith(("Circles ", "Squares ")):
        return natural_key(name)
    try:
        if family in ("AISC W Shapes", "AISC C Shapes", "AISC S Shapes"):
            m = re.fullmatch(r"[WCS](\d+(?:\.\d+)?)[xX](\d+(?:\.\d+)?)", name)
            if m:
                return (float(m[1])*25.4, float(m[2]), 0, natural_key(name))
        if family in ("AISC HSS Rect", "AISC L Shapes"):
            prefix = "HSS" if family == "AISC HSS Rect" else "L"
            a, b, t = re.split("[xX]", name[len(prefix):])
            a, b, t = inch_token(a), inch_token(b), inch_token(t, True)
            return (max(a,b)*25.4, min(a,b)*25.4, t*25.4, natural_key(name))
    except (ValueError, KeyError):
        pass
    try:
        rings = [expand_ring(ring) for ring in spec]
        x0, y0, x1, y1 = ring_bounds(rings)
        width, height = (x1-x0)*1000, (y1-y0)*1000
        return (round(max(width,height), 2), round(min(width,height), 2),
                round(abs(section_area(rings))*1e6, 3), natural_key(name))
    except (ValueError, TypeError, IndexError, KeyError):
        return (float("inf"), float("inf"), float("inf"), natural_key(name))


def sorted_legacy(data):
    return {family: dict(sorted(profiles.items(), key=lambda item: profile_order(family, *item)))
            for family, profiles in sorted(data.items(), key=lambda item: natural_key(item[0]))}


def sorted_european(data):
    return {family: dict(series, profiles=dict(sorted(series["profiles"].items(),
                                                     key=lambda item: natural_key(item[0]))))
            for family, series in sorted(data.items(), key=lambda item: natural_key(item[0]))}


@lru_cache(maxsize=1)
def builtin_data():
    legacy = PACKAGE / "Sections.json"
    old = json.loads(legacy.read_text(encoding="utf-8")) if legacy.is_file() else {}
    european = json.loads((PACKAGE / "European.json").read_text(encoding="utf-8"))
    standard = PACKAGE / "Standardized.json"
    documented = json.loads(standard.read_text(encoding="utf-8")) if standard.is_file() else {}
    return sorted_legacy(old), sorted_european(european), documented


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
        old, european, documented = builtin_data()
        if isinstance(library, Path):
            return [Entry(path.stem, library.name, path=path)
                    for path in sorted(library.iterdir(), key=lambda path: natural_key(path.stem)) if path.is_file() and path.suffix.lower() == ".igz"
                    and not path.name.startswith(".")] if library.is_dir() else []
        if library[0] in ("europe", "standard"):
            series = (european if library[0] == "europe" else documented)[library[1]]
            return [Entry(name, library[1], info["rings"], standard=series["standard"],
                          area_mm2=info["area_mm2"])
                    for name, info in series["profiles"].items()]
        return [Entry(name, library[1], spec) for name, spec in old[library[1]].items()]

    def libraries(self):
        old, european, documented = builtin_data()
        return ([("europe", name) for name in sorted(european)]
                + [("standard", name) for name in sorted(documented, key=str.casefold)]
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
