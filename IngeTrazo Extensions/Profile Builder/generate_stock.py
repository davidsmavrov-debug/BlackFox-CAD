# SPDX-License-Identifier: GPL-3.0-only
"""Generate original generic round and square stock from nominal dimensions.

No converted external library data is used. Values are generic modeling sizes,
not a manufacturer specification. The European catalog is distributed separately
under its original MIT license.
"""
import json
import math
from pathlib import Path


def generate():
    metric = sorted(set(range(5, 201, 5)) | {6, 8, 12, 16, 18, 22, 28, 32, 36, 42,
                                             48, 56, 63, 76, 89, 102, 114, 127, 152, 178})
    imperial = [n / 8 for n in range(1, 33)] + [n / 4 for n in range(17, 33)] + [n / 2 for n in range(17, 25)]
    data = {}
    for unit, sizes, to_metres in (("Imperial", imperial, .0254), ("Metric", metric, .001)):
        circles, squares = {}, {}
        for size in sizes:
            text = f"{size:g}"
            half = size * to_metres / 2
            circles[f"DIA{text}"] = [["circle", 0, 0, half, 64, 0, 2 * math.pi / 64]]
            squares[f"SQ{text}x{text}"] = [["rectangle", -half, -half, half, half, False]]
        data[f"Circles {unit}"] = circles
        data[f"Squares {unit}"] = squares
    return dict(sorted(data.items()))


if __name__ == "__main__":
    path = Path(__file__).parent / "blackfox_profile_builder" / "Sections.json"
    path.write_text(json.dumps(generate(), ensure_ascii=False, separators=(",", ":")) + "\n", encoding="utf-8")
