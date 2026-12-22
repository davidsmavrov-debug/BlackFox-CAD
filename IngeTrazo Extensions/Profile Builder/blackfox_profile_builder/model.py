# SPDX-License-Identifier: GPL-3.0-only
"""Member edits, assemblies and model quantities."""
import csv
import math
from html import escape
from pathlib import Path

from PySide6.QtGui import QMatrix4x4, QVector3D
from core.group import Group, copy_group, iter_placements, placement_points
from core.history import SnapshotImport
from core.mesh import Edge, Face
from core.scene import Scene
from core.solids import TRIM, run, solid_report
from core.sweep import order_path_edges
from formats.igz import load_into

from .catalog import KEY
from .geometry import (
    build_member, frame, path_length, path_station, section_area,
    ring_points, section_xy, slice_path, stations_along, transform_section,
)


def recipe(group):
    return (group.ext or {}).get(KEY)


def members(scene, selected=False, editable=False):
    found = []
    def visit(groups):
        for group in groups:
            if (data := recipe(group)) and (not editable or ("rings" in data and not data.get("solid_trim"))):
                found.append(group)
            if not editable:
                visit(group.children)
    visit([group for group in scene.groups if group in scene.selection] if selected else scene.groups)
    return found


def selected_path(scene):
    result = order_path_edges(edge for edge in scene.selection if isinstance(edge, Edge))
    if result is None:
        raise ValueError("Select the edges of one continuous path in the model.")
    return result


def selected_section(scene):
    faces = [entity for entity in scene.selection if isinstance(entity, Face)]
    if len(faces) == 1:
        face = faces[0]
        try:
            return section_xy(face), False
        except ValueError:
            return planar_coordinates(ring_points(face), face.normal()), False
    if faces:
        raise ValueError("Select only one XY face.")
    path, closed = selected_path(scene)
    if any(abs(point.z() - path[0].z()) > 1e-6 for point in path):
        direction = path[1] - path[0]
        normal = QVector3D()
        for point in path[2:]:
            normal = QVector3D.crossProduct(direction, point - path[0])
            if normal.length() > 1e-8:
                break
        if normal.length() <= 1e-8:
            normal = frame(direction)[0]
        return planar_coordinates([path], normal), not closed
    return [[(point.x(), point.y()) for point in path]], not closed


def planar_coordinates(loops, normal):
    normal = normal.normalized()
    origin = loops[0][0]
    dot = QVector3D.dotProduct
    if normal.length() < 1e-8 or any(abs(dot(p - origin, normal)) > 1e-6 for ring in loops for p in ring):
        raise ValueError("The selected profile must be planar.")
    horizontal, vertical = frame(normal)
    return [[(dot(p - origin, horizontal), dot(p - origin, vertical)) for p in ring] for ring in loops]


def transaction(viewport, add=(), replace=None):
    scene = viewport.scene
    if scene.mesh is not scene.loose_mesh:
        raise ValueError("Finish editing the current group first.")
    replace = replace or {}

    def mutate(document):
        document.groups[:] = [new for old in document.groups for new in replace.get(old, [old])]
        document.groups.extend(add)

    viewport.history.execute(SnapshotImport(mutate))
    if viewport.history.last_error or viewport.history.last_rejected:
        raise ValueError("IngeTrazo could not apply the change.")
    scene.selection.difference_update(replace.keys())
    viewport.notify_scene_changed()
    viewport.update()


def axis_path(length, origin=(0, 0, 0)):
    start = QVector3D(*origin)
    return [start, start + QVector3D(length, 0, 0)]


def configure_profile_softening(group, enabled=True, degrees=30):
    """Set native edge flags on newly generated geometry, before it enters the model."""
    from core.history import soften_by_angle
    if enabled:
        soften, harden = soften_by_angle(group.mesh.edges, degrees, coplanar=True)
        for edge in soften:
            edge.soft = True
        for edge in harden:
            edge.soft = False
    else:
        for edge in group.mesh.edges:
            edge.soft = False
    return group


def new_member(name, rings, path, closed, **settings):
    geometry = {key: value for key, value in settings.items()
                if key in ("scale", "angle", "offset", "open_section", "anchor", "mirror", "caps")}
    group = build_member(name, rings, path, closed, **geometry)
    if group.xform is None:
        group.xform = QMatrix4x4()
    group.component = False
    apply_attributes(group, settings)
    configure_profile_softening(group, settings.get("soften_curves", True), settings.get("soften_angle", 30))
    return group


def apply_attributes(group, settings):
    data = recipe(group)
    for key in ("density", "unit_cost", "cost_basis", "cost_override", "mark", "tag", "paint", "soften_curves", "soften_angle"):
        if key in settings:
            data[key] = settings[key]
    if "tag" in settings:
        group.layer = settings["tag"] or None
    attrs = settings.get("paint_attrs")
    if not attrs and settings.get("paint") and settings.get("color"):
        attrs = {"mat": settings["paint"], "color": settings["color"]}
    if attrs:
        for face in group.mesh.faces:
            face.attrs.update(attrs)


def vector_path(data):
    return [QVector3D(*point) for point in data["path"]]


def logical_transform(group):
    matrix = QMatrix4x4(group.xform) if group.xform is not None else QMatrix4x4()
    data = recipe(group) or {}
    factor = data.get("mesh_factor", 1)
    if factor != 1:
        matrix.scale(factor)
    if origin := data.get("mesh_origin"):
        matrix.translate(-QVector3D(*origin))
    return matrix


def assembly_recipe(group):
    return (group.ext or {}).get("blackfox_assembly")


def model_paths(scene):
    for root in scene.groups:
        for node, transform in iter_placements(root):
            if node.hidden or not scene.group_snappable(node):
                continue
            data = recipe(node) or assembly_recipe(node)
            if not data or data.get("solid_trim"):
                continue
            matrix = QMatrix4x4(transform) if transform is not None else QMatrix4x4()
            if recipe(node):
                matrix.scale(data.get("mesh_factor", 1))
                if origin := data.get("mesh_origin"):
                    matrix.translate(-QVector3D(*origin))
            yield [matrix.map(point) for point in vector_path(data)], data["closed"]


def local_point(group, point, direction=False):
    inverse, ok = logical_transform(group).inverted()
    if not ok:
        raise ValueError("The member transform cannot be inverted.")
    return inverse.mapVector(point) if direction else inverse.map(point)


def rebuild(group, path=None, **changes):
    data = recipe(group)
    options = dict(data)
    for key in ("path", "section", "rings", "closed"):
        options.pop(key, None)
    options.update(changes)
    if options.get("paint") and "paint_attrs" not in options:
        old_face = next(iter(group.mesh.faces), None)
        if old_face is not None:
            options["paint_attrs"] = {key: old_face.attrs[key] for key in
                                      ("mat", "color", "texture", "opacity") if key in old_face.attrs}
    closed = options.pop("new_closed", data["closed"])
    name = options.pop("new_section", data["section"])
    rings = options.pop("new_rings", data["rings"])
    rebuilt = new_member(name, rings, path or vector_path(data), closed, **options)
    rebuilt.name = group.name
    rebuilt.xform = logical_transform(group) * rebuilt.xform
    rebuilt.ifc = group.ifc
    rebuilt.locked = group.locked
    if "tag" not in options:
        rebuilt.layer = group.layer
    if not options.get("paint"):
        rebuilt.material = group.material
    old_metadata = dict(group.ext or {})
    old_metadata.update(rebuilt.ext)
    rebuilt.ext = old_metadata
    return rebuilt


def trim_plane(member, face, end):
    data = recipe(member)
    if data["closed"]:
        raise ValueError("A closed path has no ends to trim.")
    origin = local_point(member, face.centroid())
    normal = face.normal().normalized()
    # A world-space plane normal maps to local space with the transpose.
    normal = logical_transform(member).transposed().mapVector(normal).normalized()
    caps = dict(data.get("caps") or {})
    caps[end] = ([origin.x(), origin.y(), origin.z()], [normal.x(), normal.y(), normal.z()])
    return rebuild(member, caps=caps)


def trim_solid(member, cutter):
    _, made = run(TRIM, [cutter, member])
    group = made[0]
    group.name = member.name
    group.ifc = member.ifc
    group.ext = dict(member.ext or {})
    group.ext[KEY] = dict(recipe(member), solid_trim=True, mesh_factor=1, mesh_origin=None)
    return group


def load_component(path):
    document = Scene()
    load_into(document, Path(path))
    root = Group(name=Path(path).stem)
    if document.loose_mesh.faces or document.loose_mesh.edges:
        root.mesh = document.loose_mesh
    root.adopt(document.groups)
    root.component = True
    return root


def placement(point, tangent, rotation, vertical):
    horizontal, up = frame(tangent)
    if vertical:
        up = QVector3D(0, 0, 1)
        flat = QVector3D(tangent.x(), tangent.y(), 0)
        tangent = flat.normalized() if flat.length() > 1e-8 else QVector3D(1, 0, 0)
        horizontal = QVector3D.crossProduct(up, tangent).normalized()
    from PySide6.QtGui import QVector4D
    matrix = QMatrix4x4()
    for i, vector in enumerate((tangent, horizontal, up)):
        matrix.setColumn(i, QVector4D(vector, 0))
    matrix.setColumn(3, QVector4D(point, 1))
    matrix.rotate(rotation, 0, 0, 1)
    return matrix


def repeat_locations(part, route, distances, closed):
    start, stop = part["start"], distances[-1] - part["end"]
    if stop < start:
        raise ValueError("Component setbacks exceed the path length.")
    locations = set()
    threshold = part.get("junction_angle")
    junctions = []
    for i, d in enumerate(distances[1:-1], 1):
        a = (route[i] - route[i - 1]).normalized()
        b = (route[i + 1] - route[i]).normalized()
        angle = math.degrees(math.acos(max(-1, min(1, QVector3D.dotProduct(a, b)))))
        if start < d < stop and (threshold is None or angle + 1e-5 >= threshold):
            junctions.append(d)
    if part.get("infill", True):
        measure = distances
        if part.get("horizontal"):
            measure = [0.0]
            for a, b in zip(route, route[1:]):
                measure.append(measure[-1] + math.hypot(b.x() - a.x(), b.y() - a.y()))
        import bisect

        def interpolate(value, domain, range_):
            i = max(0, min(len(domain) - 2, bisect.bisect_right(domain, value) - 1))
            span = domain[i + 1] - domain[i]
            return range_[i] + (range_[i + 1] - range_[i]) * (value - domain[i]) / span if span > 1e-8 else range_[i]

        spacing = part["spacing"]
        cuts = [start, *(junctions if threshold is not None else []), stop]
        if spacing <= 0 or (stop - start) / spacing > 5000:
            raise ValueError("Increase component spacing to stay within 5,000 placements per part.")
        for left, right in zip(cuts, cuts[1:]):
            lo = interpolate(left, distances, measure)
            hi = interpolate(right, distances, measure)
            span = hi - lo
            if span <= 1e-8:
                continue
            if part["even"]:
                count = max(1, math.ceil(span / spacing - 1e-7))
                samples = [lo + i * span / count for i in range(count + 1)]
            elif part.get("center"):
                middle = (lo + hi) / 2
                steps = math.floor(span / (2 * spacing))
                samples = [middle + i * spacing for i in range(-steps, steps + 1)]
            else:
                count = math.floor(span / spacing + 1e-7)
                samples = [lo + i * spacing for i in range(count + 1)]
            locations.update(round(interpolate(distance, measure, distances), 7) for distance in samples)
        if threshold is not None:
            locations.difference_update(round(d, 7) for d in junctions)
    if part["place_start"]:
        locations.add(round(start, 7))
    else:
        locations.discard(round(start, 7))
    if part["place_end"] and not closed:
        locations.add(round(stop, 7))
    else:
        locations.discard(round(stop, 7))
    if part["junctions"]:
        setback = part.get("junction_setback", 0)
        locations.update(round(d + offset, 7) for d in junctions
                         for offset in (-setback, setback) if start < d + offset < stop)
    if len(locations) > 5000:
        raise ValueError("The part generates more than 5,000 component placements.")
    return sorted(locations)


def assembly_members(name, parts, path, closed):
    if not parts:
        raise ValueError("Add at least one assembly part.")
    route = path + (path[:1] if closed else [])
    distances = stations_along(route)
    length = distances[-1]
    result = []
    for part in parts:
        elevation = part["elevation"]
        if part["kind"] == "rail":
            start, end = part["start"], part["end"]
            if closed and (start or end):
                raise ValueError("Rail setbacks require an open path.")
            local_path = path if closed or not (start or end) else slice_path(path, start, length - end)
            lifted = [point + QVector3D(0, 0, elevation) for point in local_path]
            result.append(new_member(part["name"], part["rings"], lifted, closed, **part["settings"]))
            continue

        locations = repeat_locations(part, route, distances, closed)
        prototype = load_component(part["file"])
        for distance in locations:
            point, tangent = path_station(route, distances, distance)
            rotation_style = part.get("rotation_style", "Average at junctions" if part.get("average") else "Fixed")
            if rotation_style == "Average at junctions":
                _, before = path_station(route, distances, distance - 1e-6)
                if (before + tangent).length() > 1e-8:
                    tangent = (before + tangent).normalized()
            if rotation_style == "Smooth":
                sample = min(part["spacing"] / 2, length / 4)
                a, _ = path_station(route, distances, max(0, distance - sample))
                b, _ = path_station(route, distances, min(length, distance + sample))
                if (b - a).length() > 1e-8:
                    tangent = (b - a).normalized()
            rotation = part["rotation"]
            if rotation_style == "Random":
                from random import Random
                rotation += Random(f'{part["name"]}:{distance:.7f}').uniform(0, 360)
            horizontal, up = frame(tangent)
            point += QVector3D(0, 0, elevation) + horizontal * part["offset_x"] + up * part["offset_y"]
            item = copy_group(prototype)
            item.xform = placement(point, tangent, rotation, part["vertical"])
            if part.get("mirror"):
                item.xform.scale(1, -1, 1)
            result.append(item)

    if not result:
        raise ValueError("The assembly has no parts within the selected path.")
    group = Group(name=name)
    group.adopt(result)
    group.ext = {"blackfox_assembly": {"parts": parts, "closed": closed,
                                      "path": [[p.x(), p.y(), p.z()] for p in path]}}
    return group


def rebuild_assembly(group, parts=None, path=None, closed=None, name=None, description=None):
    data = assembly_recipe(group)
    if data is None:
        raise ValueError("Select an editable BlackFox assembly.")
    updated = assembly_members(group.name if name is None else name,
                               data["parts"] if parts is None else parts,
                               vector_path(data) if path is None else path,
                               data["closed"] if closed is None else closed)
    updated.xform = group.xform
    updated.layer = group.layer
    updated.ifc = group.ifc
    updated.locked = group.locked
    metadata = dict(group.ext or {})
    metadata.update(updated.ext)
    updated.ext = metadata
    assembly_recipe(updated)["description"] = data.get("description", "") if description is None else description
    return updated


def surface_and_volume(group):
    surface = 0.0
    volume = 0.0
    known_volume = True
    for node, transform in iter_placements(group):
        if not node.mesh.faces:
            continue
        _, local_volume = solid_report(node.mesh)
        if local_volume is None:
            known_volume = False
        else:
            volume += local_volume * (abs(transform.determinant()) if transform is not None else 1)
        for face in node.mesh.faces:
            area = face.net_area()
            if transform is not None and area:
                a, b = frame(face.normal())
                area *= QVector3D.crossProduct(transform.mapVector(a), transform.mapVector(b)).length()
            surface += area
    return surface, volume if known_volume and volume else None


def report_row(group, rates=None):
    data = recipe(group)
    if data:
        path = vector_path(data)
        if not data.get("solid_trim"):
            transform = logical_transform(group)
            path = [transform.map(p) for p in path]
        length = path_length(path, data["closed"])
        transformed = transform_section(data["rings"], data["scale"], 0, (0, 0))
        area = 0 if data["open_section"] else section_area(transformed)
    else:
        data = {}
        points = placement_points(group)
        length = float((points.max(axis=0) - points.min(axis=0)).max()) if len(points) else 0
        area = None
    surface, volume = surface_and_volume(group)
    rates = rates or {}
    tag_rates = rates.get("Tag", {}).get(group.layer or "", {})
    paint = data.get("paint") or group.material or ""
    paint_rates = rates.get("Material", {}).get(str(paint), {})
    mass_rate = next((rate for rate in (data, tag_rates, paint_rates) if rate.get("density")), {})
    measure = {"Length": length, "Surface": surface, "Volume": volume}
    mass_basis = measure.get(mass_rate.get("density_basis", "Volume"))
    mass = mass_basis * mass_rate["density"] if mass_basis is not None and mass_rate else None
    cost_basis = {"Length": length, "Surface": surface, "Volume": volume, "Mass": mass}
    if data.get("cost_override") is not None:
        cost = data["cost_override"]
    else:
        inputs = [data] if data.get("unit_cost") else [tag_rates, paint_rates]
        costs = []
        for rate in inputs:
            basis = cost_basis.get(rate.get("cost_basis", "Length"))
            if basis is not None and rate.get("unit_cost"):
                costs.append(basis * rate["unit_cost"])
        cost = sum(costs) if costs else None
    return (data.get("mark", ""), group.name, data.get("section", ""), group.layer or "",
            length, area, surface, volume, mass, cost)


REPORT_HEADERS = ("Mark", "Member", "Section", "Tag", "Path (m)", "Section (m²)",
                  "Surface (m²)", "Volume (m³)", "Mass (kg)", "Cost")


def write_report(path, rows):
    with open(path, "w", newline="", encoding="utf-8-sig") as file:
        writer = csv.writer(file)
        writer.writerow(REPORT_HEADERS)
        for row in rows:
            writer.writerow(
                "'" + item if isinstance(item, str) and item.startswith(("=", "+", "-", "@", "\t", "\r")) else item
                for item in row
            )


def write_html_report(path, rows):
    def cell(value):
        return escape(f"{value:.6g}" if isinstance(value, float) else "" if value is None else str(value))

    headers = "".join(f"<th scope='col'>{cell(value)}</th>" for value in REPORT_HEADERS)
    body = "".join("<tr>" + "".join(f"<td>{cell(value)}</td>" for value in row) + "</tr>" for row in rows)
    Path(path).write_text(
        "<!doctype html><html lang='en'><meta charset='utf-8'>"
        "<title>BlackFox quantities</title>"
        "<style>body{font:16px system-ui;margin:2rem;color:#162338}"
        "table{border-collapse:collapse}th,td{border:1px solid #ddd;padding:.5rem}th{background:#e8eff7}</style>"
        f"<h1>BlackFox quantities</h1><table><thead><tr>{headers}</tr></thead><tbody>{body}</tbody></table></html>",
        encoding="utf-8",
    )
