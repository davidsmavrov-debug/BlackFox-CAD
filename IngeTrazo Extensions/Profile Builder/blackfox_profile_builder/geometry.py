# SPDX-License-Identifier: GPL-3.0-only
"""Native IngeTrazo profile library and member builder."""
import math
from types import SimpleNamespace

from PySide6.QtGui import QMatrix4x4, QQuaternion, QVector3D
from core.group import Group
from core.mesh import Mesh
from core.orient import is_closed, orient_outward
from core.scene import Scene
from core.sweep import order_path_edges, sweep_profile, sweep_rings
from formats.igz import load_into


def expand_ring(spec):
    kind, *data = spec
    if kind in ("points", "open"):
        return data[0]
    if kind == "arcs":
        points = []
        for part in data[0]:
            if len(part) == 2:
                points.append(tuple(value / 1000 for value in part))
                continue
            x, y, radius, start, sweep = part
            segments = max(1, math.ceil(abs(sweep) / 7.5))
            for step in range(segments):
                angle = math.radians(start + sweep * step / segments)
                points.append(((x + radius * math.cos(angle)) / 1000,
                               (y + radius * math.sin(angle)) / 1000))
        return points
    if kind == "rectangle":
        left, bottom, right, top, clockwise = data
        points = [(left, bottom), (right, bottom), (right, top), (left, top)]
        return points[::-1] if clockwise else points
    if kind == "circle":
        x, y, radius, count, phase, step = data
        return [(x + radius * math.cos(phase + i * step),
                 y + radius * math.sin(phase + i * step)) for i in range(count)]
    if kind == "rounded_rectangle":
        left, bottom, right, top, radius, segments, clockwise = data
        corners = [(right - radius, top - radius), (left + radius, top - radius),
                   (left + radius, bottom + radius), (right - radius, bottom + radius)]
        points = []
        for quadrant, (x, y) in enumerate(corners):
            for segment in range(segments + 1):
                angle = math.pi / 2 * (quadrant + segment / segments)
                points.append((x + radius * math.cos(angle), y + radius * math.sin(angle)))
        return points[::-1] if clockwise else points
    raise ValueError(f"Unknown profile ring type: {kind}")


def ring_points(face, matrix=None):
    loops = [face.vertices, *face.holes]
    return [[matrix.map(p) if matrix is not None else p for p in ring]
            for ring in loops]


def profile_face(scene):
    if len(scene.loose_mesh.faces) == 1 and not scene.groups:
        return scene.loose_mesh.faces[0], None
    if not scene.loose_mesh.faces and len(scene.groups) == 1:
        group = scene.groups[0]
        if len(group.mesh.faces) == 1 and not group.children:
            return group.mesh.faces[0], group.xform
    raise ValueError("A profile must contain one face with optional holes.")


def section_xy(face, matrix=None):
    rings = ring_points(face, matrix)
    z = rings[0][0].z()
    if any(abs(point.z() - z) > 1e-6 for ring in rings for point in ring):
        raise ValueError("The profile must lie in an XY plane.")
    return [[(point.x(), point.y()) for point in ring] for ring in rings]


def read_section(path):
    scene = Scene()
    load_into(scene, path)
    if scene.loose_mesh.faces or any(group.mesh.faces for group in scene.groups):
        return section_xy(*profile_face(scene)), False
    mesh, matrix = scene.loose_mesh, None
    if len(scene.groups) == 1 and not mesh.edges:
        group = scene.groups[0]
        if not group.children:
            mesh, matrix = group.mesh, group.xform
    chain = order_path_edges(mesh.edges)
    if chain is None or chain[1]:
        raise ValueError("A section must contain one XY face or one open XY edge chain.")
    points = [matrix.map(p) if matrix is not None else p for p in chain[0]]
    if any(abs(point.z() - points[0].z()) > 1e-6 for point in points):
        raise ValueError("The edge chain must lie in an XY plane.")
    return [[(point.x(), point.y()) for point in points]], True


def ring_bounds(rings):
    xs, ys = zip(*(point for ring in rings for point in ring))
    return min(xs), min(ys), max(xs), max(ys)


def section_area(rings):
    def area(ring):
        return abs(sum(a[0] * b[1] - a[1] * b[0]
                       for a, b in zip(ring, ring[1:] + ring[:1]))) / 2
    return area(rings[0]) - sum(area(ring) for ring in rings[1:])


def oriented_rings(rings, open_section=False):
    if open_section:
        return rings
    result = []
    for index, ring in enumerate(rings):
        area = sum(a[0] * b[1] - a[1] * b[0] for a, b in zip(ring, ring[1:] + ring[:1]))
        result.append(ring if (area > 0) == (index == 0) else ring[::-1])
    return result


def transform_section(rings, scale, angle, offset, anchor=(None, None), mirror=False):
    left, bottom, right, top = ring_bounds(rings)
    ax = 0 if anchor[0] is None else left + (right - left) * anchor[0]
    ay = 0 if anchor[1] is None else bottom + (top - bottom) * anchor[1]
    sx, sy = scale if isinstance(scale, (tuple, list)) else (scale, scale)
    sx *= -1 if mirror else 1
    c, s = math.cos(angle), math.sin(angle)
    return [[((x - ax) * sx * c - (y - ay) * sy * s + offset[0],
              (x - ax) * sx * s + (y - ay) * sy * c + offset[1])
             for x, y in (reversed(ring) if mirror else ring)] for ring in rings]


def section_mesh(rings, open_section=False):
    mesh = Mesh()
    points = [[QVector3D(x, y, 0) for x, y in ring] for ring in rings]
    if open_section:
        for a, b in zip(points[0], points[0][1:]):
            mesh.add_edge(a, b)
    else:
        mesh.add_face(points[0], points[1:])
    return mesh


def precision_factor(rings):
    """Keep distinct contour points out of IngeTrazo's 0.1 mm weld cells."""
    limit = 0.0002
    points = sorted(set(tuple(p) for ring in rings for p in ring))
    minimum = limit
    for i, (x, y) in enumerate(points):
        j = i + 1
        while j < len(points) and points[j][0] - x < minimum:
            p = points[j]
            minimum = min(minimum, math.hypot(p[0] - x, p[1] - y))
            j += 1
    return 1 if minimum >= limit else max(10, math.ceil(limit / minimum))


def section_group(name, rings, open_section=False):
    factor = precision_factor(rings)
    if factor != 1:
        rings = [[(x * factor, y * factor) for x, y in ring] for ring in rings]
    group = Group(section_mesh(rings, open_section), name)
    if factor != 1:
        group.xform = QMatrix4x4()
        group.xform.scale(1 / factor)
        group.component = False
    return group


def frame(direction):
    direction = direction.normalized()
    up = QVector3D(0, 0, 1)
    if abs(QVector3D.dotProduct(direction, up)) > 0.999:
        up = QVector3D(0, 1, 0)
    x_axis = QVector3D.crossProduct(up, direction).normalized()
    return x_axis, QVector3D.crossProduct(direction, x_axis)


def fit_member_axes(group, path, closed=False):
    """Fit the native selection box without rebasing a single mesh vertex.

    A straight extrusion's axial frame uses the minimum-area rectangle of its
    cross-section. For a bent member, choose the tightest of the world frame,
    its horizontal minimum rectangle and frames along its longest segments.
    The latter is a bounded search, not a global minimum-volume OBB solver.
    """
    import numpy as np
    from core.axes import frame_matrix
    from core.group import frame_from_points
    pts = np.array([[v.position.x(), v.position.y(), v.position.z()]
                    for v in group.mesh.vertices], dtype=np.float64)
    if len(pts) < 3 or len(path) < 2:
        return
    segments = [b - a for a, b in zip(path, path[1:])]
    if closed:
        segments.append(path[0] - path[-1])
    segments = [d for d in segments if d.length() > 1e-8]
    if not segments:
        return

    def vector_array(v):
        return np.array([v.x(), v.y(), v.z()], dtype=np.float64)

    def axial(direction):
        tangent = direction.normalized()
        u, v = frame(tangent)
        project = pts @ np.array([vector_array(u), vector_array(v), vector_array(tangent)]).T
        a, b, _ = frame_from_points(project)
        return tangent, u * a.x() + v * a.y(), u * b.x() + v * b.y()

    tangent = segments[0].normalized()
    straight = not closed and all(abs(QVector3D.dotProduct(tangent, d.normalized())) > 0.999999
                                  for d in segments)
    if straight:
        axes = axial(segments[0])
    else:
        world = (QVector3D(1, 0, 0), QVector3D(0, 1, 0), QVector3D(0, 0, 1))
        candidates = [world, frame_from_points(pts)]
        directions = []
        for d in sorted(segments, key=lambda x: -x.length()):
            unit = d.normalized()
            if all(abs(QVector3D.dotProduct(unit, prev)) < 0.9999 for prev in directions):
                directions.append(unit)
                candidates.append(axial(d))
            if len(directions) == 8:
                break
        def volume(axes):
            dims = np.ptp(pts @ np.array([vector_array(a) for a in axes]).T, axis=0)
            return float(np.prod(np.maximum(dims, 1e-8)))
        axes = min(candidates, key=volume)
    group.axes = frame_matrix(QVector3D(), *axes)


def build_member(name, rings, path, closed, scale=1, angle=0, offset=(0, 0),
                 open_section=False, anchor=(None, None), mirror=False, caps=None):
    direction = path[1] - path[0]
    if direction.length() < 1e-8:
        raise ValueError("The first path segment has zero length.")
    x_axis, y_axis = frame(direction)
    transformed = oriented_rings(transform_section(rings, scale, angle, offset, anchor, mirror),
                                 open_section)
    factor = precision_factor(transformed)
    origin = path[0]
    native_path = [(point - origin) * factor for point in path]
    points = [[(x_axis * x + y_axis * y) * factor for x, y in ring]
              for ring in transformed]
    mesh = Mesh()
    if open_section or closed or caps or factor != 1 or len(path) == 2:
        profile = SimpleNamespace(vertices=points[0], holes=points[1:], normal=QVector3D)
        result = (closed_miter_rings(points, native_path) if closed
                  else sweep_rings(profile, native_path, False))
        if result is None:
            raise ValueError("This path could not sweep the section.")
        stations, directions, spans = result
        if caps:
            if closed:
                raise ValueError("A closed path has no ends to trim.")
            for label, (point, normal) in caps.items():
                end = 0 if label == "start" else -1
                stations[end] = project_end(stations[end], stations[1 if end == 0 else -2],
                                            directions[end], (QVector3D(*point) - origin) * factor,
                                            QVector3D(*normal),
                                            end == 0)
        validate_member_spans(stations, directions)
        stitch_stations(mesh, stations, spans, closed, open_section)
    else:
        face = mesh.add_face(points[0], points[1:])
        if not sweep_profile(mesh, face, native_path, closed) or not is_closed(mesh):
            raise ValueError("This path and section did not produce a closed member.")
    if not open_section and any(len(edge.faces) != 2 for edge in mesh.edges):
        raise ValueError("The path creates touching or overlapping member faces.")
    group = Group(mesh, name)
    group.xform = QMatrix4x4()
    group.xform.translate(origin)
    group.xform.scale(1 / factor)
    group.component = False
    fit_member_axes(group, path, closed)
    group.ext = {"blackfox_profile_builder": {
        "section": name, "rings": rings, "path": [[p.x(), p.y(), p.z()] for p in path],
        "closed": closed, "scale": scale, "angle": angle, "offset": offset,
        "open_section": open_section, "anchor": anchor, "mirror": mirror, "caps": caps,
        "mesh_factor": factor, "mesh_origin": [origin.x(), origin.y(), origin.z()],
    }}
    return group


def validate_member_spans(stations, directions):
    dot = QVector3D.dotProduct
    for i, direction in enumerate(directions):
        subsequent = stations[(i + 1) % len(stations)]
        if any(dot(b - a, direction) <= 1e-8
               for start, end in zip(stations[i], subsequent) for a, b in zip(start, end)):
            raise ValueError("The section is too wide for an inside corner on this path.")


def closed_miter_rings(rings, path):
    """Close a member path with miter planes, even on a cyclic polygon."""
    directions = []
    for i, point in enumerate(path):
        span = path[(i + 1) % len(path)] - point
        if span.length() < 1e-8:
            return None
        directions.append(span.normalized())
    stations = []
    dot = QVector3D.dotProduct
    for i, anchor in enumerate(path):
        previous = directions[i - 1]
        outgoing = directions[i]
        normal = (previous + outgoing).normalized()
        along = outgoing if i == 0 else previous
        divisor = dot(along, normal)
        if abs(divisor) < 1e-6:
            return None
        source = rings if i == 0 else stations[-1]
        stations.append([[point + along * (dot(anchor - point, normal) / divisor)
                          for point in ring] for ring in source])
    return stations, directions, len(path)


def project_end(rings, adjacent, direction, point, normal, start):
    dot = QVector3D.dotProduct
    divisor = dot(direction, normal)
    if abs(divisor) < 1e-6:
        raise ValueError("The trim plane is parallel to the end segment.")
    projected = [[p + direction * (dot(point - p, normal) / divisor) for p in ring]
                 for ring in rings]
    sign = -1 if start else 1
    if any(sign * dot(p - q, direction) <= 1e-6
           for ring, other in zip(projected, adjacent) for p, q in zip(ring, other)):
        raise ValueError("The trim plane crosses the neighboring path station.")
    return projected


def stitch_stations(mesh, stations, spans, closed, open_section):
    for i in range(spans):
        for first, second in zip(stations[i], stations[(i + 1) % len(stations)]):
            for j in range(len(first) - int(open_section)):
                k = (j + 1) % len(first)
                quad = [first[j], first[k], second[k], second[j]]
                unique = []
                for point in quad:
                    if all((point - other).length() > 1e-7 for other in unique):
                        unique.append(point)
                if len(unique) >= 3:
                    mesh.add_face(unique)
    if not closed and not open_section:
        start, end = stations[0], stations[-1]
        mesh.add_face(start[0][::-1], [ring[::-1] for ring in start[1:]])
        mesh.add_face(end[0], end[1:])
    if not open_section:
        if not is_closed(mesh):
            raise ValueError("The generated member does not form a closed solid.")
        if not closed:
            orient_outward(mesh)


def path_length(path, closed=False):
    end = path[1:] + (path[:1] if closed else [])
    return sum((b - a).length() for a, b in zip(path, end))


def stations_along(path):
    stations = [0.0]
    for a, b in zip(path, path[1:]):
        distance = (b - a).length()
        if distance <= 1e-8:
            raise ValueError("The path has a zero-length segment.")
        stations.append(stations[-1] + distance)
    return stations


def path_station(path, stations, distance):
    from bisect import bisect_right
    i = max(0, min(len(path) - 2, bisect_right(stations, distance) - 1))
    direction = (path[i + 1] - path[i]).normalized()
    return path[i] + direction * (distance - stations[i]), direction


def slice_path(path, start, end):
    stations = stations_along(path)
    if end - start <= 1e-7 or start >= stations[-1] or end <= 0:
        raise ValueError("The resulting path has no usable length.")
    return ([path_station(path, stations, start)[0]]
            + [p for p, distance in zip(path[1:-1], stations[1:-1]) if start < distance < end]
            + [path_station(path, stations, end)[0]])


def suggested_revolve_clearance(rings, sides, sweep, open_section=False):
    """Offer an explicit clearance for rounded/holed profiles that meet the axis.

    Distances are in model metres. A flat edge may legitimately coincide with
    the axis, so retain the original zero clearance in the ordinary solid case.
    """
    left, _, _, _ = ring_bounds(rings)
    radii = [max(0.0, x - left) for x, _ in rings[0]]
    chord_factor = 2 * math.sin(math.radians(abs(sweep) / sides) / 2)
    contact = sum(r <= 1e-10 for r in radii)
    near_axis = any(1e-10 < radius and radius * chord_factor < .0002
                    for radius in radii)
    if len(rings) > 1 or contact == 1 or near_axis:
        # Keep angular edges clear of IngeTrazo's 0.1 mm weld cells.
        return max(.01, math.ceil(.0002 / chord_factor * 1000) / 1000)
    return 0.0


def _revolve_manifold(mesh):
    """A closed solid requires two faces per edge AND a single fan per vertex."""
    if not mesh.faces or any(len(edge.faces) != 2 or edge.faces[0] is edge.faces[1]
                             for edge in mesh.edges):
        return False
    if any(len(face.loop) < 3 or any(len(hole) < 3 for hole in face.hole_loops)
           for face in mesh.faces):
        return False
    for vertex in mesh.vertices:
        incident = vertex.faces()
        if not incident:
            return False
        adjacency = {face: set() for face in incident}
        for edge in vertex.edges:
            a, b = edge.faces
            adjacency[a].add(b)
            adjacency[b].add(a)
        seen = set()
        todo = [next(iter(incident))]
        while todo:
            face = todo.pop()
            if face not in seen:
                seen.add(face)
                todo.extend(adjacency[face] - seen)
        if seen != incident:
            return False
    return True


def revolve_section(name, rings, start, end, sides, sweep, open_section,
                    axis_clearance=0.0):
    """Revolve from the bottom-left bounds with an explicit radial axis gap.

    The gap is measured from the nearest section boundary to the chosen axis
    (metres), not from its centre. Zero keeps the original axis placement.
    Never silently enlarge the user's requested distance.
    """
    axis = end - start
    if axis.length() < 1e-8:
        raise ValueError("Choose an axis edge with nonzero length.")
    if not isinstance(sides, int) or sides < 3 or sides > 360:
        raise ValueError("Choose between 3 and 360 revolve segments.")
    if not math.isfinite(sweep) or not 1 <= abs(sweep) <= 360:
        raise ValueError("Choose a sweep from -360 to -1 or 1 to 360 degrees.")
    if not math.isfinite(axis_clearance) or axis_clearance < 0:
        raise ValueError("Axis clearance must be a nonnegative distance.")
    axis.normalize()
    radial, _ = frame(axis)
    left, bottom, _, _ = ring_bounds(rings)
    rings = oriented_rings(rings, open_section)
    # Opposite rotations require opposite cap and side winding.
    if not open_section and sweep > 0:
        rings = [ring[::-1] for ring in rings]
    closed = math.isclose(abs(sweep), 360)
    stations = []
    for i in range(sides + int(not closed)):
        rotation = QQuaternion.fromAxisAndAngle(axis, sweep * i / sides)
        side = rotation.rotatedVector(radial)
        stations.append([[start + axis * (y - bottom) + side * (x - left + axis_clearance)
                          for x, y in ring] for ring in rings])
    mesh = Mesh()
    try:
        stitch_stations(mesh, stations, sides, closed, open_section)
        if not open_section:
            if not _revolve_manifold(mesh):
                raise ValueError("The generated member is not a manifold solid.")
            # For a full hollow revolution the void is a separate nested
            # closed shell. Keep its deterministic inward winding: generic
            # orient_outward would orient it as if it were a positive solid.
            from core.solids import solid_report
            if not solid_report(mesh)[0]:
                raise ValueError("The generated member has no positive solid volume.")
    except ValueError as error:
        if axis_clearance == 0:
            raise ValueError("The section touches the revolve axis or is below the mesh precision. "
                             "Enter a positive Axis clearance (mm) and try again.") from error
        raise ValueError("The requested axis clearance or angular step cannot form a closed solid. "
                         "Increase Axis clearance (mm) or reduce Segments.") from error
    return Group(mesh, name)
