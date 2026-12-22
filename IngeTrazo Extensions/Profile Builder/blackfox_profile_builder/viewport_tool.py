# SPDX-License-Identifier: GPL-3.0-only
"""Viewport path input using IngeTrazo snaps and measurement entry."""
from PySide6.QtCore import Qt
from PySide6.QtGui import QVector3D
from tools.base import Tool
from .model import model_paths


def line_snap(viewport, screen, segments, radius=9):
    """Return a point on the visible centerline nearest the cursor."""
    project = viewport._pixel_projector()
    cx, cy = screen.x(), screen.y()
    nearest = None
    best = radius * radius
    for a, b in segments:
        p, q = project(a), project(b)
        if p is None or q is None:
            continue
        dx, dy = q[0] - p[0], q[1] - p[1]
        span = dx * dx + dy * dy
        t = min(1.0, max(0.0, ((cx - p[0]) * dx + (cy - p[1]) * dy) / span)) if span else 0
        distance = (cx - p[0] - t * dx) ** 2 + (cy - p[1] - t * dy) ** 2
        if distance < best:
            best, nearest = distance, (a, b, t, p[0] + t * dx, p[1] + t * dy)
    if nearest is None:
        return None
    a, b, t, x, y = nearest
    if t in (0, 1):
        return a if t == 0 else b
    origin, ray = viewport._pixel_to_ray(x, y)
    segment = b - a
    dot = QVector3D.dotProduct
    if origin is not None and ray is not None:
        projection = segment - ray * dot(segment, ray)
        denominator = dot(projection, projection)
        if denominator > 1e-12:
            t = min(1.0, max(0.0, dot(origin - a, projection) / denominator))
    return a + segment * t


class DrawPath(Tool):
    name = "BlackFox Draw Path"
    vcb_label = "Length"
    magnetic_axis_deg = 3.0
    screen_axis_px = 9.0
    axis_source = True
    wireframe_color = (0.18, 0.62, 1.0, 1.0)

    def __init__(self, complete, restore, previous, snap_paths=False, adjust=None, point_limit=0):
        self.complete = complete
        self.restore = restore
        self.previous = previous
        self.points = []
        self.start_point = None
        self.chain_first_point = None
        self.hover_point = None
        self.snap_paths = snap_paths
        self.adjust = adjust
        self.point_limit = point_limit
        self.segments = []

    def on_activate(self, viewport):
        if self.snap_paths:
            self.segments = [(a, b) for path, closed in model_paths(viewport.scene)
                             for a, b in zip(path, path[1:] + (path[:1] if closed else []))]
        prompts = {1: "Click the profile placement point. Esc cancels.",
                   2: "Click two points to define the revolve axis. Esc cancels."}
        viewport.flash_status(prompts.get(self.point_limit,
                              "Click path points. Enter finishes, Esc cancels, Ctrl snaps to member paths."), 5000)

    def on_deactivate(self, viewport):
        self.points.clear()
        self.start_point = self.chain_first_point = self.hover_point = None
        self.restore()

    def on_cancel(self, viewport):
        viewport.set_active_tool(self.previous)

    def on_hover(self, ctx):
        self.hover_point = self.cursor_point(ctx)
        ctx.viewport.update()

    def on_click(self, ctx):
        point = self.cursor_point(ctx)
        if len(self.points) >= 3 and (point - self.points[0]).length() < 1e-6:
            self.finish(ctx.viewport, True)
            return
        self.add_point(ctx.viewport, point)

    def add_point(self, viewport, point):
        if self.points and (point - self.points[-1]).length() < 1e-7:
            return
        self.points.append(point)
        self.start_point = self.points[-1]
        self.chain_first_point = self.points[0]
        viewport.update()
        if self.point_limit and len(self.points) == self.point_limit:
            self.finish(viewport, False)
            return True
        return False

    def on_double_click(self, ctx):
        point = self.cursor_point(ctx)
        if len(self.points) >= 3 and (point - self.points[0]).length() < 1e-6:
            self.finish(ctx.viewport, True)
        else:
            if not self.add_point(ctx.viewport, point):
                self.finish(ctx.viewport, False)

    def on_key(self, viewport, key, modifiers):
        if self.adjust is not None and key in (Qt.Key.Key_Home, Qt.Key.Key_End):
            viewport.flash_status(self.adjust(key == Qt.Key.Key_Home), 2500)
            return True
        if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter):
            self.finish(viewport, False)
            return True
        if key == Qt.Key.Key_Backspace and self.points:
            self.points.pop()
            self.start_point = self.points[-1] if self.points else None
            self.chain_first_point = self.points[0] if self.points else None
            viewport.update()
            return True
        return False

    def cursor_point(self, ctx):
        if (self.snap_paths and self.segments
                and ctx.modifiers & Qt.KeyboardModifier.ControlModifier
                and not (ctx.snap is not None and ctx.snap.kind == "close")):
            point = line_snap(ctx.viewport, ctx.screen, self.segments)
            if point is not None:
                return point
        return QVector3D(ctx.world)

    def on_value(self, viewport, value):
        if not self.points or self.hover_point is None:
            return False
        if isinstance(value, tuple):
            if len(value) != 3:
                return False
            point = self.points[-1] + QVector3D(*value)
        else:
            direction = self.hover_point - self.points[-1]
            if direction.length() < 1e-8 or abs(value) < 1e-8:
                return False
            point = self.points[-1] + direction.normalized() * value
        self.add_point(viewport, point)
        return True

    def rubber_band_lines(self):
        points = self.points + ([self.hover_point] if self.hover_point is not None else [])
        return list(zip(points, points[1:]))

    def finish(self, viewport, closed):
        if len(self.points) < (self.point_limit or 2):
            viewport.flash_status("Place at least two path points.", 3000)
            return
        path = self.points.copy()
        viewport.set_active_tool(self.previous)
        self.complete(path, closed)
