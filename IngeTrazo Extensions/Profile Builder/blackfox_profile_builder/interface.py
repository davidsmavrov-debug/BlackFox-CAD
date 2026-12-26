# SPDX-License-Identifier: GPL-3.0-only
"""Profile catalog, member tools and assembly workspace."""
import json
import math
from pathlib import Path

from PySide6.QtCore import QByteArray, QPointF, QSignalBlocker, Qt, QTimer
from PySide6.QtGui import QColor, QIcon, QPainter, QPainterPath, QPalette, QPen, QPixmap, QPolygonF, QVector3D
from PySide6.QtWidgets import (
    QAbstractItemView, QCheckBox, QComboBox, QDialog, QDoubleSpinBox, QFileDialog,
    QFormLayout, QFrame, QHBoxLayout, QInputDialog, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QMessageBox, QPushButton, QScrollArea, QSplitter,
    QTabWidget, QTableWidget, QTableWidgetItem, QTextBrowser, QVBoxLayout, QWidget,
)
from core.group import Group, copy_group
from core.mesh import Edge, Face

from .catalog import Catalog, PACKAGE, safe_name, save_json, write_profile
from .geometry import (
    read_section, revolve_section, suggested_revolve_clearance, ring_bounds, ring_points, section_area, section_group, frame,
    slice_path, stations_along, transform_section,
)
from .model import (
    REPORT_HEADERS, assembly_members, assembly_recipe, axis_path, configure_profile_softening, load_component, local_point, members,
    new_member, rebuild, rebuild_assembly, recipe, report_row, selected_path, selected_section,
    transaction, trim_plane, trim_solid, vector_path, write_report, write_html_report,
)
from .viewport_tool import DrawPath
from .version import __version__

ROLE = Qt.ItemDataRole.UserRole
ANCHORS = {"Source origin": (None, None), "Center": (0.5, 0.5)}
for row, y in (("Bottom", 0), ("Middle", 0.5), ("Top", 1)):
    for col, x in (("left", 0), ("center", 0.5), ("right", 1)):
        ANCHORS.setdefault(f"{row} {col}", (x, y))


def profile_builder_icon():
    # Match the Rhino Profile Builder's 24-unit steel-section mark.
    icon = QIcon()
    shape = QPolygonF([QPointF(x, y) for x, y in (
        (5, 5), (19, 5), (19, 8), (14, 9), (14, 15), (19, 16),
        (19, 19), (5, 19), (5, 16), (10, 15), (10, 9), (5, 8),
    )])
    for size in (16, 24, 32, 48, 64):
        pixmap = QPixmap(size, size)
        pixmap.fill(Qt.GlobalColor.transparent)
        painter = QPainter(pixmap)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.scale(size / 24, size / 24)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(QColor(21, 46, 74))
        painter.drawEllipse(QPointF(12, 12), 12, 12)
        painter.setBrush(QColor(229, 241, 252))
        painter.drawPolygon(shape)
        painter.end()
        icon.addPixmap(pixmap)
    return icon


def number(low, high, value=0, decimals=2):
    field = QDoubleSpinBox()
    field.setRange(low, high)
    field.setDecimals(decimals)
    field.setValue(value)
    field.setKeyboardTracking(False)
    return field


def action_row(layout, actions):
    row = QHBoxLayout()
    for title, action in actions:
        button = QPushButton(title)
        button.clicked.connect(lambda checked=False, callback=action: callback())
        row.addWidget(button)
    layout.addLayout(row)
    return row


class Preview(QWidget):
    def __init__(self):
        super().__init__()
        self.setMinimumHeight(190)
        self.rings = []
        self.open_section = False

    def show_profile(self, rings, open_section=False):
        self.rings = rings
        self.open_section = open_section
        self.update()

    def paintEvent(self, event):
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        palette = self.palette()
        painter.fillRect(self.rect(), palette.alternateBase())
        if not self.rings:
            painter.setPen(palette.mid().color())
            painter.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Choose a profile")
            return
        left, bottom, right, top = ring_bounds(self.rings)
        s = min((self.width() - 56) / max(right - left, 1e-8),
                (self.height() - 52) / max(top - bottom, 1e-8))
        cx, cy = (right + left) / 2, (top + bottom) / 2

        def pt(x, y):
            return QPointF(self.width() / 2 + (x - cx) * s, self.height() / 2 - (y - cy) * s)

        axis_pen = QPen(palette.mid().color(), 1, Qt.PenStyle.DotLine)
        painter.setPen(axis_pen)
        origin = pt(0, 0)
        if self.rect().contains(origin.toPoint()):
            painter.drawLine(QPointF(12, origin.y()), QPointF(self.width() - 12, origin.y()))
            painter.drawLine(QPointF(origin.x(), 12), QPointF(origin.x(), self.height() - 12))

        shape = QPainterPath()
        shape.setFillRule(Qt.FillRule.OddEvenFill)
        for ring in self.rings:
            shape.moveTo(pt(*ring[0]))
            for point in ring[1:]:
                shape.lineTo(pt(*point))
            if not self.open_section:
                shape.closeSubpath()
        accent = palette.highlight().color()
        if not self.open_section:
            fill = palette.highlight().color()
            fill.setAlpha(64)
            painter.fillPath(shape, fill)
        painter.strokePath(shape, QPen(accent, 2))
        if self.rect().contains(origin.toPoint()):
            painter.setPen(QPen(accent, 1.5))
            painter.drawEllipse(origin, 3, 3)


class Workspace(QDialog):
    def __init__(self, viewport, catalog=None):
        super().__init__(viewport.window())
        self.viewport = viewport
        self.catalog = catalog or Catalog()
        self.current = None
        self.displayed_section = None
        self.parts = []
        self.report_groups = []
        self.report_mode = "all"
        self.setWindowTitle("Profile Builder")
        self.setWindowIcon(profile_builder_icon())
        self.setMinimumSize(820, 630)
        self.resize(1040, 760)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setStyleSheet("""
            QDialog { }
            QLabel#title { font-size: 24px; font-weight: 700; }
            QLabel#sectionName { font-size: 18px; font-weight: 650; }
            QListWidget::item { padding: 6px; }
            QLineEdit, QComboBox, QDoubleSpinBox { min-height: 24px; }
            QPushButton { padding: 5px 10px; }
            QTabBar::tab { padding: 8px 14px; }
        """)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 14, 18, 12)
        head = QHBoxLayout()
        title = QLabel("Profile Builder", objectName="title")
        head.addWidget(title)
        head.addStretch()
        self.status = QLabel()
        head.addWidget(self.status)
        layout.addLayout(head)

        split = self.split = QSplitter()
        layout.addWidget(split, 1)
        browser = QWidget()
        left = QVBoxLayout(browser)
        left.setContentsMargins(0, 0, 10, 0)
        self.library = QComboBox()
        self.library.setToolTip("Pick a catalog library, or search across all libraries.")
        self.search = QLineEdit()
        self.search.setPlaceholderText("Search by name, family or standard")
        self.search.setClearButtonEnabled(True)
        self.results = QListWidget()
        self.results.setUniformItemSizes(True)
        self.result_count = QLabel()
        left.addWidget(self.library)
        left.addWidget(self.search)
        left.addWidget(self.results, 1)
        left.addWidget(self.result_count)
        action_row(left, [("Add folder…", self.add_folder),
                          ("Manage libraries", lambda: self.tabs.setCurrentIndex(self.library_tab))])
        split.addWidget(browser)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(10, 0, 0, 0)
        self.name_label = QLabel("Section", objectName="sectionName")
        self.info = QLabel()
        self.info.setWordWrap(True)
        self.preview = Preview()
        right_layout.addWidget(self.name_label)
        right_layout.addWidget(self.info)
        right_layout.addWidget(self.preview)
        self.tabs = QTabWidget()
        right_layout.addWidget(self.tabs, 1)
        self.make_build_tab()
        self.make_edit_tab()
        self.make_assembly_tab()
        self.make_report_tab()
        self.library_tab = self.tabs.count()
        self.make_library_tab()
        self.make_help_tab()
        self.make_about_tab()
        split.addWidget(right)
        split.setSizes([320, 680])
        self.library.currentIndexChanged.connect(self.refresh_results)
        self.search.textChanged.connect(self.refresh_results)
        self.results.currentItemChanged.connect(self.choose_entry)
        self.restore_workspace()
        self.update_selection()
        self.tabs.currentChanged.connect(lambda _: self.refresh_model_lists())
        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_selection)
        self.timer.start(350)

    # Keep workspace preferences only in memory for the current host process.
    _session_workspaces = {}
    _workspace_fields = (
        "length", "lock_ratio", "sx", "sy", "rotate", "ox", "oy", "anchor", "mirror",
        "tag", "paint", "density", "cost", "cost_basis", "mark", "end", "distance",
        "split_distance", "assembly_name", "assembly_description", "assembly_end",
        "assembly_change", "assembly_split", "soften_angle", "soften_coplanar", "soften_curves",
    )

    def workspace_store(self):
        return self._session_workspaces.setdefault(str(self.catalog.base.resolve()), {})

    def save_workspace(self):
        store = self.workspace_store()
        library = self.library.currentData()
        values = {}
        for name in self._workspace_fields:
            field = getattr(self, name)
            if isinstance(field, QDoubleSpinBox):
                values[name] = field.value()
            elif isinstance(field, QCheckBox):
                values[name] = field.isChecked()
            elif isinstance(field, QComboBox):
                values[name] = field.currentText()
            elif isinstance(field, QLineEdit):
                values[name] = field.text()
        state = dict(
            library={"folder": str(library)} if isinstance(library, Path) else library,
            search=self.search.text(), profile=self.current.name if self.current else None,
            profile_library=self.current.library if self.current else None,
            profile_path=str(self.current.path) if self.current and self.current.path else None,
            tab=self.tabs.currentIndex(), values=values,
        )
        # Assembly recipes are already JSON-compatible; keep local unsaved recipe drafts too.
        try:
            state["parts"] = json.loads(json.dumps(self.parts))
        except (TypeError, ValueError):
            pass
        store["state"] = json.dumps(state, ensure_ascii=False)
        store["geometry"] = self.saveGeometry()
        store["splitter"] = self.split.saveState()

    def restore_workspace(self):
        store = self.workspace_store()
        try:
            state = json.loads(store.get("state", "{}"))
        except (TypeError, ValueError):
            state = {}
        if not isinstance(state, dict):
            state = {}
        library = state.get("library", ("europe", "CHS-CF"))
        if isinstance(library, dict) and isinstance(library.get("folder"), str):
            library = Path(library["folder"])
        elif isinstance(library, list):
            library = tuple(library)
        if library != "all" and library not in self.catalog.libraries():
            library = ("europe", "CHS-CF")
        self.search.setText(state.get("search", "") if isinstance(state.get("search", ""), str) else "")
        self.refresh_libraries(library)
        wanted = state.get("profile", "CHS 21.3x1.5")
        for i in range(self.results.count()):
            entry = self.results.item(i).data(ROLE)
            if (entry.name == wanted
                    and entry.library == state.get("profile_library", entry.library)
                    and (str(entry.path) if entry.path else None) == state.get("profile_path")):
                self.results.setCurrentRow(i)
                break
        values = state.get("values", {})
        if isinstance(values, dict):
            for name in self._workspace_fields:
                field = getattr(self, name)
                value = values.get(name)
                if isinstance(field, QDoubleSpinBox) and type(value) in (float, int) and math.isfinite(value):
                    field.setValue(value)
                elif isinstance(field, QCheckBox) and isinstance(value, bool):
                    field.setChecked(value)
                elif isinstance(field, QComboBox) and isinstance(value, str) and field.findText(value) >= 0:
                    field.setCurrentText(value)
                elif isinstance(field, QLineEdit) and isinstance(value, str):
                    field.setText(value)
        self.sync_scale()
        parts = state.get("parts")
        if isinstance(parts, list) and all(isinstance(part, dict) and isinstance(part.get("name"), str)
                                          and part.get("kind") in ("rail", "component") for part in parts):
            self.parts = parts
            self.refresh_parts()
        tab = state.get("tab", 0)
        if type(tab) is int and 0 <= tab < self.tabs.count():
            self.tabs.setCurrentIndex(tab)
        geometry = store.get("geometry")
        if isinstance(geometry, QByteArray) and not geometry.isEmpty():
            self.restoreGeometry(geometry)
        splitter = store.get("splitter")
        if isinstance(splitter, QByteArray) and not splitter.isEmpty():
            self.split.restoreState(splitter)

    def closeEvent(self, event):
        self.save_workspace()
        super().closeEvent(event)

    def update_selection(self):
        scene = self.viewport.scene
        selected = scene.selection
        edge_count = sum(isinstance(item, Edge) for item in selected)
        group_count = sum(isinstance(item, Group) for item in selected)
        face_count = sum(isinstance(item, Face) for item in selected)
        parts = [f"{count} {label}" for count, label in
                 ((edge_count, "edges"), (face_count, "faces"), (group_count, "groups")) if count]
        summary = " · ".join(parts) if parts else "No model selection"
        self.status.setText(summary)

    def error(self, error):
        QMessageBox.warning(self, self.windowTitle(), str(error))

    def tab(self, label):
        area = QScrollArea()
        area.setWidgetResizable(True)
        area.setFrameShape(QFrame.Shape.NoFrame)
        body = QWidget()
        layout = QVBoxLayout(body)
        layout.setContentsMargins(12, 12, 12, 8)
        area.setWidget(body)
        self.tabs.addTab(area, label)
        return layout

    def refresh_libraries(self, requested=None):
        current = requested if requested is not None else self.library.currentData()
        self.catalog.reload()
        libraries = self.catalog.libraries()
        with QSignalBlocker(self.library):
            self.library.clear()
            self.library.addItem("All libraries", "all")
            taken = {}
            for library in libraries:
                if isinstance(library, Path):
                    taken[library.name.casefold()] = taken.get(library.name.casefold(), 0) + 1
            for library in libraries:
                if isinstance(library, Path):
                    label = library.name
                    if taken[label.casefold()] > 1:
                        label = f"{label} · {library.parent}"
                    self.library.addItem(label, library)
                    self.library.setItemData(self.library.count() - 1, str(library), Qt.ItemDataRole.ToolTipRole)
                else:
                    source, name = library
                    self.library.addItem(f"Europe · {name}" if source == "europe" else name, library)
            index = next((i for i in range(self.library.count())
                          if self.library.itemData(i) == current), 0)
            self.library.setCurrentIndex(index)
        self.refresh_results()

    def refresh_results(self):
        library = self.library.currentData()
        if library is None:
            return
        chosen = self.current
        terms = self.search.text().casefold().split()
        libraries = self.catalog.libraries() if library == "all" else [library]
        matches = []
        for source in libraries:
            for entry in self.catalog.entries(source):
                haystack = f"{entry.name} {entry.library} {entry.standard}".casefold()
                if all(word in haystack for word in terms):
                    matches.append(entry)
        with QSignalBlocker(self.results):
            self.results.clear()
            pick = 0
            for i, entry in enumerate(matches):
                item = QListWidgetItem(f"{entry.name}   ·   {entry.library}" if library == "all" else entry.name)
                item.setData(ROLE, entry)
                self.results.addItem(item)
                if chosen and entry.name == chosen.name and entry.library == chosen.library and entry.path == chosen.path:
                    pick = i
            self.results.setCurrentRow(pick if matches else -1)
        self.result_count.setText(f"{len(matches):,} profiles")
        self.choose_entry(self.results.currentItem())

    def choose_entry(self, item, previous=None):
        self.current = item.data(ROLE) if item else None
        self.displayed_section = None
        if self.current is None:
            self.name_label.setText("Section")
            self.info.clear()
            self.preview.show_profile([])
            return
        entry = self.current
        self.name_label.setText(entry.name)
        try:
            self.displayed_section = entry.section()
            self.sync_dimensions()
            self.refresh_preview()
        except Exception as error:
            self.info.setText(str(error))
            self.preview.show_profile([])

    def refresh_preview(self):
        if self.displayed_section is None:
            return
        rings, opened = self.displayed_section
        left, bottom, right, top = ring_bounds(rings)
        details = [f"{(right - left) * 1000:.3f} × {(top - bottom) * 1000:.3f} mm"]
        if opened:
            details.append("Open profile")
        else:
            area = self.current.area_mm2 if self.current else None
            details.append(f"{(area if area is not None else section_area(rings) * 1e6):,.1f} mm²")
        if self.current and self.current.standard:
            details.append(self.current.standard)
        self.info.setText("   ·   ".join(details))
        anchor = ANCHORS[self.anchor.currentText()]
        preview_rings = transform_section(rings, (self.sx.value(), self.sy.value()),
                                          math.radians(self.rotate.value()),
                                          (self.ox.value() / 1000, self.oy.value() / 1000),
                                          anchor, self.mirror.isChecked())
        self.preview.show_profile(preview_rings, opened)

    def add_folder(self):
        path = QFileDialog.getExistingDirectory(self, "Add native profile library")
        if path:
            try:
                library = self.catalog.register(path)
                self.search.clear()
                self.refresh_libraries(library)
            except Exception as error:
                self.error(error)

    def make_library_tab(self):
        layout = self.tab("Libraries")
        notice = QLabel("Add an existing folder of .igz profiles, or create a folder for a new library.")
        notice.setWordWrap(True)
        layout.addWidget(notice)
        action_row(layout, [("Add existing folder…", self.add_folder),
                            ("Create library…", lambda: self.library_action("create")),
                            ("Refresh", self.refresh_libraries)])
        action_row(layout, [("Save selected geometry…", lambda: self.library_action("save")),
                            ("Copy profile to library…", lambda: self.library_action("copy")),
                            ("Create from dimensions…", self.create_parameter_profile)])
        action_row(layout, [("Open profile file…", lambda: self.library_action("import")),
                            ("Export profile file…", lambda: self.library_action("export"))])
        action_row(layout, [("Show selected folder", lambda: self.library_action("show")),
                            ("Remove from catalog", lambda: self.library_action("remove"))])
        layout.addStretch()

    def make_help_tab(self):
        help_view = QTextBrowser()
        help_view.document().setDocumentMargin(14)
        help_view.setHtml((PACKAGE / "Help.html").read_text(encoding="utf-8"))
        help_view.setOpenExternalLinks(True)
        self.tabs.addTab(help_view, "Help")

    def make_about_tab(self):
        layout = self.tab("About")
        label = QLabel()
        label.setWordWrap(True)
        label.setTextFormat(Qt.TextFormat.RichText)
        label.setOpenExternalLinks(True)
        label.setText(f"""
            <h2>BlackFox Profile Builder</h2>
            <p>Version {__version__}</p>
            <p>An independent IngeTrazo extension for building and editing profile
            members, assemblies, and local IGZ profile libraries.</p>
            <p><b>Project creator:</b> David Mavrov<br>
            <b>Development assistance:</b> ChatGPT (OpenAI)<br>
            <b>European section data:</b>
            <a href="https://github.com/ulmewix/Steel_Section_Database">Steel Section Database</a>
            by Adam Koudelka (MIT).</p>
            <p><b>License:</b> GNU General Public License version 3 only
            (<a href="https://www.gnu.org/licenses/gpl-3.0.html">GPL-3.0-only</a>).</p>
            <p><b>Project:</b>
            <a href="https://github.com/davidsmavrov-debug/BlackFox-CAD">BlackFox-CAD on GitHub</a><br>
            <b>Support:</b> <a href="https://ko-fi.com/davidmavrov">Ko-fi</a></p>
        """)
        layout.addWidget(label)
        layout.addStretch()

    def library_action(self, action):
        current = self.library.currentData()
        try:
            if action == "create":
                parent = QFileDialog.getExistingDirectory(self, "Choose parent folder")
                if parent:
                    name, ok = QInputDialog.getText(self, "New library", "Folder name")
                    if ok:
                        path = Path(parent) / safe_name(name)
                        path.mkdir(exist_ok=True)
                        self.refresh_libraries(self.catalog.register(path))
            elif action == "save":
                rings, opened = selected_section(self.viewport.scene)
                self.save_custom("New section", rings, opened)
            elif action == "copy":
                name, rings, opened = self.active_profile()
                self.save_custom(name, rings, opened)
            elif action == "import":
                path, _ = QFileDialog.getOpenFileName(self, "Open IGZ profile", "", "IngeTrazo (*.igz)")
                if path:
                    self.displayed_section = read_section(Path(path))
                    self.current = None
                    self.name_label.setText(Path(path).stem)
                    self.sync_dimensions()
                    self.refresh_preview()
            elif action == "export":
                name, rings, opened = self.active_profile()
                path, _ = QFileDialog.getSaveFileName(self, "Export section", name + ".igz", "IngeTrazo (*.igz)")
                if path:
                    write_profile(Path(path).with_suffix(".igz"), name, rings, opened)
            elif not isinstance(current, Path):
                raise ValueError("Choose a custom library folder from the catalog.")
            elif action == "show":
                from PySide6.QtCore import QUrl
                from PySide6.QtGui import QDesktopServices
                QDesktopServices.openUrl(QUrl.fromLocalFile(str(current)))
            elif action == "remove":
                self.catalog.unregister(current)
                self.refresh_libraries("all")
        except Exception as error:
            self.error(error)

    def save_custom(self, initial, rings, opened):
        folders = [folder for folder in self.catalog.folders if folder.is_dir()]
        if not folders:
            raise ValueError("Add a local library folder before saving profiles.")
        selected = self.library.currentData()
        labels = [str(folder) for folder in folders]
        default = folders.index(selected) if selected in folders else 0
        target, ok = QInputDialog.getItem(self, "Save native profile", "Library folder", labels, default, False)
        if not ok:
            return
        name, ok = QInputDialog.getText(self, "Save native profile", "Profile name", text=initial)
        if not ok:
            return
        try:
            self.catalog.save_profile(target, name, rings, opened)
        except FileExistsError as error:
            if QMessageBox.question(self, "Replace profile?", f"Replace {Path(error.args[0]).name}?") != QMessageBox.StandardButton.Yes:
                return
            self.catalog.save_profile(target, name, rings, opened, replace=True)
        self.search.clear()
        self.refresh_libraries(Path(target))
        matches = self.results.findItems(name.strip(), Qt.MatchFlag.MatchExactly)
        if matches:
            self.results.setCurrentItem(matches[0])

    def active_profile(self):
        if self.displayed_section is None:
            raise ValueError("Choose a profile in the catalog.")
        return self.name_label.text(), *self.displayed_section

    def make_build_tab(self):
        layout = self.tab("Build")
        action_row(layout, [("Draw path", lambda: self.draw_path(False)),
                            ("Build on selection", lambda: self.build(True)),
                            ("Build straight", lambda: self.build(False))])
        action_row(layout, [("Stamp at origin", self.stamp), ("Revolve around edge…", self.revolve)])
        action_row(layout, [("Place stamp in model", self.stamp_at_point),
                            ("Pick revolve axis…", lambda: self.revolve(True))])
        form = QFormLayout()
        self.length = number(0.1, 1e7, 1000)
        self.sx = number(0.001, 1000, 1, 3)
        self.sy = number(0.001, 1000, 1, 3)
        self.lock_ratio = QCheckBox("Link X and Y")
        self.lock_ratio.setChecked(True)
        self.width = number(0, 1e7, 0, 3)
        self.height = number(0, 1e7, 0, 3)
        self.width.setSuffix(" mm")
        self.height.setSuffix(" mm")
        dimensions = QHBoxLayout()
        dimensions.addWidget(self.width)
        dimensions.addWidget(self.height)
        reset = QPushButton("Reset")
        reset.clicked.connect(self.reset_size)
        dimensions.addWidget(reset)
        scales = QHBoxLayout()
        scales.addWidget(self.sx)
        scales.addWidget(self.sy)
        scales.addWidget(self.lock_ratio)
        self.rotate = number(-360, 360)
        self.ox, self.oy = number(-1e6, 1e6), number(-1e6, 1e6)
        offsets = QHBoxLayout()
        offsets.addWidget(self.ox)
        offsets.addWidget(self.oy)
        self.anchor = QComboBox()
        self.anchor.addItems(ANCHORS)
        self.mirror = QCheckBox("Mirror horizontally")
        self.soften_curves = QCheckBox("Soften curved seams")
        self.soften_curves.setChecked(True)
        self.soften_curves.setToolTip("Smooth shallow and coplanar seams on new profile members; keep sharp creases. Adjust the angle in Members.")
        finish = QHBoxLayout()
        finish.addWidget(self.mirror)
        finish.addWidget(self.soften_curves)
        self.sy.setEnabled(False)
        self.tag = QComboBox()
        self.paint = QComboBox()
        self.density = number(0, 1e6)
        self.cost = number(0, 1e12, 0, 4)
        self.cost_basis = QComboBox()
        self.cost_basis.addItems(["Length", "Surface", "Volume", "Mass"])
        costs = QHBoxLayout()
        costs.addWidget(self.cost)
        costs.addWidget(self.cost_basis)
        self.mark = QLineEdit()
        for label, field in (
            ("Straight length (mm)", self.length), ("Placement point", self.anchor),
            ("Rotation (°)", self.rotate), ("Width / Height", dimensions), ("Scale X / Y", scales),
            ("Offset X / Y (mm)", offsets), ("", finish),
            ("Tag", self.tag), ("Material", self.paint), ("Mark", self.mark),
            ("Density (kg/m³)", self.density), ("Unit cost / basis", costs),
        ):
            form.addRow(label, field)
        layout.addLayout(form)
        layout.addStretch()
        self.sx.valueChanged.connect(self.sync_scale)
        self.lock_ratio.toggled.connect(self.sync_scale)
        for field in (self.sy, self.rotate, self.ox, self.oy):
            field.valueChanged.connect(self.refresh_preview)
        self.anchor.currentTextChanged.connect(self.refresh_preview)
        self.mirror.toggled.connect(self.refresh_preview)
        self.width.editingFinished.connect(lambda: self.scale_dimension(True))
        self.height.editingFinished.connect(lambda: self.scale_dimension(False))
        self.sy.valueChanged.connect(self.sync_dimensions)
        self.refresh_model_lists()

    def sync_scale(self):
        locked = self.lock_ratio.isChecked()
        self.sy.setEnabled(not locked)
        if locked:
            self.sy.setValue(self.sx.value())
        self.sync_dimensions()
        self.refresh_preview()

    def sync_dimensions(self):
        if self.displayed_section is None:
            return
        x0, y0, x1, y1 = ring_bounds(self.displayed_section[0])
        self.width.setValue((x1 - x0) * self.sx.value() * 1000)
        self.height.setValue((y1 - y0) * self.sy.value() * 1000)

    def scale_dimension(self, horizontal):
        if self.displayed_section is None:
            return
        x0, y0, x1, y1 = ring_bounds(self.displayed_section[0])
        span = (x1 - x0 if horizontal else y1 - y0) * 1000
        field = self.width if horizontal else self.height
        if span > 1e-8 and field.value() > 0:
            scale = self.sx if horizontal or self.lock_ratio.isChecked() else self.sy
            scale.setValue(field.value() / span)
        self.sync_dimensions()

    def reset_size(self):
        self.sx.setValue(1)
        self.sy.setValue(1)
        self.sync_dimensions()

    def refresh_model_lists(self):
        scene = self.viewport.scene
        tag, paint = self.tag.currentText(), self.paint.currentText()
        self.tag.clear()
        self.tag.addItem("")
        self.tag.addItems([layer.name for layer in scene.layers])
        self.tag.setCurrentIndex(max(0, self.tag.findText(tag)))
        self.paint.clear()
        self.paint.addItem("")
        for material in scene.materials.values():
            self.paint.addItem(material.name, material.face_attrs())
        self.paint.setCurrentIndex(max(0, self.paint.findText(paint)))

    def settings(self, opened=False):
        return dict(
            scale=(self.sx.value(), self.sy.value()), angle=math.radians(self.rotate.value()),
            offset=(self.ox.value() / 1000, self.oy.value() / 1000), anchor=ANCHORS[self.anchor.currentText()],
            mirror=self.mirror.isChecked(), open_section=opened, tag=self.tag.currentText(),
            paint=self.paint.currentText(), paint_attrs=self.paint.currentData(),
            density=self.density.value(), unit_cost=self.cost.value(), cost_basis=self.cost_basis.currentText(),
            mark=self.mark.text().strip(), soften_curves=self.soften_curves.isChecked(),
            soften_angle=self.soften_angle.value(),
        )

    def build(self, selected):
        try:
            name, rings, opened = self.active_profile()
            if selected:
                path, closed = selected_path(self.viewport.scene)
            else:
                path, closed = axis_path(self.length.value() / 1000), False
            member = new_member(name, rings, path, closed, **self.settings(opened))
            transaction(self.viewport, add=[member])
        except Exception as error:
            self.error(error)

    def draw_path(self, assembly):
        try:
            adjust = None
            if assembly:
                name = safe_name(self.assembly_name.text())
                parts = self.parts.copy()
                description = self.assembly_description.text()
                if not parts:
                    raise ValueError("Add at least one assembly part.")

                def make(path, closed):
                    group = assembly_members(name, parts, path, closed)
                    group.ext["blackfox_assembly"]["description"] = description
                    return group
            else:
                name, rings, opened = self.active_profile()
                settings = self.settings(opened)

                def make(path, closed):
                    return new_member(name, rings, path, closed, **settings)

                def adjust(placement):
                    if placement:
                        names = list(ANCHORS)
                        name = self.anchor.currentText()
                        self.anchor.setCurrentText(names[(names.index(name) + 1) % len(names)])
                    else:
                        self.rotate.setValue((self.rotate.value() + 45) % 360)
                    settings.update(self.settings(opened))
                    return f'{self.anchor.currentText()} · {self.rotate.value():g}°'

            def finish(path, closed):
                try:
                    transaction(self.viewport, add=[make(path, closed)])
                except Exception as error:
                    self.error(error)

            viewport = self.viewport
            self.hide()
            viewport.set_active_tool(DrawPath(finish, self.show, viewport.active_tool, snap_paths=True, adjust=adjust))
            viewport.activateWindow()
            viewport.setFocus()
        except Exception as error:
            self.show()
            self.error(error)

    def create_parameter_profile(self):
        try:
            shapes = ["Rectangle", "Circle", "Rectangular tube", "Round tube"]
            shape, ok = QInputDialog.getItem(self, "New profile", "Shape", shapes, 0, False)
            if not ok:
                return
            circular = shape in ("Circle", "Round tube")
            width, ok = QInputDialog.getDouble(self, "New profile", "Diameter (mm)" if circular else "Width (mm)",
                                               100, 0.1, 100000, 3)
            if not ok:
                return
            height = width
            if not circular:
                height, ok = QInputDialog.getDouble(self, "New profile", "Height (mm)", 100, 0.1, 100000, 3)
                if not ok:
                    return
            def ring(w, h):
                x, y = w / 2000, h / 2000
                if circular:
                    return [(x * math.cos(i * math.tau / 64), x * math.sin(i * math.tau / 64)) for i in range(64)]
                return [(-x, -y), (x, -y), (x, y), (-x, y)]
            rings = [ring(width, height)]
            if "tube" in shape:
                wall, ok = QInputDialog.getDouble(self, "New profile", "Wall thickness (mm)",
                                                  min(5, min(width, height) / 4), 0.001, min(width, height) / 2, 3)
                if not ok:
                    return
                if wall * 2 >= min(width, height):
                    raise ValueError("Wall thickness leaves no hollow opening.")
                rings.append(ring(width - 2 * wall, height - 2 * wall)[::-1])
            self.save_custom(shape, rings, False)
        except Exception as error:
            self.error(error)

    def stamp(self):
        try:
            transaction(self.viewport, add=[self.make_stamp()])
        except Exception as error:
            self.error(error)

    def make_stamp(self):
        name, rings, opened = self.active_profile()
        settings = self.settings(opened)
        points = transform_section(rings, settings["scale"], settings["angle"],
                                   settings["offset"], settings["anchor"], settings["mirror"])
        group = section_group(name, points, opened)
        group.layer = settings["tag"] or None
        attrs = settings.get("paint_attrs")
        if attrs:
            for face in group.mesh.faces:
                face.attrs.update(attrs)
        return group

    def stamp_at_point(self):
        try:
            from PySide6.QtGui import QMatrix4x4
            group = self.make_stamp()

            def put(points, closed):
                matrix = QMatrix4x4()
                matrix.translate(points[0])
                group.xform = matrix if group.xform is None else matrix * group.xform
                transaction(self.viewport, add=[group])

            self.pick_model_points(1, put)
        except Exception as error:
            self.error(error)

    def pick_model_points(self, count, apply):
        viewport = self.viewport

        def finish(points, closed):
            try:
                apply(points, closed)
            except Exception as error:
                self.error(error)

        self.hide()
        try:
            viewport.set_active_tool(DrawPath(finish, self.show, viewport.active_tool,
                                              snap_paths=True, point_limit=count))
            viewport.activateWindow()
            viewport.setFocus()
        except Exception:
            self.show()
            raise

    def revolve(self, pick_axis=False):
        try:
            name, rings, opened = self.active_profile()
            edges = [item for item in self.viewport.scene.selection if isinstance(item, Edge)]
            if not pick_axis and len(edges) != 1:
                raise ValueError("Select exactly one edge as the revolve axis.")
            sides, ok = QInputDialog.getInt(self, "Revolve profile", "Segments", 48, 3, 360)
            if not ok:
                return
            sweep, ok = QInputDialog.getDouble(self, "Revolve profile", "Sweep (°; negative reverses)", 360, -360, 360, 1)
            if not ok:
                return
            if abs(sweep) < 1:
                raise ValueError("Choose a sweep from -360 to -1 or 1 to 360 degrees.")
            recommended = suggested_revolve_clearance(rings, sides, sweep, opened) * 1000
            clearance, ok = QInputDialog.getDouble(
                self, "Revolve profile", "Axis clearance (mm; nearest boundary to axis)",
                recommended, 0, 1e7, 3)
            if not ok:
                return
            def make(points, closed):
                group = revolve_section(name + " — Revolve", rings, *points, sides, sweep,
                                        opened, clearance / 1000)
                group.layer = self.tag.currentText() or None
                configure_profile_softening(group, self.soften_curves.isChecked(), self.soften_angle.value())
                transaction(self.viewport, add=[group])

            if pick_axis:
                self.pick_model_points(2, make)
            else:
                make([edges[0].a, edges[0].b], False)
        except Exception as error:
            self.error(error)

    def make_edit_tab(self):
        layout = self.tab("Members")
        self.edit_info = QLabel("Select a BlackFox member in the model.")
        self.edit_info.setWordWrap(True)
        layout.addWidget(self.edit_info)
        action_row(layout, [("Read selected member", self.read_member),
                            ("Apply Build settings", self.apply_attributes),
                            ("Replace path from edges", self.replace_path)])
        action_row(layout, [("Apply catalog profile", lambda: self.apply_attributes(True)),
                            ("Thicken selected face", self.thicken_face)])
        form = QFormLayout()
        self.end = QComboBox()
        self.end.addItems(["End", "Start"])
        self.distance = number(-1e7, 1e7, 100)
        self.split_distance = number(0.1, 1e7, 500)
        form.addRow("Affected end", self.end)
        form.addRow("Extension (mm)", self.distance)
        form.addRow("Split station (mm from start)", self.split_distance)
        layout.addLayout(form)
        action_row(layout, [("Extend / shorten", self.extend), ("Split member", self.split_member)])
        action_row(layout, [("Trim to selected face", self.face_trim),
                            ("Trim with selected solid", self.solid_trim),
                            ("Select matching members", self.select_matching)])
        action_row(layout, [("Expand path selection", self.expand_path)])
        soften = QHBoxLayout()
        self.soften_angle = number(0, 180, 30, 1)
        self.soften_angle.setSuffix("°")
        self.soften_coplanar = QCheckBox("Coplanar seams")
        soften.addWidget(QLabel("Soften angle"))
        soften.addWidget(self.soften_angle)
        soften.addWidget(self.soften_coplanar)
        soften.addStretch()
        layout.addLayout(soften)
        actions = action_row(layout, [("Soften selected profiles", self.soften_profiles),
                                      ("Harden selected profiles", self.harden_profiles)])
        actions.itemAt(0).widget().setToolTip("Smooth shallow seams of selected groups without opening them; sharp corners stay visible.")
        actions.itemAt(1).widget().setToolTip("Restore all softened edges of selected groups, including coplanar seams.")
        layout.addStretch()

    def harden_profiles(self):
        self.soften_profiles(harden=True)

    def soften_profiles(self, harden=False):
        try:
            from core.history import SoftenEdgesCommand, soften_by_angle_command
            scene = self.viewport.scene
            selected = [group for group in scene.groups if group in scene.selection
                        and isinstance(group, Group) and not group.locked and not group.hidden]
            if not selected:
                raise ValueError("Select one or more unlocked profile groups without opening them.")

            def nodes(group, editable_only=False):
                if editable_only and (group.locked or group.hidden):
                    return
                yield group
                for child in group.children:
                    yield from nodes(child, editable_only)

            chosen = {id(node) for group in selected for node in nodes(group, True)}
            # A component can share its mesh with other placements. Do not silently
            # change unselected or locked instances of that definition.
            other_meshes = {id(node.mesh) for group in scene.groups for node in nodes(group)
                            if id(node) not in chosen}
            meshes = {id(node.mesh): node.mesh for group in selected for node in nodes(group, True)
                      if id(node.mesh) not in other_meshes}
            edges = [edge for mesh in meshes.values() for edge in mesh.edges]
            if not edges:
                raise ValueError("No independent editable edges found. Linked components may need to be made unique.")
            if harden:
                changed = [edge for edge in edges if edge.soft]
                command = SoftenEdgesCommand(changed, soft=False) if changed else None
            else:
                command = soften_by_angle_command(edges, self.soften_angle.value(), self.soften_coplanar.isChecked())
            if command is not None:
                self.viewport.history.execute(command)
                if self.viewport.history.last_error or self.viewport.history.last_rejected:
                    raise ValueError("IngeTrazo could not change edge softening for the selection.")
                self.viewport.notify_scene_changed()
            scene.clear_selection()
            self.viewport.update()
            if harden:
                self.edit_info.setText(f"All {len(edges)} selected edges are hard. The original edges are visible again.")
            else:
                self.edit_info.setText(f"{sum(bool(edge.soft) for edge in edges)} of {len(edges)} edges soft. "
                                       "Sharp corners and boundary edges are preserved at the chosen angle.")
        except Exception as error:
            self.error(error)

    def editable(self, many=False):
        selected = members(self.viewport.scene, selected=True, editable=True)
        if not selected or (not many and len(selected) != 1):
            raise ValueError("Select an editable BlackFox member." if not many else "Select one or more editable members.")
        return selected if many else selected[0]

    def read_member(self):
        try:
            member = self.editable()
            data = recipe(member)
            self.displayed_section = (data["rings"], data["open_section"])
            self.current = None
            self.name_label.setText(data["section"])
            self.refresh_model_lists()
            scale = data.get("scale", 1)
            sx, sy = scale if isinstance(scale, (tuple, list)) else (scale, scale)
            self.lock_ratio.setChecked(math.isclose(sx, sy))
            self.sx.setValue(sx)
            self.sy.setValue(sy)
            self.rotate.setValue(math.degrees(data.get("angle", 0)))
            self.ox.setValue(data["offset"][0] * 1000)
            self.oy.setValue(data["offset"][1] * 1000)
            anchor = tuple(data.get("anchor", (None, None)))
            self.anchor.setCurrentText(next((key for key, value in ANCHORS.items() if value == anchor), "Source origin"))
            self.mirror.setChecked(data.get("mirror", False))
            self.soften_curves.setChecked(data.get("soften_curves", True))
            self.soften_angle.setValue(data.get("soften_angle", 30))
            self.tag.setCurrentText(member.layer or "")
            self.paint.setCurrentText(data.get("paint", ""))
            self.mark.setText(data.get("mark", ""))
            self.density.setValue(data.get("density", 0))
            self.cost.setValue(data.get("unit_cost", 0))
            self.cost_basis.setCurrentText(data.get("cost_basis", "Length"))
            path = vector_path(data)
            if len(path) == 2:
                self.length.setValue((path[1] - path[0]).length() * 1000)
            self.edit_info.setText(f"{member.name} · {len(path)} path stations. Adjust the attributes on Build.")
            self.sync_dimensions()
            self.refresh_preview()
        except Exception as error:
            self.error(error)

    def apply_attributes(self, replace_profile=False):
        try:
            replacements = {}
            for member in self.editable(many=True):
                settings = self.settings(recipe(member)["open_section"])
                if replace_profile:
                    name, rings, opened = self.active_profile()
                    settings.update(new_section=name, new_rings=rings, open_section=opened)
                replacements[member] = [rebuild(member, **settings)]
            transaction(self.viewport, replace=replacements)
            self.edit_info.setText(f"Updated {len(replacements)} member(s).")
        except Exception as error:
            self.error(error)

    def thicken_face(self):
        try:
            faces = [item for item in self.viewport.scene.selection if isinstance(item, Face)]
            if len(faces) != 1:
                raise ValueError("Select exactly one face to thicken into a member.")
            face = faces[0]
            direction = face.normal().normalized()
            thickness, ok = QInputDialog.getDouble(self, "Thicken face", "Thickness (mm)", 100, 0.1, 1e6, 3)
            if not ok:
                return
            x_axis, y_axis = frame(direction)
            origin = face.centroid()
            dot = QVector3D.dotProduct
            rings = [[(dot(p - origin, x_axis), dot(p - origin, y_axis)) for p in ring]
                     for ring in ring_points(face)]
            settings = self.settings()
            settings.update(scale=1, angle=0, offset=(0, 0), anchor=(None, None), mirror=False)
            group = new_member("Thickened face", rings, [origin, origin + direction * (thickness / 1000)],
                               False, **settings)
            transaction(self.viewport, add=[group])
        except Exception as error:
            self.error(error)

    def replace_path(self):
        try:
            member = self.editable()
            path, closed = selected_path(self.viewport.scene)
            local = [local_point(member, point) for point in path]
            transaction(self.viewport, replace={member: [rebuild(member, local, new_closed=closed, caps=None)]})
        except Exception as error:
            self.error(error)

    def extend(self):
        try:
            replacements = {}
            distance = self.distance.value() / 1000
            start = self.end.currentText() == "Start"
            for member in self.editable(many=True):
                data = recipe(member)
                if data["closed"]:
                    raise ValueError("A closed path has no ends to extend.")
                path = vector_path(data)
                total = stations_along(path)[-1]
                updated = slice_path(path, -distance if start else 0, total if start else total + distance)
                caps = dict(data.get("caps") or {})
                caps.pop("start" if start else "end", None)
                replacements[member] = [rebuild(member, updated, caps=caps or None)]
            transaction(self.viewport, replace=replacements)
        except Exception as error:
            self.error(error)

    def split_member(self):
        try:
            member = self.editable()
            data = recipe(member)
            if data["closed"]:
                raise ValueError("Split requires an open path.")
            path = vector_path(data)
            total = stations_along(path)[-1]
            station = self.split_distance.value() / 1000
            if not 0 < station < total:
                raise ValueError("The split station must lie inside the member path.")
            caps = data.get("caps") or {}
            first = rebuild(member, slice_path(path, 0, station), caps={k: v for k, v in caps.items() if k == "start"})
            second = rebuild(member, slice_path(path, station, total), caps={k: v for k, v in caps.items() if k == "end"})
            first.name += " · 1"
            second.name += " · 2"
            transaction(self.viewport, replace={member: [first, second]})
        except Exception as error:
            self.error(error)

    def face_trim(self):
        try:
            selected = self.editable(many=True)
            faces = [item for item in self.viewport.scene.selection if isinstance(item, Face)]
            if len(faces) != 1:
                raise ValueError("Select a trim face as well as the member(s).")
            end = self.end.currentText().lower()
            transaction(self.viewport, replace={member: [trim_plane(member, faces[0], end)] for member in selected})
        except Exception as error:
            self.error(error)

    def solid_trim(self):
        try:
            scene = self.viewport.scene
            targets = members(scene, selected=True)
            cutters = [group for group in scene.groups if group in scene.selection and not recipe(group)]
            if len(cutters) != 1 or not targets:
                raise ValueError("Select one cutter solid and at least one BlackFox member.")
            transaction(self.viewport, replace={member: [trim_solid(member, cutters[0])] for member in targets})
        except Exception as error:
            self.error(error)

    def select_matching(self):
        try:
            source = self.editable()
            attribute, ok = QInputDialog.getItem(self, "Select matching", "Match by",
                                                 ["Section", "Tag", "Mark"], 0, False)
            if not ok:
                return
            def value(group):
                return group.layer if attribute == "Tag" else recipe(group).get(attribute.lower())
            scene = self.viewport.scene
            scene.selection.clear()
            scene.selection.update(group for group in scene.groups if recipe(group) and value(group) == value(source))
            self.viewport.update()
        except Exception as error:
            self.error(error)

    def expand_path(self):
        try:
            scene = self.viewport.scene
            edges = [edge for edge in scene.selection if isinstance(edge, Edge)]
            if not edges:
                raise ValueError("Select a seed edge in the model.")
            incident = {}
            for edge in scene.mesh.edges:
                if not edge.faces or edge in edges:
                    for vertex in (edge.v0, edge.v1):
                        incident.setdefault(vertex, []).append(edge)
            connected = set(edges)
            pending = list(edges)
            while pending:
                edge = pending.pop()
                for vertex in (edge.v0, edge.v1):
                    neighbors = incident.get(vertex, [])
                    if len(neighbors) == 2:
                        for neighbor in neighbors:
                            if neighbor not in connected:
                                connected.add(neighbor)
                                pending.append(neighbor)
            scene.selection.update(connected)
            self.viewport.update()
        except Exception as error:
            self.error(error)

    def make_assembly_tab(self):
        layout = self.tab("Assemblies")
        form = QFormLayout()
        self.assembly_name = QLineEdit("New assembly")
        self.assembly_description = QLineEdit()
        form.addRow("Name", self.assembly_name)
        form.addRow("Description", self.assembly_description)
        layout.addLayout(form)
        self.assembly_list = QListWidget()
        self.assembly_list.setMinimumHeight(98)
        self.assembly_list.itemDoubleClicked.connect(lambda _: self.edit_part())
        layout.addWidget(self.assembly_list)
        action_row(layout, [("Add rail", self.add_rail), ("Add repeating IGZ…", self.add_component),
                            ("Edit part…", self.edit_part), ("Remove part", self.remove_part)])
        action_row(layout, [("Use selected member…", self.add_model_rail),
                            ("Use selected component…", self.add_model_component)])
        action_row(layout, [("Save recipe…", self.save_assembly), ("Open recipe…", self.open_assembly),
                            ("Read selected assembly", self.read_assembly)])
        action_row(layout, [("Draw path", lambda: self.draw_path(True)),
                            ("Build straight", lambda: self.build_assembly(False)),
                            ("Build on selection", lambda: self.build_assembly(True))])
        assembly_actions = [("Update selected assembly", self.update_assembly)]
        if (PACKAGE / "Assembly Examples").is_dir():
            assembly_actions.append(("Insert example…", self.insert_example))
        action_row(layout, assembly_actions)
        edit_form = QFormLayout()
        self.assembly_end = QComboBox()
        self.assembly_end.addItems(["End", "Start"])
        self.assembly_change = number(-1e7, 1e7, 100)
        self.assembly_split = number(0.1, 1e7, 500)
        edit_form.addRow("Affected end", self.assembly_end)
        edit_form.addRow("Extension (mm)", self.assembly_change)
        edit_form.addRow("Split station (mm)", self.assembly_split)
        layout.addLayout(edit_form)
        action_row(layout, [("Replace path", self.replace_assembly_route),
                            ("Extend / shorten", self.extend_assembly),
                            ("Split", self.split_assembly)])
        layout.addStretch()

    def refresh_parts(self, index=-1):
        self.assembly_list.clear()
        for part in self.parts:
            self.assembly_list.addItem(f'{part["name"]}   ·   {"Swept rail" if part["kind"] == "rail" else "Repeating component"}')
        if self.parts:
            self.assembly_list.setCurrentRow(index if index >= 0 else len(self.parts) - 1)

    def part_editor(self, part):
        dialog = QDialog(self)
        dialog.setWindowTitle("Assembly part")
        layout = QVBoxLayout(dialog)
        form = QFormLayout()
        name = QLineEdit(part["name"])
        form.addRow("Name", name)
        edits = {}
        fields = [("elevation", "Global elevation (mm)", -1e6, 1e6),
                  ("start", "Start setback (mm)", 0, 1e6), ("end", "End setback (mm)", 0, 1e6),
                  ("offset_x", "Local X offset (mm)", -1e6, 1e6), ("offset_y", "Local Y offset (mm)", -1e6, 1e6)]
        if part["kind"] == "component":
            fields.append(("spacing", "Spacing (mm)", 1, 1e6))
            fields.append(("junction_setback", "Junction setback (mm)", 0, 1e6))
        for key, label, low, high in fields:
            value = part.get(key, 0)
            if part["kind"] == "rail" and key in ("offset_x", "offset_y"):
                value = part["settings"]["offset"][key == "offset_y"]
            field = number(low, high, value * 1000)
            form.addRow(label, field)
            edits[key] = field
        checks = {}
        if part["kind"] == "component":
            rotation = number(-360, 360, part["rotation"])
            junction_angle = number(0, 180, part.get("junction_angle", 45))
            rotation_style = QComboBox()
            rotation_style.addItems(["Fixed", "Average at junctions", "Smooth", "Random"])
            rotation_style.setCurrentText(part.get("rotation_style", "Average at junctions" if part.get("average") else "Fixed"))
            form.addRow("Rotation (°)", rotation)
            form.addRow("Orientation", rotation_style)
            form.addRow("Minimum junction angle (°)", junction_angle)
            for key, label in (("vertical", "Keep upright"), ("even", "Even spacing within maximum"),
                               ("place_start", "Place at start"), ("place_end", "Place at end"),
                               ("junctions", "Place at junctions"), ("infill", "Fill between stations"),
                               ("horizontal", "Measure spacing horizontally"),
                               ("center", "Center fixed-spacing layout"), ("mirror", "Mirror sideways")):
                box = QCheckBox(label)
                box.setChecked(part.get(key, key == "infill"))
                checks[key] = box
                form.addRow(box)
        layout.addLayout(form)
        action_row(layout, [("Cancel", dialog.reject), ("Save part", dialog.accept)])
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return None
        updated = dict(part, name=name.text().strip() or part["name"])
        updated.update({key: field.value() / 1000 for key, field in edits.items()})
        if part["kind"] == "rail":
            updated["settings"] = dict(part["settings"], offset=(updated.pop("offset_x"), updated.pop("offset_y")))
        else:
            updated["rotation"] = rotation.value()
            updated["rotation_style"] = rotation_style.currentText()
            updated["junction_angle"] = junction_angle.value()
            updated.update({key: box.isChecked() for key, box in checks.items()})
        return updated

    def add_rail(self):
        try:
            name, rings, opened = self.active_profile()
            part = self.part_editor(dict(kind="rail", name=name, rings=rings, settings=self.settings(opened)))
            if part is not None:
                self.parts.append(part)
                self.refresh_parts()
        except Exception as error:
            self.error(error)

    def add_component(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose repeating component", "", "IngeTrazo (*.igz)")
        if not path:
            return
        try:
            load_component(path)
            self.component_part(path)
        except Exception as error:
            self.error(error)

    def component_part(self, path):
        part = self.part_editor(dict(kind="component", name=Path(path).stem, file=path, spacing=1,
                                     rotation=0, vertical=True, even=True, place_start=True,
                                     place_end=True, junctions=False))
        if part is not None:
            self.parts.append(part)
            self.refresh_parts()

    def add_model_rail(self):
        try:
            group = self.editable()
            data = recipe(group)
            settings = {key: value for key, value in data.items()
                        if key not in ("path", "section", "rings", "closed", "caps")}
            part = self.part_editor(dict(kind="rail", name=group.name, rings=data["rings"], settings=settings))
            if part is not None:
                self.parts.append(part)
                self.refresh_parts()
        except Exception as error:
            self.error(error)

    def add_model_component(self):
        try:
            from PySide6.QtGui import QMatrix4x4
            from core.scene import Scene
            from formats.igz import save_scene
            scene = self.viewport.scene
            groups = [group for group in scene.groups if group in scene.selection]
            if len(groups) != 1:
                raise ValueError("Select exactly one group or component.")
            original = groups[0]
            folder = self.catalog.base / "Assembly Components"
            folder.mkdir(parents=True, exist_ok=True)
            filename, _ = QFileDialog.getSaveFileName(self, "Save component for reuse",
                                                     str(folder / "Component.igz"), "IngeTrazo (*.igz)")
            if not filename:
                return
            component = copy_group(original)
            if original.xform is not None:
                component.xform = QMatrix4x4()
            else:
                from core.group import placement_points
                points = placement_points(component)
                if len(points):
                    bottom = points.min(axis=0)
                    component.xform = QMatrix4x4()
                    component.xform.translate(*map(float, -bottom))
            document = Scene()
            document.groups.append(component)
            target = Path(filename).with_suffix(".igz")
            save_scene(document, target)
            self.component_part(str(target))
        except Exception as error:
            self.error(error)

    def edit_part(self):
        row = self.assembly_list.currentRow()
        if row >= 0 and (part := self.part_editor(self.parts[row])) is not None:
            self.parts[row] = part
            self.refresh_parts(row)

    def remove_part(self):
        row = self.assembly_list.currentRow()
        if row >= 0:
            self.parts.pop(row)
            self.refresh_parts()

    def save_assembly(self):
        try:
            name = safe_name(self.assembly_name.text())
            directory = self.catalog.base / "Assemblies"
            directory.mkdir(parents=True, exist_ok=True)
            path, _ = QFileDialog.getSaveFileName(self, "Save assembly recipe",
                                                  str(directory / (name + ".json")), "Assembly recipe (*.json)")
            if not path:
                return
            parts = []
            for part in self.parts:
                portable = dict(part)
                if part["kind"] == "component":
                    import os
                    try:
                        portable["file"] = os.path.relpath(part["file"], Path(path).parent)
                    except ValueError:
                        pass
                parts.append(portable)
            save_json(Path(path), dict(version=1, name=name,
                                       description=self.assembly_description.text(), parts=parts))
        except Exception as error:
            self.error(error)

    def open_assembly(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open assembly recipe", str(self.catalog.base / "Assemblies"),
                                              "Assembly recipe (*.json)")
        if not path:
            return
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
            if data.get("version") != 1 or not isinstance(data.get("parts"), list):
                raise ValueError("This file is not a version 1 BlackFox assembly recipe.")
            for part in data["parts"]:
                if part["kind"] == "component":
                    part["file"] = str((Path(path).parent / part["file"]).resolve())
                elif part["kind"] != "rail":
                    raise ValueError("The assembly contains an unknown part type.")
            self.assembly_name.setText(data["name"])
            self.assembly_description.setText(data.get("description", ""))
            self.parts = data["parts"]
            self.refresh_parts()
        except Exception as error:
            self.error(error)

    def read_assembly(self):
        try:
            scene = self.viewport.scene
            groups = [group for group in scene.groups if group in scene.selection
                      and (group.ext or {}).get("blackfox_assembly")]
            if len(groups) != 1:
                raise ValueError("Select one BlackFox assembly in the model.")
            group = groups[0]
            data = group.ext["blackfox_assembly"]
            self.assembly_name.setText(group.name)
            self.assembly_description.setText(data.get("description", ""))
            self.parts = list(data["parts"])
            self.refresh_parts()
        except Exception as error:
            self.error(error)

    def build_assembly(self, selected):
        try:
            path, closed = selected_path(self.viewport.scene) if selected else (axis_path(self.length.value() / 1000), False)
            group = assembly_members(safe_name(self.assembly_name.text()), self.parts, path, closed)
            group.ext["blackfox_assembly"]["description"] = self.assembly_description.text()
            transaction(self.viewport, add=[group])
        except Exception as error:
            self.error(error)

    def update_assembly(self):
        try:
            original = self.selected_assembly()
            updated = rebuild_assembly(original, parts=self.parts,
                                       name=safe_name(self.assembly_name.text()),
                                       description=self.assembly_description.text())
            transaction(self.viewport, replace={original: [updated]})
        except Exception as error:
            self.error(error)

    def selected_assembly(self):
        scene = self.viewport.scene
        groups = [group for group in scene.groups if group in scene.selection and assembly_recipe(group)]
        if len(groups) != 1:
            raise ValueError("Select one BlackFox assembly in the model.")
        return groups[0]

    def replace_assembly_route(self):
        try:
            group = self.selected_assembly()
            path, closed = selected_path(self.viewport.scene)
            updated = rebuild_assembly(group, path=[local_point(group, p) for p in path], closed=closed)
            transaction(self.viewport, replace={group: [updated]})
        except Exception as error:
            self.error(error)

    def extend_assembly(self):
        try:
            group = self.selected_assembly()
            data = assembly_recipe(group)
            if data["closed"]:
                raise ValueError("A closed assembly path has no ends to extend.")
            path = vector_path(data)
            length = stations_along(path)[-1]
            distance = self.assembly_change.value() / 1000
            start = self.assembly_end.currentText() == "Start"
            route = slice_path(path, -distance if start else 0, length if start else length + distance)
            transaction(self.viewport, replace={group: [rebuild_assembly(group, path=route)]})
        except Exception as error:
            self.error(error)

    def split_assembly(self):
        try:
            group = self.selected_assembly()
            data = assembly_recipe(group)
            if data["closed"]:
                raise ValueError("Split requires an open assembly path.")
            path = vector_path(data)
            length = stations_along(path)[-1]
            split = self.assembly_split.value() / 1000
            if not 0 < split < length:
                raise ValueError("The station must lie inside the assembly path.")
            pieces = [rebuild_assembly(group, path=slice_path(path, a, b), name=f"{group.name} · {i}")
                      for i, (a, b) in enumerate(((0, split), (split, length)), 1)]
            transaction(self.viewport, replace={group: pieces})
        except Exception as error:
            self.error(error)

    def insert_example(self):
        paths = {path.stem: path for path in (PACKAGE / "Assembly Examples").glob("*.igz")}
        name, ok = QInputDialog.getItem(self, "Assembly examples", "Model", sorted(paths), 0, False)
        if ok:
            try:
                transaction(self.viewport, add=[load_component(paths[name])])
            except Exception as error:
                self.error(error)

    def make_report_tab(self):
        layout = self.tab("Quantities")
        self.report_table = QTableWidget(0, len(REPORT_HEADERS))
        self.report_table.setHorizontalHeaderLabels(REPORT_HEADERS)
        self.report_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.report_table.setMinimumHeight(135)
        layout.addWidget(self.report_table)
        self.report_summary = QLabel()
        layout.addWidget(self.report_summary)
        action_row(layout, [("All members", lambda: self.refresh_report(False)),
                            ("Selected members", lambda: self.refresh_report(True)),
                            ("Assign marks…", self.assign_marks)])
        action_row(layout, [("Include selected groups", self.report_selected_groups),
                            ("Show missing cost", self.show_missing_cost),
                            ("Export CSV / HTML…", self.export_report)])
        action_row(layout, [("Tag rates…", lambda: self.edit_rate("Tag")),
                            ("Material rates…", lambda: self.edit_rate("Material")),
                            ("Set member cost…", self.set_member_cost)])
        layout.addStretch()

    def rates(self):
        path = self.catalog.base / "Rates.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else {}

    def edit_rate(self, scope):
        try:
            scene = self.viewport.scene
            names = [layer.name for layer in scene.layers] if scope == "Tag" else list(scene.materials)
            if not names:
                raise ValueError(f"No {scope.lower()}s are defined in this model.")
            name, ok = QInputDialog.getItem(self, "Quantity rates", scope, sorted(names), 0, False)
            if not ok:
                return
            rates = self.rates()
            scope_rates = rates.setdefault(scope, {})
            saved = scope_rates.get(name, {})
            dialog = QDialog(self)
            dialog.setWindowTitle(f"{scope} rate · {name}")
            layout = QVBoxLayout(dialog)
            form = QFormLayout()
            density = number(0, 1e6, saved.get("density", 0))
            cost = number(0, 1e12, saved.get("unit_cost", 0), 4)
            basis = QComboBox()
            basis.addItems(["Length", "Surface", "Volume", "Mass"])
            basis.setCurrentText(saved.get("cost_basis", "Length"))
            density_basis = QComboBox()
            density_basis.addItems(["Volume", "Length", "Surface"])
            density_basis.setCurrentText(saved.get("density_basis", "Volume"))
            form.addRow("Unit weight (kg per basis)", density)
            form.addRow("Weight basis", density_basis)
            form.addRow("Unit cost", cost)
            form.addRow("Cost basis", basis)
            layout.addLayout(form)
            action_row(layout, [("Cancel", dialog.reject), ("Save rate", dialog.accept)])
            if dialog.exec() == QDialog.DialogCode.Accepted:
                scope_rates[name] = dict(density=density.value(), density_basis=density_basis.currentText(),
                                         unit_cost=cost.value(), cost_basis=basis.currentText())
                save_json(self.catalog.base / "Rates.json", rates)
                self.refresh_report(False)
        except Exception as error:
            self.error(error)

    def set_member_cost(self):
        try:
            member = self.editable()
            override, ok = QInputDialog.getDouble(self, "Member cost", "Fixed cost (-1 uses rates)",
                                                   recipe(member).get("cost_override") or -1, -1, 1e12, 4)
            if ok:
                updated = rebuild(member, cost_override=override if override >= 0 else None)
                transaction(self.viewport, replace={member: [updated]})
                self.refresh_report(False)
        except Exception as error:
            self.error(error)

    def refresh_report(self, selected):
        self.report_mode = "selected" if selected else "all"
        self.render_report(self.report_scope())

    def report_selected_groups(self):
        self.report_mode = "groups"
        self.render_report(self.report_scope())

    def show_missing_cost(self):
        try:
            self.report_mode = "missing"
            self.render_report(self.report_scope())
        except Exception as error:
            self.error(error)

    def report_scope(self):
        scene = self.viewport.scene
        if self.report_mode == "groups":
            return [group for group in scene.groups if group in scene.selection]
        groups = members(scene, selected=self.report_mode == "selected")
        if self.report_mode == "missing":
            rates = self.rates()
            return [group for group in groups if report_row(group, rates)[-1] is None]
        return groups

    def render_report(self, groups):
        try:
            self.report_groups = groups
            rates = self.rates()
            rows = [report_row(group, rates) for group in self.report_groups]
            self.report_table.setRowCount(len(rows))
            for r, row in enumerate(rows):
                for c, value in enumerate(row):
                    text = f"{value:,.5g}" if isinstance(value, float) else "" if value is None else str(value)
                    self.report_table.setItem(r, c, QTableWidgetItem(text))
            self.report_table.resizeColumnsToContents()
            total = sum(row[4] for row in rows)
            self.report_summary.setText(f"{len(rows)} members · {total:,.3f} m path length")
        except Exception as error:
            self.error(error)

    def assign_marks(self):
        try:
            groups = self.editable(many=True)
            prefix, ok = QInputDialog.getText(self, "Assign marks", "Prefix", text="BF-")
            if ok:
                replacements = {group: [rebuild(group, mark=f"{prefix}{i:03d}")]
                                for i, group in enumerate(groups, 1)}
                transaction(self.viewport, replace=replacements)
                self.refresh_report(False)
        except Exception as error:
            self.error(error)

    def export_report(self):
        try:
            rates = self.rates()
            rows = [report_row(group, rates) for group in self.report_scope()]
            path, kind = QFileDialog.getSaveFileName(self, "Export quantities", "BlackFox Quantities.csv",
                                                    "CSV (*.csv);;HTML (*.html)")
            if path:
                if kind.startswith("HTML"):
                    write_html_report(Path(path).with_suffix(".html"), rows)
                else:
                    write_report(Path(path).with_suffix(".csv"), rows)
        except Exception as error:
            self.error(error)
