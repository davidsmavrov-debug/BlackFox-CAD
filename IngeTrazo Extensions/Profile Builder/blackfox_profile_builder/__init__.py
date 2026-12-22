# SPDX-License-Identifier: GPL-3.0-only
"""BlackFox Profile Builder extension entry point."""
from tools.base import Tool

from .interface import Workspace
from .version import __version__


class BlackFoxProfileBuilder(Tool):
    name = "Profile Builder"
    description = "Build profile members and assemblies from native and European section libraries."

    def on_activate(self, viewport):
        dialog = getattr(self, "_dialog", None)
        if dialog is not None and dialog.viewport is not viewport:
            dialog.close()
            dialog = None
        if dialog is not None:
            dialog.raise_()
            dialog.activateWindow()
            return
        dialog = Workspace(viewport)
        self._dialog = dialog
        dialog.destroyed.connect(lambda: self._clear_dialog(dialog))
        dialog.show()

    def _clear_dialog(self, dialog):
        if self._dialog is dialog:
            self._dialog = None

    def on_deactivate(self, viewport):
        pass
