"""IDA entry point for the Hotspots plugin."""

import os
import sys

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import ida_idaapi  # noqa: E402

from hotspots import __version__  # noqa: E402
from hotspots import ui  # noqa: E402


class HotspotsPlugmod(ida_idaapi.plugmod_t):
    def __init__(self):
        ida_idaapi.plugmod_t.__init__(self)
        ui.register()
        print("[hotspots] %s loaded - Edit > Plugins > Hotspots, or Ctrl-Alt-H" % __version__)

    def __del__(self):
        try:
            ui.unregister()
        except Exception:
            pass

    def run(self, arg):
        ui.show_chooser(ui.run_analysis())
        return True


class HotspotsPlugin(ida_idaapi.plugin_t):
    flags = ida_idaapi.PLUGIN_MULTI
    comment = "Explainable function triage: rank functions worth reversing first"
    help = "Ctrl-Alt-H ranks functions; Ctrl-Alt-E explains the current one"
    wanted_name = "Hotspots"
    wanted_hotkey = ""

    def init(self):
        return HotspotsPlugmod()


def PLUGIN_ENTRY():
    return HotspotsPlugin()
