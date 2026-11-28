"""IDA GUI integration: chooser window, actions, popups, annotations."""

import os
import time

import ida_funcs
import ida_kernwin
import ida_nalt

from . import __version__, collect, report, scoring

ACTION_RANK = "hotspots:rank"
ACTION_EXPLAIN = "hotspots:explain"
ACTION_EXPORT = "hotspots:export"
ACTION_ANNOTATE = "hotspots:annotate"
ACTION_CLEAR = "hotspots:clear"
MENU_NAME = "hotspots:menu"
MENU_PARENT = "Edit/Plugins/"
MENU_PATH = "Edit/Plugins/Hotspots/"
CMT_MARK = "[hotspots]"

_state = {"hotspots": [], "meta": {}}


def _heat_color(rel):
    """Background color (0xBBGGRR) from pale yellow to soft red."""
    rel = max(0, min(100, rel))
    g = int(0xF0 - (0xF0 - 0xB0) * rel / 100.0)
    b = int(0xC8 - (0xC8 - 0x90) * rel / 100.0)
    return (b << 16) | (g << 8) | 0xFF


def run_analysis():
    t0 = time.time()
    facts = collect.collect_all(progress=True)
    hs = scoring.rank(facts)
    _state["hotspots"] = hs
    _state["meta"] = {
        "input": ida_nalt.get_root_filename() or "",
        "functions_total": len(facts),
        "functions_scored": len(hs),
        "elapsed": "%.1fs" % (time.time() - t0),
        "plugin": "hotspots %s" % __version__,
    }
    print("[hotspots] ranked %d of %d functions in %s" % (
        len(hs), len(facts), _state["meta"]["elapsed"]))
    return hs


class HotspotsChooser(ida_kernwin.Choose):
    def __init__(self, hotspots, title="Hotspots"):
        ida_kernwin.Choose.__init__(
            self, title,
            [["Rank", 4 | ida_kernwin.Choose.CHCOL_DEC],
             ["Score", 6 | ida_kernwin.Choose.CHCOL_DEC],
             ["Address", 12 | ida_kernwin.Choose.CHCOL_HEX],
             ["Function", 28 | ida_kernwin.Choose.CHCOL_FNAME],
             ["Tags", 24 | ida_kernwin.Choose.CHCOL_PLAIN],
             ["Why", 70 | ida_kernwin.Choose.CHCOL_PLAIN]],
            flags=ida_kernwin.Choose.CH_RESTORE | ida_kernwin.Choose.CH_CAN_REFRESH)
        self.items = hotspots

    def OnGetSize(self):
        return len(self.items)

    def OnGetLine(self, n):
        h = self.items[n]
        return [str(h.rank), "%.1f" % h.score, "%X" % h.ea,
                ida_funcs.get_func_name(h.ea) or h.name,
                " ".join(h.tags), h.summary(3)]

    def OnGetLineAttr(self, n):
        return [_heat_color(self.items[n].relative), 0]

    def OnGetEA(self, n):
        return self.items[n].ea

    def OnSelectLine(self, n):
        ida_kernwin.jumpto(self.items[n].ea)
        return (ida_kernwin.Choose.NOTHING_CHANGED,)

    def OnRefresh(self, n):
        self.items = run_analysis()
        return [ida_kernwin.Choose.ALL_CHANGED] + self.adjust_last_item(n)


def show_chooser(hotspots=None):
    hs = hotspots if hotspots is not None else (_state["hotspots"] or run_analysis())
    if not hs:
        ida_kernwin.info("Hotspots: no interesting functions were found.")
        return
    HotspotsChooser(hs).Show()


def explain_current():
    ea = ida_kernwin.get_screen_ea()
    f = ida_funcs.get_func(ea)
    if f is None:
        ida_kernwin.warning("Hotspots: the cursor is not inside a function.")
        return
    h = scoring.score_function(collect.function_facts(f))
    for known in _state["hotspots"]:
        if known.ea == h.ea:
            h.rank = known.rank
            break
    text = report.explain_text(h)
    print("[hotspots]\n" + text)
    ida_kernwin.info(text)


def export_report():
    hs = _state["hotspots"] or run_analysis()
    default = (ida_nalt.get_root_filename() or "hotspots") + ".hotspots.md"
    path = ida_kernwin.ask_file(True, default, "FILTER Markdown|*.md|JSON|*.json|CSV|*.csv\nSave Hotspots report")
    if not path:
        return
    report.write(path, hs, _state["meta"])
    print("[hotspots] report written to %s" % os.path.abspath(path))


def _strip_marked(cmt):
    if not cmt:
        return ""
    return "\n".join(l for l in cmt.split("\n") if not l.startswith(CMT_MARK)).rstrip()


def annotate(top=None):
    hs = _state["hotspots"] or run_analysis()
    if top is None:
        top = ida_kernwin.ask_long(20, "Hotspots: annotate how many top functions?")
        if top is None:
            return
    done = 0
    for h in hs[:max(0, top)]:
        f = ida_funcs.get_func(h.ea)
        if f is None:
            continue
        base = _strip_marked(ida_funcs.get_func_cmt(f, True))
        line = "%s #%d score %.1f: %s" % (CMT_MARK, h.rank, h.score, h.summary(3))
        ida_funcs.set_func_cmt(f, (base + "\n" + line) if base else line, True)
        f.color = _heat_color(h.relative)
        ida_funcs.update_func(f)
        done += 1
    ida_kernwin.refresh_idaview_anyway()
    print("[hotspots] annotated %d functions" % done)


def clear_annotations():
    import idautils
    cleared = 0
    for ea in idautils.Functions():
        f = ida_funcs.get_func(ea)
        cmt = ida_funcs.get_func_cmt(f, True) if f else ""
        if f and cmt and CMT_MARK in cmt:
            ida_funcs.set_func_cmt(f, _strip_marked(cmt), True)
            f.color = 0xFFFFFFFF  # DEFCOLOR
            ida_funcs.update_func(f)
            cleared += 1
    ida_kernwin.refresh_idaview_anyway()
    print("[hotspots] cleared %d annotations" % cleared)


class _Handler(ida_kernwin.action_handler_t):
    def __init__(self, fn):
        ida_kernwin.action_handler_t.__init__(self)
        self.fn = fn

    def activate(self, ctx):
        self.fn()
        return 1

    def update(self, ctx):
        return ida_kernwin.AST_ENABLE_ALWAYS


ACTIONS = [
    (ACTION_RANK, "Rank functions", lambda: show_chooser(run_analysis()), "Ctrl-Alt-H"),
    (ACTION_EXPLAIN, "Explain current function", explain_current, "Ctrl-Alt-E"),
    (ACTION_EXPORT, "Export report...", export_report, None),
    (ACTION_ANNOTATE, "Annotate top functions...", annotate, None),
    (ACTION_CLEAR, "Clear annotations", clear_annotations, None),
]


class _PopupHooks(ida_kernwin.UI_Hooks):
    def finish_populating_widget_popup(self, widget, popup):
        wt = ida_kernwin.get_widget_type(widget)
        if wt in (ida_kernwin.BWN_DISASM, ida_kernwin.BWN_PSEUDOCODE):
            ida_kernwin.attach_action_to_popup(widget, popup, ACTION_EXPLAIN, "Hotspots/")


_hooks = None
_menu = {"path": None, "created": False}


def _attach_menus():
    """Put the actions in an Edit/Plugins/Hotspots submenu.

    attach_action_to_menu() does not create missing submenus, so the submenu
    is made with create_menu() first. If that is refused, the actions go
    straight into Edit/Plugins/ (their labels already start with "Hotspots:").
    """
    created = False
    try:
        created = bool(ida_kernwin.create_menu(MENU_NAME, "Hotspots", MENU_PARENT))
    except Exception:
        created = False
    for path in ((MENU_PATH, MENU_PARENT) if created else (MENU_PARENT,)):
        ok = [ida_kernwin.attach_action_to_menu(path, name, ida_kernwin.SETMENU_APP)
              for name, _l, _f, _h in ACTIONS]
        if all(ok):
            _menu["path"], _menu["created"] = path, created
            return path
        for name, _l, _f, _h in ACTIONS:
            ida_kernwin.detach_action_from_menu(path, name)
    _menu["path"], _menu["created"] = None, created
    return None


def register():
    global _hooks
    for name, label, fn, hotkey in ACTIONS:
        ida_kernwin.unregister_action(name)
        desc = ida_kernwin.action_desc_t(name, "Hotspots: " + label, _Handler(fn), hotkey, label, -1)
        ida_kernwin.register_action(desc)
    if _attach_menus() is None:
        print("[hotspots] could not add menu items; use Ctrl-Alt-H / Ctrl-Alt-E or the command palette")
    _hooks = _PopupHooks()
    _hooks.hook()


def unregister():
    global _hooks
    if _hooks is not None:
        _hooks.unhook()
        _hooks = None
    for name, _l, _f, _h in ACTIONS:
        if _menu["path"]:
            ida_kernwin.detach_action_from_menu(_menu["path"], name)
        ida_kernwin.unregister_action(name)
    if _menu["created"]:
        try:
            ida_kernwin.delete_menu(MENU_NAME)
        except Exception:
            pass
    _menu["path"], _menu["created"] = None, False
