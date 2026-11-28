"""Menu registration against a fake ida_kernwin.

attach_action_to_menu() does not create submenus: a path such as
"Edit/Plugins/Hotspots/" only works after create_menu(). The fake below
behaves that way, so these tests check that the actions end up in a menu
both when create_menu() works and when it is refused.
"""

import importlib
import os
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _fake_kernwin(create_ok=True):
    k = types.ModuleType("ida_kernwin")
    k.menus = {"Edit/Plugins/": []}
    k.created = []
    k.deleted = []
    k.actions = {}

    class Choose(object):
        CHCOL_DEC = CHCOL_HEX = CHCOL_FNAME = CHCOL_PLAIN = 0
        CH_RESTORE = CH_CAN_REFRESH = 0
        NOTHING_CHANGED, ALL_CHANGED = 0, 1

        def __init__(self, *a, **kw):
            pass

    class action_handler_t(object):
        def __init__(self):
            pass

    class UI_Hooks(object):
        def hook(self):
            return True

        def unhook(self):
            return True

    def create_menu(name, label, menupath):
        if not create_ok or menupath not in k.menus:
            return False
        k.menus[menupath + label + "/"] = []
        k.created.append(name)
        return True

    def attach_action_to_menu(path, name, flags):
        if path not in k.menus or name not in k.actions:
            return False
        k.menus[path].append(name)
        return True

    def detach_action_from_menu(path, name):
        if name in k.menus.get(path, []):
            k.menus[path].remove(name)
            return True
        return False

    k.Choose, k.action_handler_t, k.UI_Hooks = Choose, action_handler_t, UI_Hooks
    k.create_menu = create_menu
    k.delete_menu = lambda name: k.deleted.append(name) or True
    k.attach_action_to_menu = attach_action_to_menu
    k.detach_action_from_menu = detach_action_from_menu
    k.action_desc_t = lambda name, label, handler, hotkey, tooltip, icon: name
    k.register_action = lambda desc: k.actions.setdefault(desc, True)
    k.unregister_action = lambda name: k.actions.pop(name, None) is not None
    k.SETMENU_APP = 1
    k.AST_ENABLE_ALWAYS = 0
    return k


def _load_ui(kernwin):
    for name in ("ida_funcs", "ida_nalt", "ida_bytes", "ida_gdl", "ida_ida", "ida_idp",
                 "ida_name", "ida_segment", "ida_ua", "idautils", "idc"):
        sys.modules.setdefault(name, types.ModuleType(name))
    sys.modules["ida_kernwin"] = kernwin
    import hotspots.ui as ui
    for mod in ("hotspots.collect", "hotspots.ui"):
        if mod in sys.modules:
            importlib.reload(sys.modules[mod])
    return sys.modules["hotspots.ui"]


def test_actions_go_into_created_submenu():
    k = _fake_kernwin(create_ok=True)
    ui = _load_ui(k)
    ui.register()
    names = [a[0] for a in ui.ACTIONS]
    assert k.created == [ui.MENU_NAME]
    assert k.menus[ui.MENU_PATH] == names
    assert k.menus["Edit/Plugins/"] == []
    ui.unregister()
    assert k.menus[ui.MENU_PATH] == [] and k.actions == {}
    assert k.deleted == [ui.MENU_NAME]


def test_actions_fall_back_to_plugins_menu():
    k = _fake_kernwin(create_ok=False)
    ui = _load_ui(k)
    ui.register()
    names = [a[0] for a in ui.ACTIONS]
    assert k.created == []
    assert ui.MENU_PATH not in k.menus
    assert k.menus["Edit/Plugins/"] == names
    ui.unregister()
    assert k.menus["Edit/Plugins/"] == [] and k.deleted == []
