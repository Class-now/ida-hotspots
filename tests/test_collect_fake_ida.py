"""Run collect.function_facts against a tiny in-memory fake of the IDA API.

This does not replace testing inside IDA, but it executes every code path of
the collector so typos and logic errors are caught in CI.
"""

import importlib
import os
import struct
import sys
import types

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# --- a toy "database" -------------------------------------------------------
# function at 0x1000..0x1040 with two blocks and a loop
INSNS = {
    0x1000: ("call", [], ["__imp_VirtualAllocEx"]),
    0x1004: ("call", [], ["__imp_WriteProcessMemory"]),
    0x1008: ("call", [], ["__imp_CreateRemoteThread"]),
    0x100C: ("mov", [("imm", 0x9E3779B9)], []),
    0x1010: ("xor", [("reg", "eax"), ("reg", "ebx")], []),
    0x1014: ("xor", [("reg", "eax"), ("reg", "eax")], []),
    0x1018: ("lea", [("mem", 0x5000)], []),     # -> string
    0x101C: ("lea", [("mem", 0x6000)], []),     # -> AES sbox table
    0x1020: ("call", [("reg", "rax")], []),     # indirect
    0x1034: ("lea", [("mem", 0x7000)], []),     # -> const char *tbl[] = {"Software\\...\\Run"}
}
for i in range(4):
    INSNS[0x1024 + 4 * i] = ("xor", [("reg", "ecx"), ("reg", "edx")], [])
NAMES = {0x9000: "__imp_VirtualAllocEx", 0x9008: "__imp_WriteProcessMemory",
         0x9010: "__imp_CreateRemoteThread", 0x1000: "sub_1000"}
NAME_TO_EA = {v: k for k, v in NAMES.items()}
RUN_KEY = "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
STRINGS = {0x5000: b"http://c2.example/gate.php", 0x5100: RUN_KEY.encode()}
DATA = {0x6000: bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5]) * 8,
        0x7000: struct.pack("<Q", 0x5100) + b"\0" * 8}


def _install_fake_ida():
    o_void, o_imm, o_reg, o_mem = 0, 5, 1, 2

    class Op(object):
        def __init__(self, t=o_void, value=0):
            self.type, self.value = t, value

    class Insn(object):
        def __init__(self):
            self.ea = 0
            self.ops = [Op() for _ in range(8)]
            self.mnem = ""

        def get_canon_mnem(self):
            return self.mnem

    ida_ua = types.ModuleType("ida_ua")
    ida_ua.o_void, ida_ua.o_imm = o_void, o_imm
    ida_ua.insn_t = Insn

    def decode_insn(insn, ea):
        mnem, ops, _ = INSNS[ea]
        insn.ea, insn.mnem = ea, mnem
        insn.ops = [Op() for _ in range(8)]
        for i, (kind, val) in enumerate(ops):
            insn.ops[i] = Op({"imm": o_imm, "reg": o_reg, "mem": o_mem}[kind], val if kind == "imm" else 0)
        return 4
    ida_ua.decode_insn = decode_insn

    ida_idp = types.ModuleType("ida_idp")
    ida_idp.is_call_insn = lambda insn: insn.mnem == "call"

    idautils = types.ModuleType("idautils")
    idautils.Functions = lambda: iter([0x1000])
    idautils.FuncItems = lambda start: iter(sorted(INSNS))
    idautils.CodeRefsFrom = lambda ea, flow: iter([])
    idautils.CodeRefsTo = lambda ea, flow: iter([0x2000, 0x3000])

    def data_refs_from(ea):
        mnem, ops, callees = INSNS.get(ea, ("", [], []))
        refs = [NAME_TO_EA[c] for c in callees]
        refs += [v for k, v in ops if k == "mem"]
        return iter(refs)
    idautils.DataRefsFrom = data_refs_from

    idc = types.ModuleType("idc")

    def print_operand(ea, n):
        ops = INSNS[ea][1]
        return str(ops[n][1]) if n < len(ops) else ""
    idc.print_operand = print_operand

    ida_name = types.ModuleType("ida_name")
    ida_name.get_name = lambda ea: NAMES.get(ea, "")

    ida_bytes = types.ModuleType("ida_bytes")
    ida_bytes.get_flags = lambda ea: 1 if ea in STRINGS else (2 if ea in DATA else 0)
    ida_bytes.is_strlit = lambda f: f == 1
    ida_bytes.is_code = lambda f: False
    def get_strlit_contents(ea, ln, t):
        # SWIG rejects values outside int32 for the 'type' parameter
        if not -0x80000000 <= t <= 0x7FFFFFFF:
            raise OverflowError("in method 'get_strlit_contents', argument 3 of type 'int32'")
        return STRINGS.get(ea)
    ida_bytes.get_strlit_contents = get_strlit_contents
    ida_bytes.get_bytes = lambda ea, n: DATA.get(ea, b"")[:n]
    ida_bytes.get_qword = lambda ea: struct.unpack("<Q", DATA[ea][:8])[0] if ea in DATA else 0
    ida_bytes.get_dword = lambda ea: struct.unpack("<I", DATA[ea][:4])[0] if ea in DATA else 0
    ida_bytes.is_mapped = lambda ea: ea in STRINGS or ea in DATA

    ida_nalt = types.ModuleType("ida_nalt")
    ida_nalt.STRTYPE_C = 0
    # uint32 like the real API: 0xFFFFFFFF when no string type is stored
    ida_nalt.get_str_type = lambda ea: 0 if ea == 0x5000 else 0xFFFFFFFF

    ida_ida = types.ModuleType("ida_ida")
    ida_ida.inf_is_64bit = lambda: True

    class Seg(object):
        type = 3
    ida_segment = types.ModuleType("ida_segment")
    ida_segment.SEG_CODE = 2
    ida_segment.getseg = lambda ea: Seg()

    class BB(object):
        def __init__(self, start, succs):
            self.start_ea, self._s = start, succs

        def succs(self):
            return iter(self._s)
    b2 = BB(0x1020, [])
    b1 = BB(0x1000, [b2])
    b2._s = [b1, b2]  # loop back and self loop

    ida_gdl = types.ModuleType("ida_gdl")
    ida_gdl.FC_NOEXT = 2
    ida_gdl.FlowChart = lambda f, flags=0: iter([b1, b2])

    class Func(object):
        start_ea, end_ea, flags = 0x1000, 0x1040, 0

        def size(self):
            return 0x40
    ida_funcs = types.ModuleType("ida_funcs")
    ida_funcs.FUNC_LIB, ida_funcs.FUNC_THUNK = 4, 0x80
    ida_funcs.get_func = lambda ea: Func()
    ida_funcs.get_func_name = lambda ea: NAMES.get(ea, "")

    ida_kernwin = types.ModuleType("ida_kernwin")
    ida_kernwin.is_idaq = lambda: False

    for m in (ida_ua, ida_idp, idautils, idc, ida_name, ida_bytes, ida_nalt,
              ida_ida, ida_segment, ida_gdl, ida_funcs, ida_kernwin):
        sys.modules[m.__name__] = m
    # other test modules may have imported the collector against other fakes
    if "hotspots.collect" in sys.modules:
        importlib.reload(sys.modules["hotspots.collect"])


def test_collect_and_rank_with_fake_ida():
    _install_fake_ida()
    from hotspots import collect, scoring
    facts = collect.collect_all(progress=False)
    assert len(facts) == 1
    f = facts[0]
    assert f.name == "sub_1000"
    assert f.blocks == 2 and f.edges == 3 and f.loops == 2
    assert f.indirect_calls == 1
    assert f.xor_nonzero == 5          # xor eax,eax is not counted
    assert 0x9E3779B9 in f.immediates
    # the second string has no stored type (0xFFFFFFFF) and sits behind a pointer
    assert f.strings == ["http://c2.example/gate.php", RUN_KEY]
    assert f.callers == 2
    h = scoring.rank(facts)[0]
    tags = set(h.tags)
    assert {"behavior", "injection", "crypto", "url", "xor", "persistence"} <= tags
    details = " ".join(r.detail for r in h.reasons)
    assert "remote thread injection" in details
    assert "AES" in details and "TEA/XTEA" in details


def test_str_type_is_signed_int32():
    _install_fake_ida()
    from hotspots import collect
    assert collect._str_type(0x5000) == 0
    assert collect._str_type(0x5100) == 0           # 0xFFFFFFFF -> STRTYPE_C
    old = collect.ida_nalt.get_str_type
    collect.ida_nalt.get_str_type = lambda ea: 0x81000001   # encoding index 0x81 in the top byte
    try:
        assert collect._str_type(0) == 0x81000001 - (1 << 32)
    finally:
        collect.ida_nalt.get_str_type = old
