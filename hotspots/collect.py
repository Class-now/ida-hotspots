"""Fact extraction from an IDA database (works in the GUI and in idalib)."""

import struct

import ida_bytes
import ida_funcs
import ida_gdl
import ida_ida
import ida_idp
import ida_kernwin
import ida_name
import ida_nalt
import ida_segment
import ida_ua
import idautils
import idc

from .scoring import FunctionFacts

_XOR_MNEMS = ("xor", "eor", "pxor", "xorps", "xorpd", "vpxor", "vxorps", "veor", "eori")
_MAX_STR = 512


def _is_gui():
    try:
        return ida_kernwin.is_idaq()
    except Exception:
        return False


def _str_type(ea):
    """String type at ea as the signed int32 that get_strlit_contents() takes.

    ida_nalt.get_str_type() returns a uint32 and 0xFFFFFFFF when no type is
    stored; passing that on unchanged overflows the int32 parameter.
    """
    try:
        t = ida_nalt.get_str_type(ea)
    except Exception:
        t = None
    if t is None:
        return ida_nalt.STRTYPE_C
    t = int(t) & 0xFFFFFFFF
    if t >= 0x80000000:
        t -= 1 << 32
    return ida_nalt.STRTYPE_C if t == -1 else t


def _read_string(ea):
    try:
        raw = ida_bytes.get_strlit_contents(ea, -1, _str_type(ea))
    except Exception:
        raw = None
    if not raw:
        return None
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="replace")
    return raw[:_MAX_STR]


def _in_data_segment(ea):
    seg = ida_segment.getseg(ea)
    if not seg:
        return False
    return seg.type != ida_segment.SEG_CODE or not ida_bytes.is_code(ida_bytes.get_flags(ea))


def _ptr_size():
    try:
        return 8 if ida_ida.inf_is_64bit() else 4
    except Exception:
        return 4


def _pointed_string(ea):
    """If ea holds a pointer to a string literal (const char *tbl[]), read it."""
    try:
        p = ida_bytes.get_qword(ea) if _ptr_size() == 8 else ida_bytes.get_dword(ea)
        if not p or not ida_bytes.is_mapped(p):
            return None
        if not ida_bytes.is_strlit(ida_bytes.get_flags(p)):
            return None
    except Exception:
        return None
    s = _read_string(p)
    if s and len(s) >= 4 and s.isprintable():
        return s
    return None


def _blob_dwords(blob):
    n = len(blob) // 4
    return list(struct.unpack("<%dI" % n, blob[:n * 4])) + list(struct.unpack(">%dI" % n, blob[:n * 4]))


def _callee_names(ea):
    names = []
    for x in idautils.CodeRefsFrom(ea, False):
        n = ida_name.get_name(x)
        if n:
            names.append(n)
    for x in idautils.DataRefsFrom(ea):
        n = ida_name.get_name(x)
        if n:
            names.append(n)
    return names


def function_facts(func):
    """Collect FunctionFacts for an ida_funcs.func_t."""
    start = func.start_ea
    facts = FunctionFacts(
        ea=start,
        name=ida_funcs.get_func_name(start) or ("sub_%X" % start),
        size=func.size(),
        is_library=bool(func.flags & ida_funcs.FUNC_LIB),
        is_thunk=bool(func.flags & ida_funcs.FUNC_THUNK),
    )
    if facts.is_library or facts.is_thunk:
        return facts

    # control flow
    try:
        fc = ida_gdl.FlowChart(func, flags=ida_gdl.FC_NOEXT)
        blocks = 0
        edges = 0
        loops = 0
        for bb in fc:
            blocks += 1
            for succ in bb.succs():
                edges += 1
                if succ.start_ea <= bb.start_ea:
                    loops += 1
        facts.blocks = max(1, blocks)
        facts.edges = edges
        facts.loops = loops
    except Exception:
        pass

    insn = ida_ua.insn_t()
    seen_data = set()
    for ea in idautils.FuncItems(start):
        if ida_ua.decode_insn(insn, ea) <= 0:
            continue
        if ida_idp.is_call_insn(insn):
            callees = _callee_names(ea)
            if callees:
                facts.calls.extend(callees)
            else:
                facts.indirect_calls += 1
            continue
        mnem = (insn.get_canon_mnem() or "").lower()
        if mnem in _XOR_MNEMS:
            ops = set()
            for i in range(3):
                t = idc.print_operand(ea, i)
                if t:
                    ops.add(t)
            if len(ops) > 1:
                facts.xor_nonzero += 1
        for op in insn.ops:
            if op.type == ida_ua.o_void:
                break
            if op.type == ida_ua.o_imm:
                facts.immediates.append(op.value & 0xFFFFFFFF)
        for d in idautils.DataRefsFrom(ea):
            if d in seen_data:
                continue
            seen_data.add(d)
            flags = ida_bytes.get_flags(d)
            if ida_bytes.is_strlit(flags):
                s = _read_string(d)
                if s:
                    facts.strings.append(s)
            elif _in_data_segment(d):
                blob = ida_bytes.get_bytes(d, 64) or b""
                if blob:
                    facts.data_blobs.append(blob[:64])
                    facts.immediates.extend(_blob_dwords(blob[:16]))
                    # a referenced pointer to a string (e.g. const char *tbl[])
                    s = _pointed_string(d)
                    if s:
                        facts.strings.append(s)
    facts.callers = sum(1 for _ in idautils.CodeRefsTo(start, False))
    return facts


def collect_all(progress=True):
    """Collect facts for every function in the database."""
    eas = list(idautils.Functions())
    out = []
    gui = progress and _is_gui()
    if gui:
        ida_kernwin.show_wait_box("Hotspots: analysing %d functions..." % len(eas))
    try:
        for i, ea in enumerate(eas):
            if gui and i % 64 == 0:
                if ida_kernwin.user_cancelled():
                    break
                ida_kernwin.replace_wait_box("Hotspots: %d / %d functions" % (i, len(eas)))
            f = ida_funcs.get_func(ea)
            if f is None:
                continue
            try:
                out.append(function_facts(f))
            except Exception as e:  # never let one odd function stop the scan
                print("[hotspots] skipped 0x%X: %s" % (ea, e))
    finally:
        if gui:
            ida_kernwin.hide_wait_box()
    return out
