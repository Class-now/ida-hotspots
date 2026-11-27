"""Regenerate docs/example-report.md from a synthetic set of functions.

    python docs/make_example.py
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from hotspots import report, rules, scoring  # noqa: E402
from hotspots.scoring import FunctionFacts as F  # noqa: E402

FACTS = [
    F(0x140012F30, "sub_140012F30", size=612, blocks=14, edges=19, loops=2,
      calls=["__imp_OpenProcess", "__imp_VirtualAllocEx", "__imp_WriteProcessMemory",
             "__imp_CreateRemoteThread", "__imp_CloseHandle"],
      immediates=[0x9E3779B9], xor_nonzero=9, strings=["http://c2.example/gate.php"], callers=1),
    F(0x140004A10, "sub_140004A10", size=1440, blocks=41, edges=63, loops=4,
      calls=["__imp_WSAStartup", "__imp_socket", "__imp_connect", "__imp_recv", "__imp_send",
             "__imp_CreateProcessW"],
      strings=["cmd.exe /c %s", "203.0.113.7:4444"], callers=2),
    F(0x140009C00, "sub_140009C00", size=980, blocks=22, edges=31, loops=6,
      immediates=[0xC66363A5, 0xF87C7C84, 0xEE777799, 0x10], xor_nonzero=48, callers=3),
    F(0x140001800, "parse_config", size=760, blocks=37, edges=58, loops=3,
      calls=["strcpy", "sscanf", "strtok", "atoi", "printf"],
      strings=["%s=%s", "password", "invalid key"], callers=9),
    F(0x140007700, "sub_140007700", size=300, blocks=8, edges=11, loops=1,
      calls=["__imp_RegOpenKeyExW", "__imp_RegSetValueExW"],
      strings=["Software\\Microsoft\\Windows\\CurrentVersion\\Run"], callers=1),
    F(0x140003300, "sub_140003300", size=420, blocks=12, edges=17, loops=1,
      calls=["__imp_LoadLibraryA", "__imp_GetProcAddress", "__imp_IsDebuggerPresent",
             "__imp_GetTickCount"], callers=14),
    F(0x140002000, "sub_140002000", size=200, blocks=6, edges=8, loops=2,
      immediates=[0x811C9DC5, 0x01000193], callers=37),
    F(0x140005000, "log_message", size=120, blocks=3, edges=3,
      calls=["vsnprintf", "fwrite"], callers=88),
    F(0x140006000, "memcpy", size=80, blocks=4, edges=5, loops=1, is_library=True),
    F(0x140006100, "sub_140006100", size=24, blocks=1, edges=0),
]


def main():
    hs = scoring.rank(FACTS)
    meta = {"input": "demo-sample.exe (synthetic)", "functions_total": len(FACTS),
            "functions_scored": len(hs)}
    out = os.path.join(ROOT, "docs", "example-report.md")
    report.write(out, hs, meta, top=10)
    n_api = sum(len(v) for v in rules.API_SINKS.values())
    print("wrote", out, "| APIs in catalog:", n_api)
    print(report.explain_text(hs[0]))


if __name__ == "__main__":
    main()
