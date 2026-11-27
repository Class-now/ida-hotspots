import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hotspots import report, rules, scoring  # noqa: E402
from hotspots.scoring import FunctionFacts  # noqa: E402


def test_normalize_api_name():
    assert rules.normalize_api_name("__imp__CreateRemoteThread@28") == "createremotethread"
    assert rules.normalize_api_name("j_strcpy_0") == "strcpy"
    assert rules.normalize_api_name("__strcpy_chk") == "strcpy"
    assert rules.normalize_api_name(".system") == "system"
    assert rules.normalize_api_name("KERNEL32!WriteProcessMemory") == "writeprocessmemory"
    assert rules.normalize_api_name("memcpy@plt") == "memcpy"
    assert rules.normalize_api_name("") == ""


def test_classify_api():
    assert rules.classify_api("__imp_CreateRemoteThread") == "injection"
    assert rules.classify_api("_system") == "command-exec"
    assert rules.classify_api("GetProcAddress") == "dynamic-resolve"
    assert rules.classify_api("sub_401000") is None


def test_crypto_constants():
    md5 = [0xD76AA478, 0xE8C7B756, 0x1234]
    assert "MD5" in rules.match_crypto_constants(md5)
    assert rules.match_crypto_constants([0x9E3779B9]) == {"TEA/XTEA": [0x9E3779B9]}
    # a single SHA-1 IV word must not trigger SHA-1 on its own
    assert "SHA-1" not in rules.match_crypto_constants([0x67452301])
    assert rules.match_crypto_bytes(b"expand 32-byte k....") == ["ChaCha/Salsa"]
    sbox = bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30])
    assert rules.match_crypto_bytes(sbox) == ["AES"]


def test_classify_string():
    assert "url" in rules.classify_string("http://evil.example/gate.php")
    assert "ip" in rules.classify_string("connect to 10.0.0.12:4444")
    assert "credential" in rules.classify_string("Enter password:")
    assert "shell" in rules.classify_string("cmd.exe /c del %s")
    assert "persistence" in rules.classify_string("Software\\Microsoft\\Windows\\CurrentVersion\\Run")
    assert rules.classify_string("hello") == []


def _sample():
    return [
        FunctionFacts(0x401000, "sub_401000", size=400, blocks=12, edges=18, loops=2,
                      calls=["__imp_VirtualAllocEx", "__imp_WriteProcessMemory",
                             "__imp_CreateRemoteThread", "__imp_OpenProcess"],
                      strings=["explorer.exe"], callers=1),
        FunctionFacts(0x402000, "sub_402000", size=300, blocks=6, edges=8, loops=3,
                      immediates=[0x9E3779B9, 0x10], xor_nonzero=9),
        FunctionFacts(0x403000, "parse_cfg", size=200, blocks=9, edges=13, loops=1,
                      calls=["strcpy", "sscanf", "printf"],
                      strings=["http://c2.example/api", "%s:%d"], callers=6),
        FunctionFacts(0x404000, "nothing", size=10, blocks=1, edges=0),
        FunctionFacts(0x405000, "memcpy", size=50, blocks=3, edges=3, loops=1, is_library=True,
                      calls=["memcpy"]),
    ]


def test_rank_orders_and_explains():
    hs = scoring.rank(_sample())
    names = [h.name for h in hs]
    assert names[0] == "sub_401000"           # process injection dominates
    assert "nothing" not in names             # zero score dropped
    assert "memcpy" not in names              # library function skipped
    assert hs[0].rank == 1 and hs[0].relative == 100
    inj = hs[0]
    cats = {r.category for r in inj.reasons}
    assert "injection" in cats and "unnamed" in cats
    assert inj.tags[0] == "injection"
    tea = [h for h in hs if h.name == "sub_402000"][0]
    assert "crypto" in tea.tags
    assert any(r.category == "xor" for r in tea.reasons)
    cfg = [h for h in hs if h.name == "parse_cfg"][0]
    assert {"unsafe-copy", "url"} <= set(cfg.tags)
    assert any(r.category == "fan-in" for r in cfg.reasons)


def test_behaviors():
    got = rules.match_behaviors({"socket", "connect", "dup2", "execve"})
    assert [b for b, _p, _m in got] == ["reverse / bind shell"]
    assert rules.match_behaviors({"socket", "send"}) == []
    h = scoring.score_function(FunctionFacts(0x1, "f", calls=["LoadLibraryA", "GetProcAddress"]))
    assert any(r.category == "behavior" and "runtime API resolution" in r.detail for r in h.reasons)


def test_unnamed_bonus_only_when_interesting():
    h = scoring.score_function(FunctionFacts(0x1, "sub_1"))
    assert h.score == 0 and h.reasons == []


def test_weights_override():
    f = FunctionFacts(0x1, "f", immediates=[0x9E3779B9])
    assert scoring.score_function(f).score == 12.0
    assert scoring.score_function(f, {"crypto": 30}).score == 30.0


def test_filter_by_tag():
    hs = scoring.rank(_sample())
    assert [h.name for h in scoring.filter_by_tag(hs, "crypto")] == ["sub_402000"]


def test_reports(tmp_path):
    hs = scoring.rank(_sample())
    md = report.to_markdown(hs, {"input": "demo.exe", "functions_total": 5})
    assert "# Hotspots report: demo.exe" in md
    assert "`sub_401000`" in md and "| 1 |" in md
    doc = json.loads(report.to_json(hs))
    assert doc["functions"][0]["name"] == "sub_401000"
    csv_text = report.to_csv(hs)
    assert csv_text.splitlines()[0].startswith("rank,address,name")
    for ext in ("md", "json", "csv"):
        p = tmp_path / ("r." + ext)
        report.write(str(p), hs, {"input": "demo"})
        assert p.read_text(encoding="utf-8")


def test_plugin_metadata_is_valid():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with open(os.path.join(root, "ida-plugin.json"), encoding="utf-8") as fh:
        meta = json.load(fh)
    p = meta["plugin"]
    from hotspots import __version__
    assert p["version"] == __version__
    assert os.path.exists(os.path.join(root, p["entryPoint"]))
    assert os.path.exists(os.path.join(root, p["logoPath"]))
    assert p["authors"][0]["email"]
    assert p["urls"]["repository"].startswith("https://github.com/")
