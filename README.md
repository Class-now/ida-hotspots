# Hotspots: explainable function triage for IDA

![Hotspots](ida-plugin.png)

You open a 4,000-function binary. Where do you start?

**Hotspots** scores every function in the database and shows a heat-ranked
list of the ones worth reversing first. Every point of the score comes with a
plain-English reason, so you know *why* a function is on top and can decide
in one glance whether it matters to you:

```
sub_140012F30 at 0x140012F30
score 62.9  (rank 1)

+ 20.0  injection        writes into or runs code in another process: createremotethread, openprocess, virtualallocex, writeprocessmemory
+ 15.0  behavior         remote thread injection (createremotethread + virtualallocex + writeprocessmemory)
+ 12.0  crypto           TEA/XTEA constants (0x9E3779B9)
+  5.4  xor              9 non-zeroing XORs inside looping code (decoder/cipher?)
+  4.0  string:url       url string 'http://c2.example/gate.php'
+  3.0  loops            2 loops
+  2.5  complexity       cyclomatic complexity 7
+  1.0  unnamed          not yet renamed
```

It works on malware (injection, persistence, C2 strings, string decoders) and
on vulnerability research targets (unbounded copies, format strings, input
parsers with high complexity) alike, needs no Hex-Rays decompiler licence,
and runs on IDA Free, Home and Pro, in the GUI or headless with idalib.

## What it looks at

| Signal | Examples | Why it matters |
|---|---|---|
| API sinks (12 categories, 230+ APIs) | `strcpy`, `sprintf`, `system`, `WriteProcessMemory`, `GetProcAddress`, `IsDebuggerPresent`, `BCryptEncrypt`, `recv` | where attacker input lands, or where malware acts |
| Behaviour combos | VirtualAllocEx + WriteProcessMemory + CreateRemoteThread, socket + connect + dup2 + execve, LoadLibrary + GetProcAddress, OpenProcessToken + AdjustTokenPrivileges | one function that does the whole story is more interesting than its parts |
| Crypto / hash constants | MD5, SHA-1, SHA-256, AES (S-box, T-tables), TEA/XTEA, ChaCha/Salsa, Blowfish, CRC32, Murmur, FNV, xxHash, Base64 alphabet | as immediates *and* in referenced tables |
| Strings | URLs, IPs, credentials and keys, shell commands, persistence paths, format specifiers, Base64 blobs | referenced literals reveal intent |
| Structure | cyclomatic complexity, loops, non-zeroing XORs inside loops, indirect calls, fan-in | decoders, parsers, dispatchers and hubs |

Library (FLIRT) functions and thunks are skipped. Names are normalised, so
`__imp__CreateRemoteThread@28`, `j_strcpy_0`, `__strcpy_chk` and
`memcpy@plt` are all recognised.

## Installation

With the IDA plugin manager (HCLI):

```
hcli plugin install hotspots
```

Manually: copy this repository folder (it contains `ida-plugin.json`) into
your IDA user plugins directory and restart IDA:

| OS | Directory |
|---|---|
| Windows | `%APPDATA%\Hex-Rays\IDA Pro\plugins\` |
| Linux | `~/.idapro/plugins/` |
| macOS | `~/Library/Application Support/IDA Pro/plugins/` |

Requirements: IDA 9.0 or later with IDAPython (Python 3). No third-party
Python packages.

## Usage

All actions are under **Edit > Plugins > Hotspots** (if IDA refuses the
submenu they are placed directly in **Edit > Plugins** as *Hotspots: ...*) and
in the command palette (`Ctrl-Shift-P`, type "Hotspots").

| Action | Hotkey | What it does |
|---|---|---|
| Rank functions | `Ctrl-Alt-H` | analyses every function and opens the *Hotspots* window (rank, score, address, name, tags, top reasons), coloured from pale yellow to red. Double-click jumps to the function; *Refresh* in the context menu re-runs the analysis after you rename or re-analyse. |
| Explain current function | `Ctrl-Alt-E` | shows the full breakdown for the function under the cursor. Also in the right-click menu of the disassembly and pseudocode views. |
| Annotate top functions... | | writes a repeatable function comment `[hotspots] #3 score 41.2: ...` and a heat colour on the top N functions, so the ranking stays visible in the function list, graphs and xrefs. Your own comments are kept. |
| Clear annotations | | removes only the lines and colours Hotspots added. |
| Export report... | | saves a Markdown, JSON or CSV report (chosen by extension). |

A typical session: `Ctrl-Alt-H`, filter the chooser by a tag such as
`crypto` or `injection` (IDA's chooser filter, `Ctrl-F`), double-click the top
entry, rename it, and move on to the next one.

### Headless batch triage (idalib)

```
python hotspots_cli.py sample.exe                      # Markdown to stdout
python hotspots_cli.py sample.exe -o sample.json       # JSON report
python hotspots_cli.py sample.i64 --tag crypto --top 20
python hotspots_cli.py sample.exe --annotate 25        # comment the top 25 and save the .i64
```

This needs IDA 9.x with idalib activated (`pip install <IDADIR>/idalib/python`
then `python <IDADIR>/idalib/python/py-activate-idalib.py`). Use it to triage a
folder of samples in CI or to diff the hotspot list of two builds. See
[docs/example-report.md](docs/example-report.md) for what the Markdown report
looks like.

### Tuning

The knowledge base lives in plain Python in `hotspots/rules.py` (API lists,
behaviour combos, constants, string patterns) and the weights in
`hotspots/scoring.py` (`DEFAULT_WEIGHTS`). `scoring.rank(facts, weights={...})`
accepts overrides, for example `{"crypto": 25}` when you hunt for a key
schedule. Adding an API is a one-line change.

## How it works

`hotspots/collect.py` walks each function once (flow chart, instructions,
call targets, immediates, data references, referenced strings and the first
bytes of referenced tables) and produces a plain `FunctionFacts` record.
`hotspots/scoring.py` turns facts into a score made only of `Reason`s, so the
number shown is always the sum of the explanations you see. The scoring and
reporting code does not import IDA, which keeps it fast to test:

```
pip install pytest
pytest -q
```

The test suite also runs the collector and the menu registration against small
in-memory fakes of the IDA API (written from the IDAPython sources in
[HexRaysSA/ida-sdk](https://github.com/HexRaysSA/ida-sdk), including the
uint32 that `get_str_type()` returns and the fact that
`attach_action_to_menu()` does not create submenus), and GitHub Actions runs
it on every push.

## Changelog

- **1.0.1**: strings behind a pointer table (`const char *table[]`) are now
  followed; string types with no stored value (`0xFFFFFFFF`) no longer make
  `get_strlit_contents()` fail; the *Edit > Plugins > Hotspots* submenu is
  created with `create_menu()` before actions are attached, with a fallback
  to *Edit > Plugins*.
- **1.0.0**: first release.

## Limitations

- It is a heuristic ranker, not a detector: it tells you where to look first.
- Strings and tables are seen only when IDA has a data reference to them
  (directly, or through one pointer as in `const char *table[]`); stack
  strings built byte by byte are counted as structure, not as strings.
- Call targets are recognised by name, so stripped static binaries benefit
  from running FLIRT/Lumina first.

## Credits

Written by Shotaro Takakura (Kokugakuin University, Tokyo) for the Hex-Rays
IDA Plugin Contest 2026. Constant tables follow the public algorithm
specifications (FIPS 180-4, FIPS 197, RFC 1321, RFC 8439). Released under the
MIT licence.
