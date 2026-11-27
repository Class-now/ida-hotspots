# Hotspots report: demo-sample.exe (synthetic)

- **input**: demo-sample.exe (synthetic)
- **functions total**: 10
- **functions scored**: 8

**Tags:** loops (7), complexity (6), fan-in (4), behavior (3), crypto (3), format-spec (2), format-string (2), xor (2), anti-analysis (1), command-exec (1), credential (1), dynamic-resolve (1), error (1), file-io (1), injection (1), ip (1), network (1), parsing (1), persistence (1), registry (1), shell (1), unsafe-copy (1), url (1)

## Top 8 functions

| # | Address | Function | Score | Rel | Tags | Why |
|---:|---|---|---:|---:|---|---|
| 1 | `0x140012F30` | `sub_140012F30` | 62.9 | 100 | injection behavior crypto xor url loops complexity | writes into or runs code in another process: createremotethread, openprocess, virtualallocex, writeprocessmemory; remote thread injection (createremotethread + virtualallocex + writeprocessmemory); TEA/XTEA constants (0x9E3779B9) |
| 2 | `0x140001800` | `parse_config` | 47.8 | 76 | unsafe-copy complexity parsing credential format-string fan-in loops format-spec error | unbounded memory/string copy: sscanf, strcpy; cyclomatic complexity 23; parses untrusted input: atoi, strtok |
| 3 | `0x140004A10` | `sub_140004A10` | 46.4 | 74 | network complexity command-exec shell loops ip format-spec | network I/O: connect, recv, send, socket, wsastartup; cyclomatic complexity 24; spawns processes or shell commands: createprocessw |
| 4 | `0x140009C00` | `sub_140009C00` | 37.9 | 60 | crypto xor loops complexity | AES constants (0xC66363A5, 0xEE777799, 0xF87C7C84); 48 non-zeroing XORs inside looping code (decoder/cipher?); 6 loops |
| 5 | `0x140003300` | `sub_140003300` | 37.7 | 60 | anti-analysis dynamic-resolve fan-in behavior complexity loops | debugger / sandbox detection: gettickcount, isdebuggerpresent; resolves APIs or loads code at runtime: getprocaddress, loadlibrarya; called from 14 sites |
| 6 | `0x140002000` | `sub_140002000` | 23.8 | 38 | crypto fan-in loops | FNV-1a constants (0x01000193, 0x811C9DC5); called from 37 sites; 2 loops |
| 7 | `0x140007700` | `sub_140007700` | 18.2 | 29 | persistence registry behavior complexity loops | persistence string 'Software\\Microsoft\\Windows\\CurrentVer...'; Windows registry access: regopenkeyexw, regsetvalueexw; registry persistence (regopenkeyexw + regsetvalueexw) |
| 8 | `0x140005000` | `log_message` | 16.7 | 27 | fan-in format-string file-io | called from 88 sites; printf-family formatting: vsnprintf; file system access: fwrite |

## Details

### 1. `sub_140012F30` at `0x140012F30` (score 62.9)

- +20.0 **injection**: writes into or runs code in another process: createremotethread, openprocess, virtualallocex, writeprocessmemory
- +15.0 **behavior**: remote thread injection (createremotethread + virtualallocex + writeprocessmemory)
- +12.0 **crypto**: TEA/XTEA constants (0x9E3779B9)
- +5.4 **xor**: 9 non-zeroing XORs inside looping code (decoder/cipher?)
- +4.0 **string:url**: url string 'http://c2.example/gate.php'
- +3.0 **loops**: 2 loops
- +2.5 **complexity**: cyclomatic complexity 7
- +1.0 **unnamed**: not yet renamed

### 2. `parse_config` at `0x140001800` (score 47.8)

- +12.0 **unsafe-copy**: unbounded memory/string copy: sscanf, strcpy
- +8.1 **complexity**: cyclomatic complexity 23
- +6.0 **parsing**: parses untrusted input: atoi, strtok
- +6.0 **string:credential**: credential string 'password'
- +5.0 **format-string**: printf-family formatting: printf
- +4.8 **fan-in**: called from 9 sites
- +4.5 **loops**: 3 loops
- +1.0 **string:format-spec**: format-spec string '%s=%s'
- +0.5 **string:error**: error string 'invalid key'

### 3. `sub_140004A10` at `0x140004A10` (score 46.4)

- +12.0 **network**: network I/O: connect, recv, send, socket, wsastartup
- +8.4 **complexity**: cyclomatic complexity 24
- +8.0 **command-exec**: spawns processes or shell commands: createprocessw
- +6.0 **string:shell**: shell string 'cmd.exe /c %s'
- +6.0 **loops**: 4 loops
- +4.0 **string:ip**: ip string '203.0.113.7:4444'
- +1.0 **string:format-spec**: format-spec string 'cmd.exe /c %s'
- +1.0 **unnamed**: not yet renamed

### 4. `sub_140009C00` at `0x140009C00` (score 37.9)

- +12.0 **crypto**: AES constants (0xC66363A5, 0xEE777799, 0xF87C7C84)
- +12.0 **xor**: 48 non-zeroing XORs inside looping code (decoder/cipher?)
- +9.0 **loops**: 6 loops
- +3.9 **complexity**: cyclomatic complexity 11
- +1.0 **unnamed**: not yet renamed

### 5. `sub_140003300` at `0x140003300` (score 37.7)

- +12.0 **anti-analysis**: debugger / sandbox detection: gettickcount, isdebuggerpresent
- +10.0 **dynamic-resolve**: resolves APIs or loads code at runtime: getprocaddress, loadlibrarya
- +5.7 **fan-in**: called from 14 sites
- +5.0 **behavior**: runtime API resolution (getprocaddress + loadlibrarya)
- +2.5 **complexity**: cyclomatic complexity 7
- +1.5 **loops**: 1 loop
- +1.0 **unnamed**: not yet renamed

### 6. `sub_140002000` at `0x140002000` (score 23.8)

- +12.0 **crypto**: FNV-1a constants (0x01000193, 0x811C9DC5)
- +7.8 **fan-in**: called from 37 sites
- +3.0 **loops**: 2 loops
- +1.0 **unnamed**: not yet renamed

### 7. `sub_140007700` at `0x140007700` (score 18.2)

- +6.0 **string:persistence**: persistence string 'Software\\Microsoft\\Windows\\CurrentVer...'
- +4.0 **registry**: Windows registry access: regopenkeyexw, regsetvalueexw
- +4.0 **behavior**: registry persistence (regopenkeyexw + regsetvalueexw)
- +1.8 **complexity**: cyclomatic complexity 5
- +1.5 **loops**: 1 loop
- +1.0 **unnamed**: not yet renamed

### 8. `log_message` at `0x140005000` (score 16.7)

- +9.7 **fan-in**: called from 88 sites
- +5.0 **format-string**: printf-family formatting: vsnprintf
- +2.0 **file-io**: file system access: fwrite
