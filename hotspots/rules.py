"""Knowledge base used by Hotspots: API sinks, crypto constants, string patterns.

This module is pure Python and has no dependency on IDA, so it can be unit
tested and extended without a running IDA instance.
"""

import re

# ---------------------------------------------------------------------------
# API catalog
# ---------------------------------------------------------------------------
# category -> (points per distinct API, cap for the category, description)
API_CATEGORIES = {
    "unsafe-copy": (6.0, 18.0, "unbounded memory/string copy"),
    "format-string": (5.0, 10.0, "printf-family formatting"),
    "command-exec": (8.0, 16.0, "spawns processes or shell commands"),
    "injection": (10.0, 20.0, "writes into or runs code in another process"),
    "dynamic-resolve": (5.0, 10.0, "resolves APIs or loads code at runtime"),
    "anti-analysis": (6.0, 12.0, "debugger / sandbox detection"),
    "crypto-api": (5.0, 10.0, "calls a crypto library"),
    "network": (4.0, 12.0, "network I/O"),
    "file-io": (2.0, 6.0, "file system access"),
    "registry": (2.0, 6.0, "Windows registry access"),
    "privilege": (6.0, 12.0, "token / privilege manipulation"),
    "parsing": (3.0, 9.0, "parses untrusted input"),
}

API_SINKS = {
    "unsafe-copy": [
        "strcpy", "strcat", "wcscpy", "wcscat", "lstrcpya", "lstrcpyw", "lstrcata",
        "lstrcatw", "gets", "sprintf", "vsprintf", "swprintf", "memcpy", "memmove",
        "strncpy", "strncat", "rtlcopymemory", "copymemory", "bcopy", "stpcpy",
        "mbscpy", "_mbscpy", "scanf", "sscanf", "fscanf", "realpath",
    ],
    "format-string": [
        "printf", "fprintf", "snprintf", "vprintf", "vfprintf", "vsnprintf", "syslog",
        "wsprintfa", "wsprintfw", "dprintf", "err", "warn",
    ],
    "command-exec": [
        "system", "popen", "_popen", "wpopen", "execve", "execv", "execvp", "execl",
        "execlp", "execle", "posix_spawn", "posix_spawnp", "winexec", "shellexecutea",
        "shellexecutew", "shellexecuteexa", "shellexecuteexw", "createprocessa",
        "createprocessw", "createprocessasusera", "createprocessasuserw",
        "createprocesswithlogonw", "createprocesswithtokenw", "fork", "vfork",
    ],
    "injection": [
        "writeprocessmemory", "createremotethread", "createremotethreadex",
        "ntcreatethreadex", "rtlcreateuserthread", "queueuserapc", "ntqueueapcthread",
        "setthreadcontext", "ntsetcontextthread", "virtualallocex", "ntmapviewofsection",
        "zwmapviewofsection", "ntunmapviewofsection", "setwindowshookexa",
        "setwindowshookexw", "ptrace", "process_vm_writev",
    ],
    "dynamic-resolve": [
        "getprocaddress", "loadlibrarya", "loadlibraryw", "loadlibraryexa",
        "loadlibraryexw", "ldrloaddll", "ldrgetprocedureaddress", "dlopen", "dlsym",
        "virtualprotect", "virtualalloc", "mprotect", "mmap", "ntprotectvirtualmemory",
    ],
    "anti-analysis": [
        "isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
        "outputdebugstringa", "outputdebugstringw", "gettickcount", "gettickcount64",
        "queryperformancecounter", "ntsetinformationthread", "zwsetinformationthread",
        "findwindowa", "findwindoww", "createtoolhelp32snapshot", "process32first",
        "process32firstw", "process32next", "process32nextw", "getsystemfirmwaretable",
    ],
    "crypto-api": [
        "cryptencrypt", "cryptdecrypt", "cryptacquirecontexta", "cryptacquirecontextw",
        "cryptimportkey", "cryptgenkey", "cryptderivekey", "crypthashdata",
        "bcryptencrypt", "bcryptdecrypt", "bcryptgeneratesymmetrickey",
        "bcryptopenalgorithmprovider", "evp_encryptinit_ex", "evp_decryptinit_ex",
        "evp_cipherinit_ex", "evp_encryptupdate", "evp_decryptupdate",
        "aes_set_encrypt_key", "aes_set_decrypt_key", "aes_encrypt", "aes_decrypt",
        "rsa_public_encrypt", "rsa_private_decrypt", "rc4_set_key", "rc4",
        "sha256_init", "sha256_update", "md5_init", "md5_update",
    ],
    "network": [
        "socket", "connect", "bind", "listen", "accept", "send", "recv", "sendto",
        "recvfrom", "wsastartup", "wsasocketa", "wsasocketw", "wsasend", "wsarecv",
        "getaddrinfo", "gethostbyname", "internetopena", "internetopenw",
        "internetopenurla", "internetopenurlw", "internetconnecta", "internetconnectw",
        "httpopenrequesta", "httpopenrequestw", "httpsendrequesta", "httpsendrequestw",
        "internetreadfile", "winhttpopen", "winhttpconnect", "winhttpsendrequest",
        "winhttpreceiveresponse", "winhttpreaddata", "urldownloadtofilea",
        "urldownloadtofilew", "curl_easy_perform", "curl_easy_setopt",
    ],
    "file-io": [
        "fopen", "open", "openat", "createfilea", "createfilew", "readfile",
        "writefile", "deletefilea", "deletefilew", "movefilea", "movefilew",
        "copyfilea", "copyfilew", "findfirstfilea", "findfirstfilew", "unlink",
        "rename", "fwrite", "fread",
    ],
    "registry": [
        "regopenkeyexa", "regopenkeyexw", "regsetvalueexa", "regsetvalueexw",
        "regcreatekeyexa", "regcreatekeyexw", "regqueryvalueexa", "regqueryvalueexw",
        "regdeletekeya", "regdeletekeyw", "regdeletevaluea", "regdeletevaluew",
    ],
    "privilege": [
        "adjusttokenprivileges", "openprocesstoken", "lookupprivilegevaluea",
        "lookupprivilegevaluew", "impersonateloggedonuser", "duplicatetokenex",
        "setuid", "setgid", "seteuid", "setresuid", "setreuid", "chmod", "chown",
    ],
    "parsing": [
        "atoi", "atol", "strtol", "strtoul", "strtoll", "strtoull", "strtok",
        "xml_parse", "json_parse", "cjson_parse", "ntohl", "ntohs", "inet_addr",
        "inet_pton",
    ],
}

# reverse map: normalized api -> category
API_TO_CATEGORY = {}
for _cat, _names in API_SINKS.items():
    for _n in _names:
        API_TO_CATEGORY.setdefault(_n, _cat)
API_TO_CATEGORY.setdefault("openprocess", "injection")
API_TO_CATEGORY.setdefault("dup2", "command-exec")

_PREFIXES = ("__imp__", "__imp_", "_imp__", "imp_", "j_", "__", "_", ".")
_SUFFIX_RE = re.compile(r"(@\d+|_\d+|\$\w+|@plt|@@.*|\.\d+)$")


def normalize_api_name(name):
    """Turn an IDA symbol into a lowercase bare API name.

    >>> normalize_api_name("__imp__CreateRemoteThread@28")
    'createremotethread'
    >>> normalize_api_name("j_strcpy_0")
    'strcpy'
    """
    if not name:
        return ""
    n = name.strip()
    # drop module qualifiers such as "kernel32_CreateFileW" or "KERNEL32!CreateFileW"
    if "!" in n:
        n = n.split("!", 1)[1]
    changed = True
    while changed:
        changed = False
        for p in _PREFIXES:
            if n.startswith(p) and len(n) > len(p):
                n = n[len(p):]
                changed = True
        m = _SUFFIX_RE.search(n)
        if m and m.start() > 0:
            n = n[:m.start()]
            changed = True
    n = n.lower()
    # fortified / checked variants: __strcpy_chk -> strcpy
    if n.endswith("_chk"):
        n = n[:-4]
    return n


def classify_api(name):
    """Return the sink category for a symbol name, or None."""
    n = normalize_api_name(name)
    if n in API_TO_CATEGORY:
        return API_TO_CATEGORY[n]
    # module-prefixed names like kernel32_createfilew
    if "_" in n:
        tail = n.split("_", 1)[1]
        if tail in API_TO_CATEGORY:
            return API_TO_CATEGORY[tail]
    return None


# ---------------------------------------------------------------------------
# Behaviour combos: several APIs that together tell a story
# ---------------------------------------------------------------------------
# (name, list of alternatives; each alternative is a set of API names that
#  must all be called, points)
BEHAVIOR_COMBOS = [
    ("remote thread injection",
     [{"virtualallocex", "writeprocessmemory", "createremotethread"},
      {"virtualallocex", "writeprocessmemory", "ntcreatethreadex"},
      {"virtualallocex", "writeprocessmemory", "rtlcreateuserthread"},
      {"virtualallocex", "writeprocessmemory", "queueuserapc"}], 15.0),
    ("process hollowing",
     [{"ntunmapviewofsection", "writeprocessmemory", "setthreadcontext"},
      {"zwunmapviewofsection", "writeprocessmemory", "setthreadcontext"}], 15.0),
    ("download and execute",
     [{"urldownloadtofilea", "winexec"}, {"urldownloadtofilew", "shellexecutew"},
      {"urldownloadtofilea", "shellexecutea"}, {"urldownloadtofilew", "createprocessw"},
      {"internetreadfile", "createprocessa"}, {"internetreadfile", "createprocessw"},
      {"recv", "execve"}, {"recv", "system"}], 12.0),
    ("reverse / bind shell",
     [{"socket", "connect", "execve"}, {"socket", "accept", "execve"},
      {"wsasocketa", "connect", "createprocessa"}, {"wsasocketw", "connect", "createprocessw"},
      {"socket", "dup2", "execve"}], 15.0),
    ("runtime API resolution",
     [{"loadlibrarya", "getprocaddress"}, {"loadlibraryw", "getprocaddress"},
      {"dlopen", "dlsym"}, {"ldrloaddll", "ldrgetprocedureaddress"}], 5.0),
    ("self-modifying / unpacking stub",
     [{"virtualalloc", "virtualprotect"}, {"mmap", "mprotect"}], 6.0),
    ("privilege escalation setup",
     [{"openprocesstoken", "lookupprivilegevaluea", "adjusttokenprivileges"},
      {"openprocesstoken", "lookupprivilegevaluew", "adjusttokenprivileges"}], 8.0),
    ("registry persistence",
     [{"regopenkeyexa", "regsetvalueexa"}, {"regopenkeyexw", "regsetvalueexw"},
      {"regcreatekeyexa", "regsetvalueexa"}, {"regcreatekeyexw", "regsetvalueexw"}], 4.0),
    ("process enumeration",
     [{"createtoolhelp32snapshot", "process32first", "process32next"},
      {"createtoolhelp32snapshot", "process32firstw", "process32nextw"}], 5.0),
]

def match_behaviors(api_names):
    """Return [(behaviour, points, matched_set)] for normalized API names."""
    names = set(api_names)
    out = []
    for behav, alternatives, pts in BEHAVIOR_COMBOS:
        for alt in alternatives:
            if alt <= names:
                out.append((behav, pts, alt))
                break
    return out


# ---------------------------------------------------------------------------
# Crypto / hashing / compression constants
# ---------------------------------------------------------------------------
# algorithm -> set of 32-bit constants. A function matches when it uses at
# least `CRYPTO_MIN_HITS[algo]` distinct constants from the set (as
# immediates or as the first dwords of a referenced table).
CRYPTO_CONSTANTS = {
    "MD5": {0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE, 0xF57C0FAF, 0x4787C62A,
            0xA8304613, 0xFD469501},
    "SHA-1": {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0,
              0x5A827999, 0x6ED9EBA1, 0x8F1BBCDC, 0xCA62C1D6},
    "SHA-256": {0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F,
                0x9B05688C, 0x1F83D9AB, 0x5BE0CD19, 0x428A2F98, 0x71374491,
                0xB5C0FBCF, 0xE9B5DBA5},
    "AES": {0xC66363A5, 0xF87C7C84, 0xEE777799, 0xF67B7B8D,  # Te0
            0xA56363C6, 0x847C7CF8, 0x997777EE, 0x8D7B7BF6,  # Te0 (other endianness)
            0x7B777C63, 0xC56F6BF2, 0x2B670130, 0x76ABD7FE,  # S-box as dwords
            0x51F4A750, 0x7E416553},                         # Td0
    "TEA/XTEA": {0x9E3779B9, 0x61C88647, 0xC6EF3720},
    "CRC32": {0xEDB88320, 0x04C11DB7, 0x77073096, 0xEE0E612C, 0x990951BA},
    "ChaCha/Salsa": {0x61707865, 0x3320646E, 0x79622D32, 0x6B206574},
    "Blowfish": {0x243F6A88, 0x85A308D3, 0x13198A2E, 0x03707344},
    "MurmurHash": {0xCC9E2D51, 0x1B873593, 0xE6546B64, 0x85EBCA6B, 0xC2B2AE35},
    "FNV-1a": {0x811C9DC5, 0x01000193},
    "SipHash/xxHash": {0x9E3779B1, 0x85EBCA77, 0xC2B2AE3D, 0x27D4EB2F, 0x165667B1},
    "zlib/Adler": {0x0000FFF1},
}

CRYPTO_MIN_HITS = {
    "MD5": 2, "SHA-1": 3, "SHA-256": 2, "AES": 2, "TEA/XTEA": 1, "CRC32": 1,
    "ChaCha/Salsa": 2, "Blowfish": 2, "MurmurHash": 2, "FNV-1a": 2,
    "SipHash/xxHash": 2, "zlib/Adler": 1,
}

# byte signatures searched in referenced data (first bytes of a table)
CRYPTO_BYTE_SIGNATURES = {
    "AES": bytes([0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5]),
    "AES (inverse)": bytes([0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38]),
    "ChaCha/Salsa": b"expand 32-byte k",
    "ChaCha/Salsa (16)": b"expand 16-byte k",
    "Base64": b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "CRC32": bytes([0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77]),
    "DES": bytes([0x39, 0x31, 0x29, 0x21, 0x19, 0x11, 0x09, 0x01]),
}


def match_crypto_constants(values):
    """Return {algorithm: sorted list of hits} for a collection of integers."""
    vals = {v & 0xFFFFFFFF for v in values if isinstance(v, int)}
    found = {}
    for algo, consts in CRYPTO_CONSTANTS.items():
        hits = vals & consts
        if len(hits) >= CRYPTO_MIN_HITS[algo]:
            found[algo] = sorted(hits)
    return found


def match_crypto_bytes(blob):
    """Return the names of byte signatures that occur at the start of `blob`."""
    if not blob:
        return []
    out = []
    for algo, sig in CRYPTO_BYTE_SIGNATURES.items():
        if blob.startswith(sig):
            out.append(algo.split(" (")[0])
    return out


# ---------------------------------------------------------------------------
# String patterns
# ---------------------------------------------------------------------------
# kind -> (regex, points per hit, cap)
STRING_PATTERNS = {
    "url": (re.compile(r"\b(?:https?|ftp|wss?)://[^\s\"']{3,}", re.I), 4.0, 12.0),
    "ip": (re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?::\d{1,5})?\b"), 4.0, 8.0),
    "credential": (re.compile(r"pass(?:word|wd)?|secret|token|api[_-]?key|private key|BEGIN (?:RSA|EC|OPENSSH|PRIVATE)|credential|login", re.I), 6.0, 12.0),
    "shell": (re.compile(r"cmd(?:\.exe)?\s*/c|/bin/(?:ba)?sh|powershell|rundll32|regsvr32|schtasks|vssadmin|bcdedit|chmod\s+\+x|wget\s|curl\s", re.I), 6.0, 12.0),
    "persistence": (re.compile(r"\\CurrentVersion\\Run|\\Services\\|crontab|/etc/init\.d|LaunchAgents|\\Startup\\", re.I), 6.0, 12.0),
    "format-spec": (re.compile(r"%(?:\d+\$)?[-+ #0]*\d*(?:\.\d+)?(?:hh|h|ll|l|z|j|t)?[sSnxXp]"), 1.0, 3.0),
    "error": (re.compile(r"\b(?:error|failed|invalid|denied|overflow|corrupt)\b", re.I), 0.5, 2.0),
    "path": (re.compile(r"(?:[A-Za-z]:\\|/(?:etc|tmp|proc|dev|var|usr)/)[^\s\"']+"), 1.0, 4.0),
    "base64-blob": (re.compile(r"^[A-Za-z0-9+/]{24,}={0,2}$"), 2.0, 6.0),
}


def classify_string(s):
    """Return the list of pattern kinds that match string `s`."""
    if not s:
        return []
    return [kind for kind, (rx, _p, _c) in STRING_PATTERNS.items() if rx.search(s)]
