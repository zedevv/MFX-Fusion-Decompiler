"""
Loads an .mfx inside an x86 emulator, it asks it for its conditions, actions and expressions
the way Fusion also does, and writes a Visual Studio project from the answers. Windows calls are
imitated, so the extension's code never runs on a real machine.
"""
import os
import re
import struct
import sys

STACK, HEAP, STUBS, STOP = 0x7F000000, 0x30000000, 0x70000000, 0x60000000
STACK_SIZE, HEAP_SIZE = 0x100000, 0x2000000
KINDS = ("Condition", "Action", "Expression")
PREFIX = ("Cnd", "Act", "Exp")

RUNTIME = set("""CreateRunObject DestroyRunObject HandleRunObject DisplayRunObject PauseRunObject
ContinueRunObject GetRunObjectDataSize GetRunObjectSurface GetRunObjectCollisionMask SaveRunObject
LoadRunObject WindowProc StartApp EndApp StartFrame EndFrame GetDebugTree GetDebugItem EditDebugItem
GetRunObjectFont SetRunObjectFont GetRunObjectTextColor SetRunObjectTextColor""".split())
GENERAL = set("""Initialize Free GetInfos GetObjInfos LoadObject UnloadObject GetDependencies
GetRegID UsesFile CreateFromFile GetFilters GetHelpFileName""".split())


def role(name):
    if name in RUNTIME or re.match(r"(Cnd|Act|Exp)\d+(_|$)", name):
        return "Runtime"
    return "General" if name in GENERAL else "Edittime"


def c_string(text):
    out = []
    for b in text.encode("cp1252", "replace"):
        ch = chr(b)
        if ch in '"\\?':
            out.append("\\" + ch)
        elif 32 <= b < 127:
            out.append(ch)
        else:
            out.append("\\%03o" % b)
    return '"' + "".join(out) + '"'


def identifier(text):
    """'%o: Set size to (%0, %1)' -> 'SetSizeTo'."""
    text = re.sub(r"%[a-z0-9]", " ", text).replace("'", "")
    words = re.findall(r"[A-Za-z0-9]+", text)
    while words and words[0].isdigit():
        words = words[1:]
    if words:
        words[0] = words[0].lstrip("0123456789") or words[0]
    return "".join(w[:1].upper() + w[1:] for w in words)[:48]


class Machine:
    def __init__(self, path):
        import pefile
        from unicorn import Uc, UC_ARCH_X86, UC_MODE_32, UC_HOOK_CODE

        self.pe = pe = pefile.PE(path)
        if pe.FILE_HEADER.Machine != 0x14C:
            raise SystemExit("Only 32-bit .mfx files are supported.")
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFFF) & ~0xFFFF
        self.uc = uc = Uc(UC_ARCH_X86, UC_MODE_32)
        uc.mem_map(0, 0x10000)
        uc.mem_map(self.base, self.size)
        uc.mem_write(self.base, pe.header[:0x1000])
        for s in pe.sections:
            data = s.get_data()[: s.Misc_VirtualSize or None]
            uc.mem_write(self.base + s.VirtualAddress, data)
        uc.mem_map(STACK, STACK_SIZE)
        uc.mem_map(HEAP, HEAP_SIZE)
        uc.mem_map(STUBS, 0x10000)
        uc.mem_map(STOP, 0x1000)
        uc.mem_write(STUBS, b"\xC3" * 0x10000)

        self.exports = {}
        for s in pe.DIRECTORY_ENTRY_EXPORT.symbols:
            if s.name and re.fullmatch(rb"[A-Za-z_]\w*", s.name):
                self.exports[s.name.decode()] = self.base + s.address
        self.imports = []
        self.dlls = []
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            dll = entry.dll.decode("ascii", "replace")
            self.dlls.append(dll)
            for imp in entry.imports:
                name = imp.name.decode() if imp.name else "%s#%d" % (dll, imp.ordinal)
                uc.mem_write(imp.address, struct.pack("<I", STUBS + 4 * len(self.imports)))
                self.imports.append(name)
        self.strings = self._string_table()
        self.next, self.sizes, self.tls, self.error = HEAP + 16, {}, {}, None
        self.fixed = {}
        uc.hook_add(UC_HOOK_CODE, self._on_import, begin=STUBS, end=STUBS + 0xFFFF)

    # ---- memory -------------------------------------------------------------
    def u8(self, a):
        return self.uc.mem_read(a, 1)[0]

    def u16(self, a):
        return struct.unpack("<H", self.uc.mem_read(a, 2))[0]

    def u32(self, a):
        return struct.unpack("<I", self.uc.mem_read(a, 4))[0]

    def put32(self, a, v):
        self.uc.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

    def cstr(self, a, limit=2048):
        out = b""
        while a and len(out) < limit:
            c = bytes(self.uc.mem_read(a + len(out), 1))
            if c == b"\0":
                break
            out += c
        return out.decode("cp1252", "replace")

    def alloc(self, n):
        a = self.next
        self.next = (a + max(n, 1) + 31) & ~15
        if self.next >= HEAP + HEAP_SIZE:
            raise RuntimeError("The extension asked for too much memory.")
        self.uc.mem_write(a, b"\0" * max(n, 1))
        self.sizes[a] = n
        return a

    def text(self, value):
        if value not in self.fixed:
            data = value.encode("cp1252") + b"\0"
            self.fixed[value] = self.alloc(len(data) + 2)
            self.uc.mem_write(self.fixed[value], data)
        return self.fixed[value]

    def write_text(self, buf, value, size):
        data = value.encode("cp1252", "replace")[: max(size - 1, 0)]
        if buf and size > 0:
            self.uc.mem_write(buf, data + b"\0")
        return len(data)

    def _string_table(self):
        table = {}
        root = getattr(self.pe, "DIRECTORY_ENTRY_RESOURCE", None)
        for t in root.entries if root else []:
            if t.id != 6:
                continue
            for block in t.directory.entries:
                d = block.directory.entries[0].data.struct
                raw, p = self.pe.get_data(d.OffsetToData, d.Size), 0
                for i in range(16):
                    if p + 2 > len(raw):
                        break
                    n = struct.unpack_from("<H", raw, p)[0]
                    p += 2
                    if n:
                        table[(block.id - 1) * 16 + i] = raw[p : p + 2 * n].decode("utf-16le", "replace")
                    p += 2 * n
        return table

    # ---- imitated Windows and C runtime calls ---------------------------------
    def _on_import(self, uc, address, size, user):
        from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ESP, UC_X86_REG_EIP

        try:
            index = (address - STUBS) // 4
            name = self.imports[index]
            esp = uc.reg_read(UC_X86_REG_ESP)
            arg = lambda i: self.u32(esp + 4 + 4 * i)
            count, result = self.api(name, arg)
            uc.reg_write(UC_X86_REG_EAX, result & 0xFFFFFFFF)
            uc.reg_write(UC_X86_REG_EIP, self.u32(esp))
            uc.reg_write(UC_X86_REG_ESP, esp + 4 + 4 * count)
        except Exception as e:  # report it from call(), not from inside the hook
            self.error = e
            uc.emu_stop()

    def api(self, name, a):
        """Returns (arguments this function removes from the stack, return value)."""
        constants = {
            # name: (stack arguments, value)
            "GetLastError": (0, 0), "SetLastError": (1, 0), "GetACP": (0, 1252), "GetOEMCP": (0, 437),
            "IsValidCodePage": (1, 1), "IsDebuggerPresent": (0, 0), "IsProcessorFeaturePresent": (1, 0),
            "IsBadReadPtr": (2, 0), "IsBadWritePtr": (2, 0), "IsBadCodePtr": (1, 0),
            "SetUnhandledExceptionFilter": (1, 0), "UnhandledExceptionFilter": (1, 0),
            "InitializeCriticalSection": (1, 0), "InitializeCriticalSectionAndSpinCount": (2, 1),
            "InitializeCriticalSectionEx": (3, 1), "EnterCriticalSection": (1, 0),
            "LeaveCriticalSection": (1, 0), "DeleteCriticalSection": (1, 0),
            "GetCurrentProcess": (0, -1), "GetCurrentProcessId": (0, 1000), "GetCurrentThreadId": (0, 1),
            "GetTickCount": (0, 100000), "Sleep": (1, 0), "SetHandleCount": (1, 32), "GetStdHandle": (1, 0),
            "GetFileType": (1, 0), "FreeEnvironmentStringsA": (1, 1), "FreeEnvironmentStringsW": (1, 1),
            "HeapCreate": (3, 1), "HeapDestroy": (1, 1), "GetProcessHeap": (0, 1), "HeapFree": (3, 1),
            "VirtualFree": (3, 1), "LocalFree": (1, 0), "GlobalFree": (1, 0), "GetProcAddress": (2, 0),
            "LoadLibraryA": (1, 0x11110000), "LoadLibraryW": (1, 0x11110000),
            "GetEnvironmentVariableA": (3, 0), "DisableThreadLibraryCalls": (1, 1),
            "InitializeSListHead": (1, 0), "TlsFree": (1, 1), "LoadMenuA": (2, 0), "DestroyMenu": (1, 1),
        }
        if name in constants:
            return constants[name]
        if name in ("GetModuleHandleA", "GetModuleHandleW"):
            return 1, self.base if a(0) == 0 else 0x11110000
        if name in ("EncodePointer", "DecodePointer"):
            return 1, a(0)
        if name == "HeapAlloc":
            return 3, self.alloc(a(2))
        if name in ("LocalAlloc", "GlobalAlloc"):
            return 2, self.alloc(a(1))
        if name == "VirtualAlloc":
            return 4, a(0) or ((self.alloc(a(1) + 0x10000) + 0xFFFF) & ~0xFFFF)
        if name == "HeapReAlloc":
            new = self.alloc(a(3))
            keep = min(self.sizes.get(a(2), 0), a(3))
            if keep:
                self.uc.mem_write(new, bytes(self.uc.mem_read(a(2), keep)))
            return 4, new
        if name == "HeapSize":
            return 3, self.sizes.get(a(2), 0)
        if name in ("TlsAlloc", "FlsAlloc"):
            self.tls[len(self.tls) + 1] = 0
            return (0 if name == "TlsAlloc" else 1), len(self.tls)
        if name == "TlsSetValue":
            self.tls[a(0)] = a(1)
            return 2, 1
        if name == "TlsGetValue":
            return 1, self.tls.get(a(0), 0)
        if name in ("InterlockedIncrement", "InterlockedDecrement"):
            v = self.u32(a(0)) + (1 if name.endswith("Increment") else -1)
            self.put32(a(0), v)
            return 1, v
        if name in ("GetSystemTimeAsFileTime", "QueryPerformanceCounter"):
            self.uc.mem_write(a(0), struct.pack("<Q", 0x01D0000000000000))
            return 1, 1
        if name in ("GetStartupInfoA", "GetStartupInfoW"):
            self.uc.mem_write(a(0), struct.pack("<I", 68) + b"\0" * 64)
            return 1, 0
        if name in ("GetCommandLineA", "GetCommandLineW"):
            return 0, self.text("fusion.exe")
        if name in ("GetEnvironmentStrings", "GetEnvironmentStringsA", "GetEnvironmentStringsW"):
            return 0, self.text("\0\0")
        if name in ("GetModuleFileNameA", "GetModuleFileNameW"):
            path = "C:\\extension.mfx"
            if name.endswith("W"):
                self.uc.mem_write(a(1), (path + "\0").encode("utf-16le"))
                return 3, len(path)
            return 3, self.write_text(a(1), path, a(2))
        if name in ("GetVersion",):
            return 0, 0x0A280105
        if name in ("GetVersionExA", "GetVersionExW"):
            self.uc.mem_write(a(0) + 4, struct.pack("<IIII", 5, 1, 2600, 2))
            return 1, 1
        if name == "GetCPInfo":
            self.uc.mem_write(a(1), struct.pack("<I", 1) + b"?\0" + b"\0" * 12)
            return 2, 1
        if name in ("GetStringTypeW", "GetStringTypeA"):
            count, chars, out = (4, a(2), a(3)) if name.endswith("W") else (5, a(3), a(4))
            n = chars if chars < 0x10000 else 1
            self.uc.mem_write(out, b"\0" * 2 * n)
            return count, 1
        if name in ("LCMapStringW", "LCMapStringA"):
            src, n, dst, room = a(2), a(3), a(4), a(5)
            wide = 2 if name.endswith("W") else 1
            n = 1 if n >= 0x10000 else n
            if dst and room:
                self.uc.mem_write(dst, bytes(self.uc.mem_read(src, min(n, room) * wide)))
            return 6, n
        if name == "MultiByteToWideChar":
            src, n, dst, room = a(2), a(3), a(4), a(5)
            raw = bytes(self.uc.mem_read(src, n)) if n < 0x10000 else self.cstr(src).encode("cp1252") + b"\0"
            if room:
                self.uc.mem_write(dst, raw.decode("cp1252", "replace")[:room].encode("utf-16le"))
            return 6, len(raw)
        if name == "WideCharToMultiByte":
            src, n, dst, room = a(2), a(3), a(4), a(5)
            if n >= 0x10000:
                n = 0
                while self.u16(src + 2 * n):
                    n += 1
                n += 1
            raw = bytes(self.uc.mem_read(src, 2 * n)).decode("utf-16le", "replace").encode("cp1252", "replace")
            if room:
                self.uc.mem_write(dst, raw[:room])
            return 8, len(raw)
        if name == "LoadStringA":
            return 4, self.write_text(a(2), self.strings.get(a(1) & 0xFFFF, ""), a(3))
        if name == "lstrlenA":
            return 1, len(self.cstr(a(0)))
        if name == "lstrcpynA":
            self.write_text(a(0), self.cstr(a(1)), a(2) if a(2) < 0x10000 else a(2) & 0xFFFF)
            return 3, a(0)
        if name == "lstrcpyA":
            self.write_text(a(0), self.cstr(a(1)), 0x10000)
            return 2, a(0)

        # C runtime DLLs (newer extensions). These are cdecl: the caller cleans the stack.
        if name in ("malloc", "??2@YAPAXI@Z", "??_U@YAPAXI@Z"):
            return 0, self.alloc(a(0))
        if name == "calloc":
            return 0, self.alloc(a(0) * a(1))
        if name == "realloc":
            new = self.alloc(a(1))
            keep = min(self.sizes.get(a(0), 0), a(1))
            if keep:
                self.uc.mem_write(new, bytes(self.uc.mem_read(a(0), keep)))
            return 0, new
        if name in ("memcpy", "memmove"):
            if a(2):
                self.uc.mem_write(a(0), bytes(self.uc.mem_read(a(1), a(2))))
            return 0, a(0)
        if name == "memset":
            if a(2):
                self.uc.mem_write(a(0), bytes([a(1) & 255]) * a(2))
            return 0, a(0)
        if name == "strlen":
            return 0, len(self.cstr(a(0)))
        if name == "strcpy_s":
            self.write_text(a(0), self.cstr(a(2)), a(1))
            return 0, 0
        if name == "strncpy_s":
            self.write_text(a(0), self.cstr(a(2))[: a(3) if a(3) != 0xFFFFFFFF else None], a(1))
            return 0, 0
        if name in ("free", "??3@YAXPAX@Z", "??_V@YAXPAX@Z", "??3@YAXPAXI@Z", "_initterm", "_initterm_e"):
            if name.startswith("_initterm"):
                self.pending = (a(0), a(1))
                raise RuntimeError("initterm")
            return 0, 0
        if name in ("_initialize_onexit_table", "_register_onexit_function", "_crt_atexit", "atexit",
                    "_seh_filter_dll", "_configure_narrow_argv", "_initialize_narrow_environment",
                    "_execute_onexit_table", "_cexit", "__std_type_info_destroy_list", "_purecall", "__dllonexit",
                    "_onexit", "_lock", "_unlock", "_callnewh", "_invalid_parameter_noinfo"):
            return 0, 0
        raise SystemExit("The extension called %s while loading, which this reader can't imitate yet." % name)

    # ---- running ---------------------------------------------------------------
    def call(self, address, *args):
        from unicorn import UcError
        from unicorn.x86_const import UC_X86_REG_EAX, UC_X86_REG_ESP, UC_X86_REG_EIP, UC_X86_REG_EBP

        esp = STACK + STACK_SIZE - 0x2000
        for v in reversed((STOP,) + args):
            esp -= 4
            self.put32(esp, v)
        self.uc.reg_write(UC_X86_REG_ESP, esp)
        self.uc.reg_write(UC_X86_REG_EBP, 0)
        self.error = None
        try:
            self.uc.emu_start(address, STOP, count=20_000_000)
        except UcError as e:
            raise RuntimeError("Stopped at %x: %s" % (self.uc.reg_read(UC_X86_REG_EIP), e))
        if self.error:
            raise self.error
        if self.uc.reg_read(UC_X86_REG_EIP) != STOP:
            raise RuntimeError("Gave up: the function at %x never returned." % address)
        return self.uc.reg_read(UC_X86_REG_EAX)

    def load(self):
        """Runs the DLL entry point: C runtime start-up, the static objects, then DllMain."""
        entry = self.base + self.pe.OPTIONAL_HEADER.AddressOfEntryPoint
        if any(n.startswith("_initterm") for n in self.imports):
            self._load_dynamic_crt()
        else:
            if not self.call(entry, self.base, 1, 0):
                raise RuntimeError("The extension refused to load (DllMain returned 0).")

    def _load_dynamic_crt(self):
        # With a C runtime DLL the start-up code hands tables of initialisers to _initterm.
        # Imitating _initterm means running those, so do it outside the hook and then resume.
        real_api = self.api
        tables = []

        def collect(name, a):
            if name.startswith("_initterm"):
                tables.append((a(0), a(1)))
                return 0, 0
            return real_api(name, a)

        self.api = collect
        self.call(self.base + self.pe.OPTIONAL_HEADER.AddressOfEntryPoint, self.base, 1, 0)
        for first, last in tables:
            for p in range(first, last, 4):
                if self.u32(p):
                    self.call(self.u32(p))
        self.api = real_api
        self.call(self.base + self.pe.OPTIONAL_HEADER.AddressOfEntryPoint, self.base, 1, 0) if not tables else None

    def follow(self, address):
        """Skips 'jmp elsewhere' stubs."""
        for _ in range(4):
            if self.base <= address < self.base + self.size - 5 and self.u8(address) == 0xE9:
                address += 5 + struct.unpack("<i", self.uc.mem_read(address + 1, 4))[0]
        return address


def read_tables(m):
    """Asks for everything Fusion would ask for."""
    for needed in ("GetRunObjectInfos", "GetConditionInfos", "GetActionInfos", "GetExpressionInfos"):
        if needed not in m.exports:
            raise SystemExit("Not a Fusion extension with editor support: %s is missing." % needed)
    m.load()
    mv, info, buf = m.alloc(0x1000), m.alloc(0x200), m.alloc(0x800)
    m.call(m.exports["GetRunObjectInfos"], mv, info)
    object_info = {
        "editDataSize": m.u16(info + 0x12), "editFlags": m.u32(info + 0x14),
        "priority": m.u8(info + 0x18), "editPrefs": m.u16(info + 0x1A),
        "identifier": m.u32(info + 0x1C), "version": m.u16(info + 0x20),
    }

    def ask(export, *args):
        if export not in m.exports:
            return ""
        m.uc.mem_write(buf, b"\0" * 0x800)
        m.call(m.exports[export], mv, *(args + (buf, 0x400)))
        return m.cstr(buf)

    tables = []
    for k, kind in enumerate(KINDS):
        jumps, count = m.u32(info + 4 * k), m.u16(info + 0x0C + 2 * k)
        if count > 4000:
            raise RuntimeError("Unreadable %s table (count %d)." % (kind.lower(), count))
        entries, used = [], set()
        for i in range(count):
            p = m.call(m.exports["Get%sInfos" % kind], mv, i)
            if not p:
                continue
            code, flags, n = m.u16(p), m.u16(p + 2), min(m.u16(p + 4), 16)
            e = {
                "code": code, "flags": flags,
                "types": [m.u16(p + 6 + 2 * j) for j in range(n)],
                "titles": [m.u16(p + 6 + 2 * n + 2 * j) for j in range(n)],
                "text": ask("Get%sString" % kind, i),
                "address": m.follow(m.u32(jumps + 4 * i)) if jumps else 0,
            }
            title_fn = "GetExpressionParam" if k == 2 else "Get%sTitle" % kind
            e["params"] = [ask(title_fn, code, j) for j in range(n)]
            name = "%s%d" % (PREFIX[k], i)
            word = identifier(e["text"])
            e["name"] = name + "_" + word if word else name
            entries.append(e)
        tables.append(entries)
    if "GetRunObjectDataSize" in m.exports:
        try:
            size = m.call(m.exports["GetRunObjectDataSize"], mv, m.alloc(0x1000))
            object_info["rundata"] = size if 0 < size < 0x100000 else 0
        except RuntimeError:
            pass
    return object_info, tables


TYPE_NAMES = {0: {22: "number", 23: "comparison", 45: "string"}, 2: {1: "number", 2: "string"}}


def write_list(path, tables, exports):
    with open(path, "w", encoding="utf-8") as f:
        for k, entries in enumerate(tables):
            f.write("%ss (%d)\n" % (KINDS[k], len(entries)))
            names = TYPE_NAMES[2 if k == 2 else 0]
            for i, e in enumerate(entries):
                params = ", ".join(
                    (t + ": " if t else "") + names.get(kind, "type %d" % kind)
                    for t, kind in zip(e["params"], e["types"]))
                f.write("  %3d  %-60s routine %08x%s\n" % (i, e["text"], e["address"], "  [" + params + "]" if params else ""))
            f.write("\n")


def write_names(path, tables, exports, follow, rundata):
    """'address name' lines in the form MFXFD's Ghidra script reads."""
    seen = {}
    for entries in tables:
        for e in entries:
            if e["address"]:
                seen.setdefault(e["address"], e["name"])
    for name, address in sorted(exports.items()):
        seen.setdefault(follow(address), name)
    with open(path, "w") as f:
        if rundata:
            f.write("rundata %d\n" % rundata)
        for address, name in sorted(seen.items()):
            f.write("%x %s\n" % (address, name))


def arg_count(m, address):
    import capstone

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    address = m.follow(address)
    room = max(0, min(0x1000, m.base + m.size - address))
    for ins in md.disasm(bytes(m.uc.mem_read(address, room)), address):
        if ins.mnemonic == "ret":
            return min(int(ins.op_str or "0", 0) // 4, 12)
    return 0


def res_id(entry):
    """A resource type or name as a .res file stores it: a number, or UTF-16 text."""
    if entry.name is None:
        return struct.pack("<HH", 0xFFFF, entry.id)
    return str(entry.name).encode("utf-16-le") + b"\0\0"


def res_record(kind, name, lang, data):
    ids = kind + name
    ids += b"\0" * (-len(ids) % 4)
    info = struct.pack("<IHHII", 0, 0x1030, lang, 0, 0)
    head = struct.pack("<II", len(data), 8 + len(ids) + len(info)) + ids + info
    return head + data + b"\0" * (-len(data) % 4)


def write_resources(m, project, name):
    """Resources go straight into a compiled .res, byte for byte, because rc.exe reads some
    types (16 is version info) as script, not as a file. String tables are written as text."""
    records = [struct.pack("<IIHHHH16x", 0, 32, 0xFFFF, 0, 0xFFFF, 0)]  # .res file signature
    root = getattr(m.pe, "DIRECTORY_ENTRY_RESOURCE", None)
    for t in root.entries if root else []:
        if t.id == 6:
            continue
        for r in t.directory.entries:
            for lang in r.directory.entries:
                d = lang.data.struct
                data = m.pe.get_data(d.OffsetToData, d.Size)
                records.append(res_record(res_id(t), res_id(r), lang.id, data))
    with open(os.path.join(project, "original.res"), "wb") as f:
        f.write(b"".join(records))

    lines = ["// Generated by MFXFD Recover. Other resources are in original.res.", ""]
    if m.strings:
        lines += ["STRINGTABLE", "BEGIN"]
        for key, value in sorted(m.strings.items()):
            body = c_string(value)[1:-1].replace('\\"', '""')
            lines.append('    %d, "%s"' % (key, body))
        lines.append("END")
    with open(os.path.join(project, name + ".rc"), "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")


HEADER = "// Generated by MFXFD Recover from %s.\n"
STUB_TYPES = (("long", "void* rd, long p1, long p2"), ("short", "void* rd, long p1, long p2"),
              ("long", "void* rd, long p1"))


def write_sources(m, project, source_name, object_info, tables):
    files = {r: [HEADER % source_name, "// Empty bodies: fill them in using pseudocode/.\n",
                 '#define WIN32_LEAN_AND_MEAN\n#include <windows.h>\n'] for r in ("Runtime", "Edittime", "General")}
    files["Runtime"].append('#include "Aces.h"\n\n')
    aces = [HEADER % source_name, "#pragma once\n"]
    for k, entries in enumerate(tables):
        result, args = STUB_TYPES[k]
        for e in entries:
            aces.append("%s __stdcall %s(%s);\n" % (result, e["name"], args))
            comment = e["text"].replace("\r", " ").replace("\n", " ").rstrip("\\")
            files["Runtime"].append("// %s\n%s __stdcall %s(%s)\n{\n    return 0;\n}\n\n"
                                    % (comment, result, e["name"], args))

    # The questions Fusion asks are answered from the recovered tables.
    made = ["GetRunObjectInfos"]
    t = [HEADER % source_name, "// The recovered tables, and the functions Fusion reads them through.\n",
         '#define WIN32_LEAN_AND_MEAN\n#include <windows.h>\n#include "Aces.h"\n\n']
    for k, entries in enumerate(tables):
        low = PREFIX[k].lower()
        for i, e in enumerate(entries):
            values = [e["code"], e["flags"], len(e["types"])] + e["types"] + e["titles"]
            t.append("static short %sInfo%d[] = {%s};\n" % (low, i, ", ".join(
                str(v - 0x10000 if v > 0x7FFF else v) for v in values)))
            if e["params"]:
                t.append("static const char* %sParam%d[] = {%s};\n" % (low, i, ", ".join(map(c_string, e["params"]))))
        n = len(entries)
        t.append("static short* %sInfos[] = {%s};\n" % (low, ", ".join("%sInfo%d" % (low, i) for i in range(n)) or "0"))
        t.append("static const char* %sText[] = {%s};\n" % (low, ", ".join(c_string(e["text"]) for e in entries) or '""'))
        t.append("static const char** %sParams[] = {%s};\n" % (
            low, ", ".join("%sParam%d" % (low, i) if e["params"] else "0" for i, e in enumerate(entries)) or "0"))
        t.append("static void* %sJumps[] = {%s};\n\n" % (low, ", ".join("(void*)" + e["name"] for e in entries) or "0"))
    t.append("static void copy(char* out, const char* text, short room)\n"
             "{\n    if (room > 0) lstrcpynA(out, text, room);\n}\n\n")
    o = object_info
    t.append('extern "C" short __stdcall GetRunObjectInfos(void*, unsigned char* p)\n{\n'
             "    *(void**)(p + 0x00) = cndJumps;\n    *(void**)(p + 0x04) = actJumps;\n"
             "    *(void**)(p + 0x08) = expJumps;\n"
             + "".join("    *(WORD*)(p + 0x%02X) = %d;\n" % (0x0C + 2 * k, len(tables[k])) for k in range(3))
             + "    *(WORD*)(p + 0x12) = %d;\n    *(DWORD*)(p + 0x14) = 0x%X;\n    p[0x18] = %d;\n"
               "    *(WORD*)(p + 0x1A) = %d;\n    *(DWORD*)(p + 0x1C) = 0x%X;\n    *(WORD*)(p + 0x20) = %d;\n"
               "    return 1;\n}\n\n" % (o["editDataSize"], o["editFlags"], o["priority"], o["editPrefs"],
                                         o["identifier"], o["version"]))
    for k, kind in enumerate(KINDS):
        low, n = PREFIX[k].lower(), len(tables[k])
        valid = "code >= 0 && code < %d" % n
        t.append('extern "C" void* __stdcall Get%sInfos(void*, short code)\n{\n    return %s ? %sInfos[code] : 0;\n}\n\n'
                 % (kind, valid, low))
        made.append("Get%sInfos" % kind)
        string_fn = "Get%sString" % kind
        if string_fn in m.exports:
            t.append('extern "C" void __stdcall %s(void*, short code, char* out, short room)\n{\n'
                     '    copy(out, %s ? %sText[code] : "", room);\n}\n\n' % (string_fn, valid, low))
            made.append(string_fn)
        title_fn = "GetExpressionParam" if k == 2 else "Get%sTitle" % kind
        if title_fn in m.exports:
            t.append('extern "C" void __stdcall %s(void*, short code, short param, char* out, short room)\n{\n'
                     '    bool ok = %s && param >= 0 && param < %sInfos[code][2];\n'
                     '    copy(out, ok ? %sParams[code][param] : "", room);\n}\n\n' % (title_fn, valid, low, low))
            made.append(title_fn)

    for name, address in sorted(m.exports.items()):
        if name in made or name == "DllMain":
            continue
        args = ", ".join("long a%d" % (i + 1) for i in range(arg_count(m, address)))
        files[role(name)].append('extern "C" long __stdcall %s(%s)\n{\n    return 0;\n}\n\n' % (name, args))
    files["General"].append('extern "C" '"BOOL WINAPI DllMain(HINSTANCE, DWORD, LPVOID)\n{\n    return TRUE;\n}\n")

    for r, parts in files.items():
        with open(os.path.join(project, r + ".cpp"), "w") as f:
            f.write("".join(parts))
    with open(os.path.join(project, "Aces.h"), "w") as f:
        f.write("".join(aces))
    with open(os.path.join(project, "Tables.cpp"), "w") as f:
        f.write("".join(t))


def write_project(m, project, name, source_name):
    with open(os.path.join(project, name + ".def"), "w") as f:
        f.write("EXPORTS\n" + "".join("    %s\n" % n for n in sorted(m.exports)))
    imports = re.sub(r"[^\w.\- ,]", "", ", ".join(m.dlls)).replace("--", "-")
    sources = "".join('    <ClCompile Include="%s.cpp" />\n' % s for s in ("General", "Edittime", "Runtime", "Tables"))
    # A manifest already in the .rc would clash with the one the linker adds on its own.
    root = getattr(m.pe, "DIRECTORY_ENTRY_RESOURCE", None)
    has_manifest = root is not None and any(t.id == 24 for t in root.entries)
    manifest = "\n    <GenerateManifest>false</GenerateManifest>" if has_manifest else ""
    xml = """<?xml version="1.0" encoding="utf-8"?>
<!-- Generated by MFXFD Recover. This is a new project, not the author's original.
     The original .mfx imports: %(imports)s -->
<Project DefaultTargets="Build" xmlns="http://schemas.microsoft.com/developer/msbuild/2003">
  <ItemGroup Label="ProjectConfigurations">
    <ProjectConfiguration Include="Release|Win32">
      <Configuration>Release</Configuration>
      <Platform>Win32</Platform>
    </ProjectConfiguration>
  </ItemGroup>
  <Import Project="$(VCTargetsPath)\\Microsoft.Cpp.Default.props" />
  <PropertyGroup Label="Configuration">
    <ConfigurationType>DynamicLibrary</ConfigurationType>
    <PlatformToolset>$(DefaultPlatformToolset)</PlatformToolset>
  </PropertyGroup>
  <Import Project="$(VCTargetsPath)\\Microsoft.Cpp.props" />
  <PropertyGroup>
    <TargetName>%(name)s</TargetName>
    <TargetExt>.mfx</TargetExt>%(manifest)s
  </PropertyGroup>
  <ItemDefinitionGroup>
    <ClCompile>
      <RuntimeLibrary>MultiThreaded</RuntimeLibrary>
    </ClCompile>
    <Link>
      <ModuleDefinitionFile>%(name)s.def</ModuleDefinitionFile>
      <AdditionalDependencies>original.res;%%(AdditionalDependencies)</AdditionalDependencies>
    </Link>
  </ItemDefinitionGroup>
  <ItemGroup>
%(sources)s    <ClInclude Include="Aces.h" />
    <ResourceCompile Include="%(name)s.rc" />
    <None Include="%(name)s.def" />
    <None Include="pseudocode\\*.c" />
  </ItemGroup>
  <Import Project="$(VCTargetsPath)\\Microsoft.Cpp.targets" />
</Project>
""" % {"imports": imports, "name": name, "sources": sources, "manifest": manifest}
    with open(os.path.join(project, name + ".vcxproj"), "w") as f:
        f.write(xml)


def recover(mfx, out):
    name = re.sub(r"[^\w\-+]", "_", os.path.splitext(os.path.basename(mfx))[0])
    source_name = name + ".mfx"
    m = Machine(mfx)
    object_info, tables = read_tables(m)
    project = os.path.join(out, "project")
    os.makedirs(project, exist_ok=True)
    write_list(os.path.join(out, "aces.txt"), tables, m.exports)
    write_names(os.path.join(out, "names.txt"), tables, m.exports, m.follow, object_info.get("rundata", 0))
    write_sources(m, project, source_name, object_info, tables)
    write_resources(m, project, name)
    write_project(m, project, name, source_name)
    print("Conditions: %d, actions: %d, expressions: %d" % tuple(len(t) for t in tables))
    print("Wrote aces.txt, names.txt and project/%s.vcxproj" % name)


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__)
    try:
        recover(argv[1], argv[2])
    except ImportError:
        raise SystemExit("Missing packages. Run: pip install unicorn pefile capstone")
    except (RuntimeError, OSError) as e:
        raise SystemExit("Recover failed: %s" % e)


if __name__ == "__main__":
    main(sys.argv)
