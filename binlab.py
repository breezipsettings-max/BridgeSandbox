"""Program-file helpers for programs that run in the sandbox.      import binlab

Reads Windows (PE: dll exe sys ocx cpl scr drv efi winmd pyd), Linux (ELF: so) and Mac (Mach-O: dylib) files. Nothing is ever run:
the file is only read and taken apart. Attached files are in the folder in/ (the name is the file name).

    binlab.info("in/x.dll")                 header, sections, imports, exports, signature, .NET or not (a short report)
    binlab.strings("in/x.dll", min=6)       readable text inside (ASCII and UTF-16), interesting ones first
    binlab.imports("in/x.dll")              {library: [functions]}
    binlab.exports("in/x.dll")              [(name, address)]
    binlab.disasm("in/x.dll", "name", 60)   machine instructions (x86, x64, ARM, ARM64) from an export / symbol name, an address like 0x1000, or "entry"
    binlab.dotnet_types("in/x.dll")         .NET only: namespaces, types and how many methods each has
    binlab.dotnet_methods("in/x.dll", "Name")   .NET only: methods whose type or method name contains "Name" (with their signature)
    binlab.il("in/x.dll", "Type.Method")    .NET only: the IL of a method, line by line (what a decompiler starts from)
    binlab.dotnet_strings("in/x.dll")       .NET only: the text constants in the code
    binlab.dotnet_refs("in/x.dll")          .NET only: other assemblies it uses, outside calls (P/Invoke) and members it calls
    binlab.dotnet_overview("in/x.dll")      .NET only: one-call summary = types + what it uses + text constants (also named dotnet_reflect, dotnet_info)
    binlab.functions()                      prints this list of function names (use only these names)

Deeper analysis (version 2): report, functions(path), function, pseudo, cfg, callgraph, xrefs, apis, resources, sections, directories,
signature, tls, relocations, exceptions. Addresses they print are RVAs for PE files (virtual addresses for ELF).
Evidence words: OBSERVED = in the file; DECODED = read from structures or instructions; INFERRED = interpretation; UNKNOWN = not enough evidence.

Every function prints a plain report and also returns the data. Big results are cut so the output stays readable: ask for a smaller part.
It is a static reader: it shows structure and code, it does not prove what a program does.
"""
import os as _os
import sys
import re as _re
import struct as _struct

_MAX_LINES = 400
__version__ = '2.1 (2026-12-28)'     # printed by binlab.functions(): shows which copy of this file the sandbox is really running


def _need(mod):
    try:
        return __import__(mod)
    except Exception as e:  # a missing library must give a plain message, not a traceback
        raise RuntimeError('[binlab] the library "%s" is not installed on this sandbox (%s)' % (mod, e))


def _read(path):
    path = str(path)
    if not _os.path.isfile(path):
        names = []
        try:
            names = sorted(_os.listdir('in'))[:20]
        except OSError:
            pass
        raise FileNotFoundError('[binlab] file not found: %s (files in in/: %s)' % (path, ', '.join(names) or 'none'))
    with open(path, 'rb') as f:
        return f.read()


def kind(path):
    """'pe', 'elf', 'macho', 'fat' or '' (from the first bytes, not from the name)."""
    d = _read(path)[:64]
    if d[:2] == b'MZ' and len(d) >= 64:
        return 'pe'
    if d[:4] == b'\x7fELF':
        return 'elf'
    if d[:4] in (b'\xfe\xed\xfa\xce', b'\xfe\xed\xfa\xcf', b'\xce\xfa\xed\xfe', b'\xcf\xfa\xed\xfe'):
        return 'macho'
    if d[:4] in (b'\xca\xfe\xba\xbe', b'\xbe\xba\xfe\xca'):
        return 'fat'
    return ''


def _cut(lines, label='lines'):
    if len(lines) > _MAX_LINES:
        extra = len(lines) - _MAX_LINES
        return lines[:_MAX_LINES] + ['... +%d more %s (ask for a smaller part)' % (extra, label)]
    return lines


_MAX_CHARS = 17000


def _say(lines):
    text = '\n'.join(_cut(list(lines)))
    if len(text) > _MAX_CHARS:
        text = text[:_MAX_CHARS] + '\n... output cut at %d characters (ask for a smaller part; the returned data is complete)' % _MAX_CHARS
    print(text)


def _d(x):
    return x.decode('utf-8', 'replace') if isinstance(x, (bytes, bytearray)) else str(x)


# ---------------------------------------------------------------- PE
def _pe(path, fast=True):
    pefile = _need('pefile')
    return pefile.PE(data=_read(path), fast_load=fast)


def _pe_full(path):
    pe = _pe(path, fast=True)
    pe.parse_data_directories()
    return pe


def _clr(pe):
    try:
        e = pe.OPTIONAL_HEADER.DATA_DIRECTORY[14]
        return bool(e.VirtualAddress and e.Size)
    except Exception:
        return False


def imports(path):
    k = kind(path)
    out = {}
    if k == 'pe':
        pe = _pe_full(path)
        for e in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []) + getattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT', []):
            out.setdefault(_d(e.dll), []).extend(_d(i.name) if i.name else '#%d' % i.ordinal for i in e.imports)
    elif k == 'elf':
        from elftools.elf.elffile import ELFFile
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            sec = elf.get_section_by_name('.dynsym')
            needed = [t.needed for t in elf.get_section_by_name('.dynamic').iter_tags() if t.entry.d_tag == 'DT_NEEDED'] if elf.get_section_by_name('.dynamic') else []
            if sec:
                names = [s.name for s in sec.iter_symbols() if s['st_shndx'] == 'SHN_UNDEF' and s.name]
                out['(undefined symbols)'] = names
            for n in needed:
                out.setdefault(n, [])
    elif k in ('macho', 'fat'):
        out = _macho_syms(path)[1]
    else:
        raise ValueError('[binlab] not a PE, ELF or Mach-O file')
    lines = []
    for lib, fns in out.items():
        lines.append('%s [%d]: %s' % (lib, len(fns), ', '.join(fns[:80]) + (', ... +%d' % (len(fns) - 80) if len(fns) > 80 else '')))
    _say(lines or ['no imports found'])
    return out


def exports(path):
    k = kind(path)
    res = []
    if k == 'pe':
        pe = _pe_full(path)
        exp = getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None)
        if exp:
            for s in exp.symbols:
                res.append((_d(s.name) if s.name else '#%d' % s.ordinal, s.address))
    elif k == 'elf':
        from elftools.elf.elffile import ELFFile
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            for secname in ('.dynsym', '.symtab'):
                sec = elf.get_section_by_name(secname)
                if sec:
                    for s in sec.iter_symbols():
                        if s['st_shndx'] != 'SHN_UNDEF' and s.name and s['st_info']['type'] in ('STT_FUNC', 'STT_GNU_IFUNC'):
                            res.append((s.name, s['st_value']))
                    if res:
                        break
    elif k in ('macho', 'fat'):
        res = _macho_syms(path)[0]
    else:
        raise ValueError('[binlab] not a PE, ELF or Mach-O file')
    res = sorted(set(res), key=lambda x: (x[1], x[0]))
    _say(['%s  0x%X' % (n, a) for n, a in res] or ['no exports found'])
    return res


def _macho_syms(path):
    macholib = _need('macholib.MachO')
    from macholib.MachO import MachO
    m = MachO(path)
    ex, im = [], {}
    h = m.headers[0]
    for lc, cmd, data in h.commands:
        if lc.cmd in (0xC, 0x8000001C, 0x18, 0x1F) and isinstance(data, (bytes, bytearray)):
            im.setdefault(_d(data).split('\x00')[0], [])
    return ex, im


# ---------------------------------------------------------------- strings
def _found_texts(path, min=5):
    d = _read(path)[:30 * 1024 * 1024]
    out = {m.group().decode('ascii')[:200] for m in _re.finditer(rb'[\x20-\x7e]{%d,}' % min, d)}
    out.update(m.group().decode('utf-16le', 'ignore')[:200] for m in _re.finditer(rb'(?:[\x20-\x7e]\x00){%d,}' % min, d))
    return out


def strings(path, min=6, limit=300):
    d = _read(path)[:30 * 1024 * 1024]
    found = set()
    for m in _re.finditer(rb'[\x20-\x7e]{%d,}' % min, d):
        found.add(m.group().decode('ascii')[:200])
    for m in _re.finditer(rb'(?:[\x20-\x7e]\x00){%d,}' % min, d):
        found.add(m.group().decode('utf-16le', 'ignore')[:200])
    allx = [s for s in found if _re.search(r'[A-Za-z]{3}', s) and not _re.fullmatch(r'[A-Za-z0-9+/=]{60,}', s)]
    hot_re = _re.compile(r'https?://|[A-Za-z]:\\|HKEY_|SOFTWARE\\|\.(dll|exe|sys|bat|ps1|vbs|cfg|ini|log|tmp|dat|db)\b|cmd\.exe|powershell|password|token|secret|api[_-]?key|license|serial|error|fail|denied|User-Agent|SELECT |BEGIN (RSA|CERTIFICATE)', _re.I)
    hot = sorted(s for s in allx if hot_re.search(s))
    rest = sorted(s for s in allx if not hot_re.search(s))
    res = (hot + rest)[:limit]
    _say(['(%d texts found; first %d shown, interesting ones first)' % (len(allx), len(res))] + res)
    return res


# ---------------------------------------------------------------- info
def info(path):
    k = kind(path)
    L = []
    if k == 'pe':
        pe = _pe_full(path)
        oh, fh = pe.OPTIONAL_HEADER, pe.FILE_HEADER
        L.append('PE file, machine 0x%X, %d sections, %s' % (fh.Machine, fh.NumberOfSections, 'DLL' if fh.Characteristics & 0x2000 else 'program'))
        L.append('entry point RVA 0x%X, image base 0x%X, subsystem %d' % (oh.AddressOfEntryPoint, oh.ImageBase, oh.Subsystem))
        L.append('.NET managed assembly: %s' % ('YES (use dotnet_types / dotnet_methods / il)' if _clr(pe) else 'no (native code: use disasm)'))
        for s in pe.sections:
            L.append('  section %-8s va 0x%X size %d entropy %.2f' % (_d(s.Name).strip('\x00'), s.VirtualAddress, s.SizeOfRawData, s.get_entropy()))
        L.append('imports: %d libraries' % len(getattr(pe, 'DIRECTORY_ENTRY_IMPORT', [])))
        exp = getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None)
        L.append('exports: %d' % (len(exp.symbols) if exp else 0))
        try:
            vi = getattr(pe, 'FileInfo', None) or []
            for blk in vi:
                for e in blk if isinstance(blk, list) else [blk]:
                    if getattr(e, 'Key', b'') == b'StringFileInfo':
                        for st in e.StringTable:
                            for kk, vv in st.entries.items():
                                L.append('  version info %s: %s' % (_d(kk), _d(vv)))
        except Exception:
            pass
    elif k == 'elf':
        from elftools.elf.elffile import ELFFile
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            L.append('ELF %d-bit, machine %s, type %s, entry 0x%X' % (elf.elfclass, elf['e_machine'], elf['e_type'], elf['e_entry']))
            for s in elf.iter_sections():
                L.append('  section %-20s addr 0x%X size %d' % (s.name, s['sh_addr'], s['sh_size']))
    elif k in ('macho', 'fat'):
        from macholib.MachO import MachO
        m = MachO(path)
        for h in m.headers:
            L.append('Mach-O cpu type 0x%X, %d load commands' % (h.header.cputype, h.header.ncmds))
    else:
        raise ValueError('[binlab] not a PE, ELF or Mach-O file')
    _say(L)
    return L


# ---------------------------------------------------------------- machine code
def disasm(path, where='entry', count=60):
    """Machine instructions. `where` = "entry", an export/symbol name, or an address (0x...: an RVA for PE files, a virtual address for ELF)."""
    cs = _need('capstone')
    k = kind(path)
    raw = _read(path)
    code, base, arch, mode = None, 0, None, None
    if k == 'pe':
        pe = _pe_full(path)
        if _clr(pe):
            raise ValueError('[binlab] this is a .NET file: use binlab.il(path, "Type.Method") instead of disasm')
        m = pe.FILE_HEADER.Machine
        arch, mode = {0x14c: (cs.CS_ARCH_X86, cs.CS_MODE_32), 0x8664: (cs.CS_ARCH_X86, cs.CS_MODE_64), 0xaa64: (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM),
                      0x1c0: (cs.CS_ARCH_ARM, cs.CS_MODE_ARM), 0x1c4: (cs.CS_ARCH_ARM, cs.CS_MODE_THUMB)}.get(m, (None, None))
        if arch is None:
            raise ValueError('[binlab] this machine type (0x%X) is not supported for disassembly' % m)
        rva = None
        w = str(where).strip()
        if w.lower() == 'entry':
            rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        elif _re.fullmatch(r'(0x)?[0-9a-fA-F]+', w) and w.lower().startswith('0x'):
            rva = int(w, 16)
            if rva >= pe.OPTIONAL_HEADER.ImageBase:
                rva -= pe.OPTIONAL_HEADER.ImageBase
        else:
            exp = getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None)
            for s in (exp.symbols if exp else []):
                if s.name and _d(s.name) == w:
                    rva = s.address
        if rva is None:
            raise ValueError('[binlab] "%s" not found: use "entry", an export name (binlab.exports) or an address like 0x1000' % w)
        off = pe.get_offset_from_rva(rva)
        code, base = raw[off:off + 4096], pe.OPTIONAL_HEADER.ImageBase + rva
    elif k == 'elf':
        from elftools.elf.elffile import ELFFile
        with open(path, 'rb') as f:
            elf = ELFFile(f)
            mach = elf['e_machine']
            arch, mode = {'EM_X86_64': (cs.CS_ARCH_X86, cs.CS_MODE_64), 'EM_386': (cs.CS_ARCH_X86, cs.CS_MODE_32), 'EM_AARCH64': (cs.CS_ARCH_ARM64, cs.CS_MODE_ARM),
                          'EM_ARM': (cs.CS_ARCH_ARM, cs.CS_MODE_ARM)}.get(mach, (None, None))
            if arch is None:
                raise ValueError('[binlab] this machine type (%s) is not supported for disassembly' % mach)
            addr, w = None, str(where).strip()
            if w.lower() == 'entry':
                addr = elf['e_entry']
            elif w.lower().startswith('0x'):
                addr = int(w, 16)
            else:
                for secname in ('.dynsym', '.symtab'):
                    sec = elf.get_section_by_name(secname)
                    for s in (sec.iter_symbols() if sec else []):
                        if s.name == w and s['st_shndx'] != 'SHN_UNDEF':
                            addr = s['st_value']
                            break
                    if addr is not None:
                        break
            if addr is None:
                raise ValueError('[binlab] "%s" not found: use "entry", a symbol name (binlab.exports) or an address like 0x1000' % w)
            for seg in elf.iter_segments():
                if seg['p_type'] == 'PT_LOAD' and seg['p_vaddr'] <= addr < seg['p_vaddr'] + seg['p_filesz']:
                    off = seg['p_offset'] + (addr - seg['p_vaddr'])
                    code, base = raw[off:off + 4096], addr
                    break
            if code is None:
                raise ValueError('[binlab] the address 0x%X is not inside the file' % addr)
    else:
        raise ValueError('[binlab] disassembly works for PE and ELF files here (Mach-O: use info/strings)')
    md = cs.Cs(arch, mode)
    n, lines = 0, []
    for ins in md.disasm(code, base):
        lines.append('0x%X  %-24s %s %s' % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        n += 1
        if n >= int(count):
            break
    if not lines:
        lines.append('no instructions could be read at that address (data, or packed code)')
    _say(lines)
    return lines


# ---------------------------------------------------------------- .NET
def _dn(path):
    dnfile = _need('dnfile')
    pe = dnfile.dnPE(data=_read(path))
    if not getattr(pe, 'net', None) or not getattr(pe.net, 'mdtables', None):
        raise ValueError('[binlab] this is not a .NET (managed) file: use disasm instead')
    return pe


def _rows(tbl):
    try:
        return list(tbl.rows) if tbl is not None else []
    except Exception:
        return []


def _sig(m):
    try:
        return _d(m.Name.value if hasattr(m.Name, 'value') else m.Name)
    except Exception:
        return '?'


def _nm(x):
    try:
        v = x.value if hasattr(x, 'value') else x
        return _d(v) if v is not None else ''
    except Exception:
        return ''


def _types(pe):
    """[(full name, TypeDef row, [method rows])] with the methods that belong to each type."""
    td = _rows(pe.net.mdtables.TypeDef)
    md = _rows(pe.net.mdtables.MethodDef)
    out = []
    for i, t in enumerate(td):
        ml = t.MethodList
        if isinstance(ml, list):                    # newer dnfile: the exact list of this type's methods
            ms = [x.row for x in ml if x.row is not None]
        else:                                       # older dnfile: only the first index; the next type marks the end
            start = getattr(ml, 'row_index', 1)
            end = getattr(td[i + 1].MethodList, 'row_index', len(md) + 1) if i + 1 < len(td) else len(md) + 1
            ms = md[max(start - 1, 0):max(end - 1, 0)]
        ns, name = _nm(t.TypeNamespace), _nm(t.TypeName)
        out.append(((ns + '.' if ns else '') + name, t, ms))
    return out


def _us_at(pe, off):
    """The text constant at an offset of the #US heap (None if there is none)."""
    try:
        item = pe.net.user_strings.get(off)
        return None if item is None else (str(item.value or ''), item.raw_size)
    except Exception:
        return None


def dotnet_types(path):
    pe = _dn(path)
    res = [(n, len(ms)) for n, t, ms in _types(pe) if n != '<Module>']
    _say(['%s  (%d methods)' % (n, c) for n, c in res] or ['no types found'])
    return res


def dotnet_methods(path, name=''):
    pe = _dn(path)
    res = []
    for tn, t, ms in _types(pe):
        for m in ms:
            full = '%s.%s' % (tn, _sig(m))
            if not name or name.lower() in full.lower():
                res.append(full)
    _say(res or ['no method matches "%s"' % name])
    return res


def _raw_il(raw, off, limit=512):
    """The IL bytes of a method body as hex, for when dncil cannot be used. Reads the tiny or fat method header by hand."""
    try:
        b0 = raw[off]
        if b0 & 3 == 2:                                    # tiny header: the size of the code is in the top 6 bits
            size, start, kind = b0 >> 2, off + 1, 'tiny header'
        elif b0 & 3 == 3:                                  # fat header: size in 4-byte units in raw[off+1], code size at +4
            start = off + (raw[off + 1] >> 4) * 4
            size, kind = _struct.unpack('<I', raw[off + 4:off + 8])[0], 'fat header'
        else:
            return ['(the method header is not recognised)']
        code = raw[start:start + size]
        out = ['%s, %d bytes of IL%s' % (kind, size, ' (first %d shown)' % limit if size > limit else '')]
        code = code[:limit]
        for i in range(0, len(code), 16):
            out.append('IL_%04X: %s' % (i, ' '.join('%02X' % x for x in code[i:i + 16])))
        return out
    except Exception as e:
        return ['(the raw bytes could not be read: %s)' % e]


def il(path, method='', limit=400):
    """The IL of the first method whose full name ('Type.Method') contains `method`. Without a method name it lists the methods to pick from."""
    if not method:
        print('[binlab] il needs a method name, for example binlab.il(path, "Tick"). The methods in this file are:')
        return dotnet_methods(path, '')
    dncil_mod = _need('dncil')
    from dncil.clr.token import Token
    from dncil.cil.body import CilMethodBody
    from dncil.cil.error import MethodBodyFormatError
    pe = _dn(path)
    raw = _read(path)
    want = method.lower()
    found = [(tn, m) for tn, t, ms in _types(pe) for m in ms if want in ('%s.%s' % (tn, _sig(m))).lower()]
    found.sort(key=lambda x: want not in (('%s.%s' % (x[0], _sig(x[1]))).lower(), _sig(x[1]).lower()))   # exact names first
    hit = found[0] if found else None
    if len(found) > 1:
        print('[binlab] %d methods match "%s"; showing the first (give the full Type.Method name for another)' % (len(found), method))
    if not hit:
        raise ValueError('[binlab] no method named like "%s": list them with binlab.dotnet_methods(path, "part")' % method)
    tn, m = hit
    rva = getattr(m, 'Rva', 0) or 0
    if not rva:
        print('[%s.%s has no body (abstract, or an outside call)]' % (tn, _sig(m)))
        return []
    off = pe.get_offset_from_rva(rva)

    # dncil wants a reader with read_uint8(), read_int32() and so on (each gives a 1-tuple, like struct.unpack),
    # not only read/tell/seek. Use dncil's own base class when this version has one, and add any helper it lacks.
    import struct
    try:
        from dncil.cil.body.reader import CilMethodBodyReaderBase as _RBase
    except Exception:
        _RBase = object

    class Reader(_RBase):
        def __init__(self, data):
            self.d, self.o = data, 0

        def read(self, n=-1):
            b = self.d[self.o:self.o + n] if n >= 0 else self.d[self.o:]
            self.o += len(b)
            return b

        def tell(self):
            return self.o

        def seek(self, o, w=0):
            self.o = o if w == 0 else self.o + o
            return self.o

    def _mk(fmt):
        size = struct.calcsize(fmt)

        def f(self):
            b = self.read(size)
            if len(b) != size:
                raise MethodBodyFormatError('the method body ends too early')
            return struct.unpack(fmt, b)
        return f
    for _n, _f in (('int8', '<b'), ('uint8', '<B'), ('int16', '<h'), ('uint16', '<H'), ('int32', '<i'), ('uint32', '<I'),
                   ('int64', '<q'), ('uint64', '<Q'), ('single', '<f'), ('double', '<d')):
        if not callable(getattr(Reader, 'read_' + _n, None)) or getattr(getattr(Reader, 'read_' + _n), '__isabstractmethod__', False):
            setattr(Reader, 'read_' + _n, _mk(_f))
    Reader.__abstractmethods__ = frozenset()   # in case the base class marked those helpers abstract

    try:
        body = CilMethodBody(Reader(raw[off:off + 64 * 1024]))
    except MethodBodyFormatError as e:
        _say(['Raw bytes of the method body:'] + _raw_il(raw, off))
        raise ValueError('[binlab] the method body could not be read: %s' % e)
    except (AttributeError, TypeError, struct.error) as e:
        _say(['Raw bytes of the method body:'] + _raw_il(raw, off))
        raise ValueError('[binlab] the installed dncil could not read this method body (%s: %s)' % (type(e).__name__, e))
    mt = pe.net.mdtables

    owners = {}                       # id(row) -> declaring type, for MethodDef and Field
    for tname, t, ms in _types(pe):
        for x in ms:
            owners[id(x)] = tname
        fl = t.FieldList if isinstance(getattr(t, 'FieldList', None), list) else []
        for x in fl:
            owners[id(x.row)] = tname

    def full(row):
        ns, nm = _nm(getattr(row, 'TypeNamespace', '')), _nm(getattr(row, 'TypeName', ''))
        return (ns + '.' if ns else '') + nm

    def resolve(tok):
        try:
            if (tok >> 24) == 0x2B:                      # generic instantiation: show the method behind it
                row = _rows(mt.MethodSpec)[(tok & 0xFFFFFF) - 1].Method.row
                return '%s<...>' % _nm(row.Name)
            tab = {0x06: mt.MethodDef, 0x0A: mt.MemberRef, 0x01: mt.TypeRef, 0x02: mt.TypeDef, 0x04: mt.Field, 0x2B: mt.MethodSpec}.get(tok >> 24)
            rows = _rows(tab)
            row = rows[(tok & 0xFFFFFF) - 1]
            if (tok >> 24) == 0x0A:
                owner = getattr(row.Class, 'row', None)
                return '%s::%s' % (full(owner) or '(generic type)', _nm(row.Name))
            if (tok >> 24) in (0x01, 0x02):
                return full(row)
            o = owners.get(id(row))
            return (o + '::' if o else '') + _nm(getattr(row, 'Name', ''))
        except Exception:
            return '0x%08X' % tok

    # Everything below only READS attributes of dncil's objects and never assumes one exists: dncil versions differ
    # (a missing 'local_vars' already broke this once). One odd instruction never stops the listing.
    try:
        ins_list = list(getattr(body, 'instructions', None) or [])
        nloc = None
        for a in ('local_vars', 'locals', 'local_variables'):
            v = getattr(body, a, None)
            if v is not None:
                try:
                    nloc = len(v)
                except Exception:
                    pass
                break
        lines = ['%s.%s   (%d IL instructions, max stack %s%s)' % (tn, _sig(m), len(ins_list), getattr(body, 'max_stack', '?'),
                                                                   (', %d local variables' % nloc) if nloc is not None else '')]
        first = getattr(ins_list[0], 'offset', 0) if ins_list else 0     # offsets count from the first instruction, not the header
        for ins in ins_list[:int(limit)]:
            try:
                op = getattr(ins, 'operand', None)
                name = getattr(getattr(ins, 'opcode', None), 'name', '?')
                if name == 'ldstr':
                    try:
                        rid = getattr(op, 'rid', None)
                        if rid is None:
                            rid = int(getattr(op, 'value', op)) & 0xFFFFFF
                        txt = _us_at(pe, rid)[0]
                    except Exception:
                        txt = '?'
                    arg = repr(txt)[:120]
                elif isinstance(op, Token):
                    arg = resolve(int(op.value))
                elif op is None:
                    arg = ''
                elif isinstance(op, int) and (name.startswith(('br', 'beq', 'bne', 'bge', 'bgt', 'ble', 'blt', 'leave'))):
                    arg = 'IL_%04X' % (op - first)
                else:
                    arg = str(op)
                lines.append('IL_%04X: %-12s %s' % (getattr(ins, 'offset', 0) - first, name, arg))
            except Exception as e:
                lines.append('IL_%04X: (this instruction could not be shown: %s)' % (getattr(ins, 'offset', 0) or 0, type(e).__name__))
        if len(ins_list) > int(limit):
            lines.append('... +%d more instructions' % (len(ins_list) - int(limit)))
    except Exception as e:
        lines = ['[binlab] dncil read the method but its result could not be listed (%s: %s). Raw bytes of the method body instead:' % (type(e).__name__, e)]
        lines += _raw_il(raw, off)
    _say(lines)
    return lines


def dotnet_strings(path, limit=300):
    pe = _dn(path)
    res = []
    heap = getattr(pe.net, 'user_strings', None)
    off, end = 1, 0
    if heap is not None:
        end = heap.sizeof() if callable(getattr(heap, 'sizeof', None)) else 4 * 1024 * 1024
    while off < end and len(res) < 20000:          # entries follow each other: jump by each entry's size
        got = _us_at(pe, off)
        if got is None or not got[1]:
            break
        if len(got[0]) >= 3:
            res.append(got[0][:200])
        off += got[1]
    if not res:                                    # fall back to a plain scan of the file for UTF-16 text
        return strings(path, min=6, limit=limit)
    res = list(dict.fromkeys(res))[:limit]
    _say(res)
    return res


def dotnet_refs(path):
    pe = _dn(path)
    mt = pe.net.mdtables
    L = []
    asm = [_nm(r.Name) + ' ' + ('%s.%s' % (r.MajorVersion, r.MinorVersion) if hasattr(r, 'MajorVersion') else '') for r in _rows(mt.AssemblyRef)]
    L.append('ASSEMBLIES it uses: ' + (', '.join(asm) or 'none'))
    pin = []
    for r in _rows(mt.ImplMap):
        try:
            pin.append('%s -> %s!%s' % (_nm(r.MemberForwarded.row.Name), _nm(r.ImportScope.row.Name), _nm(r.ImportName)))
        except Exception:
            pass
    L.append('OUTSIDE CALLS (P/Invoke): ' + ('; '.join(pin) or 'none'))
    mem = []
    for r in _rows(mt.MemberRef):
        try:
            mem.append('%s::%s' % (_nm(r.Class.row.TypeName), _nm(r.Name)))
        except Exception:
            mem.append(_nm(r.Name))
    mem = sorted(set(mem))
    L.append('MEMBERS it calls (%d): ' % len(mem) + ', '.join(mem[:150]) + (', ... +%d' % (len(mem) - 150) if len(mem) > 150 else ''))
    _say(L)
    return L


# ---------------------------------------------------------------- overview, aliases, help
def dotnet_overview(path, strings_limit=40):
    """One call for a .NET file: its types, what it uses and its text constants (a short first look)."""
    print('== TYPES ==')
    types = dotnet_types(path)
    print('\n== USES ==')
    refs = dotnet_refs(path)
    print('\n== TEXT CONSTANTS ==')
    strs = dotnet_strings(path, limit=strings_limit)
    return {'types': types, 'refs': refs, 'strings': strs}


dotnet_reflect = dotnet_info = dotnet_summary = dotnet_overview      # names an AI tends to guess
dotnet_il = dotnet_decompile = dotnet_disasm = il_method = il_dump = il      # the IL of one method
dotnet_class = dotnet_type = dotnet_members = dotnet_method = dotnet_methods  # the methods of a type or by name

_GUIDE = [
    ('info(path)', 'short report on any program file (header, sections, imports, exports, .NET or not)'),
    ('strings(path)', 'readable text inside'),
    ('imports(path) / exports(path)', 'what it uses from other libraries / what it offers'),
    ('disasm(path, name_or_address, count)', 'machine instructions (native files)'),
    ('dotnet_overview(path)', '.NET: first look = types + what it uses + text constants'),
    ('dotnet_types(path)', '.NET: all types with their method counts'),
    ('dotnet_methods(path, "CoopNet")', '.NET: the methods of a class, or any method whose name contains the text'),
    ('il(path, "CoopNet.Tick")', '.NET: the IL code of one method (needs a method name)'),
    ('dotnet_strings(path)', '.NET: text constants in the code'),
    ('dotnet_refs(path)', '.NET: assemblies, outside calls and members it calls'),
    ('report(path)', 'START HERE: one investigation report (identity, protections, imports, resources, code)'),
    ('functions(path)', 'native x86/x64: functions found in the code, most referenced first'),
    ('function(path, name_or_address)', 'one function: size, loops, callers, calls, APIs, texts'),
    ('pseudo(path, name_or_address)', 'one function as readable pseudo-code (NOT a real decompiler)'),
    ('cfg(path, name_or_address)', 'control-flow blocks and loops of one function'),
    ('callgraph(path, name_or_address, depth)', 'tree of what a function calls'),
    ('xrefs(path, target)', 'where an address, function, import or text is used'),
    ('apis(path)', 'imported functions grouped by purpose'),
    ('resources(path, extract=False)', 'PE resources: manifest, version, string table, embedded files'),
    ('sections(path) / directories(path)', 'PE section permissions and data directories'),
    ('signature(path)', 'Authenticode certificate names (NOT verified)'),
    ('tls(path) / relocations(path) / exceptions(path)', 'TLS callbacks, relocation entries, x64 unwind table'),
]


def functions(path=None, limit=150):
    """Without a file: prints what each binlab function does. With a file: the functions found in its machine code."""
    if path is not None:
        return _list_functions(path, limit)
    print('binlab version ' + __version__)
    for sig, what in _GUIDE:
        print('binlab.%-40s %s' % (sig, what))
    return [s.split('(')[0] for s, w in _GUIDE]


# ================================================================ version 2: deeper PE reading and native code analysis
_API_GROUPS = (
    ('anti-debug / environment checks', r'^(IsDebuggerPresent|CheckRemoteDebuggerPresent|NtQueryInformationProcess|OutputDebugString|ptrace)'),
    ('process and thread control (own or other processes)', r'^(OpenProcess|ReadProcessMemory|WriteProcessMemory|VirtualAllocEx|CreateRemoteThread|QueueUserAPC|SetWindowsHookEx|NtUnmapViewOfSection|SetThreadContext|CreateToolhelp32Snapshot|Process32)'),
    ('starting programs', r'^(CreateProcess|ShellExecute|WinExec|system$|popen|execv)'),
    ('loading code', r'^(LoadLibrary|GetProcAddress|GetModuleHandle|FreeLibrary|dlopen|dlsym)'),
    ('registry', r'^Reg(Open|Create|Query|Set|Delete|Enum|Close|GetValue)'),
    ('network', r'^(WSA|socket$|connect$|send(to)?$|recv(from)?$|bind$|listen$|getaddrinfo|gethostby|Internet|Http|WinHttp|URLDownload)'),
    ('files', r'^(CreateFile|ReadFile|WriteFile|DeleteFile|CopyFile|MoveFile|FindFirstFile|FindNextFile|GetTempPath|fopen|fread|fwrite|remove$|unlink)'),
    ('encryption', r'^(Crypt|BCrypt|NCrypt)'),
    ('threads and waiting', r'^(CreateThread|_beginthread|Sleep|WaitFor|CreateMutex|CreateEvent|EnterCriticalSection|pthread_)'),
    ('memory', r'^(VirtualAlloc|VirtualProtect|HeapAlloc|HeapFree|malloc|calloc|realloc|free$|memcpy|memmove|memset|mmap|mprotect)'),
    ('windows and input', r'^(CreateWindow|MessageBox|GetAsyncKeyState|GetKeyState|SendInput|FindWindow|GetForegroundWindow|BitBlt)'),
    ('Steam', r'^Steam(API|Internal|GameServer)'),
)


def _group(name):
    for g, pat in _API_GROUPS:
        if _re.match(pat, name):
            return g
    return ''


class _Img:
    """A PE or ELF file as addresses. All addresses are RVAs for PE and virtual addresses for ELF."""

    def __init__(self, path):
        self.path, self.kind, self.raw = str(path), kind(path), _read(path)
        self.base, self.entry, self.bits, self.x86 = 0, 0, 64, False
        self.secs, self.slots, self.names, self.exports, self.pdata, self.tls, self.pointers = [], {}, {}, {}, [], [], []
        if self.kind == 'pe':
            self._load_pe()
        elif self.kind == 'elf':
            self._load_elf()
        else:
            raise ValueError('[binlab] code analysis works for PE and ELF files (Mach-O: use info / strings)')

    def _load_pe(self):
        pe = self.pe = _pe_full(self.path)
        oh = pe.OPTIONAL_HEADER
        self.base, self.entry = oh.ImageBase, oh.AddressOfEntryPoint
        self.dotnet = _clr(pe)
        m = pe.FILE_HEADER.Machine
        self.x86, self.bits = m in (0x14c, 0x8664), 64 if m in (0x8664, 0xaa64) else 32
        for x in pe.sections:
            self.secs.append((_d(x.Name).strip('\x00'), x.VirtualAddress, max(x.Misc_VirtualSize, 1), x.PointerToRawData,
                              x.SizeOfRawData, bool(x.Characteristics & 0x20000000), bool(x.Characteristics & 0x80000000)))
        for e in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []) + getattr(pe, 'DIRECTORY_ENTRY_DELAY_IMPORT', []):
            for i in e.imports:
                va = i.address
                if va is not None:
                    self.slots[va - self.base if va >= self.base else va] = '%s!%s' % (_d(e.dll), _d(i.name) if i.name else '#%d' % i.ordinal)
        exp = getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None)
        for x in (exp.symbols if exp else []):
            if x.address and not x.forwarder:
                self.exports[_d(x.name) if x.name else '#%d' % x.ordinal] = x.address
        if m == 0x8664:                                   # x64 unwind table: exact function starts and ends
            d = oh.DATA_DIRECTORY[3]
            blob = self.read(d.VirtualAddress, min(d.Size, 1200000)) if d.VirtualAddress else b''
            for i in range(0, len(blob) - 11, 12):
                b, e, u = _struct.unpack_from('<III', blob, i)
                head = self.read(u & ~3, 1)
                if b and e > b and not (head and (head[0] >> 3) & 4):   # a "chained" entry is a piece of another function
                    self.pdata.append((b, e, u))
        t = getattr(pe, 'DIRECTORY_ENTRY_TLS', None)
        if t and t.struct.AddressOfCallBacks:
            at, size = t.struct.AddressOfCallBacks - self.base, self.bits // 8
            for i in range(32):
                v = int.from_bytes(self.read(at + i * size, size), 'little')
                if not v:
                    break
                self.tls.append(v - self.base)
        for block in getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', []):   # pointers stored in data that lead into code (tables, callbacks)
            for r in block.entries:
                if r.type in (3, 10) and len(self.pointers) < 100000:
                    sec = self.sec(r.rva)
                    if sec and not sec[5]:
                        v = int.from_bytes(self.read(r.rva, 8 if r.type == 10 else 4), 'little') - self.base
                        if self.is_code(v):
                            self.pointers.append(v)

    def _load_elf(self):
        from elftools.elf.elffile import ELFFile
        from io import BytesIO
        elf = ELFFile(BytesIO(self.raw))
        self.dotnet = False
        self.bits, self.entry = elf.elfclass, elf['e_entry']
        self.x86 = elf['e_machine'] in ('EM_X86_64', 'EM_386')
        for sec in elf.iter_sections():
            if sec['sh_flags'] & 2 and sec['sh_addr']:
                nobits = sec['sh_type'] == 'SHT_NOBITS'
                self.secs.append((sec.name, sec['sh_addr'], sec['sh_size'], sec['sh_offset'], 0 if nobits else sec['sh_size'],
                                  bool(sec['sh_flags'] & 4), bool(sec['sh_flags'] & 1)))
        for sec in elf.iter_sections():
            if sec['sh_type'] in ('SHT_RELA', 'SHT_REL'):
                syms = elf.get_section(sec['sh_link'])
                for r in sec.iter_relocations():
                    if r['r_info_sym'] and hasattr(syms, 'get_symbol'):
                        n = syms.get_symbol(r['r_info_sym']).name
                        if n:
                            self.slots[r['r_offset']] = n
        for name in ('.symtab', '.dynsym'):
            sec = elf.get_section_by_name(name)
            for x in (sec.iter_symbols() if sec else []):
                if x['st_shndx'] != 'SHN_UNDEF' and x.name and x['st_info']['type'] == 'STT_FUNC' and self.is_code(x['st_value']):
                    self.names.setdefault(x['st_value'], x.name)
                    if name == '.dynsym':
                        self.exports[x.name] = x['st_value']

    def sec(self, a):
        for x in self.secs:
            if x[1] <= a < x[1] + max(x[2], x[4]):
                return x
        return None

    def is_code(self, a):
        x = self.sec(a)
        return bool(x and x[5] and a - x[1] < x[4])

    def read(self, a, n):
        x = self.sec(a)
        if not x or a - x[1] >= x[4]:
            return b''
        return self.raw[x[3] + a - x[1]:x[3] + min(a - x[1] + n, x[4])]

    def text_at(self, a):
        x = self.sec(a)
        if not x or x[5]:
            return None
        d = self.read(a, 400)
        m = _re.match(rb'((?:[\x20-\x7e\t\r\n]\x00){3,})\x00\x00', d)
        if m:
            return m.group(1).decode('utf-16le')[:120]
        m = _re.match(rb'([\x20-\x7e\t\r\n]{3,})\x00', d)
        return m.group(1).decode('ascii')[:120] if m else None


class _Func:
    def __init__(self, start):
        self.start, self.ins, self.calls, self.refs, self.unknown = start, {}, [], [], []
        self.leaders = {start}

    @property
    def size(self):
        return sum(i[1] for i in self.ins.values())


def _is_stub(f):
    """True for a function that only jumps on to an imported function (PE thunk, ELF PLT entry)."""
    real = [i for i in f.ins.values() if not i[0].startswith(('endbr', 'nop'))]
    return len(real) == 1 and len(f.calls) == 1 and f.calls[0][2] == 'import'


_CACHE = {}
_MAX_FUNCS, _MAX_INS = 4000, 500000


class _Code:
    """Finds functions by following the instructions from known starting points."""

    def __init__(self, path, seconds=150):
        import time
        cs = _need('capstone')
        from capstone import x86 as X
        self.X = X
        img = self.img = _Img(path)
        if img.dotnet:
            raise ValueError('[binlab] this is a .NET file: use dotnet_methods(path) and il(path, "Type.Method")')
        if not img.x86:
            raise ValueError('[binlab] function analysis supports x86 and x64 only (use disasm for ARM)')
        self.md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if img.bits == 64 else cs.CS_MODE_32)
        self.md.detail = True
        self.funcs, self.partial, self.count = {}, False, 0
        self.why = {}                                                  # start -> how it was found
        queue = []

        def seed(a, why):
            if a not in self.why and img.is_code(a):
                self.why[a] = why
                queue.append(a)
        for n, a in sorted(img.exports.items()):
            seed(a, 'export')
        seed(img.entry, 'entry point')
        for a in img.tls:
            seed(a, 'TLS callback')
        for a in sorted(img.names):
            seed(a, 'symbol')
        for b, e, u in img.pdata:
            seed(b, 'unwind table')
        for a in img.pointers:
            if img.read(a - 1, 1) in (b'\xcc', b'\xc3', b'\x90'):
                seed(a, 'stored pointer (less certain)')
        for x in img.secs:                                             # usual 32-bit opening after padding
            if x[5] and img.bits == 32:
                for m in _re.finditer(rb'(?<=[\xcc\xc3\x90])\x55\x8b\xec', img.raw[x[3]:x[3] + x[4]]):
                    seed(x[1] + m.start(), 'prologue pattern (less certain)')
        end_at, i = time.time() + seconds, 0
        while i < len(queue):
            if len(self.funcs) >= _MAX_FUNCS or self.count >= _MAX_INS or time.time() > end_at:
                self.partial = True
                break
            f = self._walk(queue[i])
            i += 1
            if f.ins:
                self.funcs[f.start] = f
                for _, t, how in f.calls:
                    if how in ('direct', 'tail jump') and t not in self.why:
                        seed(t, 'call target')
        self.callers = {}
        self.xref = {}
        for f in self.funcs.values():
            for at, t, how in f.calls:
                self.callers.setdefault(t, set()).add(f.start)
                self.xref.setdefault(t, []).append((f.start, at, how))
            for at, t, how in f.refs:
                self.xref.setdefault(t, []).append((f.start, at, how))

    # ---- one function
    def _mem(self, ins, op):
        """The fixed address a memory operand points at, or None."""
        X, img, m = self.X, self.img, op.mem
        if m.base == X.X86_REG_RIP:
            return ins.address + ins.size + m.disp
        if img.bits == 32 and m.disp:
            a = (m.disp & 0xFFFFFFFF) - img.base
            if img.sec(a):
                return a
        return None

    def _walk(self, start):
        X, img = self.X, self.img
        f, todo = _Func(start), [start]
        held = {}                                                       # register -> import loaded into it (same straight run)
        while todo:
            a = todo.pop()
            held = {}
            while a not in f.ins and self.count < _MAX_INS:
                if a != start and a in self.why and self.why[a] in ('export', 'unwind table', 'symbol'):
                    break                                               # ran into the next function
                got = next(self.md.disasm(img.read(a, 16), a, 1), None) if img.is_code(a) else None
                if got is None:
                    f.unknown.append((a, 'bytes could not be decoded'))
                    break
                # keep only small values: holding capstone's instruction objects used about 1 GB on a 5 MB file
                jumps = got.group(X.X86_GRP_JUMP) or got.mnemonic.startswith('loop')
                to = got.operands[0].imm if jumps and got.operands and got.operands[0].type == X.X86_OP_IMM else None
                f.ins[a] = (sys.intern(got.mnemonic), got.size, sys.intern(got.op_str), bool(jumps), bool(got.group(X.X86_GRP_RET)), to)
                self.count += 1
                nxt = a + got.size
                mn = got.mnemonic.replace('bnd ', '').replace('notrack ', '')
                ops = got.operands
                is_call = got.group(X.X86_GRP_CALL)
                is_jump = got.group(X.X86_GRP_JUMP) or mn.startswith('loop')
                for k, op in enumerate(ops):
                    if is_call or is_jump:
                        break
                    t = None
                    if op.type == X.X86_OP_MEM:
                        t = self._mem(got, op)
                    elif op.type == X.X86_OP_IMM and img.sec((op.imm & (2 ** 64 - 1)) - img.base):
                        t = (op.imm & (2 ** 64 - 1)) - img.base
                    if t is not None and img.sec(t):
                        f.refs.append((a, t, 'write' if k == 0 and op.type == X.X86_OP_MEM and mn.startswith(('mov', 'add', 'sub', 'or', 'and', 'xor', 'inc', 'dec')) else 'use'))
                if mn == 'mov' and len(ops) == 2 and ops[0].type == X.X86_OP_REG:
                    t = self._mem(got, ops[1]) if ops[1].type == X.X86_OP_MEM else None
                    if t in img.slots:
                        held[ops[0].reg] = t
                    else:
                        held.pop(ops[0].reg, None)
                if is_call or is_jump:
                    op = ops[0] if ops else None
                    target, how = None, None
                    if op is not None and op.type == X.X86_OP_IMM:
                        target, how = op.imm, 'direct'
                    elif op is not None and op.type == X.X86_OP_MEM:
                        t = self._mem(got, op)
                        if t in img.slots:
                            target, how = t, 'import'
                    elif op is not None and op.type == X.X86_OP_REG and op.reg in held:
                        target, how = held[op.reg], 'import'
                    if is_call:
                        if target is None:
                            f.unknown.append((a, 'indirect call: ' + got.op_str))
                        else:
                            f.calls.append((a, target, how))
                        held = {}
                    else:                                               # jumps
                        if how == 'direct':
                            other = target != start and target in self.why and self.why[target] != 'stored pointer (less certain)'
                            if mn == 'jmp' and other:
                                f.calls.append((a, target, 'tail jump'))
                            else:
                                f.leaders.add(target)
                                todo.append(target)
                        elif how == 'import':
                            f.calls.append((a, target, 'import'))
                        else:
                            f.unknown.append((a, 'indirect jump (switch table or pointer): ' + got.op_str))
                        if mn == 'jmp':
                            break
                        f.leaders.add(nxt)
                if got.group(X.X86_GRP_RET) or mn in ('int3', 'ud2', 'hlt'):
                    break
                if mn == 'int' and got.op_str == '0x29':                # Windows fail-fast: does not return
                    break
                a = nxt
        return f

    # ---- names
    def name(self, a):
        img = self.img
        if a in img.slots:
            return img.slots[a]
        for n, x in img.exports.items():
            if x == a:
                return n
        if a in img.names:
            return img.names[a]
        f = self.funcs.get(a)
        if f and _is_stub(f):
            return 'thunk_' + img.slots[f.calls[0][1]].split('!')[-1]
        if a == img.entry:
            return 'entry_point'
        return 'sub_%X' % a

    def apis_of(self, f):
        out = []
        for at, t, how in f.calls:
            if how == 'import':
                out.append(self.img.slots[t])
            elif t in self.funcs:
                g = self.funcs[t]
                if _is_stub(g):
                    out.append(self.img.slots[g.calls[0][1]])
        return list(dict.fromkeys(out))

    def texts_of(self, f):
        return list(dict.fromkeys(t for t in (self.img.text_at(x) for _, x, _ in f.refs) if t))

    def find(self, where):
        img, w = self.img, str(where).strip()
        a = None
        if isinstance(where, int):
            a = where
        elif w.lower() == 'entry':
            a = img.entry
        elif w.lower().startswith(('0x', 'sub_')):
            a = int(w[4:] if w.lower().startswith('sub_') else w, 16)
        elif w in img.exports:
            a = img.exports[w]
        else:
            hits = [s for s in self.funcs if self.name(s) == w] or [s for s in self.funcs if w.lower() in self.name(s).lower()]
            if hits:
                a = sorted(hits)[0]
        if a is None:
            raise ValueError('[binlab] "%s" not found: use an export name, "entry" or an address from binlab.functions(path)' % w)
        if img.base and a >= img.base:
            a -= img.base
        if a in self.funcs:
            return self.funcs[a]
        for f in self.funcs.values():
            if a in f.ins:
                print('[binlab] 0x%X is inside %s; showing that function' % (a, self.name(f.start)))
                return f
        if img.is_code(a):
            self.why.setdefault(a, 'asked for')
            f = self._walk(a)
            if f.ins:
                self.funcs[a] = f
                return f
        raise ValueError('[binlab] 0x%X is not code in this file' % a)

    # ---- blocks
    def blocks(self, f):
        """{block start: ([instruction addresses], [next block starts])}"""
        out, order = {}, sorted(f.ins)
        cur = None
        for a in order:
            if cur is None or a in f.leaders or a != prev_end:
                cur = a
                out[cur] = ([], [])
            out[cur][0].append(a)
            prev_end = a + f.ins[a][1]
        for b, (ins, nxt) in out.items():
            a = ins[-1]
            mn, size, opstr, jumps, ret, to = f.ins[a]
            mn = mn.replace('bnd ', '').replace('notrack ', '')
            if to in out:
                nxt.append(to)
            if mn != 'jmp' and not ret and mn not in ('int3', 'ud2', 'hlt') and not (mn == 'int' and opstr == '0x29'):
                if a + size in out:
                    nxt.append(a + size)
        return out

    def loops(self, f):
        """[(from block, back to block)] found by a depth-first walk."""
        bl = self.blocks(f)
        if f.start not in bl:
            return []
        back, state, stack = [], {f.start: 1}, [(f.start, iter(bl[f.start][1]))]
        while stack:
            b, it = stack[-1]
            n = next(it, None)
            if n is None:
                state[b] = 2
                stack.pop()
            elif state.get(n) == 1:
                back.append((b, n))
            elif n not in state:
                state[n] = 1
                stack.append((n, iter(bl[n][1])))
        return back


def _code(path):
    st = _os.stat(str(path))
    key = (str(path), st.st_size, st.st_mtime_ns)
    if key not in _CACHE:
        _CACHE.clear()
        _CACHE[key] = _Code(path)
    return _CACHE[key]


def _partial(c):
    return ['NOTE: analysis stopped at its size/time limit, so functions, callers and references are INCOMPLETE.'] if c.partial else []


def _list_functions(path, limit=150):
    c = _code(path)
    rows = []
    for s, f in c.funcs.items():
        rows.append({'address': s, 'name': c.name(s), 'size': f.size, 'callers': len(c.callers.get(s, ())), 'calls': len(f.calls),
                     'found_by': c.why.get(s, '?'), 'apis': c.apis_of(f)})
    rows.sort(key=lambda r: (r['found_by'] != 'export', -r['callers'], r['address']))
    L = ['%d functions found (exports first, then most called). address, name, bytes, callers, calls, how found' % len(rows)] + _partial(c)
    for r in rows[:int(limit)]:
        L.append('0x%X  %-34s %6d %4d %4d  %s%s' % (r['address'], r['name'][:60], r['size'], r['callers'], r['calls'], r['found_by'],
                                                    ('  [%s]' % ', '.join(x.split('!')[-1] for x in r['apis'][:4])) if r['apis'] else ''))
    if len(rows) > int(limit):
        L.append('... +%d more (functions(path, limit=%d))' % (len(rows) - int(limit), len(rows)))
    _say(L)
    return rows


def function(path, where='entry'):
    """Facts about one function, then a cautious interpretation."""
    c = _code(path)
    f = c.find(where)
    bl, loops = c.blocks(f), c.loops(f)
    apis, texts = c.apis_of(f), c.texts_of(f)
    callers = sorted(c.callers.get(f.start, ()))
    internal = list(dict.fromkeys(c.name(t) for _, t, how in f.calls if how != 'import'))
    L = ['FUNCTION %s at 0x%X  (found by: %s)' % (c.name(f.start), f.start, c.why.get(f.start, '?'))] + _partial(c)
    L.append('DECODED: %d instructions, %d bytes, %d blocks, %d loops' % (len(f.ins), f.size, len(bl), len(loops)))
    L.append('DECODED: called by (%d): %s' % (len(callers), ', '.join('%s (0x%X)' % (c.name(x), x) for x in callers[:15]) or 'no direct caller seen (may be called through a pointer)'))
    L.append('DECODED: calls inside the file: ' + (', '.join(internal[:30]) or 'none'))
    L.append('DECODED: imported functions it calls: ' + (', '.join(apis[:30]) or 'none seen'))
    L.append('OBSERVED: texts it refers to: ' + (', '.join(repr(t[:70]) for t in texts[:20]) or 'none'))
    notes = []
    groups = {}
    for a in apis:
        g = _group(a.split('!')[-1])
        if g:
            groups.setdefault(g, []).append(a.split('!')[-1])
    for g, fns in groups.items():
        notes.append('it has code that uses %s (%s)' % (g, ', '.join(fns[:5])))
    if loops:
        notes.append('it repeats work in %d loop(s)' % len(loops))
    if len(f.ins) <= 6 and len(f.calls) == 1:
        notes.append('it looks like a small wrapper that hands on to %s' % c.name(f.calls[0][1]))
    L.append('INFERRED: ' + ('; '.join(notes) if notes else 'nothing reliable from imports or shape; read pseudo(path, 0x%X)' % f.start))
    for at, what in f.unknown[:10]:
        L.append('UNKNOWN: 0x%X %s' % (at, what))
    L.append('NOT TESTED: nothing was run; which branches happen at run time is not known.')
    _say(L)
    return {'address': f.start, 'name': c.name(f.start), 'callers': callers, 'calls': internal, 'apis': apis, 'strings': texts,
            'blocks': len(bl), 'loops': len(loops), 'unresolved': f.unknown}


def cfg(path, where='entry'):
    c = _code(path)
    f = c.find(where)
    bl, loops = c.blocks(f), set(c.loops(f))
    L = ['CONTROL FLOW of %s: %d blocks' % (c.name(f.start), len(bl))]
    for b, (ins, nxt) in bl.items():
        mn, ops = f.ins[ins[-1]][0], f.ins[ins[-1]][2]
        to = ', '.join('0x%X%s' % (n, ' (loop back)' if (b, n) in loops else '') for n in nxt) or 'leaves'
        L.append('block 0x%X  %3d instructions  ends "%s %s"  ->  %s' % (b, len(ins), mn, ops, to))
    _say(L)
    return {b: n for b, (i, n) in bl.items()}


_JCC = {'je': '==', 'jz': '==', 'jne': '!=', 'jnz': '!=', 'jl': '<', 'jle': '<=', 'jg': '>', 'jge': '>=',
        'jb': '<u', 'jbe': '<=u', 'ja': '>u', 'jae': '>=u', 'js': '< 0', 'jns': '>= 0'}
_OPS = {'add': '+=', 'sub': '-=', 'and': '&=', 'or': '|=', 'xor': '^=', 'shl': '<<=', 'shr': '>>=', 'sar': '>>= (signed)', 'imul': '*='}


def pseudo(path, where='entry', limit=250):
    """One function rewritten line by line in a C-like form. A reading aid, NOT a decompiler: no types, no variable names."""
    c = _code(path)
    f, X, img = c.find(where), c.X, c.img
    bl = c.blocks(f)
    targets = {n for b, (i, nx) in bl.items() for n in nx if n != i[-1] + f.ins[i[-1]][1]}
    calls = {at: (t, how) for at, t, how in f.calls}

    def val(got, op, address_only=False):
        if op.type == X.X86_OP_REG:
            return got.reg_name(op.reg)
        if op.type == X.X86_OP_IMM:
            a = (op.imm & (2 ** 64 - 1)) - img.base
            t = img.text_at(a) if img.sec(a) else None
            return repr(t[:60]) if t else (str(op.imm) if -10 < op.imm < 10 else hex(op.imm))
        m = op.mem
        a = c._mem(got, op)
        if a is not None and not m.index:
            t = img.text_at(a)
            if address_only:
                return repr(t[:60]) if t else (c.name(a) if a in c.funcs or a in img.slots else '&data_%X' % a)
            return img.slots.get(a) or 'data_%X' % a
        parts = [got.reg_name(m.base)] if m.base else []
        if m.index:
            parts.append(got.reg_name(m.index) + ('*%d' % m.scale if m.scale > 1 else ''))
        if m.disp:
            parts.append(hex(m.disp))
        inner = ' + '.join(parts).replace('+ -', '- ') or '0'
        if m.segment:
            inner = got.reg_name(m.segment) + ':' + inner
        if address_only:
            return inner
        return '%s[%s]' % ({1: 'byte', 2: 'word', 4: 'dword', 8: 'qword'}.get(op.size, ''), inner)

    L = ['// %s at 0x%X  (pseudo-code: a rewrite of the instructions, not the original source)' % (c.name(f.start), f.start)]
    flags = None
    for a in sorted(f.ins):
        if len(L) > int(limit):
            L.append('// ... cut; raise limit= to see more')
            break
        mn, size, opstr = f.ins[a][:3]
        got = next(c.md.disasm(img.read(a, 16), a, 1))
        mn = mn.replace('bnd ', '').replace('notrack ', '')
        if a in f.leaders:
            flags = None
        if a in targets:
            L.append('L_%X:' % a)
        ops = got.operands
        v = [val(got, o) for o in ops]
        line = None
        if a in calls:
            t, how = calls[a]
            line = ('%s(...)' % c.name(t)) if got.group(X.X86_GRP_CALL) else ('return %s(...)   // jump into it' % c.name(t))
            flags = None
        elif got.group(X.X86_GRP_CALL):
            line, flags = '(*%s)(...)   // UNKNOWN target' % (v[0] if v else '?'), None
        elif mn in ('cmp', 'test') and len(v) == 2:
            flags = (mn, v[0], v[1], a)
            continue
        elif got.group(X.X86_GRP_JUMP):
            dest = 'L_%X' % ops[0].imm if ops and ops[0].type == X.X86_OP_IMM else '(*%s)   // UNKNOWN target' % v[0]
            if mn == 'jmp':
                line = 'goto ' + dest
            else:
                sym = _JCC.get(mn)
                cond = None
                if flags and sym:
                    kind_, x, y, at = flags
                    if kind_ == 'cmp':
                        cond = '%s %s %s' % (x, sym.split()[0], y) if not sym.endswith(' 0') else '(%s - %s) %s' % (x, y, sym)
                    elif kind_ == 'test':
                        e = x if x == y else '(%s & %s)' % (x, y)
                        cond = '%s %s' % (e, sym if sym.endswith(' 0') else sym + ' 0')
                    else:
                        cond = '%s %s' % (x, sym if sym.endswith(' 0') else sym + ' 0')
                    if a - at > 4:
                        cond += '   /* values as compared at 0x%X */' % at
                line = 'if (%s) goto %s' % (cond or 'condition_%s' % mn[1:], dest)
        elif got.group(X.X86_GRP_RET):
            line = 'return'
        elif mn in ('mov', 'movabs', 'movzx', 'movsx', 'movsxd', 'movups', 'movaps', 'movdqu', 'movdqa', 'movq', 'movd') and len(v) == 2:
            line = '%s = %s' % (v[0], v[1])
        elif mn == 'lea':
            line = '%s = %s' % (v[0], val(got, ops[1], True))
        elif mn in ('xor', 'pxor', 'xorps') and len(v) == 2 and v[0] == v[1]:
            line, flags = '%s = 0' % v[0], None
        elif mn in _OPS and len(v) == 2:
            line, flags = '%s %s %s' % (v[0], _OPS[mn], v[1]), ('result', v[0], '', a)
        elif mn == 'imul' and len(v) == 3:
            line, flags = '%s = %s * %s' % tuple(v), None
        elif mn in ('inc', 'dec') and v:
            line, flags = v[0] + ('++' if mn == 'inc' else '--'), ('result', v[0], '', a)
        elif mn in ('nop', 'int3', 'endbr64', 'endbr32'):
            continue
        else:
            line = 'asm { %s %s }' % (mn, opstr)
            if got.eflags:
                flags = None
        L.append('    %s;' % line)
    _say(L)
    return L


def callgraph(path, where='entry', depth=3):
    c = _code(path)
    root = c.find(where)
    L, seen = ['CALLS from %s (direct calls only; calls through pointers are not visible)' % c.name(root.start)] + _partial(c), set()

    def walk(a, level):
        if len(L) > 300:
            return
        f = c.funcs.get(a)
        again = a in seen
        seen.add(a)
        L.append('  ' * level + c.name(a) + (' (0x%X)' % a if f else '') + (' (shown above)' if again and f and f.calls else ''))
        if f and not again and level < int(depth):
            for t in dict.fromkeys(t for _, t, _ in f.calls):
                walk(t, level + 1)
    walk(root.start, 0)
    _say(L)
    return L


def xrefs(path, target):
    """Where is it used? target = address, function or export name, imported function name, or part of a text."""
    c = _code(path)
    img, w = c.img, str(target).strip()
    goals = {}
    if isinstance(target, int) or w.lower().startswith(('0x', 'sub_')):
        a = target if isinstance(target, int) else int(w[4:] if w.lower().startswith('sub_') else w, 16)
        goals[a - img.base if img.base and a >= img.base else a] = w
    else:
        for a, n in img.slots.items():
            if n == w or n.split('!')[-1] == w:
                goals[a] = n
                for t, f in c.funcs.items():                 # also the jump thunks that stand in for this import
                    if _is_stub(f) and f.calls[0][1] == a:
                        goals[t] = 'thunk of ' + n
        for n, a in img.exports.items():
            if n == w:
                goals[a] = n
        for a in c.funcs:
            if c.name(a) == w:
                goals[a] = w
        if not goals:
            for a in list(c.xref):
                t = img.text_at(a)
                if t and w.lower() in t.lower():
                    goals[a] = repr(t[:80])
    res, L = [], ['REFERENCES to "%s"' % w] + _partial(c)
    for a, label in list(goals.items())[:40]:
        uses = c.xref.get(a, [])
        L.append('%s at 0x%X: %d use(s)' % (label, a, len(uses)))
        for fn, at, how in uses[:25]:
            L.append('    0x%X in %s (0x%X)  %s' % (at, c.name(fn), fn, how))
            res.append({'target': a, 'at': at, 'function': fn, 'how': how})
    if not goals:
        L.append('nothing matched. A text used only through a table of pointers will not be found.')
    _say(L)
    return res


def apis(path):
    """Imported functions grouped by what they are for. Being imported does not prove it is ever called."""
    with _quiet():
        imp = imports(path)
    out = {}
    for lib, fns in imp.items():
        for fn in fns:
            out.setdefault(_group(fn) or 'other', []).append(fn)
    L = ['IMPORTS by purpose (OBSERVED names; the purpose is INFERRED from the name)']
    for g, fns in sorted(out.items(), key=lambda x: x[0] == 'other'):
        L.append('%s [%d]: %s' % (g, len(fns), ', '.join(fns[:30]) + (' ...' if len(fns) > 30 else '')))
    _say(L)
    return out


class _quiet:
    def __enter__(self):
        import contextlib
        from io import StringIO
        self.r = contextlib.redirect_stdout(StringIO())
        self.r.__enter__()

    def __exit__(self, *a):
        return self.r.__exit__(*a)


def _only_pe(path):
    if kind(path) != 'pe':
        raise ValueError('[binlab] this works for Windows (PE) files only')
    return _pe_full(path)


def sections(path):
    pe = _only_pe(path)
    res, L = [], ['name      rva        virtual     on disk  rights  entropy  notes']
    for x in pe.sections:
        ch, ent = x.Characteristics, x.get_entropy()
        rights = ''.join(l if ch & bit else '-' for l, bit in (('R', 0x40000000), ('W', 0x80000000), ('X', 0x20000000)))
        notes = []
        if rights[1:] == 'WX':
            notes.append('writable AND executable')
        if ent > 7.2 and x.SizeOfRawData > 1024:
            notes.append('very random (compressed or encrypted data?)')
        if x.Misc_VirtualSize > max(x.SizeOfRawData * 4, 0x10000) and rights[2] == 'X':
            notes.append('code grows in memory (unpacker pattern?)')
        name = _d(x.Name).strip('\x00')
        res.append({'name': name, 'rva': x.VirtualAddress, 'virtual': x.Misc_VirtualSize, 'raw': x.SizeOfRawData, 'rights': rights, 'entropy': round(ent, 2), 'notes': notes})
        L.append('%-8s 0x%-8X %9d %11d  %s     %.2f    %s' % (name, x.VirtualAddress, x.Misc_VirtualSize, x.SizeOfRawData, rights, ent, '; '.join(notes)))
    extra = len(pe.__data__) - (pe.get_overlay_data_start_offset() or len(pe.__data__))
    if extra > 0:
        L.append('%d bytes are appended after the last section (a signature, or added data)' % extra)
    _say(L)
    return res


def directories(path):
    pe = _only_pe(path)
    res = [(d.name.replace('IMAGE_DIRECTORY_ENTRY_', ''), d.VirtualAddress, d.Size) for d in pe.OPTIONAL_HEADER.DATA_DIRECTORY if d.Size]
    _say(['%-16s at 0x%X, %d bytes' % r for r in res])
    return res


def _der(d, i=0, end=None):
    """(tag, content start, content end) for each DER item in a range."""
    end = len(d) if end is None else end
    while i + 2 <= end:
        tag, n, j = d[i], d[i + 1], i + 2
        if n & 0x80:
            k = n & 0x7F
            n, j = int.from_bytes(d[j:j + k], 'big'), j + k
        if j + n > end:
            return
        yield tag, j, j + n
        i = j + n


def signature(path):
    pe = _only_pe(path)
    d = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    if not d.VirtualAddress or not d.Size:
        _say(['OBSERVED: no embedded signature (some Windows files are signed through a separate catalog, which cannot be seen here)'])
        return {'signed': False, 'names': []}
    blob = pe.__data__[d.VirtualAddress + 8:d.VirtualAddress + d.Size]     # this "address" is a file offset
    names = []
    for m in _re.finditer(rb'\x06\x03\x55\x04([\x03\x0a])([\x0c\x13\x1e\x14])', blob):
        for tag, a, b in _der(blob, m.end() - 1, min(len(blob), m.end() + 300)):
            v = bytes(blob[a:b]).decode('utf-16-be' if tag == 0x1e else 'utf-8', 'replace')
            names.append(('name' if m.group(1) == b'\x03' else 'organisation') + ': ' + v)
            break
    names = list(dict.fromkeys(names))
    _say(['OBSERVED: an embedded signature block of %d bytes' % d.Size, 'DECODED: certificate names in it (signer AND issuers, mixed): ' + ('; '.join(names) or 'none readable'),
          'NOT TESTED: the signature and file hash were NOT verified. A name here does not prove who made the file or that it is unchanged.'])
    return {'signed': True, 'names': names}


_RTYPES = {1: 'cursor', 2: 'bitmap', 3: 'icon', 4: 'menu', 5: 'dialog', 6: 'string table', 9: 'accelerators', 10: 'raw data', 11: 'message table',
           12: 'cursor group', 14: 'icon group', 16: 'version', 24: 'manifest'}
_MAGIC = ((b'MZ', 'program file', 'bin'), (b'PK\x03\x04', 'zip archive', 'zip'), (b'\x89PNG', 'PNG image', 'png'), (b'\xff\xd8\xff', 'JPEG image', 'jpg'),
          (b'7z\xbc\xaf', '7z archive', '7z'), (b'MSCF', 'cabinet archive', 'cab'), (b'%PDF', 'PDF', 'pdf'), (b'\x7fELF', 'ELF program', 'bin'), (b'<?xml', 'XML', 'xml'))


def resources(path, extract=False):
    pe = _only_pe(path)
    items = []

    def walk(d, keys):
        for e in d.entries:
            k = keys + [str(e.name) if e.name is not None else e.id]
            if hasattr(e, 'directory'):
                if len(k) < 4:
                    walk(e.directory, k)
            elif len(items) < 2000:
                items.append((k, e.data.struct.OffsetToData, e.data.struct.Size))
    root = getattr(pe, 'DIRECTORY_ENTRY_RESOURCE', None)
    if root:
        walk(root, [])
    L, res, saved = ['%d resources' % len(items)], [], 0
    texts = []
    for k, rva, size in items:
        typ = _RTYPES.get(k[0], k[0]) if isinstance(k[0], int) else k[0]
        data = pe.get_data(rva, min(size, 4 * 1024 * 1024))
        what, ext = next(((w, x) for m, w, x in _MAGIC if data.startswith(m)), ('', 'bin'))
        res.append({'type': typ, 'id': k[1] if len(k) > 1 else '', 'size': size, 'content': what})
        L.append('%-14s id %-8s %8d bytes  %s' % (typ, res[-1]['id'], size, what))
        if typ == 'manifest':
            texts.append('MANIFEST:\n' + data[:1500].decode('utf-8', 'replace'))
        elif typ == 'string table':
            i, n = 0, 0
            while i + 2 <= len(data) and n < 16:
                ln = _struct.unpack_from('<H', data, i)[0]
                if ln:
                    texts.append('STRING %d: %s' % ((res[-1]['id'] - 1) * 16 + n if isinstance(res[-1]['id'], int) else n, data[i + 2:i + 2 + ln * 2].decode('utf-16le', 'replace')[:150]))
                i, n = i + 2 + ln * 2, n + 1
        if extract and saved < 8 and size <= 1024 * 1024 and (typ == 'raw data' or what or not isinstance(k[0], int)):
            _os.makedirs('out', exist_ok=True)
            fn = 'out/res_%s_%s.%s' % (_re.sub(r'\W+', '_', str(typ)), _re.sub(r'\W+', '_', str(res[-1]['id'])), ext if ext != 'bin' else 'dat')
            with open(fn, 'wb') as fh:
                fh.write(data)
            saved += 1
            L.append('    saved as ' + fn)
    for blk in getattr(pe, 'FileInfo', None) or []:
        for e in blk if isinstance(blk, list) else [blk]:
            for st in getattr(e, 'StringTable', []):
                texts += ['VERSION %s: %s' % (_d(a), _d(b)) for a, b in st.entries.items()]
    _say(L[:120] + texts[:80])
    return res


def tls(path):
    img = _Img(path)
    _say(['TLS callbacks (run by Windows BEFORE the entry point): ' + (', '.join('0x%X' % a for a in img.tls) or 'none')])
    return img.tls


def relocations(path, limit=40):
    pe = _only_pe(path)
    res = [(r.rva, r.type) for b in getattr(pe, 'DIRECTORY_ENTRY_BASERELOC', []) for r in b.entries if r.type]
    _say(['%d relocation entries' % len(res)] + ['0x%X type %d' % r for r in res[:int(limit)]])
    return res


def exceptions(path, limit=60):
    img = _Img(path)
    _say(['%d x64 unwind entries (start - end of function; a 32-bit file has none)' % len(img.pdata)] +
         ['0x%X - 0x%X  (%d bytes, unwind info 0x%X)' % (b, e, e - b, u) for b, e, u in img.pdata[:int(limit)]])
    return img.pdata


def _part(title, fn, *a):
    print('\n== %s ==' % title)
    try:
        return fn(*a)
    except Exception as e:
        print('[this part failed: %s: %s]' % (type(e).__name__, str(e)[:300]))


def _dotnet_brief(path):
    with _quiet():
        types, refs, strs = dotnet_types(path), dotnet_refs(path), dotnet_strings(path, limit=25)
    top = sorted(types, key=lambda x: -x[1])[:20]
    print('%d types, %d methods. Biggest: %s' % (len(types), sum(n for _, n in types), ', '.join('%s (%d)' % x for x in top)))
    print('\n'.join(x[:900] for x in refs[:2]))
    print('text constants: ' + ', '.join(repr(x[:60]) for x in strs))


_SYSTEM_NAMES = ('winmm.dll', 'version.dll', 'winhttp.dll', 'wininet.dll', 'dinput8.dll', 'dsound.dll', 'd3d9.dll', 'd3d11.dll', 'dxgi.dll',
                 'xinput1_3.dll', 'xinput1_4.dll', 'dbghelp.dll', 'steam_api.dll', 'steam_api64.dll', 'steamclient.dll', 'steamclient64.dll')
_NOISE = _re.compile(r'^(\.\?A|\?|api-ms-|ext-ms-)|^(kernel32|user32|advapi32|shell32|ws2_32|wldap32)\.dll$', _re.I)
_TELLING = _re.compile(r'https?://|\b[\w-]+\.(me|com|net|org|ru|io|gg)\b|\.(dll|exe|txt|ini|json|cfg|log|bat|ps1)\b|SOFTWARE\\|HKEY_|Failed to (load|open|find)|^mono_|hook|inject|password|token|cookie', _re.I)


def _highlights(path):
    """What an investigator should look at first. Fixed checks, so every run gives the same answer."""
    L = []
    if kind(path) == 'pe':
        pe = _pe_full(path)
        hidden = [_d(x.Name).strip('\x00') for x in pe.sections if x.Characteristics & 0x20000000 and
                  ((x.SizeOfRawData == 0 and x.Misc_VirtualSize > 0x10000) or (x.SizeOfRawData > 0x10000 and x.get_entropy() > 7.2))]
        if hidden:
            L.append('PACKED OR PROTECTED (INFERRED from sections %s): most real code is probably hidden, so the function results below are INCOMPLETE and say little.' % ', '.join(hidden))
        exp = getattr(pe, 'DIRECTORY_ENTRY_EXPORT', None)
        inner = _d(exp.name).lower() if exp and exp.name else _os.path.basename(str(path)).lower()
        signed = bool(pe.OPTIONAL_HEADER.DATA_DIRECTORY[4].Size)
        if inner in _SYSTEM_NAMES and not signed:
            L.append('NAME CHECK: calls itself %s, a well-known Windows or Steam file name, but has no embedded signature. It may be a stand-in; compare its hash with a genuine copy.' % inner)
        names = {_d(i.name) for e in getattr(pe, 'DIRECTORY_ENTRY_IMPORT', []) for i in e.imports if i.name}
        if {'SetThreadContext', 'SuspendThread', 'VirtualProtect'} <= names:
            L.append('HOOKING PATTERN (INFERRED): imports used to pause threads and rewrite running code.')
    texts = sorted({t for t in _found_texts(path) if _TELLING.search(t) and not _NOISE.search(t)}, key=len)[:30]
    c = None
    if kind(path) in ('pe', 'elf'):
        try:
            c = _code(path)
        except Exception:
            pass
    where = {}
    if c:
        for a, uses in c.xref.items():
            t = c.img.text_at(a)
            if t:
                where.setdefault(t[:80], set()).update(c.name(u[0])[:40] for u in uses)
    for t in texts:
        used = sorted(where.get(t[:80], ()))[:3]
        L.append('TEXT (OBSERVED) %r%s' % (t[:100], ('  <- used by ' + ', '.join(used)) if used else ''))
    _say(L or ['nothing matched these checks. That is NOT proof the file is safe.'])


def report(path):
    """One investigation report. Short on purpose: each section names the call that gives more."""
    import hashlib
    d, k = _read(path), kind(path)
    print('== IDENTITY ==\n%s, %d bytes, SHA-256 %s' % (_os.path.basename(str(path)), len(d), hashlib.sha256(d).hexdigest()))
    dotnet = False
    if k == 'pe':
        pe = _pe_full(path)
        oh, fh = pe.OPTIONAL_HEADER, pe.FILE_HEADER
        dotnet = _clr(pe)
        print('%s %s for %s%s' % ('DLL' if fh.Characteristics & 0x2000 else 'program', '.NET' if dotnet else 'native',
                                  {0x14c: 'x86', 0x8664: 'x64', 0xaa64: 'ARM64'}.get(fh.Machine, hex(fh.Machine)),
                                  ', imphash ' + pe.get_imphash() if pe.get_imphash() else ''))
        dc = oh.DllCharacteristics
        print('protections: ' + ', '.join('%s %s' % (n, 'on' if dc & b else 'off') for n, b in (('ASLR', 0x40), ('DEP', 0x100), ('CFG', 0x4000))))
        for e in getattr(pe, 'DIRECTORY_ENTRY_DEBUG', []):
            pdb = getattr(e.entry, 'PdbFileName', None)
            if pdb:
                print('build path of the debug file (OBSERVED, can be faked): ' + _d(pdb).strip('\x00'))
        print('link timestamp %d (can be faked or be a build hash)' % fh.TimeDateStamp)
        _part('SECTIONS', sections, path)
        _part('SIGNATURE', signature, path)
    elif k:
        _part('HEADER', info, path)
    else:
        raise ValueError('[binlab] not a PE, ELF or Mach-O file')
    if dotnet:
        _part('.NET (more: dotnet_types, dotnet_methods, il, dotnet_refs, dotnet_strings)', _dotnet_brief, path)
    else:
        _part('IMPORTS (more: apis, imports)', apis, path)
        with _quiet():
            ex = exports(path)
        print('\n== EXPORTS (%d) ==\n%s' % (len(ex), ', '.join(n[:60] for n, a in ex[:25]) + (' ... (more: exports)' if len(ex) > 25 else '')))
    if k == 'pe':
        with _quiet():
            rs = resources(path)
        count = {}
        for r in rs:
            count[str(r['type'])] = count.get(str(r['type']), 0) + 1
        print('\n== RESOURCES (more: resources) ==\n' + (', '.join('%s x%d' % x for x in count.items()) or 'none'))
    _part('WHAT STANDS OUT (read this first; more: strings, xrefs, pseudo)', _highlights, path)
    if not dotnet and k in ('pe', 'elf'):
        def code():
            c = _code(path)
            print('\n'.join(_partial(c) + ['%d functions found. More: functions, function, pseudo, callgraph, xrefs' % len(c.funcs)]))
            top = sorted(c.funcs, key=lambda s: -len(c.callers.get(s, ())))[:8]
            print('most called: ' + ', '.join('%s (%d)' % (c.name(s)[:50], len(c.callers.get(s, ()))) for s in top))
            seen = 0
            for s, f in sorted(c.funcs.items()):
                groups = sorted({_group(a.split('!')[-1]) for a in c.apis_of(f)} - {'', 'memory', 'threads and waiting'})
                if groups and len(f.ins) > 1:
                    print('  0x%X %s: %s' % (s, c.name(s)[:60], ', '.join(groups)))
                    seen += 1
                    if seen >= 25:
                        break
        _part('CODE', code)
    print('\n== NOT TESTED ==\nStatic reading only: nothing was loaded or run. An import or text being present does not prove the behaviour happens.')


def __getattr__(name):
    # a wrong name gets what the right function would be, not a bare AttributeError
    if name.startswith('_'):
        raise AttributeError(name)
    words = set(name.lower().split('_'))
    pick = None
    for keys, fn in ((('il', 'disasm', 'decompile', 'body', 'code', 'instructions'), 'il(path, "Type.Method")'),
                     (('method', 'methods', 'class', 'type', 'member', 'members'), 'dotnet_methods(path, "ClassName") or dotnet_types(path)'),
                     (('string', 'strings', 'text', 'const', 'constants'), 'dotnet_strings(path)'),
                     (('ref', 'refs', 'import', 'imports', 'call', 'calls', 'pinvoke', 'assembly', 'assemblies'), 'dotnet_refs(path)'),
                     (('info', 'reflect', 'overview', 'summary', 'inspect', 'analyze'), 'dotnet_overview(path)')):
        if words & set(keys):
            pick = fn
            break
    msg = 'binlab has no function "%s".%s Real functions:\n' % (name, (' You probably want binlab.' + pick + '.') if pick else '')
    msg += '\n'.join('  binlab.%s   %s' % (s, w) for s, w in _GUIDE)
    raise AttributeError(msg)
