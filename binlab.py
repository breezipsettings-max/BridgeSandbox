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

Every function prints a plain report and also returns the data. Big results are cut so the output stays readable: ask for a smaller part.
It is a static reader: it shows structure and code, it does not prove what a program does.
"""
import os as _os
import re as _re
import struct as _struct

_MAX_LINES = 400
__version__ = '2026-12-15-f'     # printed by binlab.functions(): shows which copy of this file the sandbox is really running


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


def _say(lines):
    print('\n'.join(_cut(list(lines))))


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
        start = t.MethodList.row_index if hasattr(t.MethodList, 'row_index') else 1
        if i + 1 < len(td):
            nxt = td[i + 1].MethodList
            end = nxt.row_index if hasattr(nxt, 'row_index') else len(md) + 1
        else:
            end = len(md) + 1
        ns, name = _nm(t.TypeNamespace), _nm(t.TypeName)
        out.append(((ns + '.' if ns else '') + name, t, md[max(start - 1, 0):max(end - 1, 0)]))
    return out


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
    hit = None
    for tn, t, ms in _types(pe):
        for m in ms:
            if want in ('%s.%s' % (tn, _sig(m))).lower():
                hit = (tn, m)
                break
        if hit:
            break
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

    def resolve(tok):
        try:
            tab = {0x06: mt.MethodDef, 0x0A: mt.MemberRef, 0x01: mt.TypeRef, 0x02: mt.TypeDef, 0x04: mt.Field, 0x2B: mt.MethodSpec}.get(tok >> 24)
            rows = _rows(tab)
            row = rows[(tok & 0xFFFFFF) - 1]
            if (tok >> 24) == 0x0A:
                return '%s::%s' % (_nm(getattr(row.Class, 'row', None) and (getattr(row.Class.row, 'TypeName', None))), _nm(row.Name))
            if (tok >> 24) in (0x01, 0x02):
                return _nm(row.TypeName)
            return _nm(getattr(row, 'Name', ''))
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
        for ins in ins_list[:int(limit)]:
            try:
                op = getattr(ins, 'operand', None)
                name = getattr(getattr(ins, 'opcode', None), 'name', '?')
                if name == 'ldstr':
                    try:
                        us = pe.net.user_strings.get_us(op.rid)
                        txt = getattr(us, 'value', us)
                        if isinstance(txt, (bytes, bytearray)):
                            txt = bytes(txt).decode('utf-16-le', 'replace')
                    except Exception:
                        txt = '?'
                    arg = repr(txt)[:120]
                elif isinstance(op, Token):
                    arg = resolve(int(op.value))
                elif op is None:
                    arg = ''
                else:
                    arg = str(op)
                lines.append('IL_%04X: %-12s %s' % (getattr(ins, 'offset', 0), name, arg))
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
    try:
        heap = pe.net.user_strings
        for i in range(1, 20000):
            try:
                s = heap.get_us(i)
            except Exception:
                break
            if s is None:
                break
            v = _nm(s)
            if v and len(v) >= 3:
                res.append(v[:200])
    except Exception:
        pass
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
]


def functions():
    """Prints what each function of this module does."""
    print('binlab version ' + __version__)
    for sig, what in _GUIDE:
        print('binlab.%-40s %s' % (sig, what))
    return [s.split('(')[0] for s, w in _GUIDE]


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
