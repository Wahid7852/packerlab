#!/usr/bin/env python3
"""Score an unpacker's dump against the original program. Usage: score.py <original.exe> <dump.exe>

text_match: share of the original .text bytes found at the same RVA in the dump (code similarity, not hash equality)
oep_ok: dump entry point equals the original OEP
oep_bytes_ok: the 16 bytes at the original OEP match the original (false when an L4 packer stole them and the dump kept the jmp)
imports: share of the original (dll, function) imports still present in the dump's import table (API-set DLL names match on function name only)
"""
import json, sys
import pefile


def _text(pe):
    """(rva, bytes) of the original .text"""
    s = next((s for s in pe.sections if s.Name.rstrip(b"\0") == b".text"), None)
    return (s.VirtualAddress, s.get_data()[:s.Misc_VirtualSize]) if s else (0, b"")


def _imports(pe):
    return {(e.dll.decode("ascii", "replace").lower(), (i.name or b"#%d" % i.ordinal).decode("ascii", "replace"))
            for e in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []) for i in e.imports}


def score(orig_path, dump_path):
    o, d = pefile.PE(orig_path), pefile.PE(dump_path)
    # a packer that keeps ASLR leaves the dump loaded elsewhere, so move the original's absolute addresses there before comparing
    if d.OPTIONAL_HEADER.ImageBase != o.OPTIONAL_HEADER.ImageBase and hasattr(o, "DIRECTORY_ENTRY_BASERELOC"):
        o.relocate_image(d.OPTIONAL_HEADER.ImageBase)
    rva, ot = _text(o)
    # compare by address, not section name: unpackers keep their own names (UPX0/UPX1) and may move bytes between sections
    try:
        dt = d.get_data(rva, len(ot))
    except Exception:
        dt = b""
    n = len(ot) or 1
    same = sum(a == b for a, b in zip(ot, dt))
    eo = o.OPTIONAL_HEADER.AddressOfEntryPoint - rva
    oep_bytes = 0 <= eo < len(ot) and dt[eo:eo + 16] == ot[eo:eo + 16]
    oi, di = _imports(o), _imports(d)
    # an API-set import (api-ms-win-crt-*.dll) is a contract name the loader maps to a host DLL (ucrtbase.dll). A tool that
    # rebuilds imports from resolved addresses can only ever see the host DLL, so for those the function name alone must match.
    dn = {}
    for dll, fn in di: dn.setdefault(fn, set()).add(dll)
    hit = sum(fn in dn and (dll in dn[fn] or dll.startswith(("api-ms-", "ext-ms-"))) for dll, fn in oi)
    return {
        "text_match": round(same / n, 4),
        "oep_ok": d.OPTIONAL_HEADER.AddressOfEntryPoint == o.OPTIONAL_HEADER.AddressOfEntryPoint,
        "oep_bytes_ok": oep_bytes, "dump_oep_rva": d.OPTIONAL_HEADER.AddressOfEntryPoint, "orig_oep_rva": o.OPTIONAL_HEADER.AddressOfEntryPoint,
        "imports": round(hit / (len(oi) or 1), 4), "imports_orig": len(oi), "imports_dump": len(di),
    }


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    print(json.dumps(score(sys.argv[1], sys.argv[2]), indent=1))
