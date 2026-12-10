#!/usr/bin/env python3
"""Ground truth for one PE: hash, OEP, imports, section hashes, dir presence.

Usage: groundtruth.py <pe> [out.json]
Generated, never hand-written. The packer later compares against this.
"""
import hashlib, json, math, sys
import pefile

SCHEMA = 1
DIRS = {"tls": "IMAGE_DIRECTORY_ENTRY_TLS", "resources": "IMAGE_DIRECTORY_ENTRY_RESOURCE",
        "relocs": "IMAGE_DIRECTORY_ENTRY_BASERELOC", "exports": "IMAGE_DIRECTORY_ENTRY_EXPORT"}


def entropy(b: bytes) -> float:
    if not b:
        return 0.0
    n = len(b)
    return round(-sum(c / n * math.log2(c / n) for c in (b.count(x) for x in set(b))), 4)


def extract(path: str) -> dict:
    raw = open(path, "rb").read()
    pe = pefile.PE(data=raw, fast_load=False)
    opt = pe.OPTIONAL_HEADER
    imports = {}
    for ent in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = ent.dll.decode("ascii", "replace").lower()
        imports[dll] = sorted((i.name.decode("ascii", "replace") if i.name else f"#{i.ordinal}") for i in ent.imports)
    sections = []
    for s in pe.sections:
        data = s.get_data()
        sections.append({
            "name": s.Name.rstrip(b"\0").decode("ascii", "replace"),
            "rva": s.VirtualAddress, "vsize": s.Misc_VirtualSize,
            "raw_size": s.SizeOfRawData, "characteristics": s.Characteristics,
            "sha256": hashlib.sha256(data).hexdigest(), "entropy": entropy(data),
        })
    entry_rva = opt.AddressOfEntryPoint
    entry_sec = next((s["name"] for s in sections if s["rva"] <= entry_rva < s["rva"] + max(s["vsize"], s["raw_size"])), None)
    dirs = {k: bool(opt.DATA_DIRECTORY[getattr(pefile, "DIRECTORY_ENTRY")[v]].VirtualAddress) for k, v in DIRS.items()}
    return {
        "schema": SCHEMA, "file": path.rsplit("/", 1)[-1], "size": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "arch": "x64" if pe.FILE_HEADER.Machine == 0x8664 else "x86" if pe.FILE_HEADER.Machine == 0x14C else hex(pe.FILE_HEADER.Machine),
        "is_dll": bool(pe.FILE_HEADER.Characteristics & 0x2000),
        "subsystem": opt.Subsystem, "image_base": opt.ImageBase,
        "oep_rva": entry_rva, "oep_section": entry_sec,
        "directories": dirs, "sections": sections, "imports": imports,
        "import_count": sum(len(v) for v in imports.values()),
    }


if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    gt = extract(sys.argv[1])
    out = json.dumps(gt, indent=1, sort_keys=True)
    if len(sys.argv) > 2:
        open(sys.argv[2], "w").write(out + "\n")
    else:
        print(out)
