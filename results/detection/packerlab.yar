import "pe"

rule packerlab_stub
{
    meta:
        description = "packerlab L1-L5 stub: pushad, call/pop get-PC, rebase, call unpacker"
        scope = "packed files and memory dumps that keep the .pk section"
    strings:
        $getpc = { 60 E8 00 00 00 00 5B 81 EB ?? ?? 00 00 53 E8 }
    condition:
        uint16(0) == 0x5A4D and $getpc
}

rule suspicious_rwx_entry_section
{
    meta:
        description = "generic heuristic: 32-bit PE whose entry point sits in a writable and executable section"
    condition:
        pe.is_32bit() and for any s in pe.sections : (
            pe.entry_point_raw >= s.virtual_address and pe.entry_point_raw < s.virtual_address + s.virtual_size
            and s.characteristics & pe.SECTION_MEM_WRITE != 0 and s.characteristics & pe.SECTION_MEM_EXECUTE != 0
        )
}
