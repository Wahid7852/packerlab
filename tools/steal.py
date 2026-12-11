#!/usr/bin/env python3
"""How many entry-point bytes can the L4 packer steal from a PE? Smallest instruction-boundary count >= 5 whose
instructions have no relative operands (branch, call, loop, jcxz: moving them would change their target).
Usage: steal.py <pe>   prints N. Raises if the first 32 bytes give no clean cut."""
import sys
import capstone, pefile

def steal_len(path):
    pe = pefile.PE(path); ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); md.detail = True
    n = 0
    for i in md.disasm(pe.get_data(ep, 32), ep):
        if {capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL, capstone.CS_GRP_RET, capstone.CS_GRP_BRANCH_RELATIVE} & set(i.groups):
            break
        n += i.size
        if n >= 5:
            return n
    raise ValueError("no relative-free cut of at least 5 bytes at the entry point")

if __name__ == "__main__":
    print(steal_len(sys.argv[1]))
