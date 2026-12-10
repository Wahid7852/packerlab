/* L1 stub, x86, position independent (delta addressing). benign packer research.
 * Layout: params (24 bytes) then code. The packer patches params and the section.
 * unpack() is idempotent: the TLS callback and the entry point both call it,
 * because TLS callbacks run before the entry point and the CRT callback lives in .text.
 * Known limit: the done flag is set before decrypting, so a thread attaching mid-decrypt would run encrypted code.
 * Setting it after instead would double-decrypt (re-encrypt), so a lock is the real fix. Process attach is single threaded. */
    .intel_syntax noprefix
    .text
    .global stub_params
stub_params:
    .long 0          /* +0  done flag */
    .long 0          /* +4  text VA (absolute) */
    .long 0          /* +8  text length */
    .long 0          /* +12 xor key, 4 bytes, rotated per byte */
    .long 0          /* +16 original entry VA (absolute) */
    .long 0          /* +20 reserved */

    .global stub_tls_cb
stub_tls_cb:                     /* stdcall (hinst, reason, reserved) */
    call stub_unpack
    ret 12

    .global stub_entry
stub_entry:
    call stub_unpack
    call get_pc
get_pc:
    pop eax
    sub eax, offset get_pc - offset stub_params
    jmp dword ptr [eax+16]       /* tail jump to the original entry point */

stub_unpack:
    pushad
    call get_pc2
get_pc2:
    pop ebx
    sub ebx, offset get_pc2 - offset stub_params
    cmp dword ptr [ebx], 0
    jne unpack_done
    mov dword ptr [ebx], 1
    mov esi, [ebx+4]
    mov ecx, [ebx+8]
    mov edx, [ebx+12]
    test ecx, ecx
    jz unpack_done
unpack_loop:
    xor byte ptr [esi], dl
    ror edx, 8
    inc esi
    dec ecx
    jnz unpack_loop
unpack_done:
    popad
    ret
    .global stub_end
stub_end:
