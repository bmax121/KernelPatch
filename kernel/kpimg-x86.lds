OUTPUT_FORMAT("elf64-x86-64")
OUTPUT_ARCH(i386:x86-64)
ENTRY(kpimg_x86_entry)

/* The payload is injected into a zero run of the kernel image's executable
 * segment and linked at 0, so every reference must be RIP-relative (the build
 * uses -fpic with hidden visibility).  A non-empty .got, .plt or .rela.dyn is an
 * error, because nothing would apply those relocations at runtime.
 *
 * Layout:
 *   0x000  setup data: header at 0, preset at 64 (the tools read both)
 *   0x600  entry (fixed offset, KP_X86_ENTRY_OFFSET)
 *          code + rodata, then data + bss and the exported symbol table
 */
SECTIONS
{
    . = 0;
    _link_base = .;

    .setup.data : {
        _setup_start = .;
        KEEP(*(.setup.header))
        . = _setup_start + 64;
        KEEP(*(.setup.preset))
        _setup_payload_end = .;
        . = _setup_start + 0x600;
    }
    ASSERT(_setup_payload_end <= _setup_start + 0x600, "x86 setup data overlaps entry")

    .entry.text : {
        _x86_entry_start = .;
        KEEP(*(.entry.text))
        _x86_entry_end = .;
    }
    ASSERT(kpimg_x86_entry == 0x600, "unexpected x86 entry offset")

    . = ALIGN(16);
    _kp_text_start = .;
    .kp.text : {
        *(.kp.text)
        *(.text .text.*)
        *(.rodata .rodata.*)
        . = ALIGN(16);
        _kp_text_end = .;
    }

    . = ALIGN(16);
    _kp_data_start = .;
    .kp.data : {
        *(.start.data)
        *(.kp.data.hook)
        *(.data .data.*)
        . = ALIGN(16);
        _kp_symbol_start = .;
        *(.kp.symbol)
        _kp_symbol_end = .;
        . = ALIGN(16);
        _kp_data_end = .;
    }

    /* .bss stays out of the file.  The blob is injected into a run of zero bytes
     * of the kernel image that nothing else writes before start_kernel, so an
     * uninitialised section is already all-zero at runtime.  Keeping it NOBITS
     * is what makes the payload fit the bzImage slot: bzImage cannot grow (the
     * boot stub holds a fixed decompression buffer), and the ~16 KiB of zero
     * padding this removes is exactly the margin that is missing.
     *
     * The hook pool lives here too: it must be writable at run time and survive
     * mark_rodata_ro(), which is ensured by relocating the payload into
     * module_alloc() memory in phase 2. */
    . = ALIGN(16);
    _kp_bss_start = .;
    .kp.bss (NOLOAD) : {
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
    }
    _kp_bss_end = .;
    _kp_end = .;
    _link_end = .;

    /* No GOT: with -fpie and hidden visibility every reference is a direct
     * RIP-relative displacement, so nothing needs a relocation table.  A
     * non-empty GOT would mean the compiler fell back to GOT-relative access,
     * and those slots are filled with absolute link-time addresses that nobody
     * fixes up at run time — which silently breaks the payload under KASLR. */
    /DISCARD/ : {
        *(.comment)
        *(.eh_frame .eh_frame_hdr)
        *(.note .note.*)
        *(.discard .discard.*)
        *(.interp .dynamic)
        *(.dynsym .dynstr .hash .gnu.hash)
    }

    .got : { *(.got .got.*) }
    ASSERT(SIZEOF(.got) == 0, "unexpected x86 GOT entries")

    .got.plt : { *(.got.plt) }
    ASSERT(SIZEOF(.got.plt) == 0, "unexpected x86 GOT.PLT entries")

    .plt : { *(.plt .plt.* .iplt .igot .igot.plt) }
    ASSERT(SIZEOF(.plt) == 0, "unexpected x86 PLT entries")

    .rela.dyn : { *(.rela .rela.* .rela.dyn .rela.plt) }
    ASSERT(SIZEOF(.rela.dyn) == 0, "unexpected x86 dynamic relocations")
}
