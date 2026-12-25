/*
 * EmiBSD arm64 linker script. OpenBSD's efiboot loads it (M14, track A3; the only loader
 * since the removal of Limine, 2026-11-26). The kernel is linked at 0xffffffff80000000
 * (chosen as Limine's higher half, kept; arm64/pmap.rs adopts it) with physical addresses
 * from 0 (AT()): efiboot's LOADADDR keeps the low 39 bits of p_paddr and adds its 64 MB
 * block's address (efi_loadaddr), so the image lands at the block's start. The ELF entry is
 * the physical offset of start.S's `_start` for the same reason (e_entry goes through
 * LOADADDR too).
 *
 * The section bounds `__text_start`, `__rodata_start`, `_erodata` and `__data_start` are
 * OpenBSD's (kern.ldscript): hal's pmap_bootstrap maps the image by section with them
 * (text read-only executable, rodata read-only, the rest read-write), as pmap_map_stolen
 * does. They are symbols only: no section or segment moves.
 */
OUTPUT_FORMAT(elf64-littleaarch64)
ENTRY(__start_phys)

PHDRS
{
    text    PT_LOAD;
    /* FLAGS(4) (PF_R): `.openbsd.randomdata`'s statics are atomics (hal::mem::randomdata,
     * N7.13), so the compiler marks their section writable; the segments stay read-only, as
     * OpenBSD's, and the image maps them so (the wipe goes through the direct map). */
    rodata  PT_LOAD FLAGS(4);
    data    PT_LOAD;
    /* boot(8) fills this segment with random data (loadfile_elf's PT_OPENBSD_RANDOMIZE). */
    openbsd_randomize PT_OPENBSD_RANDOMIZE FLAGS(4);
}

__kernel_base = 0xffffffff80000000;

SECTIONS
{
    /* The higher half (Limine's, kept); physical = virtual - base. */
    . = __kernel_base;
    PROVIDE(__text_start = .);

    .text : AT(ADDR(.text) - __kernel_base) {
        /* start.S's _start first (asserted below): efiboot cleans the cache from the entry point on. */
        KEEP(*(.text.locore0))
        *(.text .text.*)
    } :text

    PROVIDE(_etext = .);
    PROVIDE(etext = .);

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    PROVIDE(__rodata_start = .);

    .rodata : AT(ADDR(.rodata) - __kernel_base) {
        *(.rodata .rodata.*)
    } :rodata

    /* dev/rnd.c's boot seed (entropy_pool0, rs_buf0) and init_main.c's __guard_local, which
     * boot(8) fills; read-only, inside the rodata segment, as in OpenBSD's kern.ldscript. */
    . = ALIGN(0x1000);
    .openbsd.randomdata : AT(ADDR(.openbsd.randomdata) - __kernel_base) {
        *(.openbsd.randomdata .openbsd.randomdata.*)
    } :openbsd_randomize :rodata
    . = ALIGN(0x1000);
    PROVIDE(_erodata = .);

    . = ALIGN(CONSTANT(MAXPAGESIZE));
    PROVIDE(__data_start = .);

    .data : AT(ADDR(.data) - __kernel_base) {
        *(.data .data.*)
    } :data

    .bss : AT(ADDR(.bss) - __kernel_base) {
        . = ALIGN(16);
        __bss_start = .;
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(16);
    } :data

    /* start.S zeroes __bss_start .. _end; its esym starts at end. hal's
     * pmap_bootstrap maps the image up to the page holding _end and nothing after it: an
     * allocated section placed after .bss (an orphan lld would put there) would be unmapped.
     * Only .text, .rodata, .openbsd.randomdata, .data and .bss exist today (llvm-objdump);
     * a new one goes inside one of the segments above. */
    _end = .;
    PROVIDE(end = .);

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
    }
}

/* The section bounds the pmap maps by (see above) are where the sections are. */
ASSERT(__rodata_start == ADDR(.rodata), "__rodata_start is not .rodata's start")
ASSERT(_erodata >= ADDR(.openbsd.randomdata) + SIZEOF(.openbsd.randomdata),
    "_erodata is before the end of the read-only data")
ASSERT(__data_start == ADDR(.data) && _erodata <= __data_start,
    "__data_start is not .data's start")
ASSERT(_end == ADDR(.bss) + SIZEOF(.bss), "_end is not the end of .bss")

/* efiboot enters at the image's first byte (e_entry is LOADADDR(0)) and cleans the cache from
 * there. */
ASSERT(_start == __text_start, "_start is not the first byte of .text")

/* The ELF entry: _start's offset in the image (see above). */
__start_phys = _start - __kernel_base;
