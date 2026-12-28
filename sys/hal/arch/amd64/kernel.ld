/*
 * EmiBSD amd64 linker script, OpenBSD's layout (conf/ld.script): the kernel is linked at
 * KERNTEXTOFF (0xffffffff81000000) with physical load addresses from 0x1000000 (AT()), and
 * boot(8) enters it at `start` (start.S), 32-bit code that names every symbol by its physical
 * address (virtual - __kernel_base).
 *
 * start.S maps the image by section with the bounds `_etext`, `__rodata_start`, `_erodata`,
 * `__data_start`, `__kernel_bss_end` and `_end`, and puts the symbols' end and its page tables
 * after `_end`: an allocated section placed after .bss (an orphan lld would put there) would be
 * overwritten. boot(8) loads the symbols from `__kernel_bss_end` on.
 */
OUTPUT_FORMAT(elf64-x86-64)
ENTRY(start)

PHDRS
{
    text    PT_LOAD;
    /* FLAGS(4) (PF_R): `.openbsd.randomdata`'s statics are atomics, so the compiler marks their
     * section writable; the segments stay read-only, as OpenBSD's, and start.S maps them so. */
    rodata  PT_LOAD FLAGS(4);
    data    PT_LOAD;
    /* boot(8) fills this segment with random data (loadfile_elf's PT_OPENBSD_RANDOMIZE). */
    openbsd_randomize PT_OPENBSD_RANDOMIZE FLAGS(4);
}

__kernel_base = 0xffffffff80000000;
__kernel_phys_base = 0x1000000;

SECTIONS
{
    /* KERNTEXTOFF. */
    . = __kernel_base + __kernel_phys_base;
    PROVIDE(__text_start = .);

    .text : AT(ADDR(.text) - __kernel_base) {
        /* start.S first, as locore0.o in the C's link. */
        KEEP(*(.text.locore0))
        *(.text .text.*)
        /* .kutext: the ways in from a program and out to it, which run where a program's page
         * table may be loaded; by pages, so that such a table has nothing else of the kernel's
         * text (N10.7.3). */
        . = ALIGN(0x1000);
        PROVIDE(__kutext_start = .);
        *(.kutext)
        . = ALIGN(0x1000);
        PROVIDE(__kutext_end = .);
        /* .cptext: the code patcher, whose pages leave the map after the boot (codepatch.rs). */
        PROVIDE(__cptext_start = .);
        *(.cptext)
        . = ALIGN(0x1000);
        PROVIDE(__cptext_end = .);
    } :text

    PROVIDE(_etext = .);
    PROVIDE(etext = .);

    . = ALIGN(0x1000);
    PROVIDE(__rodata_start = .);

    .rodata : AT(ADDR(.rodata) - __kernel_base) {
        *(.rodata .rodata.*)
        /* .kutext.page and, in .data, .kudata: what the C puts on pages of its own for a program's
         * page table. Nothing is in them before N10.7.3; they are named here so that what comes
         * first is not an orphan after `_end`. */
        *(.kutext.page)
        /* The code patches' table (<machine/codepatch.h>), which codepatch.rs reads. It names
         * the code and nothing names it, so the link would leave it out. */
        . = ALIGN(8);
        PROVIDE(codepatch_begin = .);
        KEEP(*(.codepatch))
        PROVIDE(codepatch_end = .);
    } :rodata

    /* dev/rnd.c's boot seed, init_main.c's __guard_local and pmap.c's pmap_direct_rand, which
     * boot(8) fills; read-only, inside the rodata segment, as in OpenBSD's ld.script. */
    . = ALIGN(0x1000);
    .openbsd.randomdata : AT(ADDR(.openbsd.randomdata) - __kernel_base) {
        *(.openbsd.randomdata .openbsd.randomdata.*)
    } :openbsd_randomize :rodata
    . = ALIGN(0x1000);
    PROVIDE(_erodata = .);

    . = ALIGN(0x1000);
    PROVIDE(__data_start = .);

    .data : AT(ADDR(.data) - __kernel_base) {
        *(.data .data.*)
        *(.kudata)
        /* Here, and not an orphan after `_end`, where start.S puts its tables. */
        *(.got .got.*)
    } :data

    .bss : AT(ADDR(.bss) - __kernel_base) {
        . = ALIGN(0x1000);
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(0x1000);
    } :data
    __kernel_bss_end = .;

    . = ALIGN(0x200000);
    _end = .;
    PROVIDE(end = .);
    __kernel_phys_end = . - __kernel_base;

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note .note.*)
    }
}

/* The section bounds start.S maps by (see above) are where the sections are. */
ASSERT(__rodata_start == ADDR(.rodata), "__rodata_start is not .rodata's start")
ASSERT(_erodata >= ADDR(.openbsd.randomdata) + SIZEOF(.openbsd.randomdata),
    "_erodata is before the end of the read-only data")
ASSERT(__data_start == ADDR(.data) && _erodata <= __data_start,
    "__data_start is not .data's start")
ASSERT(__kernel_bss_end == ADDR(.bss) + SIZEOF(.bss), "__kernel_bss_end is not the end of .bss")
ASSERT(start == __text_start, "start is not the first byte of .text")
ASSERT(codepatch_end > codepatch_begin, "the code patches' table is empty")
