/* EmiBSD init: a static, non-PIE ELF the kernel's exec maps at these addresses (M6). */
ENTRY(_start)

/*
 * syscalls is PT_OPENBSD_SYSCALLS (0x65a3dbe9): the system call pin table the kernel's
 * exec reads into ps_pin (pin_check refuses a system call from anywhere else). Its
 * section is allocated, so it also sits in the rodata segment.
 *
 * nobtcfi is PT_OPENBSD_NOBTCFI (0x65a3dbe8): this binary has no BTI landing pads, so the
 * kernel's setregs must not guard its text (ATTR_GP). build.rs passes lld -znobtcfi, but a
 * PHDRS command replaces lld's own list of program headers, so the header is named here or
 * it is not written: without it, a BTI CPU (neoverse-n2) faults at the first indirect call
 * (the signal trampoline's `blr` into a handler), and SIGILL's default action is ignored for
 * pid 1 (kern_sig.c:1424), so init faults on the same instruction for ever.
 */
PHDRS
{
    text     PT_LOAD;
    rodata   PT_LOAD;
    note     PT_NOTE;
    syscalls 0x65a3dbe9;
    nobtcfi  0x65a3dbe8;
    data     PT_LOAD;
}

SECTIONS
{
    . = 0x400000;

    .text : {
        *(.text .text.*)
    } :text

    . = ALIGN(4096);

    .rodata : {
        *(.rodata .rodata.*)
    } :rodata

    .note.openbsd.ident : {
        KEEP(*(.note.openbsd.ident))
    } :rodata :note

    .openbsd.syscalls : {
        KEEP(*(.openbsd.syscalls))
    } :rodata :syscalls

    . = ALIGN(4096);

    /* The addresses of the assembly's routines with the data, before .bss: after it, the file
       would hold .bss's zeros, and exec would map them instead of zero-fill pages. */
    .data : {
        *(.data .data.*)
        *(.got .got.*)
    } :data

    .bss : {
        *(.bss .bss.*)
        *(COMMON)
    } :data

    /DISCARD/ : {
        *(.eh_frame*)
        *(.note.GNU-stack .note.gnu.*)
        *(.comment)
    }
}
