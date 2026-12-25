/*-
 * Copyright (c) 2012-2014 Andrew Turner
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 * $FreeBSD: head/sys/arm64/arm64/locore.S 282867 2015-05-13 18:57:03Z zbb $
 */

/*
 * EmiBSD: every CPU's way from the firmware to Rust (start.rs fills the operands written as
 * a name between braces: assym.h, <machine/param.h> and <machine/pte.h> in C). The MMU
 * bring-up of locore.S (drop_to_el1 with hyp_vectors, start_mmu and its words) and the
 * secondary CPUs' entry (the C's cpu_hatch_secondary and cpu_hatch_secondary_spin); the
 * early vectors and the zone marks; and the kernel's entry from boot(8) (efiboot), locore0.S
 * whole with the part of locore.S it uses (get_virt_delta, esym, the boot page tables,
 * initstack). The one symbol above hal that this file names is kernel_start, the image's
 * first function. No RETGUARD, no CODEPATCH and no .codepatch sections (start.rs,
 * deviations).
 */

/*
 * Not in the C: a CPU reached the zone of mark c (hal::boot). x9 points at the mark; the
 * loader's x0-x2 and everything the entries keep in x19-x30 but the link register survive.
 */
	.macro	ZONE c
	.if	{QEMU}
	adr	x9, 8f
	b	9f
8:	.byte	\c, 0, 0, 0
9:	bl	zone_mark
	.endif
	.endm

/*
 * Whether the emulator answers semihosting calls: not under --accel hvf, where the CPU is the
 * host's (Apple's implementer code) and hlt #0xf000 is undefined. Sets the flags: eq, it does
 * not. qemu.rs's semihosted() is the same test.
 */
	.macro	SEMIHOSTED tmp
	mrs	\tmp, midr_el1
	ubfx	\tmp, \tmp, #24, #8
	cmp	\tmp, #{CPU_IMPL_APPLE}
	.endm

/*
 * The mark at x9 on the emulator's error output (semihosting SYS_WRITEC), then an undefined
 * instruction when this image must die there (hal::boot's BOOT_DIE). PC-relative throughout,
 * so it runs with the MMU off and on. Clobbers x10-x13. A bare return without feature qemu.
 */
	.text
	.globl zone_mark
zone_mark:
	.if	{QEMU}
	SEMIHOSTED x12
	b.eq	2f
	mov	x10, x0
	mov	x11, x1
	mov	x0, #{SYS_WRITEC}
	mov	x1, x9
	hlt	#0xf000
	mov	x0, x10
	mov	x1, x11
2:	ldrb	w12, [x9]
	adrp	x13, {BOOT_DIE}
	add	x13, x13, :lo12:{BOOT_DIE}
	ldrb	w13, [x13, #{DIE_SLOT}]
	cmp	w12, w13
	b.ne	1f
	udf	#0
1:
	.endif
	ret

/*
 * Not in the C: this CPU's exceptions go to early_vectors until its landing installs the
 * kernel's (hal_ap_landing, the boot CPU's initarm). Right after drop_to_el1, with the
 * MMU off or on an identity map: the address is the physical one, which the identity table
 * start_mmu loads maps too. Clobbers x9.
 */
	.globl load_early_vectors
load_early_vectors:
	adrp	x9, early_vectors
	add	x9, x9, :lo12:early_vectors
	msr	vbar_el1, x9
	isb
	ret

	/* Sixteen entries, each to early_trap. */
	.align 11
early_vectors:
	.rept	16
	.align 7
	b	early_trap
	.endr

/*
 * An exception with no stack, no landing and no console to report it: under feature qemu the
 * emulator ends with status 37; else the CPU stops here, instead of running whatever the
 * loader's vectors name.
 */
	.align 7
early_trap:
	.if	{QEMU}
	SEMIHOSTED x0
	b.eq	1f
	mov	x0, #{SYS_EXIT}
	adr	x1, .Learly_trap_exit
	hlt	#0xf000
	.endif
1:	wfe
	b	1b

	.align 3
.Learly_trap_exit:
	.quad	{ADP_EXIT}, {EARLY_TRAP_STATUS}

/*
 * If we are started in EL2, configure the required hypervisor
 * registers and drop to EL1.
 */
	.text
	.globl drop_to_el1
drop_to_el1:
	mrs	x1, CurrentEL
	lsr	x1, x1, #2
	cmp	x1, #0x2
	b.eq	2f
1:
	ret
2:
	/*
	 * Check for EL2 Host mode by testing aliasing between
	 * EL1 and EL2 accessors of the FAR_EL2 register.
	 */
	msr	hcr_el2, xzr
	isb
	mov	x2, #1
	msr	far_el1, x2
	isb
	mov	x2, #2
	msr	far_el2, x2
	isb
	mrs	x2, far_el1
	cmp	x2, #2
	b.ne	3f

	ldr	x2, .Lhcr_host
	msr	hcr_el2, x2
	isb
	b	1b

3:
	/* Configure the Hypervisor */
	ldr	x2, .Lhcr_guest
	msr	hcr_el2, x2

	/* Load the Virtualization Process ID Register */
	mrs	x2, midr_el1
	msr	vpidr_el2, x2

	/* Load the Virtualization Multiprocess ID Register */
	mrs	x2, mpidr_el1
	msr	vmpidr_el2, x2

	/* Set the bits that need to be 1 in sctlr_el1 */
	ldr	x2, .Lsctlr_res1
	msr	sctlr_el1, x2

	/* Don't trap to EL2 for exceptions */
	mov	x2, #{CPTR_RES1}
	msr	cptr_el2, x2

	/* Don't trap to EL2 for CP15 traps */
	msr	hstr_el2, xzr

	/* Enable access to the physical timers at EL1 */
	mov	x2, #{CNTHCTL_EL1}
	msr	cnthctl_el2, x2

	/* Set the counter offset to a known value */
	msr	cntvoff_el2, xzr

	/* Hypervisor trap functions (adr is the physical address: the MMU is off) */
	adr	x2, hyp_vectors
	msr	vbar_el2, x2

	mov	x2, #{PSR_EL1H_MASKED}
	msr	spsr_el2, x2

	/* Configure GICv3 CPU interface */
	mrs	x2, id_aa64pfr0_el1
	/* Extract GIC bits from the register */
	ubfx	x2, x2, #{ID_AA64PFR0_GIC_SHIFT}, #{ID_AA64PFR0_GIC_BITS}
	/* GIC[3:0] == 0001 - GIC CPU interface via special regs. supported */
	cmp	x2, #{ID_AA64PFR0_GIC_CPUIF_EN}
	b.ne	4f

	mrs	x2, icc_sre_el2
	orr	x2, x2, #{ICC_SRE_EL2_EN}	/* Enable access from insecure EL1 */
	orr	x2, x2, #{ICC_SRE_EL2_SRE}	/* Enable system registers */
	msr	icc_sre_el2, x2
4:

	/* Set the address to return to our return address */
	msr	elr_el2, x30
	isb

	eret
	dsb	nsh
	isb

	.align 3
.Lsctlr_res1:
	.quad {SCTLR_RES1}
.Lhcr_host:
	.quad {HCR_HOST}
.Lhcr_guest:
	.quad {HCR_GUEST}

	/* Sixteen empty vectors, each a branch to itself (the C's VECT_EMPTY). */
	.align 11
hyp_vectors:
	.rept	16
	.align 7
	1:	b	1b
	.endr

/*
 * start_mmu: x27 the TTBR0_EL1 table (an identity map of the code that runs it), x26 the
 * TTBR1_EL1 table, the MMU off. Returns with the MMU on, still at the physical address.
 * Clobbers x1-x3. It does not load the vectors, as the C's does: load_early_vectors.
 */
	.globl start_mmu
start_mmu:
	dsb	sy

	/* Load ttbr0 and ttbr1 */
	msr	ttbr0_el1, x27
	msr	ttbr1_el1, x26
	isb

	/* Clear the Monitor Debug System control register */
	msr	mdscr_el1, xzr

	/* Invalidate the TLB (twice: CVE-2025-10263, CPTAG_REPEAT_TLBI) */
	dsb	ishst
	tlbi	vmalle1is
	dsb	ish
	tlbi	vmalle1is
	dsb	ish
	isb

	ldr	x2, mair
	msr	mair_el1, x2

	/*
	 * Setup TCR according to PARange bits from ID_AA64MMFR0_EL1.
	 */
	ldr	x2, tcr
	mrs	x3, id_aa64mmfr0_el1
	bfi	x2, x3, #32, #3
	msr	tcr_el1, x2

	/* Setup SCTLR */
	ldr	x2, sctlr_set
	ldr	x3, sctlr_clear
	mrs	x1, sctlr_el1
	bic	x1, x1, x3	/* Clear the required bits */
	orr	x1, x1, x2	/* Set the required bits */
	msr	sctlr_el1, x1
	isb

	ret

	.align 3
mair:
	/* This kernel's layout (include/pte.rs, deviations) */
	.quad	{MAIR}
tcr:
	.quad	{TCR}
sctlr_set:
	/* Bits to set */
	.quad	{SCTLR_SET}
sctlr_clear:
	/* Bits to clear */
	.quad	{SCTLR_CLEAR}

/*
 * The spin table's entry (the C's cpu_hatch_secondary_spin): the CPU whose release address
 * start.rs wrote arrives here with the MMU off and no argument. The record is the one hal
 * left in its pending word (the C's cpu_hatch_ci), 0 when none waits: park.
 */
	.globl hal_ap_entry_spin
hal_ap_entry_spin:
	adrp	x0, {AP_PENDING}
	ldr	x0, [x0, :lo12:{AP_PENDING}]
	cbz	x0, hal_ap_park
	mov	x19, #1
	b	1f

/*
 * The PSCI CPU_ON entry (the C's cpu_hatch_secondary): the MMU off, x0 the physical address
 * of the CPU's record (start.rs's ApRecord), the context start_secondary passed.
 */
	.globl hal_ap_entry
hal_ap_entry:
	mov	x19, xzr
1:
	mov	x20, x0
	ZONE	'a'

	/* Drop to EL1 (clobbers x1, x2) */
	bl	drop_to_el1
	bl	load_early_vectors
	ZONE	'b'

	/* The record, read with the MMU off (the boot CPU cleaned it to memory) */
	ldr	x26, [x20, #{REC_TTBR1}]
	ldr	x21, [x20, #{REC_CORE}]
	ldr	x22, [x20, #{REC_STACK}]
	ldr	x23, [x20, #{REC_HWID}]

	/* Enable the mmu: the boot CPU's identity table, the record's TTBR1_EL1 */
	adrp	x27, pagetable_l0_ttbr0
	add	x27, x27, :lo12:pagetable_l0_ttbr0
	bl	start_mmu
	ZONE	'c'

	/*
	 * The spin table's claim, with the caches on now: the record must name this CPU
	 * (MPIDR_EL1's affinity), and the pending word is taken from it to 0 with an exclusive
	 * pair at its virtual address, so a CPU released late, which read the next CPU's
	 * record, or a second reader of one record, parks instead of running another CPU's
	 * record and stack.
	 */
	cbz	x19, 3f
	mrs	x1, mpidr_el1
	ldr	x2, .Lmpidr_aff
	and	x1, x1, x2
	cmp	x1, x23
	b.ne	hal_ap_park
	ldr	x3, .Lap_pending
2:
	ldaxr	x4, [x3]
	cmp	x4, x20
	b.ne	4f
	stlxr	w5, xzr, [x3]
	cbnz	w5, 2b
3:
	/*
	 * Not in the C: the kernel runs on SP_EL1 (initarm's msr spsel on the boot CPU), FP
	 * and SVE trap at EL0 and EL1 (what fpu_drop leaves). The per-CPU pointer is the
	 * record's core (hal wrote it from a registered core before the start) and the stack
	 * the record's (owned by hal for good).
	 */
	msr	spsel, #1
	mrs	x1, cpacr_el1
	bic	x1, x1, #{CPACR_FPEN_MASK}
	bic	x1, x1, #{CPACR_ZEN_MASK}
	msr	cpacr_el1, x1
	isb
	msr	tpidr_el1, x21
	mov	sp, x22
	mov	x29, xzr
	mov	x30, xzr

	/* Into the landing at its virtual address, x0 the core */
	mov	x0, x21
	ldr	x1, .Lap_landing
	br	x1
4:
	clrex

/* A CPU with nothing to run: wait for ever. */
hal_ap_park:
	wfe
	b	hal_ap_park

	.align 3
.Lmpidr_aff:
	.quad	{MPIDR_AFF}
.Lap_pending:
	.xword	{AP_PENDING}
.Lap_landing:
	.xword	{AP_LANDING}

/*
 * The kernel's entry from boot(8): locore0.S.
 */

/*
 * We assume:
 *  MMU      on with an identity map, or off
 *  D-Cache: off
 *  I-Cache: on or off
 *  We are loaded at a 2MiB aligned address
 */

	/* First in the image (kernel.ld), so efiboot's cache flush from the entry covers it */
	.section .text.locore0, "ax"
	.globl _start
_start:
	/* Not in the C: the kernel runs with the interrupts masked until it unmasks
	   them (start.rs, deviations) */
	msr	daifset, #0xf

	mov x21, x0
	mov x22, x1
	mov x23, x2
	ZONE	'1'

	/* Drop to EL1 */
	bl	drop_to_el1

	/* Until the kernel's are installed: no exception goes to the firmware's vectors */
	bl	load_early_vectors
	ZONE	'2'

	/*
	 * Disable the MMU. We may have entered the kernel with it on and
	 * will need to update the tables later. If this has been set up
	 * with anything other than a VA == PA map then this will fail,
	 * but in this case the code to find where we are running from
	 * would have also failed.
	 */
	dsb	sy
	mrs	x2, sctlr_el1
	bic	x2, x2, #{SCTLR_M}
	msr	sctlr_el1, x2
	isb

	/* Set the context id */
	msr	contextidr_el1, xzr

	/* Get the virt -> phys offset */
	bl	get_virt_delta

	/* Store symbol value. */
	adr	x0, .Lesym
	ldr	x0, [x0]
	sub	x0, x0, x29
	add	x21, x21, x29
	str	x21, [x0]

	/*
	 * At this point:
	 * x29 = VA - PA
	 * x28 = Our physical load address
	 */

	/* Create the page tables */
	bl	create_pagetables
	ZONE	'3'

	/*
	 * At this point:
	 * x27 = TTBR0 table
	 * x26 = TTBR1 table
	 */

	/* Enable the mmu */
	bl	start_mmu
	ZONE	'4'

	/* Jump to the virtual address space */
	ldr	x15, .Lvirtdone
	br	x15

	.align 3
.Linitstack:
	.xword initstack
.Linitstack_end:
	.xword initstack_end
virtdone:
	/* The kernel runs on SP_EL1 (the "EL1h" vectors); the loader may have left SP_EL0 */
	msr	spsel, #1
	isb

	/* Set up the stack (no proc0 trapframe on it: start.rs, deviations) */
	adr	x25, .Linitstack_end
	ldr	x25, [x25]
	mov	sp, x25
	ZONE	'5'

	// pass base of kernel stack as proc0
	adr	x25, .Linitstack
	ldr	x25, [x25]

	/* Zero the BSS */
	ldr	x15, .Lbss
	ldr	x14, .Lend
1:
	str	xzr, [x15], #8
	cmp	x15, x14
	b.lo	1b

	/* Backup the module pointer */
	mov	x1, x0

	sub	sp, sp, #(64 * 4)
	mov	x0, sp

	/* Negate the delta so it is PA - VA */
	neg	x29, x29

	str	x1,  [x0]	/* modulep */
	str	x26, [x0, 8]	/* kern_l1pt (its physical address: start.rs) */
	str	x29, [x0, 16]	/* kern_delta */
	str	x25, [x0, 24]	/* kern_stack */
	str	x21, [x0, 32]	/* esym (x0 arg on boot) */
	str	x22, [x0, 40]	/* ? (x1 arg on boot) */
	str	x23, [x0, 48]	/* fdt (x2 arg on boot) */

	/* trace back starts here */
	mov	fp, #0
	/* The first Rust code: x0 the words above in, the LoaderArgs out (boot.rs) */
	bl	{BOOT_LANDING}
	/* Up to the image's first function, where the C calls initarm and main */
	bl	kernel_start

	/* We should not get here */
	brk	0

	.align 3
.Lvirtdone:
	.quad	virtdone
.Lbss:
	.quad	__bss_start
.Lend:
	.quad	_end
.Ldirect_base:
	.quad	{DIRECT_BASE}

/*
 * This builds the page tables containing the identity map, and the
 * initial kernel virtual map.
 *
 * It relies on:
 *  We were loaded into contiguous 64MB block of memory
 *  We were loaded to an address that is on a 2MiB boundary
 *  x28 contains the physical address we were loaded from
 *  x23 contains the physical address of the FDT (0: none)
 *
 * The page table for the identity map starts at L0 and maps the 64MB
 * block that the kernel was loaded into by the bootloader using
 * 2MB (L2) pages.  These are loaded into TTBR0.
 *
 * The initial kernel page table starts at L0 (four levels here,
 * start.rs) and maps the 64MB block that the kernel was loaded into
 * by the bootloader using 2MB (L2) pages, and, in the direct map, the
 * gigabytes holding the kernel and the FDT using 1GB (L1) blocks.
 * These are loaded into TTBR1.
 *
 * The pages for the page tables are allocated aligned in .data
 * (at the end of this file).
 */
	.align 3
.Lpagetable:
	.xword pagetable
.Lpagetable_end:
	.xword pagetable_end

.Lesym:
	.xword esym

create_pagetables:
	/* Save the Link register */
	mov	x5, x30

	/* Clean the page table */
	adr	x6, .Lpagetable
	ldr	x6, [x6]
	sub	x6, x6, x29 // VA -> PA
	mov	x26, x6
	adr	x27, .Lpagetable_end
	ldr	x27, [x27]
	sub	x27, x27, x29 // VA -> PA
1:
	stp	xzr, xzr, [x6], #16
	stp	xzr, xzr, [x6], #16
	stp	xzr, xzr, [x6], #16
	stp	xzr, xzr, [x6], #16
	cmp	x6, x27
	b.lo	1b

	/*
	 * Build the TTBR1 maps.
	 */

	/* Create the kernel space L2 table */
	mov	x6, x26				// pagetable_l2_ttbr1:
	mov	x7, #{NORMAL_MEM}
	mov	x14, #0				// global
	add	x8, x28, x29
	mov	x9, x28
	mov	x10, #32			// entries for 64MB
	bl	build_l2_block_pagetable

	/* Move to the l1 table */
	add	x26, x26, #{PAGE_SIZE} * 2	// pagetable_l1_ttbr1:

	/* Link the l1 -> l2 table */
	mov	x9, x6
	mov	x10, #2
	mov	x6, x26
	bl	link_l1_pagetable

	/* Move to the l0 table */
	add	x26, x26, #{PAGE_SIZE}		// pagetable_l0_ttbr1:

	/* Link the l0 -> l1 table */
	mov	x9, x6
	mov	x10, #1
	mov	x6, x26
	bl	link_l0_pagetable

	/* The direct map: the gigabyte holding the kernel */
	add	x6, x26, #{PAGE_SIZE}		// pagetable_l1_direct:
	mov	x7, #{NORMAL_MEM}
	ldr	x8, .Ldirect_base
	add	x8, x8, x28
	mov	x9, x28
	mov	x10, #1
	bl	build_l1_block_pagetable

	/* and the one holding the FDT */
	cbz	x23, 2f
	ldr	x8, .Ldirect_base
	add	x8, x8, x23
	mov	x9, x23
	mov	x10, #1
	bl	build_l1_block_pagetable
2:

	/* Link the l0 -> direct map l1 table */
	mov	x9, x6
	ldr	x8, .Ldirect_base
	mov	x10, #1
	mov	x6, x26
	bl	link_l0_pagetable

	/*
	 * Build the TTBR0 maps.
	 */
	add	x27, x26, #{PAGE_SIZE} * 2	// pagetable_l2_ttbr0:

	/* Create the kernel space L2 table */
	mov	x6, x27				// pagetable_l2_ttbr0:
	mov	x7, #{NORMAL_MEM}
	mov	x14, #{ATTR_NG}
	mov	x8, x28
	mov	x9, x28
	mov	x10, #32			// entries for 64MB
	bl	build_l2_block_pagetable

	/* Move to the l1 table */
	add	x27, x27, #{PAGE_SIZE} * 2	// pagetable_l1_ttbr0:

	/* Link the l1 -> l2 table */
	mov	x9, x6
	mov	x10, #2
	mov	x6, x27
	bl	link_l1_pagetable

	/* Move to the l0 table */
	add	x27, x27, #{PAGE_SIZE} * 2	// pagetable_l0_ttbr0:

	/* Link the l0 -> l1 table */
	mov	x9, x6
	mov	x10, #2
	mov	x6, x27
	bl	link_l0_pagetable

	/* Restore the Link register */
	mov	x30, x5
	ret

/*
 * Builds an L0 -> L1 table descriptor
 *
 * This is a link for a 512GiB block of memory with up to 1GiB regions mapped
 * within it by link_l1_pagetable.
 *
 *  x6  = L0 table
 *  x8  = Virtual Address
 *  x9  = L1 PA (trashed)
 *  x10 = Entry count
 *  x11, x12 and x13 are trashed
 */
link_l0_pagetable:
	/*
	 * Link an L0 -> L1 table entry.
	 */
	/* Find the table index */
	lsr	x11, x8, #{L0_SHIFT}
	and	x11, x11, #{LN_ADDR_MASK}

	/* Build the L0 block entry */
	mov	x12, #{L0_TABLE}

	/* Only use the output address bits */
	lsr	x9, x9, #{PAGE_SHIFT}
1:	orr	x13, x12, x9, lsl #{PAGE_SHIFT}

	/* Store the entry */
	str	x13, [x6, x11, lsl #3]

	sub	x10, x10, #1
	add	x11, x11, #1
	add	x9, x9, #1
	cbnz	x10, 1b

	ret

/*
 * Builds an L1 -> L2 table descriptor
 *
 * This is a link for a 1GiB block of memory with up to 2MiB regions mapped
 * within it by build_l2_block_pagetable.
 *
 *  x6  = L1 table
 *  x8  = Virtual Address
 *  x9  = L2 PA (trashed)
 *  x10 = Entry Count
 *  x11, x12 and x13 are trashed
 */
link_l1_pagetable:
	/*
	 * Link an L1 -> L2 table entry.
	 */
	/* Find the table index */
	lsr	x11, x8, #{L1_SHIFT}
	and	x11, x11, #{LN_ADDR_MASK}

	/* Build the L1 block entry */
	mov	x12, #{L1_TABLE}

	/* Only use the output address bits */
	lsr	x9, x9, #{PAGE_SHIFT}
1:	orr	x13, x12, x9, lsl #{PAGE_SHIFT}

	/* Store the entry */
	str	x13, [x6, x11, lsl #3]

	sub	x10, x10, #1
	add	x11, x11, #1
	add	x9, x9,	#1
	cbnz	x10, 1b

	ret

/*
 * Builds count 2 MiB page table entry
 *  x6  = L2 table
 *  x7  = Type (0 = Device, 1 = Normal)
 *  x8  = VA start
 *  x9  = PA start (trashed)
 *  x10 = Entry count
 *  x14 = ATTR_nG or 0 (start.rs)
 *  x11, x12 and x13 are trashed
 */
build_l2_block_pagetable:
	/*
	 * Build the L2 table entry.
	 */
	/* Find the table index */
	lsr	x11, x8, #{L2_SHIFT}
	and	x11, x11, #{LN_ADDR_MASK}

	/* Build the L2 block entry */
	lsl	x12, x7, #2
	orr	x12, x12, #{L2_BLOCK}
	orr	x12, x12, #{ATTR_AF_SH_INNER}
	orr	x12, x12, x14
	orr	x12, x12, #{ATTR_UXN}

	/* Only use the output address bits */
	lsr	x9, x9, #{L2_SHIFT}

	/* Set the physical address for this virtual address */
1:	orr	x13, x12, x9, lsl #{L2_SHIFT}

	/* Store the entry */
	str	x13, [x6, x11, lsl #3]

	sub	x10, x10, #1
	add	x11, x11, #1
	add	x9, x9, #1
	cbnz	x10, 1b

	ret

/*
 * Not in the C: builds count 1 GiB block entries of the direct map
 *  x6  = L1 table
 *  x7  = Type (0 = Device, 1 = Normal)
 *  x8  = VA start
 *  x9  = PA start (trashed)
 *  x10 = Entry count
 *  x11, x12 and x13 are trashed
 */
build_l1_block_pagetable:
	/* Find the table index */
	lsr	x11, x8, #{L1_SHIFT}
	and	x11, x11, #{LN_ADDR_MASK}

	/* Build the L1 block entry: data only, global */
	lsl	x12, x7, #2
	orr	x12, x12, #{L1_BLOCK}
	orr	x12, x12, #{ATTR_AF_SH_INNER}
	orr	x12, x12, #{ATTR_XN}

	/* Only use the output address bits */
	lsr	x9, x9, #{L1_SHIFT}

	/* Set the physical address for this virtual address */
1:	orr	x13, x12, x9, lsl #{L1_SHIFT}

	/* Store the entry */
	str	x13, [x6, x11, lsl #3]

	sub	x10, x10, #1
	add	x11, x11, #1
	add	x9, x9, #1
	cbnz	x10, 1b

	ret

/*
 * Get the delta between the physical address we were loaded to and the
 * virtual address we expect to run from. This is used when building the
 * initial page table.
 */
	.text
	.globl get_virt_delta
get_virt_delta:
	/* Load the physical address of virt_map */
	adr	x28, virt_map
	/* Load the virtual address of virt_map stored in virt_map */
	ldr	x29, [x28]
	/* Calculate delta between virt_map and _start */
	ldr	x27, [x28, #8]
	sub	x27, x29, x27
	/* Find VA - PA: PA' = VA' - (VA - PA) */
	sub	x29, x29, x28
	/* Calculate physical address at which we were loaded */
	sub	x28, x28, x27
	and	x28, x28, #~0x001fffff

	ret

	.align 3
virt_map:
	.quad	virt_map
	.quad	_start

	.data
	.balign 8
	.global esym
esym:	.xword	end

data_align_pad:
	.space 32
	.align 12 /* 4KiB aligned */
	/*
	 * 8 initial tables (in the following order):
	 *           L2 for kernel (High addresses)
	 *           L1 for kernel
	 *           L0 for kernel (this kernel's TTBR1_EL1 walk has four levels)
	 *           L1 for the direct map (start.rs)
	 *           L2 for identity map (Low addresses)
	 *           L1 for identity map
	 *           L0 for identity map
	 *
	 * The kernel L2 and identity map L1 and L2 tables contain two
	 * pages each such that we can map a 64MB region that straddles
	 * 1GB or 512GB (in the case of the identity map) boundary.
	 */
	.globl	pagetable
pagetable:
pagetable_l2_ttbr1:
	.space	{PAGE_SIZE} * 2
pagetable_l1_ttbr1:
	.space	{PAGE_SIZE}
	.globl	pagetable_l0_ttbr1
pagetable_l0_ttbr1:
	.space	{PAGE_SIZE}
	.globl	pagetable_l1_direct
pagetable_l1_direct:
	.space	{PAGE_SIZE}
pagetable_l2_ttbr0:
	.space	{PAGE_SIZE} * 2
pagetable_l1_ttbr0:
	.space	{PAGE_SIZE} * 2
	.globl pagetable_l0_ttbr0
pagetable_l0_ttbr0:
	.space	{PAGE_SIZE}
	.globl	pagetable_end
pagetable_end:

	.bss
	.align	4
	.globl initstack
initstack:
	.space	{INITSTACK_SIZE}
	.globl initstack_end
initstack_end:

	.text
