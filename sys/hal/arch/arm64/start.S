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
 * EmiBSD: the MMU bring-up of locore.S (drop_to_el1 with hyp_vectors, start_mmu and its
 * words) and the secondary CPUs' entry (the C's cpu_hatch_secondary and
 * cpu_hatch_secondary_spin), hal's since N7.2c c1 (start.rs fills the operands written
 * as a name between braces); the early vectors and the zone marks (N9.10 c0). The boot
 * CPU's locore0.S (bsd's) calls drop_to_el1 and start_mmu downward; nothing here names a
 * symbol above hal. No RETGUARD and no CODEPATCH (start.rs, deviations).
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

	/*
	 * Not in the C: keep the identity table for the secondary CPUs' entry (the C reads
	 * pagetable_l0_ttbr0 there). The store runs with the MMU on, at the word's virtual
	 * address (normal write-back memory, the line the kernel's later accesses reach), and
	 * the boot CPU's first call makes it, before locore0.S clears the BSS: the word is in
	 * .data. A secondary CPU stores the value it was given, which is the same.
	 */
	ldr	x2, .Lap_ttbr0
	str	x27, [x2]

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
.Lap_ttbr0:
	.xword	{AP_TTBR0}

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
	adrp	x27, {AP_TTBR0}
	ldr	x27, [x27, :lo12:{AP_TTBR0}]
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
