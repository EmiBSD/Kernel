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
 * The ported part of locore.S (see locore.rs): what locore0.S's boot(8) entry uses
 * (get_virt_delta, the boot page tables, initstack, esym, abort) and the signal trampoline.
 * drop_to_el1 and start_mmu are hal's (sys/hal/arch/arm64/start.S, N7.2c c1), which
 * locore0.S and cpu_hatch_secondary call; cpu_hatch_secondary, the application processors'
 * entry, stays here until cpu.rs starts them through hal. The symbols written as
 * NAME between braces are filled in by locore.rs from the Rust definitions (assym.h,
 * <sys/syscall.h> in C). No RETGUARD: it does not exist in this kernel (locore.rs,
 * deviations).
 */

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

	.align 3
	.globl abort
abort:
	b abort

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
	 *           L1 for the direct map (locore.rs)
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

/* The signal trampoline saves and restores the floating-point registers. */
.arch_extension	fp

	.text
	.globl	sigcode
	.type	sigcode,@function
sigcode:
	sub	sp, sp, #17 * 32
	mov	x3, sp
	stp	q0, q1, [x3], #32
	stp	q2, q3, [x3], #32
	stp	q4, q5, [x3], #32
	stp	q6, q7, [x3], #32
	stp	q8, q9, [x3], #32
	stp	q10, q11, [x3], #32
	stp	q12, q13, [x3], #32
	stp	q14, q15, [x3], #32
	stp	q16, q17, [x3], #32
	stp	q18, q19, [x3], #32
	stp	q20, q21, [x3], #32
	stp	q22, q23, [x3], #32
	stp	q24, q25, [x3], #32
	stp	q26, q27, [x3], #32
	stp	q28, q29, [x3], #32
	stp	q30, q31, [x3], #32
	mrs	x4, fpsr
	mrs	x5, fpcr
	stp	w4, w5, [x3]
	blr	lr
	mov	x3, sp
	ldp	q0, q1, [x3], #32
	ldp	q2, q3, [x3], #32
	ldp	q4, q5, [x3], #32
	ldp	q6, q7, [x3], #32
	ldp	q8, q9, [x3], #32
	ldp	q10, q11, [x3], #32
	ldp	q12, q13, [x3], #32
	ldp	q14, q15, [x3], #32
	ldp	q16, q17, [x3], #32
	ldp	q18, q19, [x3], #32
	ldp	q20, q21, [x3], #32
	ldp	q22, q23, [x3], #32
	ldp	q24, q25, [x3], #32
	ldp	q26, q27, [x3], #32
	ldp	q28, q29, [x3], #32
	ldp	q30, q31, [x3], #32
	ldp	w4, w5, [x3]
	mrs	x4, fpsr
	mrs	x5, fpcr
	add	sp, sp, #17 * 32
	mov	x0, sp
	add	x0, x0, #{SF_SC}

	mov	x8, #{SYS_SIGRETURN}
	.globl sigcodecall
sigcodecall:
	svc	0
	dsb	nsh
	isb
	.globl  sigcoderet
sigcoderet:
	.size	sigcode, . - sigcode	/* END(sigcode) */
	.global esigcode
esigcode:
	/* FALLTHROUGH */
	.globl	sigfill
sigfill:
	udf	#0
esigfill:

	.data
	/* global_asm! shares .data with the Rust objects: align the word (not in the C). */
	.balign	4
	.globl	sigfillsiz
sigfillsiz:
	.word	esigfill - sigfill

/* Back to normal kernel code. */
.arch_extension	nofp
	.text

	.if {MULTIPROCESSOR}
/*
 * An application processor's entry, which PSCI CPU_ON starts at its physical address with
 * the MMU off and x0 the context machdep.rs passed: here the cpu_info's virtual address,
 * and the kernel's TTBR1_EL1 table in ap_ttbr1 (locore.rs, deviations).
 */
	.globl cpu_hatch_secondary
cpu_hatch_secondary:
	/* Drop to EL1 */
	bl	drop_to_el1

	/* Get the virt -> phys offset */
	bl	get_virt_delta

	/* Set up CPU info */
	msr	tpidr_el1, x0

	/* Enable the mmu */
	adr	x27, .Lpagetable_l0_ttbr0
	ldr	x27, [x27]
	sub	x27, x27, x29
	adrp	x26, {AP_TTBR1}
	ldr	x26, [x26, :lo12:{AP_TTBR1}]
	bl	start_mmu

	mrs	x0, tpidr_el1
	ldr	x1, [x0, #{CI_EL1_STKEND}]
	mov	sp, x1

	adr	x1, .Lcpu_init_secondary
	ldr	x1, [x1]
	blr	x1
	b	.

	.align 3
.Lcpu_init_secondary:
	.xword	{CPU_HATCH_BOOTARG}
.Lpagetable_l0_ttbr0:
	.xword	pagetable_l0_ttbr0
	.endif
