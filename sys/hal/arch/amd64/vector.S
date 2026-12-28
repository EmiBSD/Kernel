
/*
 * Copyright (c) 2001 Wasabi Systems, Inc.
 * All rights reserved.
 *
 * Written by Frank van der Linden for Wasabi Systems, Inc.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed for the NetBSD Project by
 *      Wasabi Systems, Inc.
 * 4. The name of Wasabi Systems, Inc. may not be used to endorse
 *    or promote products derived from this software without specific prior
 *    written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY WASABI SYSTEMS, INC. ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL WASABI SYSTEMS, INC
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*-
 * Copyright (c) 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */

/*
 * The kernel-mode half of vector.S (see vector.rs, which gives the names written between braces).
 */

/*****************************************************************************/

/*
 * Trap and fault vector routines
 */

/*
 * A code patch (<machine/codepatch.h>): the bytes from 998 to 999, which the boot may replace
 * (N10.7), and their line of the table.
 */
.macro	CODEPATCH_LFENCE	tag
998:	lfence
999:
	.section .codepatch,"a",@progbits
	.quad	998b
	.short	999b - 998b
	.short	\tag
	.long	0
	.text
.endm

/* TRAP(a): the CPU pushed an error code. ZTRAP(a): it did not, and a zero takes its place. */
.macro	TRAP	a
	pushq	$\a
	jmp	alltraps
.endm
.macro	ZTRAP	a
	pushq	$0
	TRAP	\a
.endm

/*
 * IDTVEC(name): before the entry point of vector `name', whose label comes next, and then its
 * endbr64: a CPU that tracks indirect branches (CET) accepts an entry that begins with one.
 */
.macro	IDTVEC	name
	.p2align 4, 0xcc
	.type	\name,@function
.endm

/*
 * What an entry leaves on the stack: the CPU's frame, an error code and the trap's number.
 * TRAP_ENTRY_KERN: the rest of the trap frame. The error code moves from its hardware location
 * to the location we want it, which is where %rbp goes.
 */
.macro	TRAP_ENTRY_KERN
	subq	${TF_TRAPNO},%rsp
	movq	%rcx,{TF_RCX}(%rsp)
	movq	{TF_RBP}(%rsp),%rcx
	movq	%rcx,{TF_ERR}(%rsp)
	movq	%r15,{TF_R15}(%rsp)
	movq	%r14,{TF_R14}(%rsp)
	movq	%r13,{TF_R13}(%rsp)
	movq	%r12,{TF_R12}(%rsp)
	movq	%r11,{TF_R11}(%rsp)
	movq	%r10,{TF_R10}(%rsp)
	movq	%r9,{TF_R9}(%rsp)
	movq	%r8,{TF_R8}(%rsp)
	movq	%rdi,{TF_RDI}(%rsp)
	movq	%rsi,{TF_RSI}(%rsp)
	movq	%rbp,{TF_RBP}(%rsp)
	leaq	{TF_RBP}(%rsp),%rbp	/* a frame of the chain: %rbp, then %rip */
	movq	%rbx,{TF_RBX}(%rsp)
	movq	%rdx,{TF_RDX}(%rsp)
	movq	%rax,{TF_RAX}(%rsp)
.endm

/* INTR_RESTORE_GPRS: each register from its own place in the frame, which stays. */
.macro	RESTORE_GPRS
	movq	{TF_RDI}(%rsp),%rdi
	movq	{TF_RSI}(%rsp),%rsi
	movq	{TF_RDX}(%rsp),%rdx
	movq	{TF_R10}(%rsp),%r10
	movq	{TF_R8}(%rsp),%r8
	movq	{TF_R9}(%rsp),%r9
	movq	{TF_RCX}(%rsp),%rcx
	movq	{TF_R11}(%rsp),%r11
	movq	{TF_R12}(%rsp),%r12
	movq	{TF_R13}(%rsp),%r13
	movq	{TF_R14}(%rsp),%r14
	movq	{TF_R15}(%rsp),%r15
	movq	{TF_RBX}(%rsp),%rbx
	movq	{TF_RAX}(%rsp),%rax
	movq	{TF_RBP}(%rsp),%rbp
.endm

	.text
IDTVEC	Xtrap00
Xtrap00:
	endbr64
	ZTRAP	{T_DIVIDE}
IDTVEC	Xtrap01
Xtrap01:
	endbr64
	ZTRAP	{T_TRCTRAP}
/*
 * NMIs can happen at any time, so there's no simple way to tell which GS.base is in place at the
 * time of the interrupt: the special stack path. A machine check is the same.
 */
IDTVEC	Xtrap02
Xtrap02:
	endbr64
	pushq	$0
	pushq	${T_NMI}
	jmp	alltraps_special
IDTVEC	Xtrap03
Xtrap03:
	endbr64
	ZTRAP	{T_BPTFLT}
IDTVEC	Xtrap04
Xtrap04:
	endbr64
	ZTRAP	{T_OFLOW}	/* impossible: INTO instruction invalid in amd64 */
IDTVEC	Xtrap05
Xtrap05:
	endbr64
	ZTRAP	{T_BOUND}	/* impossible: BOUND instruction invalid in amd64 */
IDTVEC	Xtrap06
Xtrap06:
	endbr64
	ZTRAP	{T_PRIVINFLT}
IDTVEC	Xtrap07
Xtrap07:
	endbr64
	ZTRAP	{T_DNA}		/* impossible: we don't do lazy FPU */
IDTVEC	Xtrap08
Xtrap08:
	endbr64
	pushq	${T_DOUBLEFLT}
	jmp	alltraps_special
IDTVEC	Xtrap09
Xtrap09:
	endbr64
	ZTRAP	{T_FPOPFLT}	/* impossible: not generated on amd64 */
IDTVEC	Xtrap0a
Xtrap0a:
	endbr64
	TRAP	{T_TSSFLT}
IDTVEC	Xtrap0b
Xtrap0b:
	endbr64
	TRAP	{T_SEGNPFLT}
IDTVEC	Xtrap0c
Xtrap0c:
	endbr64
	TRAP	{T_STKFLT}
IDTVEC	Xtrap0d
Xtrap0d:
	endbr64
	TRAP	{T_PROTFLT}
IDTVEC	Xtrap0e
Xtrap0e:
	endbr64
	TRAP	{T_PAGEFLT}
IDTVEC	Xintrspurious
Xintrspurious:
	endbr64
	iretq
IDTVEC	Xtrap10
Xtrap10:
	endbr64
	ZTRAP	{T_ARITHTRAP}
IDTVEC	Xtrap11
Xtrap11:
	endbr64
	TRAP	{T_ALIGNFLT}
IDTVEC	Xtrap12
Xtrap12:
	endbr64
	pushq	$0
	pushq	${T_MCA}
	jmp	alltraps_special
IDTVEC	Xtrap13
Xtrap13:
	endbr64
	ZTRAP	{T_XMM}
IDTVEC	Xtrap14
Xtrap14:
	endbr64
	ZTRAP	{T_VE}
IDTVEC	Xtrap15
Xtrap15:
	endbr64
	TRAP	{T_CP}
IDTVEC	Xtrap1f
Xtrap1f:
	endbr64
	/* 22 - 31 reserved for future exp */
	ZTRAP	{T_RESERVED}

	.section .rodata,"a",@progbits
	.balign	8
	.globl	hal_exceptions
	.type	hal_exceptions,@object
hal_exceptions:
	.quad	Xtrap00, Xtrap01, Xtrap02, Xtrap03
	.quad	Xtrap04, Xtrap05, Xtrap06, Xtrap07
	.quad	Xtrap08, Xtrap09, Xtrap0a, Xtrap0b
	.quad	Xtrap0c, Xtrap0d, Xtrap0e, Xintrspurious
	.quad	Xtrap10, Xtrap11, Xtrap12, Xtrap13
	.quad	Xtrap14, Xtrap15, Xtrap1f, Xtrap1f
	.quad	Xtrap1f, Xtrap1f, Xtrap1f, Xtrap1f
	.quad	Xtrap1f, Xtrap1f, Xtrap1f, Xtrap1f
	.size	hal_exceptions, . - hal_exceptions

/*
 * All traps go through here. Figure out whether we're
 * a) coming from usermode: N10.4.11, and until then the special stack path, whose handler
 *    refuses it: the CPU changed to a stack that has the kernel's GS.base above the frame, or
 * b) coming from supervisor mode and can directly jump to kernel trap handling before
 *    returning sans AST or other handling.
 */
	.text
	.p2align 4, 0xcc
	.type	alltraps,@function
alltraps:
	testb	${SEL_RPL},24(%rsp)	/* over trapno, err and %rip to %cs */
	jne	alltraps_special
	/* fall through to alltraps_kern */
	.size	alltraps, . - alltraps

/*
 * Traps from supervisor mode (kernel). There's a conditional branch above and we may need a
 * fence to mitigate CVE-2019-1125.
 */
	.type	alltraps_kern,@function
alltraps_kern:
	CODEPATCH_LFENCE {CPTAG_FENCE_NO_SAFE_SMAP}
	TRAP_ENTRY_KERN
	cld
	CODEPATCH_LFENCE {CPTAG_CLAC}
	movq	%rsp,%rdi
	movq	%cr2,%rsi		/* before anything here may fault */
	call	{KERNTRAP}
	movq	$0,-8(%rsp)
	testl	%eax,%eax
	jne	1f
	RESTORE_GPRS
	addq	${TF_RIP},%rsp
	iretq

	/*
	 * Back to code of the NMI's own stack without an iretq, which would let the next NMI in
	 * onto the frame of the one that code serves. Its %rflags and %rip go under its stack
	 * pointer, for popfq and ret; that may be over this frame's %rsp and %ss, so they are read
	 * first. %cs and %ss are the kernel's, before and after.
	 */
1:	movq	{TF_RSP}(%rsp),%rax
	movq	{TF_RIP}(%rsp),%rcx
	movq	{TF_RFLAGS}(%rsp),%rdx
	movq	%rcx,-8(%rax)
	movq	%rdx,-16(%rax)
	subq	$16,%rax
	movq	%rax,{TF_TRAPNO}(%rsp)
	RESTORE_GPRS
	movq	{TF_TRAPNO}(%rsp),%rsp
	popfq
	ret
	lfence
	.size	alltraps_kern, . - alltraps_kern

/*
 * The special stack path (calltrap_specstk). We borrow a couple ideas from FreeBSD: the CPU's
 * kernel GS.base is in the memory right above the frame, and the current one is stored in a
 * pair of callee-saved registers (%r12/13); the interrupted code's %cr2 in another (%r14).
 * Note: we don't unblock interrupts because a nested normal interrupt would also reenable NMIs.
 */
	.p2align 4, 0xcc
	.type	alltraps_special,@function
alltraps_special:
	TRAP_ENTRY_KERN
	/*
	 * Prevent user-controlled values from being available for use in speculative execution
	 * in the kernel. 32bit operations clear the register upper-halves automatically.
	 */
	xorl	%eax,%eax
	xorl	%ebx,%ebx
	xorl	%ecx,%ecx
	xorl	%edx,%edx
	xorl	%esi,%esi
	xorl	%edi,%edi
	xorl	%r8d,%r8d
	xorl	%r9d,%r9d
	xorl	%r10d,%r10d
	xorl	%r11d,%r11d
	xorl	%r12d,%r12d
	xorl	%r13d,%r13d
	xorl	%r14d,%r14d
	xorl	%r15d,%r15d
	movq	%cr2,%r14
	movl	${MSR_GSBASE},%ecx	/* save current GS.base... */
	rdmsr
	movq	%rax,%r12		/* ...in %r12 and %r13 */
	movq	%rdx,%r13
	movq	{FRAMESIZE}(%rsp),%rax	/* get kernel GS.base */
	testq	%rax,%rax
	je	1f			/* this CPU has none yet */
	movq	%rax,%rdx
	shrq	$32,%rdx
	wrmsr				/* switch to it */
1:	lfence				/* block speculation through the jumps above */
	cld
	CODEPATCH_LFENCE {CPTAG_CLAC}
	movq	%rsp,%rdi
	movq	%r14,%rsi
	call	{SPECIAL_TRAP}
	movq	$0,-8(%rsp)
	movq	%r14,%cr2
	movl	${MSR_GSBASE},%ecx	/* restore GS.base */
	movq	%r12,%rax
	movq	%r13,%rdx
	wrmsr
	RESTORE_GPRS
	addq	${TF_RIP},%rsp
	iretq
	.size	alltraps_special, . - alltraps_special

/*****************************************************************************/

/*
 * The interrupts' vectors, 32 to 255: an entry for each, all of 16 bytes, so that where it is says
 * which it is. Under the error code's word, which the CPU does not push for these, goes how far the
 * entry is from the first.
 */
	.balign	16, 0xcc
	.globl	hal_intr_stubs
	.type	hal_intr_stubs,@function
hal_intr_stubs:
	.rept	{INTR_VECTORS}
	.balign	{INTR_STUB}, 0xcc
1:	endbr64
	pushq	$0
	pushq	$1b - hal_intr_stubs
	jmp	intr_common
	.endr
	.size	hal_intr_stubs, . - hal_intr_stubs

/* INTR_CLEAR_GPRS: nothing of the interrupted code is left where a handler could be led by it. */
.macro	CLEAR_GPRS
	xorl	%eax,%eax
	xorl	%ebx,%ebx
	xorl	%ecx,%ecx
	xorl	%edx,%edx
	xorl	%esi,%esi
	xorl	%edi,%edi
	xorl	%r8d,%r8d
	xorl	%r9d,%r9d
	xorl	%r10d,%r10d
	xorl	%r11d,%r11d
	xorl	%r12d,%r12d
	xorl	%r13d,%r13d
	xorl	%r14d,%r14d
	xorl	%r15d,%r15d
.endm

/*
 * INTRENTRY from supervisor mode, as alltraps_kern; from a program, N10.4.11, and until then as
 * alltraps does. The gate is an interrupt gate: masked on the way in, and masked again when the
 * call returns, up to the iretq, which gives back what the interrupted code had.
 */
	.p2align 4, 0xcc
	.type	intr_common,@function
intr_common:
	testb	${SEL_RPL},24(%rsp)	/* over the two words and %rip to %cs */
	jne	alltraps_special
	CODEPATCH_LFENCE {CPTAG_FENCE_NO_SAFE_SMAP}
	TRAP_ENTRY_KERN
	CLEAR_GPRS
	cld
	CODEPATCH_LFENCE {CPTAG_CLAC}
	movq	%rsp,%rdi
	call	{KERNINTR}
	movq	$0,-8(%rsp)
	RESTORE_GPRS
	addq	${TF_RIP},%rsp
	iretq
	.size	intr_common, . - intr_common
