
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

/*-
 * Copyright (c) 1998, 2000 The NetBSD Foundation, Inc.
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

/*-
 * Copyright (c) 1990 The Regents of the University of California.
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * William Jolitz.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 *	@(#)locore.s	7.3 (Berkeley) 5/13/91
 */

/*
 * The ways into the kernel and the ways out to a program: vector.S, and of locore.S the system
 * call's (see vector.rs, which gives the names written between braces).
 */

/*****************************************************************************/

/*
 * Trap and fault vector routines
 */

/*
 * A code patch (<machine/codepatch.h>): the bytes from START to END, which the boot may replace, and
 * their line of the table.
 */
.macro	CODEPATCH_START
998:
.endm
.macro	CODEPATCH_END	tag
999:
	.pushsection .codepatch,"a",@progbits
	.quad	998b
	.short	999b - 998b
	.short	\tag
	.long	0
	.popsection
.endm
.macro	CODEPATCH_LFENCE	tag
	CODEPATCH_START
	lfence
	CODEPATCH_END \tag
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

/* INTR_SAVE_MOST_GPRS_NO_ADJ: every register but %rcx, which its user has put away. */
.macro	SAVE_MOST_GPRS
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
 * What an entry leaves on the stack: the CPU's frame, an error code and the trap's number.
 * TRAP_ENTRY_KERN: the rest of the trap frame. The error code moves from its hardware location
 * to the location we want it, which is where %rbp goes.
 */
.macro	TRAP_ENTRY_KERN
	subq	${TF_TRAPNO},%rsp
	movq	%rcx,{TF_RCX}(%rsp)
	movq	{TF_RBP}(%rsp),%rcx
	movq	%rcx,{TF_ERR}(%rsp)
	SAVE_MOST_GPRS
.endm

/*
 * TRAP_ENTRY_USER: the same from a program. The CPU left those words on this CPU's trampoline stack,
 * %rax is in the scratch word, and %gs is the kernel's: from here on the thread's own stack, whose
 * top is the frame, and the words copied into it. The program's returns leave the CPU's return
 * stack before the first ret of the kernel's.
 */
.macro	TRAP_ENTRY_USER
	movq	%gs:{CI_KERN_RSP},%rax
	xchgq	%rax,%rsp
	movq	%rcx,{TF_RCX}(%rsp)
	RSB_REFILL
	movq	0(%rax),%rcx
	movq	%rcx,{TF_TRAPNO}(%rsp)
	movq	8(%rax),%rcx
	movq	%rcx,{TF_ERR}(%rsp)
	movq	16(%rax),%rcx
	movq	%rcx,{TF_RIP}(%rsp)
	movq	24(%rax),%rcx
	movq	%rcx,{TF_CS}(%rsp)
	movq	32(%rax),%rcx
	movq	%rcx,{TF_RFLAGS}(%rsp)
	movq	40(%rax),%rcx
	movq	%rcx,{TF_RSP}(%rsp)
	movq	48(%rax),%rcx
	movq	%rcx,{TF_SS}(%rsp)
	movq	%gs:{CI_SCRATCH},%rax
	SAVE_MOST_GPRS
	CLEAR_GPRS
.endm

/*
 * The change of page table on a processor with Meltdown, on the way in and on the way out. On any
 * other, and on every one until N10.7.3 gives a program a table of its own, the boot has filled both
 * with no-ops (codepatch.rs).
 */
.macro	KERN_CR3
	CODEPATCH_START
	movq	%gs:{CI_KERN_CR3},%rax
	movq	%rax,%cr3
	CODEPATCH_END {CPTAG_MELTDOWN_NOP}
.endm
.macro	USER_CR3
	CODEPATCH_START
	movq	%rax,%gs:{CI_SCRATCH}
	movq	%gs:{CI_USER_CR3},%rax
	movq	%rax,%cr3
	movq	%gs:{CI_SCRATCH},%rax
	CODEPATCH_END {CPTAG_MELTDOWN_NOP}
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

/*
 * .kutext: the entries, their arms for a program and the ways out to one, which run on a program's
 * page table too where it has one of its own (N10.7.3). The kernel's arms are ordinary text.
 */
	.section .kutext,"ax",@progbits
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
	pushq	%rdx
	pushq	%rcx
	movq	24(%rsp),%rdx		/* over %r[cd]x and err to %rip */
	leaq	hal_user_iretq(%rip),%rcx
	cmpq	%rcx,%rdx
	je	1f
	popq	%rcx
	popq	%rdx
	TRAP	{T_PROTFLT}

	/*
	 * The iretq to a program faulted: what it was to load is not a program's. %gs is the
	 * program's already, every register too, and the frame that iretq reads is still on the
	 * stack, over this one. Go on in a stub that takes it for the frame of a protection fault
	 * of the program's: the signal is what the program gets.
	 */
1:	leaq	.Luser_iretq_fault(%rip),%rcx
	lfence				/* block speculation through the jump above */
	movq	%rcx,24(%rsp)
	popq	%rcx
	popq	%rdx
	addq	$8,%rsp			/* pop the err code */
	iretq
.Luser_iretq_fault:
	ZTRAP	{T_PROTFLT}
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
 * a) coming from usermode and need the kernel's GS.base, the thread's kernel stack and the way
 *    out through the AST loop, which is entry's and the kernel's, or
 * b) coming from supervisor mode and can directly jump to kernel trap handling before
 *    returning sans AST or other handling.
 */
	.section .kutext,"ax",@progbits
	.p2align 4, 0xcc
	.type	alltraps,@function
alltraps:
	testb	${SEL_RPL},24(%rsp)	/* over trapno, err and %rip to %cs */
	je	alltraps_kern
	.size	alltraps, . - alltraps

/*
 * Traps from a program: the interrupts are masked and stay so until entry's function, with the
 * frame, has read what the next one would change (%cr2).
 */
	.type	alltraps_user,@function
alltraps_user:
	swapgs
	CODEPATCH_LFENCE {CPTAG_FENCE_SWAPGS_MIS_TAKEN}
	movq	%rax,%gs:{CI_SCRATCH}
	KERN_CR3
	TRAP_ENTRY_USER
	cld
	CODEPATCH_LFENCE {CPTAG_CLAC}
	movq	%rsp,%rdi
	movl	${USER_TRAP},%esi
	call	entry_user_trap
	movq	$0,-8(%rsp)
	jmp	hal_user_return
	.size	alltraps_user, . - alltraps_user

/*
 * Traps from supervisor mode (kernel). There's a conditional branch above and we may need a
 * fence to mitigate CVE-2019-1125.
 */
	.text
	.p2align 4, 0xcc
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
 * pair of callee-saved registers (%r12/13); the interrupted code's %cr2 in another (%r14), and in
 * a last one its page table, when it is not the kernel's (%r15, 0 when nothing is to be put back).
 * Note: we don't unblock interrupts because a nested normal interrupt would also reenable NMIs.
 *
 * All of that is done before it is asked whose code was interrupted: the kernel's may have been
 * anywhere between a program's GS.base and its own. There is one way out, whoever was called.
 */
	.section .kutext,"ax",@progbits
	.p2align 4, 0xcc
	.type	alltraps_special,@function
alltraps_special:
	TRAP_ENTRY_KERN
	/*
	 * Prevent user-controlled values from being available for use in speculative execution
	 * in the kernel. 32bit operations clear the register upper-halves automatically.
	 */
	CLEAR_GPRS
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
	lfence				/* block speculation through the jump above */
	movq	%gs:{CI_KERN_CR3},%rax
	testq	%rax,%rax
	je	1f			/* there is one page table */
	movq	%cr3,%r15
	movq	%rax,%cr3
1:	lfence				/* block speculation through the jumps above */
	cld
	CODEPATCH_LFENCE {CPTAG_CLAC}
	testb	${SEL_RPL},{TF_CS}(%rsp)
	jne	2f
	movq	%rsp,%rdi
	movq	%r14,%rsi
	call	{SPECIAL_TRAP}
	jmp	4f

	/* From a program: entry's function, which is told which of the three it is. */
2:	movl	${USER_NMI},%esi
	cmpq	${T_NMI},{TF_TRAPNO}(%rsp)
	je	3f
	movl	${USER_DOUBLE_FAULT},%esi
	cmpq	${T_DOUBLEFLT},{TF_TRAPNO}(%rsp)
	je	3f
	movl	${USER_MACHINE_CHECK},%esi
3:	movq	%rsp,%rdi
	call	entry_user_trap

4:	movq	$0,-8(%rsp)
	/*
	 * Here, for a program: the prediction barrier of another process's branches (N10.7.4) and
	 * the protection key of text that is only to be run (N10.7.2).
	 */
	testq	%r15,%r15
	je	5f
	/*
	 * For N10.7.3: from here to the iretq this runs, and reads its own stack, on the page table
	 * that was interrupted. Where that is a program's, it must have this .kutext and that stack.
	 */
	movq	%r15,%cr3
5:	movq	%r14,%cr2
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

/*
 * INTRENTRY. The gate is an interrupt gate: masked on the way in.
 */
	.p2align 4, 0xcc
	.type	intr_common,@function
intr_common:
	testb	${SEL_RPL},24(%rsp)	/* over the two words and %rip to %cs */
	je	intr_kern
	.size	intr_common, . - intr_common

/* From a program, as alltraps_user. */
	.type	intr_user,@function
intr_user:
	swapgs
	CODEPATCH_LFENCE {CPTAG_FENCE_SWAPGS_MIS_TAKEN}
	movq	%rax,%gs:{CI_SCRATCH}
	KERN_CR3
	TRAP_ENTRY_USER
	cld
	CODEPATCH_LFENCE {CPTAG_CLAC}
	movq	%rsp,%rdi
	movl	${USER_INTR},%esi
	call	entry_user_trap
	movq	$0,-8(%rsp)
	jmp	hal_user_return
	.size	intr_user, . - intr_user

/*
 * The entries of a TLB shootdown (pmap/tlb.rs). Each forgets what it is asked to and says so to the CPU
 * that asks, the last one of all with the lock. They may come at any instruction that has the
 * interrupts on, of the kernel or of a program, at any level: so they touch no %gs, which may be a
 * program's, call nothing, and take no lock. They read nothing that a program chooses.
 *
 * On a processor with Meltdown (N10.7.3) they run on the page table that they interrupt: the words below,
 * the local APIC's page and this code are to be in a program's too, as the C has them.
 */

/* ioapic_asm_ack: the end of the interrupt, by the page's register or by the x2APIC's. */
.macro	FAST_EOI
	movq	{APIC_EOI}(%rip),%rax
	testq	%rax,%rax
	je	7f
	movl	$0,(%rax)
	jmp	8f
7:	movl	${MSR_X2APIC_EOI},%ecx
	xorl	%eax,%eax
	xorl	%edx,%edx
	wrmsr
8:
.endm

IDTVEC	Xipi_invltlb
Xipi_invltlb:
	endbr64
	pushq	%rax
	pushq	%rcx
	pushq	%rdx
	FAST_EOI
	movq	%cr3,%rax
	movq	%rax,%cr3
	jmp	ipi_shot
	.size	Xipi_invltlb, . - Xipi_invltlb

/* invalidate a single page, no PCIDs version */
IDTVEC	Xipi_invlpg
Xipi_invlpg:
	endbr64
	pushq	%rax
	pushq	%rcx
	pushq	%rdx
	FAST_EOI
	movq	{TLB_SHOOT_ADDR1}(%rip),%rax
	invlpg	(%rax)
	jmp	ipi_shot
	.size	Xipi_invlpg, . - Xipi_invlpg

/* invalidate a range of pages, no PCIDs version */
IDTVEC	Xipi_invlrange
Xipi_invlrange:
	endbr64
	pushq	%rax
	pushq	%rcx
	pushq	%rdx
	FAST_EOI
	movq	{TLB_SHOOT_ADDR1}(%rip),%rax
	movq	{TLB_SHOOT_ADDR2}(%rip),%rdx
1:	invlpg	(%rax)
	addq	${NBPG},%rax
	cmpq	%rdx,%rax
	jb	1b
	.size	Xipi_invlrange, . - Xipi_invlrange

	/* The shooter's own number is read before its count falls: with the last one it is another's. */
	.type	ipi_shot,@function
ipi_shot:
	movl	{TLB_SHOOT_CPU}(%rip),%eax
	leaq	{TLB_SHOOT_COUNTS}(%rip),%rcx
	lock
	decl	(%rcx,%rax,4)		/* decrement outstanding shoots */
	jnz	9f
	movl	$0,{TLB_SHOOT_LOCK}(%rip)	/* release lock for next shooter */
9:	popq	%rdx
	popq	%rcx
	popq	%rax
	iretq
	.size	ipi_shot, . - ipi_shot

/* Where each of them is, for the interrupt table. */
	.pushsection .rodata,"a",@progbits
	.balign	8
	.globl	hal_tlb_stubs
	.type	hal_tlb_stubs,@object
hal_tlb_stubs:
	.quad	Xipi_invltlb, Xipi_invlpg, Xipi_invlrange
	.size	hal_tlb_stubs, . - hal_tlb_stubs
	.popsection

/*
 * From supervisor mode, as alltraps_kern: masked again when the call returns, up to the iretq, which
 * gives back what the interrupted code had.
 */
	.text
	.p2align 4, 0xcc
	.type	intr_kern,@function
intr_kern:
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
	.size	intr_kern, . - intr_kern

/*****************************************************************************/

/*
 * syscall insn entry (Xsyscall, SYSCALL_ENTRY).
 *
 * The CPU changed neither the stack nor GS.base: %rsp is whatever the program had, and nothing is
 * written through it. The flags are the program's but for those that MSR_SFMASK clears: the
 * interrupts masked, the direction flag and the access override (AC) clear. No branch says that
 * this comes from a program, so there is none to fence.
 */
	.section .kutext,"ax",@progbits
	.globl	hal_syscall
	.type	hal_syscall,@function
	.p2align 4, 0xcc
hal_syscall:
	endbr64
	swapgs
	movq	%rax,%gs:{CI_SCRATCH}
	movq	%gs:{CI_KERN_RSP},%rax
	xchgq	%rax,%rsp
	movq	%rcx,{TF_RCX}(%rsp)
	movq	%rcx,{TF_RIP}(%rsp)
	RSB_REFILL
	movq	${GSEL_UDATA},{TF_SS}(%rsp)
	movq	%rax,{TF_RSP}(%rsp)
	movq	%gs:{CI_SCRATCH},%rax
	SAVE_MOST_GPRS
	movq	%r11,{TF_RFLAGS}(%rsp)
	movq	${GSEL_UCODE},{TF_CS}(%rsp)
	movq	%rax,{TF_ERR}(%rsp)	/* stash syscall # for SPL check */
	CLEAR_GPRS
	movq	%rsp,%rdi
	movl	${USER_SYSCALL},%esi
	call	entry_user_trap
	/* fall through to hal_syscall_return */
	.size	hal_syscall, . - hal_syscall

/*
 * What both ways out begin with. %rsp is the thread's frame, and entry's function returned the exit
 * gate's token: no AST waits, and the interrupts have been masked since that was seen.
 *
 * With DIAGNOSTIC, that they are, and that the priority level is a program's; then the thread's
 * segments, its %fs base and its extended state, unless they are in the CPU since the last time.
 */
.macro	USER_STATE	syscall
	.if	{DIAGNOSTIC}
	pushfq
	popq	%rax
	testl	${PSL_I},%eax
	jne	1f
	cmpl	${IPL_NONE},%gs:{CI_CPL}
	je	2f
1:	movq	%rsp,%rdi
	movl	$\syscall,%esi
	call	{EXIT_WRONG}
2:
	.endif
	movl	%gs:{CI_PFLAGS},%eax
	andl	${CPUPF_USERSEGS} + {CPUPF_USERXSTATE},%eax
	cmpl	${CPUPF_USERSEGS} + {CPUPF_USERXSTATE},%eax
	je	3f
	movq	%rsp,%rdi
	call	{USER_STATE}
3:
.endm

/*
 * The registers that both ways load before the last of them: all but %rax, %rcx, %rdx and %r11. The
 * places before them are the C's: the prediction barrier of another process's branches (IBPB,
 * N10.7.4) and the protection key of text that is only to be run (N10.7.2); the kernel's returns
 * leave the CPU's return stack; and before the last registers, the processor's buffers emptied
 * (MDS, N10.7.4).
 */
.macro	USER_GPRS
	RSB_REFILL
	movq	{TF_R8}(%rsp),%r8
	movq	{TF_R9}(%rsp),%r9
	movq	{TF_R10}(%rsp),%r10
	movq	{TF_R12}(%rsp),%r12
	movq	{TF_R13}(%rsp),%r13
	movq	{TF_R14}(%rsp),%r14
	movq	{TF_R15}(%rsp),%r15
	movq	{TF_RBX}(%rsp),%rbx
	movq	{TF_RDI}(%rsp),%rdi
	movq	{TF_RSI}(%rsp),%rsi
	movq	{TF_RBP}(%rsp),%rbp
.endm

/*
 * The way out of a system call, and a thread's first (hal_proc_trampoline), by sysretq. It takes
 * the program's %rip in %rcx and its flags in %r11, so a thread whose two registers are somebody's
 * (MDP_IRET: a new program's, a debugger's) goes by iretq, and so does one whose %rip is not in the
 * lower half: sysretq is for an address of a program's alone.
 */
	.globl	hal_syscall_return
	.type	hal_syscall_return,@function
hal_syscall_return:
	USER_STATE 1
	movq	%gs:{CI_CURPROC},%rcx
	testl	${MDP_IRET},{P_MD_FLAGS}(%rcx)
	jne	.Luser_iret
	movq	{TF_RIP}(%rsp),%rcx
	shrq	${USER_BITS},%rcx
	jne	.Luser_iret

	USER_GPRS
	movq	{TF_RDX}(%rsp),%rdx
	movq	{TF_RAX}(%rsp),%rax
	movq	{TF_RIP}(%rsp),%rcx
	movq	{TF_RFLAGS}(%rsp),%r11
	movq	{TF_RSP}(%rsp),%rsp
	USER_CR3
	swapgs
	sysretq
	.size	hal_syscall_return, . - hal_syscall_return

/*
 * The way out of a trap and of an interrupt (intr_user_exit), by iretq. Its frame goes on this CPU's
 * trampoline stack, where the CPU pushed one on the way in, so that a program's page table needs
 * nothing of the thread's stack. The two selectors are the only ones a program runs with, whatever
 * the trap's frame says.
 */
	.p2align 4, 0xcc
	.type	hal_user_return,@function
hal_user_return:
	USER_STATE 0
.Luser_iret:
	USER_GPRS
	movq	%gs:{CI_INTR_RSP},%rdx
	movq	{TF_RIP}(%rsp),%rax
	movq	%rax,{IRETQ_RIP}(%rdx)
	movq	${GSEL_UCODE},{IRETQ_CS}(%rdx)
	movq	{TF_RFLAGS}(%rsp),%rax
	movq	%rax,{IRETQ_RFLAGS}(%rdx)
	movq	{TF_RSP}(%rsp),%rax
	movq	%rax,{IRETQ_RSP}(%rdx)
	movq	${GSEL_UDATA},{IRETQ_SS}(%rdx)
	movq	{TF_RAX}(%rsp),%rax
	movq	{TF_RCX}(%rsp),%rcx
	movq	{TF_R11}(%rsp),%r11
	/* the last of the thread's stack */
	xchgq	%rdx,%rsp
	movq	{TF_RDX}(%rdx),%rdx
	USER_CR3
	swapgs
hal_user_iretq:
	iretq				/* its fault is Xtrap0d's */
	.size	hal_user_return, . - hal_user_return

	.purgem	RSB_REFILL
