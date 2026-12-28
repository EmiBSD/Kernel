/*
 * Copyright (c) 2026 Emilio Navarrete Lineros <enavarre@outlook.com>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/*
 * Copyright-o-rama!
 */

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
 * The context switch, a new thread's first instructions, the FPU's state and the idle loop's two
 * waits (locore.S, cpufunc.h; see switch.rs and fpu.rs, which give the names written between
 * braces).
 */

/*
 * CPTAG_XSAVE: save the extended state in (%rdi), the components in %edx:%eax. The C writes the
 * instruction into the code once, at boot; until N10.7.2 has a code patcher it is a branch on what
 * fpu.rs chose, once and at boot too.
 */
.macro	XSTATE_SAVE
	cmpl	${WITH_XSAVE},{XSAVE_WITH}(%rip)
	jb	71f
	je	72f
	cmpl	${WITH_XSAVEOPT},{XSAVE_WITH}(%rip)
	je	73f
	xsaves64	(%rdi)
	jmp	79f
71:	fxsave64	(%rdi)
	jmp	79f
72:	xsave64	(%rdi)
	jmp	79f
73:	xsaveopt64	(%rdi)
79:
.endm

/*
 * CPTAG_XRSTORS: load the state at (%rdi), which the kernel saved and nobody has written since.
 * Above LOAD_XRSTORS are the processors whose loads leave the x87 pointers and opcode of whoever had
 * the CPU: fninit makes them zero first. It waits for no exception, and all else that it changes
 * is loaded after it.
 */
.macro	XSTATE_LOAD
	cmpl	${LOAD_XRSTORS},{XRSTOR_WITH}(%rip)
	je	72f
	ja	74f
	cmpl	${LOAD_FXRSTOR},{XRSTOR_WITH}(%rip)
	je	71f
70:	xrstor64	(%rdi)
	jmp	79f
71:	fxrstor64	(%rdi)
	jmp	79f
74:	fninit
	cmpl	${LOAD_RESETS}+{LOAD_XRSTOR},{XRSTOR_WITH}(%rip)
	jb	71b
	je	70b
72:	xrstors64	(%rdi)
79:
.endm

/* xsave_mask in %edx:%eax. */
.macro	XSTATE_MASK
	movq	{XSAVE_MASK}(%rip),%rdx
	movl	%edx,%eax
	shrq	$32,%rdx
.endm

/*
 * RET_STACK_REFILL_WITH_RCX: sixteen returns that are safe to speculate through, in the place of
 * whatever the code before left in the CPU's return stack.
 */
.macro	RSB_REFILL
	movq	$8,%rcx
	.p2align 4, 0x90
83:	call	85f
84:	pause
	lfence
	call	84b
	.p2align 4, 0xcc
85:	call	87f
86:	pause
	lfence
	call	86b
	.p2align 4, 0xcc
87:	loop	83b
	addq	$(16*8),%rsp
.endm

	.text

/*
 * void hal_cpu_switchto(old slot, new slot, new thread, new pmap)
 *	Switch from the thread of the old slot, 0 when it has exited, to the new one. The pmap is
 *	0 for a thread on the kernel's. Interrupts may be on.
 */
	.globl	hal_cpu_switchto
	.type	hal_cpu_switchto,@function
	.p2align 4, 0xcc
hal_cpu_switchto:
	pushq	%rbx
	pushq	%rbp
	pushq	%r12
	pushq	%r13
	pushq	%r14
	pushq	%r15

	movq	%rdi,%r13
	movq	%rsi,%r12
	movq	%rcx,%rbx

	/* Record new proc. */
	movb	${SONPROC},{P_STAT}(%r12)	/* p->p_stat = SONPROC */
	movq	%gs:{CI_SELF},%rcx
	movq	%rdx,%gs:{CI_CURPROC}
	movq	%rcx,{P_CPU}(%r12)

	/* for the FPU/"extended CPU state" handling below */
	XSTATE_MASK

	/* If old proc exited, don't bother. */
	testq	%r13,%r13
	jz	.Lswitch_exited

	/*
	 * Save old context.
	 *
	 * Registers:
	 *   %rax, %rdx - xsave_mask
	 *   %r13 - old slot, then old pcb
	 *   %r12 - new slot
	 *   %rbx - new pmap if not the kernel's
	 */
	movq	{P_ADDR}(%r13),%r13

	/* Save stack pointers. */
	movq	%rsp,{PCB_RSP}(%r13)
	movq	%rbp,{PCB_RBP}(%r13)

	/*
	 * If the old proc ran in userspace then save the
	 * floating-point/"extended state" registers
	 */
	testl	${CPUPF_USERXSTATE},%gs:{CI_PFLAGS}
	jz	.Lxstate_reset

	leaq	{PCB_SAVEFPU}(%r13),%rdi
	XSTATE_SAVE

.Lswitch_exited:
	/* now clear the xstate */
	leaq	{PROC0_UAREA}+{PCB_SAVEFPU}(%rip),%rdi
	XSTATE_LOAD
	andl	$~{CPUPF_USERXSTATE},%gs:{CI_PFLAGS}

.Lxstate_reset:
	/*
	 * If the segment registers haven't been reset since the old proc
	 * ran in userspace then reset them now
	 */
	testl	${CPUPF_USERSEGS},%gs:{CI_PFLAGS}
	jz	.Lrestore_saved
	andl	$~{CPUPF_USERSEGS},%gs:{CI_PFLAGS}
	call	hal_clear_segs

.Lrestore_saved:
	/*
	 * Restore saved context.
	 *
	 * Registers:
	 *   %rax, %rcx, %rdx, %rdi - scratch
	 *   %r12 - new slot
	 *   %r13 - new pcb
	 *   %rbx - new pmap if not the kernel's
	 */
	movq	{P_ADDR}(%r12),%r13

	/* No interrupts while loading new state. */
	cli

	/* Restore stack pointers. */
	movq	{PCB_RSP}(%r13),%rsp
	movq	{PCB_RBP}(%r13),%rbp

	/*
	 * don't switch cr3 to the same thing it already was. Nothing is masked in the
	 * comparison: PCID, and CR3_REUSE_PCID with it, is N10.7.3's.
	 */
	movq	{PCB_CR3}(%r13),%rax
	movq	%cr3,%rdi
	cmpq	%rax,%rdi
	je	.Lsame_cr3

	/* record which pmap this CPU should get IPIs for */
	movq	%rbx,%gs:{CI_PROC_PMAP}
	movq	%rax,%cr3

.Lsame_cr3:
	/*
	 * If we switched from a userland thread with a shallow call stack
	 * then the RSB may have attacker controlled entries when we switch
	 * to a deeper call stack in the new thread.  Refill the RSB with
	 * entries safe to speculate into/through.
	 */
	RSB_REFILL

	/* Don't bother with the rest if switching to a system process. */
	testq	%rbx,%rbx
	jz	.Lswitch_restored

	/* record the bits needed for future U-->K transition */
	movq	{PCB_KSTACK}(%r13),%rdx
	subq	${FRAMESIZE},%rdx
	movq	%rdx,%gs:{CI_KERN_RSP}

	/* CPTAG_MELTDOWN_NOP: ci_kern_cr3 and ci_user_cr3 come with the second table (N10.7.3) */

.Lswitch_restored:
	movq	%r13,%gs:{CI_CURPCB}

	/* Interrupts are okay again. */
	sti
	popq	%r15
	popq	%r14
	popq	%r13
	popq	%r12
	popq	%rbp
	popq	%rbx
	ret
	lfence
	.size	hal_cpu_switchto, . - hal_cpu_switchto

/*
 * void hal_clear_segs(void)
 *	Set %ds, %es, %fs, and %gs to expected value to prevent info leak. Clobbers %eax, and
 *	returns with interrupts blocked.
 */
	.globl	hal_clear_segs
	.type	hal_clear_segs,@function
	.p2align 4, 0xcc
hal_clear_segs:
	movw	${GSEL_UDATA},%ax
	movw	%ax,%ds
	movw	%ax,%es
	movw	%ax,%fs
	cli			/* block interrupts when on user GS.base */
	swapgs			/* switch from kernel to user GS.base */
	movw	%ax,%gs		/* set %gs to UDATA and GS.base to 0 */
	swapgs			/* back to kernel GS.base */
	ret
	lfence
	.size	hal_clear_segs, . - hal_clear_segs

/*
 * Where a new thread starts, by the switch's ret: %r12 and %r13 are its start's two words, the
 * scheduler's lock is held and the stack is the frame's end, on a 16-byte boundary. What comes
 * back is a thread that goes to user mode.
 */
	.globl	hal_proc_trampoline
	.type	hal_proc_trampoline,@function
	.p2align 4, 0xcc
hal_proc_trampoline:
	movq	%r12,%rdi
	movq	%r13,%rsi
	call	{TRAMPOLINE_RUN}
	call	{USER_FIRST_RETURN}
	ud2
	.size	hal_proc_trampoline, . - hal_proc_trampoline

/*
 * FPU/"extended CPU state" handling
 *	void hal_xrstor_kern(sfp)
 *		load given state which is assumed to be trusted
 *	int hal_xrstor_user(sfp)
 *		load given state which might not be trustable: a fault is caught (trap.rs); returns
 *		0/1 if okay/it trapped.
 *	void hal_fpusave(sfp)
 *		save current state, but retain it in the FPU
 */
	.globl	hal_xrstor_kern
	.type	hal_xrstor_kern,@function
	.p2align 4, 0xcc
hal_xrstor_kern:
	XSTATE_MASK
	XSTATE_LOAD
	ret
	lfence
	.size	hal_xrstor_kern, . - hal_xrstor_kern

	.globl	hal_xrstor_user
	.type	hal_xrstor_user,@function
	.p2align 4, 0xcc
hal_xrstor_user:
	XSTATE_MASK
	cmpl	${LOAD_XRSTORS},{XRSTOR_WITH}(%rip)
	jbe	1f
	fninit			/* as in XSTATE_LOAD */
1:	cmpl	${WITH_FXSAVE},{XSAVE_WITH}(%rip)
	je	hal_fxrstor_fault
	.globl	hal_xrstor_fault
hal_xrstor_fault:
	xrstor64	(%rdi)
	xorl	%eax,%eax
	ret
	lfence
	.globl	hal_fxrstor_fault
hal_fxrstor_fault:
	fxrstor64	(%rdi)
	xorl	%eax,%eax
	ret
	lfence
	.globl	hal_xrstor_resume
hal_xrstor_resume:
	movl	$1,%eax
	ret
	lfence
	.size	hal_xrstor_user, . - hal_xrstor_user

	.globl	hal_fpusave
	.type	hal_fpusave,@function
	.p2align 4, 0xcc
hal_fpusave:
	XSTATE_MASK
	XSTATE_SAVE
	ret
	lfence
	.size	hal_fpusave, . - hal_fpusave

/*
 * void hal_idle_hlt(void)
 *	cpu_idle_cycle_hlt: interrupts on and the CPU asleep, with nothing let in between: sti lets
 *	an interrupt in only after the instruction that follows it. A non-maskable one may come
 *	between the two all the same; what it asks for is seen when the next interrupt ends hlt.
 */
	.globl	hal_idle_hlt
	.type	hal_idle_hlt,@function
	.p2align 4, 0xcc
hal_idle_hlt:
	sti
	hlt
	ret
	lfence
	.size	hal_idle_hlt, . - hal_idle_hlt

/*
 * void hal_idle_mwait(word, idling)
 *	The CPU asleep until the word is written or an interrupt comes, unless one of the bits of
 *	idling is clear in it already: monitor is armed before the word is read.
 */
	.globl	hal_idle_mwait
	.type	hal_idle_mwait,@function
	.p2align 4, 0xcc
hal_idle_mwait:
	movq	%rdi,%rax
	xorl	%ecx,%ecx
	xorl	%edx,%edx
	monitor
	movl	(%rdi),%eax
	andl	%esi,%eax
	cmpl	%esi,%eax
	jne	1f
	xorl	%eax,%eax
	xorl	%ecx,%ecx
	mwait
	RSB_REFILL
1:	ret
	lfence
	.size	hal_idle_mwait, . - hal_idle_mwait
