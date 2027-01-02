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
 * The assembly of regs_amd64.c, which says what each test wants. amd64
 * only: for any other machine this file is empty.
 *
 * rg_round() loads every register a program owns, goes to rg_event by a
 * jump, with nothing pushed, and rg_back, where every event ends, stores
 * every register before anything changes one. What an event needs is in
 * the registers it is given, so that what comes back can be compared
 * whole.
 */
#ifdef __amd64__

#include <sys/syscall.h>

#include "regs_amd64.h"

#define IN(r)	(rg_in + (r))(%rip)

/* A way in: a processor that tracks indirect branches wants it marked. */
#define LABEL(name)							\
	.p2align 4, 0xcc;						\
	.globl	name;							\
	.hidden	name;							\
	.type	name, @function;					\
name:	endbr64

/* This system call instruction is pinned for that number (libc's DEFS.h). */
#define PIN(sysno)							\
	.pushsection .openbsd.syscalls, "", @progbits;			\
	.p2align 2;							\
	.long	rg_sysc_insn;						\
	.long	sysno;							\
	.popsection

	.text

/*
 * void rg_round(void): rg_fxin and rg_in loaded, the event, and what was
 * found in rg_out and rg_fxout; for a second one to come back, in rg_out2
 * and rg_fxout2.
 */
LABEL(rg_round)
	pushq	%rbx
	pushq	%rbp
	pushq	%r12
	pushq	%r13
	pushq	%r14
	pushq	%r15
	movq	%rsp, rg_csp(%rip)
	fxrstor64 rg_fxin(%rip)
	cmpl	$0, rg_ymm(%rip)
	je	1f
	leaq	(rg_fxin + RG_YHI)(%rip), %rax
	.irp	n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
	vinsertf128 $1, (16 * \n)(%rax), %ymm\n, %ymm\n
	.endr
1:	pushq	IN(RG_RFLAGS)
	popfq				/* no mov changes a flag */
	movq	IN(RG_RAX), %rax
	movq	IN(RG_RBX), %rbx
	movq	IN(RG_RCX), %rcx
	movq	IN(RG_RDX), %rdx
	movq	IN(RG_RSI), %rsi
	movq	IN(RG_RDI), %rdi
	movq	IN(RG_RBP), %rbp
	movq	IN(RG_R8), %r8
	movq	IN(RG_R9), %r9
	movq	IN(RG_R10), %r10
	movq	IN(RG_R11), %r11
	movq	IN(RG_R12), %r12
	movq	IN(RG_R13), %r13
	movq	IN(RG_R14), %r14
	movq	IN(RG_R15), %r15
	movq	IN(RG_RSP), %rsp
	jmp	*rg_event(%rip)
	.size	rg_round, . - rg_round

/*
 * Where every event ends. The registers go over the stack pointer, the
 * only one that says whose they are: a thread and its maker come here at
 * once. The red zone is not written: the kernel must not have either.
 */
LABEL(rg_back)
	movq	%rax, RG_RAX(%rsp)
	movq	%rbx, RG_RBX(%rsp)
	movq	%rcx, RG_RCX(%rsp)
	movq	%rdx, RG_RDX(%rsp)
	movq	%rsi, RG_RSI(%rsp)
	movq	%rdi, RG_RDI(%rsp)
	movq	%rbp, RG_RBP(%rsp)
	movq	%r8, RG_R8(%rsp)
	movq	%r9, RG_R9(%rsp)
	movq	%r10, RG_R10(%rsp)
	movq	%r11, RG_R11(%rsp)
	movq	%r12, RG_R12(%rsp)
	movq	%r13, RG_R13(%rsp)
	movq	%r14, RG_R14(%rsp)
	movq	%r15, RG_R15(%rsp)
	leaq	-RG_REDZONE(%rsp), %rsp	/* lea changes no flag */
	pushfq
	popq	%rbx
	pushq	$RG_USERSET
	popfq
	leaq	RG_REDZONE(%rsp), %rsp
	movq	%rbx, RG_RFLAGS(%rsp)
	movq	%rsp, RG_RSP(%rsp)
	movw	%ds, RG_DS(%rsp)
	movw	%es, RG_ES(%rsp)
	movw	%fs, RG_FS(%rsp)
	movw	%gs, RG_GS(%rsp)
	movw	%ss, RG_SS(%rsp)
	movq	%fs:0, %rbx
	movq	%rbx, RG_FS0(%rsp)
	/* the address is right only from a base of 0 */
	leaq	rg_magic(%rip), %rbx
	movq	%gs:(%rbx), %rbx
	movq	%rbx, RG_GSW(%rsp)

	cmpl	$RG_ONE, rg_kind(%rip)
	je	1f
	testq	%rax, %rax
	je	2f

1:	leaq	-RG_REDZONE(%rsp), %rsp
	leaq	rg_out(%rip), %rdi
	leaq	rg_fxout(%rip), %rbx
	call	rg_store
	movq	rg_csp(%rip), %rsp
	fninit
	pushq	$0x1f80
	ldmxcsr	(%rsp)
	popq	%rax
	popq	%r15
	popq	%r14
	popq	%r13
	popq	%r12
	popq	%rbp
	popq	%rbx
	ret

	/* The one that did not call rg_round() ends here. */
2:	leaq	-RG_REDZONE(%rsp), %rsp
	leaq	rg_out2(%rip), %rdi
	leaq	rg_fxout2(%rip), %rbx
	call	rg_store
	leaq	rg_running(%rip), %rdi	/* the kernel zeroes it at the end */
	movl	$SYS___threxit, %eax
	jmp	rg_sysc
	.size	rg_back, . - rg_back

/*
 * The set over the return address and the red zone to %rdi, the floating
 * point to %rbx.
 */
	.type	rg_store, @function
rg_store:
	leaq	(8 + RG_REDZONE)(%rsp), %rsi
	movl	$(RG_SETSIZE / 8), %ecx
	rep movsq
	fxsave64 (%rbx)
	cmpl	$0, rg_ymm(%rip)
	je	1f
	.irp	n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
	vextractf128 $1, %ymm\n, (RG_YHI + 16 * \n)(%rbx)
	.endr
	vzeroupper
1:	ret
	.size	rg_store, . - rg_store

/*
 * The system call, the one instruction of this file that makes any. libc
 * has one of its own for most of these numbers, so that either may make
 * them (the kernel's pin table says "anywhere" for a number named twice);
 * getpid is not here, which `syscalls entry' wants with one place.
 */
LABEL(rg_sysc)
	.globl	rg_sysc_insn
	.hidden	rg_sysc_insn
rg_sysc_insn:
	syscall
	.globl	rg_sysc_ret
	.hidden	rg_sysc_ret
rg_sysc_ret:
	jmp	rg_back
	.size	rg_sysc, . - rg_sysc
	PIN(SYS_fork)
	PIN(SYS_read)
	PIN(SYS_close)
	PIN(SYS___tfork)
	PIN(SYS_getppid)
	PIN(SYS_execve)
	PIN(SYS_vfork)
	PIN(SYS_nanosleep)
	PIN(SYS_kill)
	PIN(SYS_sched_yield)
	PIN(SYS___threxit)

/* The same with no selector in the data segments, and no %fs base. */
LABEL(rg_nosegs)
	movw	rg_null(%rip), %ds
	movw	rg_null(%rip), %es
	movw	rg_null(%rip), %fs
	movw	rg_null(%rip), %gs
	jmp	rg_sysc
	.size	rg_nosegs, . - rg_nosegs

/* A read and a write of a page, the address in %rbx, the word in %rdx. */
LABEL(rg_touch)
	movq	(%rbx), %rdx
	movq	%rax, 8(%rbx)
	jmp	rg_back
	.size	rg_touch, . - rg_touch

/*
 * Two loops that make no system call. The first has the count in %rcx and
 * changes nothing else, not even a flag; the second has it in memory, so
 * that %rcx is at its value too, and leaves the flags of its last dec.
 */
LABEL(rg_spin)
1:	leaq	-1(%rcx), %rcx
	jrcxz	2f
	jmp	1b
2:	jmp	rg_back
	.globl	rg_spin_end
	.hidden	rg_spin_end
rg_spin_end:
	.size	rg_spin, . - rg_spin
LABEL(rg_spinmem)
1:	decq	rg_turns(%rip)
	jnz	1b
	.globl	rg_spinmem_end
	.hidden	rg_spinmem_end
rg_spinmem_end:
	jmp	rg_back
	.size	rg_spinmem, . - rg_spinmem

/*
 * What a processor refuses. Each goes on to rg_back if it does not; the
 * signal's handler sends the program there if it does.
 */
LABEL(rg_int3)
	int3
	jmp	rg_back
LABEL(rg_icebp)
	.byte	0xf1
	jmp	rg_back
LABEL(rg_step)				/* the handler takes the 128 off */
	leaq	-RG_REDZONE(%rsp), %rsp
	pushfq
	orl	$0x100, (%rsp)
	popfq
	nop				/* the trap is after this one */
	.globl	rg_step_at
	.hidden	rg_step_at
rg_step_at:
	nop
	leaq	RG_REDZONE(%rsp), %rsp
	jmp	rg_back
LABEL(rg_ud2)
	ud2
	jmp	rg_back
LABEL(rg_div)
	divq	%rcx
	jmp	rg_back
LABEL(rg_fwait)
	fwait
	jmp	rg_back
LABEL(rg_divps)
	divps	%xmm1, %xmm0
	jmp	rg_back
LABEL(rg_hlt)
	hlt
	jmp	rg_back
LABEL(rg_int80)
	int	$0x80
	jmp	rg_back
LABEL(rg_inb)
	inb	$0x80, %al
	jmp	rg_back
LABEL(rg_load)
	movq	(%rbx), %rdx
	jmp	rg_back
LABEL(rg_save)
	movq	%rax, (%rbx)
	jmp	rg_back
LABEL(rg_push)
	pushq	%rax
	jmp	rg_back
LABEL(rg_jump)
	jmp	*%rbx

/*
 * The handler of every signal: what it begins with to rg_on_signal(), and
 * then every register of the processor with a value that is nobody's,
 * which the program must not find. The flags are what that function
 * says: the nested task's flag is the one that a handler may not change.
 */
#define HFP	(RG_FPSIZE + 32)
LABEL(rg_handler)
	pushq	$0			/* RG_SS */
	pushq	rg_magic(%rip)		/* RG_GSW, and the two before it */
	pushq	%fs:0
	pushq	$0
	pushq	$0
	pushfq
	pushq	%r15
	pushq	%r14
	pushq	%r13
	pushq	%r12
	pushq	%r11
	pushq	%r10
	pushq	%r9
	pushq	%r8
	pushq	%rbp
	pushq	%rdi
	pushq	%rsi
	pushq	%rdx
	pushq	%rcx
	pushq	%rbx
	pushq	%rax
	pushq	$RG_USERSET
	popfq
	movq	%rsp, %rbx
	leaq	RG_SETSIZE(%rbx), %rax
	movq	%rax, RG_RSP(%rbx)
	movw	%ds, RG_DS(%rbx)
	movw	%es, RG_ES(%rbx)
	movw	%fs, RG_FS(%rbx)
	movw	%gs, RG_GS(%rbx)
	movw	%ss, RG_SS(%rbx)
	leaq	rg_magic(%rip), %rax
	movq	%gs:(%rax), %rax
	movq	%rax, RG_GSW(%rbx)
	subq	$HFP, %rsp
	andq	$-16, %rsp
	fxsave64 (%rsp)
	cmpl	$0, rg_ymm(%rip)
	je	1f
	.irp	n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
	vextractf128 $1, %ymm\n, (RG_YHI + 16 * \n)(%rsp)
	.endr
	vzeroupper
1:	movq	%rbx, %rdi
	movq	%rsp, %rsi
	call	rg_on_signal
	fxrstor64 rg_fxhandler(%rip)
	cmpl	$0, rg_ymm(%rip)
	je	1f
	.irp	n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
	vinsertf128 $1, (rg_fxhandler + RG_YHI)(%rip), %ymm\n, %ymm\n
	.endr
1:	leaq	RG_SETSIZE(%rbx), %rsp
	pushq	%rax
	movq	$0x51005100, %rax
	movq	$0x51015101, %rbx
	movq	$0x51025102, %rcx
	movq	$0x51035103, %rdx
	movq	$0x51045104, %rsi
	movq	$0x51055105, %rdi
	movq	$0x51065106, %rbp
	movq	$0x51075107, %r8
	movq	$0x51085108, %r9
	movq	$0x51095109, %r10
	movq	$0x510a510a, %r11
	movq	$0x510b510b, %r12
	movq	$0x510c510c, %r13
	movq	$0x510d510d, %r14
	movq	$0x510e510e, %r15
	popfq
	ret
	.size	rg_handler, . - rg_handler

/*
 * The entry point of the copy of this program that `regs' makes and
 * executes: the registers that execve(2) left, before anything uses one,
 * and then the program's own entry point with the stack as it was.
 */
LABEL(rg_entry)
	movq	%rax, (rg_first + RG_RAX)(%rip)
	movq	%rbx, (rg_first + RG_RBX)(%rip)
	movq	%rcx, (rg_first + RG_RCX)(%rip)
	movq	%rdx, (rg_first + RG_RDX)(%rip)
	movq	%rsi, (rg_first + RG_RSI)(%rip)
	movq	%rdi, (rg_first + RG_RDI)(%rip)
	movq	%rbp, (rg_first + RG_RBP)(%rip)
	movq	%r8, (rg_first + RG_R8)(%rip)
	movq	%r9, (rg_first + RG_R9)(%rip)
	movq	%r10, (rg_first + RG_R10)(%rip)
	movq	%r11, (rg_first + RG_R11)(%rip)
	movq	%r12, (rg_first + RG_R12)(%rip)
	movq	%r13, (rg_first + RG_R13)(%rip)
	movq	%r14, (rg_first + RG_R14)(%rip)
	movq	%r15, (rg_first + RG_R15)(%rip)
	pushfq
	popq	(rg_first + RG_RFLAGS)(%rip)
	movq	%rsp, (rg_first + RG_RSP)(%rip)
	movw	%ds, (rg_first + RG_DS)(%rip)
	movw	%es, (rg_first + RG_ES)(%rip)
	movw	%fs, (rg_first + RG_FS)(%rip)
	movw	%gs, (rg_first + RG_GS)(%rip)
	movw	%ss, (rg_first + RG_SS)(%rip)
	fxsave64 rg_fxfirst(%rip)
	/* the upper halves, where the kernel has them on: has_ymm() */
	movl	$1, %eax
	xorl	%ecx, %ecx
	cpuid
	andl	$(1 << 27 | 1 << 28), %ecx
	cmpl	$(1 << 27 | 1 << 28), %ecx
	jne	1f
	xorl	%ecx, %ecx
	xgetbv
	andl	$6, %eax
	cmpl	$6, %eax
	jne	1f
	movl	$1, rg_ymm(%rip)
	leaq	(rg_fxfirst + RG_YHI)(%rip), %rax
	.irp	n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
	vextractf128 $1, %ymm\n, (16 * \n)(%rax)
	.endr
1:
	leaq	rg_magic(%rip), %rax
	movq	%fs:(%rax), %rcx	/* its base is 0 as %gs's is */
	movq	%rcx, (rg_first + RG_FS0)(%rip)
	movq	%gs:(%rax), %rcx
	movq	%rcx, (rg_first + RG_GSW)(%rip)
	movq	(rg_first + RG_RAX)(%rip), %rax
	movq	(rg_first + RG_RBX)(%rip), %rbx
	movq	(rg_first + RG_RCX)(%rip), %rcx
	movq	(rg_first + RG_RDX)(%rip), %rdx
	jmp	__start
	.size	rg_entry, . - rg_entry

	.section .rodata, "a", @progbits
	.p2align 3
	.globl	rg_magic
	.hidden	rg_magic
	.type	rg_magic, @object
rg_magic:
	.quad	0x6d61676963206773
	.size	rg_magic, 8
	.type	rg_null, @object
rg_null:
	.quad	0
	.size	rg_null, 8

#endif /* __amd64__ */
	.section .note.GNU-stack, "", %progbits
