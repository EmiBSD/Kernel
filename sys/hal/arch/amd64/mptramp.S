
/*-
 * Copyright (c) 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by RedBack Networks Inc.
 *
 * Author: Bill Sommerfeld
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
 * Copyright (c) 1999 Stefan Grefen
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
 *      This product includes software developed by the NetBSD
 *      Foundation, Inc. and its contributors.
 * 4. Neither the name of The NetBSD Foundation nor the names of its
 *    contributors may be used to endorse or promote products derived
 *    from this software without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY AUTHOR AND CONTRIBUTORS ``AS IS'' AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR AND CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * MP startup: where a processor goes from its start, in real mode, to the kernel's own text. See
 * mptramp.rs, which copies this page below 1 MB, fills the page after it with the words that are read
 * here, and gives the names written between braces.
 *
 * It runs wherever the page is: at %cs:0, and with the page after it as its data.
 */

	.section .rodata,"a",@progbits
	.balign	{NBPG}
	.globl	hal_ap_start
	.type	hal_ap_start,@object
hal_ap_start:
	.code16
	cli
	cld
	movw	%cs,%ax
	addw	$({NBPG} >> 4),%ax
	movw	%ax,%ds

	/*
	 * The start is for one processor: whoever finds it taken, or finds nothing here, stops, and has
	 * touched no stack.
	 */
	xorl	%eax,%eax
	xchgl	%eax,{SD_CLAIM}
	testl	%eax,%eax
	jz	hal_ap_halt

	lgdtl	{SD_GDTR}		# load flat descriptor table
	xorl	%ebp,%ebp
	movw	%cs,%bp
	shll	$4,%ebp			# where this page is
	movl	%cr0,%eax
	orl	${CR0_PE},%eax		# enable protected mode
	movl	%eax,%cr0
	ljmpl	*{SD_FAR32}

hal_ap_halt:
	hlt
	jmp	hal_ap_halt

	.globl	hal_ap_start32
hal_ap_start32:
	.code32
	movl	${DATA32},%eax		# data segment
	movw	%ax,%ds
	movw	%ax,%es
	movw	%ax,%ss
	xorl	%eax,%eax
	movw	%ax,%fs
	movw	%ax,%gs
	leal	{NBPG}(%ebp),%esi	# the data

	movl	${CR4_DEFAULT},%eax
	movl	%eax,%cr4

	/* Check if we need to enable NXE */
	movl	$0x80000001,%eax
	cpuid
	andl	${CPUID_NXE},%edx
	movl	%edx,%edi
	movl	${MSR_EFER},%ecx
	rdmsr
	orl	$({EFER_LME}|{EFER_SCE}),%eax
	testl	%edi,%edi
	jz	1f
	orl	${EFER_NXE},%eax
1:	wrmsr

	movl	{SD_PDIRPA}(%esi),%eax
	movl	%eax,%cr3		# load ptd addr into mmu

	/* Whole: a start may leave the caches off (CD, NW). */
	movl	${CR0_DEFAULT},%eax
	movl	%eax,%cr0
	ljmpl	*{SD_FAR64}(%esi)

	.globl	hal_ap_start64
hal_ap_start64:
	.code64
	movl	%esi,%esi		# its upper half is nobody's word yet

	/* %gs is this processor's before any Rust runs. */
	movq	{SD_CORE}(%rsi),%rdi
	movl	%edi,%eax
	movq	%rdi,%rdx
	shrq	$32,%rdx
	movl	${MSR_GSBASE},%ecx
	wrmsr

	movq	{SD_STACK}(%rsi),%rsp
	movq	{SD_LANDING}(%rsi),%rax
	xorl	%ebp,%ebp
	pushq	$0			# nobody called it
	jmp	*%rax

	.balign	{NBPG}, 0xcc
	.size	hal_ap_start, . - hal_ap_start

	.text
