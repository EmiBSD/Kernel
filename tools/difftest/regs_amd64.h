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
 * What regs_amd64.c and regs_asm.S share: the offsets of the blocks that
 * the assembly fills and the kinds of event it must tell apart. Every
 * offset is checked against its structure in regs_amd64.c.
 */
#ifndef REGS_AMD64_H
#define REGS_AMD64_H

/* struct rg_set: the registers loaded before an event and found after it */
#define RG_RAX		0
#define RG_RBX		8
#define RG_RCX		16
#define RG_RDX		24
#define RG_RSI		32
#define RG_RDI		40
#define RG_RBP		48
#define RG_R8		56
#define RG_R9		64
#define RG_R10		72
#define RG_R11		80
#define RG_R12		88
#define RG_R13		96
#define RG_R14		104
#define RG_R15		112
#define RG_RFLAGS	120
#define RG_RSP		128
#define RG_DS		136	/* %ds, %es, %fs, %gs: two bytes each */
#define RG_ES		138
#define RG_FS		140
#define RG_GS		142
#define RG_FS0		144	/* what is at %fs:0 */
#define RG_GSW		152	/* rg_magic, read with %gs */
#define RG_SETSIZE	160

/* struct rg_fp: the floating point registers */
#define RG_YHI		512	/* after the 512 bytes of fxsave64 */
#define RG_FPSIZE	768

/* rg_kind: who may come back from the event besides its caller */
#define RG_ONE		0
#define RG_VFORK	1	/* a child on this memory and this stack */
#define RG_TFORK	2	/* a thread on a stack of its own */

/* the bytes under %rsp that are the program's alone */
#define RG_REDZONE	128

/* the flags of a program with nothing set */
#define RG_USERSET	0x202

#endif /* REGS_AMD64_H */
