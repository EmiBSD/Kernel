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
 * A program's registers on amd64: `difftest syscalls regs' and
 * `difftest regs-load'.
 *
 * Every register a program owns is loaded with a value of its own, one
 * thing happens (an event), and every register is stored and compared with
 * what OpenBSD's kernel leaves: the fifteen general registers, %rsp, the
 * flags, the five data selectors, the bases of %fs and %gs, x87's control,
 * status and tag words and its eight registers, %mxcsr, the sixteen %xmm
 * and, where the kernel has turned them on, the upper halves of the %ymm.
 * So are the 128 bytes under the stack pointer. What a signal's handler
 * and a new program begin with is compared the same way. Nothing else may
 * come back: a register that is neither the program's own value nor what
 * the C writes there is said in hexadecimal, and the case fails.
 *
 * Each case is a child with its own memory, so that one that goes wrong
 * ends alone. It prints `name: ok' with the way out of the kernel that it
 * ended in, or what was wrong first. Only what is wrong has values.
 *
 * The ways out. sysretq takes the program's address in %rcx and its flags
 * in %r11, iretq leaves both as the frame has them. The frame of a system
 * call has them as the syscall instruction put them there: the address of
 * the next instruction and the flags of the caller (SYSCALL_ENTRY,
 * amd64/include/frameasm.h). The carry changes between the two (syscall(),
 * amd64/trap.c), so whenever the event changes it %r11 tells the way: the
 * flags as they are now, or as they were. A handler's first registers tell
 * the same of the way to it. A trap and an interrupt come back by iretq
 * alone: %rcx and %r11 are the program's, which sysretq cannot give.
 *
 * What an event may change, from the C:
 * - a system call: %rax and the carry (syscall()), %rcx and %r11 (the
 *   instruction). %rdx is not a second result: rval[1] goes nowhere.
 * - one restarted: nothing until it ends; the address goes back by the two
 *   bytes of the instruction, and %rax still has the number.
 * - a signal's delivery (sendsig(), amd64/machdep.c): %rax the handler,
 *   %rdi, %rsi and %rdx its arguments, the trap, direction and alignment
 *   flags clear, the floating point as a new program's (at a SIGFPE the
 *   two control words may be the program's own: the line says which are
 *   kept, OPENBSD_BUGS 1713); the rest is what the program had.
 *   sigreturn(2) puts all of it back, by iretq.
 * - a switch: the data selectors are the kernel's choice again, whatever
 *   the program had in them (cpu_switchto(), amd64/locore.S).
 * - fork(2), vfork(2) and __tfork(2): the child has the maker's registers
 *   but %rax and the carry, both 0 (child_return()), and for __tfork(2)
 *   the stack and the %fs base that it was given (cpu_fork(),
 *   amd64/vm_machdep.c). Only __tfork(2)'s has its maker's memory
 *   (sys_vfork(), kern/kern_fork.c).
 * - execve(2): every register 0 but the address, the stack and the flags,
 *   which are those of a program with none set (setregs()).
 *
 * amd64 only: for any other machine this file is empty.
 */
#ifdef __amd64__

#include <sys/types.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <machine/fpu.h>
#include <machine/psl.h>
#include <machine/trap.h>

#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <sched.h>
#include <signal.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "regs_amd64.h"

void	regs_amd64(const char *);
void	regs_load(int);
int	regs_exec(void);

#define HIDDEN	__attribute__((visibility("hidden")))

void	*__get_tcb(void);
void	__set_tcb(void *);

enum { RAX, RBX, RCX, RDX, RSI, RDI, RBP, R8, R9, R10, R11, R12, R13, R14,
    R15, NREGS };

struct rg_set {
	uint64_t	r[NREGS];
	uint64_t	rflags, rsp;
	uint16_t	seg[4];		/* %ds, %es, %fs, %gs */
	uint64_t	fs0;		/* at %fs:0 */
	uint64_t	gsw;		/* rg_magic through %gs */
	uint16_t	ss;
};

struct rg_fp {
	struct fxsave64	fx;
	uint64_t	yhi[16][2];
} __attribute__((aligned(64)));

_Static_assert(offsetof(struct rg_set, r[R15]) == RG_R15, "r15");
_Static_assert(offsetof(struct rg_set, r[RDI]) == RG_RDI, "rdi");
_Static_assert(offsetof(struct rg_set, r[R8]) == RG_R8, "r8");
_Static_assert(offsetof(struct rg_set, rflags) == RG_RFLAGS, "rflags");
_Static_assert(offsetof(struct rg_set, rsp) == RG_RSP, "rsp");
_Static_assert(offsetof(struct rg_set, seg[0]) == RG_DS, "ds");
_Static_assert(offsetof(struct rg_set, seg[3]) == RG_GS, "gs");
_Static_assert(offsetof(struct rg_set, fs0) == RG_FS0, "fs0");
_Static_assert(offsetof(struct rg_set, gsw) == RG_GSW, "gsw");
_Static_assert(offsetof(struct rg_set, ss) == RG_SS, "ss");
_Static_assert(sizeof(struct rg_set) == RG_SETSIZE, "set");
_Static_assert(offsetof(struct rg_fp, yhi) == RG_YHI, "yhi");
_Static_assert(sizeof(struct rg_fp) == RG_FPSIZE, "fp");

/* regs_asm.S and what it reads and writes */
HIDDEN void	rg_round(void);
HIDDEN void	rg_back(void), rg_handler(void), rg_entry(void);
HIDDEN void	rg_sysc(void), rg_nosegs(void), rg_touch(void);
HIDDEN void	rg_spin(void), rg_spinmem(void);
HIDDEN void	rg_int3(void), rg_icebp(void), rg_step(void), rg_ud2(void);
HIDDEN void	rg_div(void), rg_fwait(void), rg_divps(void), rg_hlt(void);
HIDDEN void	rg_int80(void), rg_inb(void), rg_load(void), rg_save(void);
HIDDEN void	rg_push(void), rg_jump(void);
HIDDEN extern const char rg_sysc_insn[], rg_sysc_ret[];
HIDDEN extern const char rg_spin_end[], rg_spinmem_end[], rg_step_at[];
HIDDEN extern const uint64_t rg_magic;
HIDDEN extern const char __ehdr_start[];

HIDDEN struct rg_set rg_in, rg_out, rg_out2, rg_first;
HIDDEN struct rg_fp rg_fxin, rg_fxout, rg_fxout2, rg_fxhandler, rg_fxfirst;
HIDDEN void	(*rg_event)(void);
HIDDEN uint64_t	rg_csp;
HIDDEN volatile uint64_t rg_turns;
HIDDEN volatile pid_t rg_running;
HIDDEN int	rg_kind, rg_ymm;
HIDDEN uint64_t	rg_on_signal(struct rg_set *, const struct rg_fp *);

#define UCODE		0x23	/* GSEL(GUCODE_SEL, SEL_UPL) */
#define UDATA		0x1b	/* GSEL(GUDATA_SEL, SEL_UPL) */
/* every flag that popfq changes for a program, but the trap flag */
#define FLAGS		(PSL_C | PSL_PF | PSL_AF | PSL_Z | PSL_N | PSL_D | \
			    PSL_V | PSL_NT | PSL_AC | PSL_ID)
/* those that sendsig() clears, and the processor's own in a trap's frame */
#define HCLEARED	(PSL_T | PSL_D | PSL_VM | PSL_AC)
#define STACK		65536
#define BAD		3	/* the exit status of a child that wrote `why' */
#define TICK		10000	/* microseconds: the clock's */
#define PATIENCE	30	/* seconds for what must happen */
#define LIMIT		60	/* seconds for a case: more says more above */

/* What a case's processes tell their parent. */
static struct rg_shared {
	char		why[320];
	uint64_t	sysretq, iretq;		/* ways out of a call */
	uint64_t	hsysretq, hiretq;	/* ways to a handler */
	uint64_t	traps;			/* iretq: %rcx and %r11 kept */
	uint64_t	inhandler;		/* signals in one's start */
	int		stktrap;		/* of a push to no address */
	uint64_t	newcw, oldcw;		/* x87's at a SIGFPE */
	uint64_t	newmx, oldmx;		/* %mxcsr there */
	uint64_t	nosignal;		/* refused nothing */
	uint64_t	rounds, ticks, caught, forced, moved, restarted;
	uint64_t	cpus;
} *sh;

static struct rg_set want;	/* after the event */
static struct rg_fp fxwant;
static char	*stk, *stk2, *altstk, *tcbs;
static void	*libctcb;
static uint64_t	seed;
static pid_t	me;
static uint64_t	rounds;		/* this process's, for what fail() says */
static int	ticking;	/* a timer's signals come at any time */
static uint64_t	spin_turns = 1000000;

/* What the handler is to find and to do. */
static enum { GO_ON, SKIP, NEST, REPLACE } act;
static int	hsig, hcode, htrap;	/* 0, -1, -1: any */
static uint64_t	hrip, haddr;		/* 0: any */
static uint64_t	hrsp, hflags;		/* the frame's, and a flag more */
static int	hnofp;			/* the frame's is the event's doing */
static int	hstack;			/* on the alternate one */
static volatile int nsig, nnested, nticks;
static volatile int ntold;		/* of the round's ticks, by way */
static struct rg_set newset;
static struct rg_fp newfp;
static void	(*ontick)(const struct sigcontext *);

static const char *const names[NREGS] = { "rax", "rbx", "rcx", "rdx", "rsi",
    "rdi", "rbp", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
static const char *const segs[4] = { "ds", "es", "fs", "gs" };

#define COUNT(f)	__atomic_fetch_add(&sh->f, 1, __ATOMIC_RELAXED)

/* The end of a child whose case went wrong; the first to say why is heard. */
static void __attribute__((noreturn, format(printf, 1, 2)))
fail(const char *fmt, ...)
{
	static int said;
	va_list ap;

	if (libctcb != NULL)
		__set_tcb(libctcb);
	if (said++ == 0 && sh->why[0] == '\0') {
		va_start(ap, fmt);
		vsnprintf(sh->why, sizeof(sh->why), fmt, ap);
		va_end(ap);
	}
	_exit(BAD);
}

/* What differs is gathered, and said together by settled(). */
static char	differs[200];

static void
differ(const char *reg, uint64_t w, uint64_t got)
{
	size_t n = strlen(differs);

	if (libctcb != NULL)	/* there is no next round */
		__set_tcb(libctcb);
	snprintf(differs + n, sizeof(differs) - n, "%s%s is 0x%llx, not 0x%llx",
	    n != 0 ? "; " : "", reg, (unsigned long long)got,
	    (unsigned long long)w);
}

static void
settled(const char *where)
{
	if (differs[0] != '\0')
		fail("%s: %s (round %llu)", where, differs,
		    (unsigned long long)rounds);
}

static void
wrong(const char *where, const char *what, uint64_t w, uint64_t got)
{
	differ(what, w, got);
	settled(where);
}

/* splitmix64, from the round's seed. */
static uint64_t
any(void)
{
	uint64_t z = (seed += 0x9e3779b97f4a7c15ULL);

	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
	z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
	return z ^ (z >> 31);
}

/*
 * Values for a round: each register's own, in three kinds (the register's
 * number in every byte, its complement, and any), and the flags in four
 * (all, none, and two halves).
 */
static void
fill_set(struct rg_set *s, int k)
{
	static const uint64_t flags[4] = { FLAGS, 0,
	    PSL_C | PSL_AF | PSL_N | PSL_V | PSL_AC,
	    PSL_PF | PSL_Z | PSL_D | PSL_NT | PSL_ID };
	uint64_t v;
	int i;

	for (i = 0; i < NREGS; i++) {
		v = 0x0101010101010101ULL * (0x10 + i) ^
		    ((uint64_t)(me & 0xffff) << 32);
		if (k % 3 == 1)
			v = ~v;
		else if (k % 3 == 2)
			v = any();
		s->r[i] = v;
	}
	s->rflags = RG_USERSET | flags[k % 4];
	s->rsp = (uint64_t)stk + STACK / 2 + 8 * (k & 1);
	for (i = 0; i < 4; i++)
		s->seg[i] = UDATA;
	s->fs0 = (uint64_t)tcbs + 2048;
	s->gsw = rg_magic;
	s->ss = UDATA;
}

/*
 * The floating point of a round: in two kinds of three every exception is
 * masked and some are flagged, in the third most are not masked and none
 * is flagged. The register stack begins at another place in each.
 */
static void
fill_fp(struct rg_fp *f, int k)
{
	static const struct { uint16_t cw, sw; uint8_t tw; uint32_t mx; }
	    kinds[3] = {
		{ 0x0f7f, 0x5b3f, 0xff, 0xffbf },
		{ 0x007f, 0x2400, 0x0f, 0x1f80 },
		{ 0x0960, 0x4500, 0x81, 0x3080 },
	};
	int i, j;

	memset(f, 0, sizeof(*f));
	f->fx.fx_fcw = kinds[k % 3].cw;
	f->fx.fx_fsw = kinds[k % 3].sw;
	f->fx.fx_ftw = kinds[k % 3].tw;
	f->fx.fx_mxcsr = kinds[k % 3].mx;
	for (i = 0; i < 8; i++) {
		f->fx.fx_st[i][0] = any() | 1ULL << 63;
		f->fx.fx_st[i][1] = 0x3f00 + (any() & 0xff);
	}
	for (i = 0; i < 16; i++)
		for (j = 0; j < 2; j++) {
			f->fx.fx_xmm[i][j] = any();
			f->yhi[i][j] = any();
		}
}

/* The fields that a program loads; not the last x87 instruction's place. */
static void
same_fp(const char *where, const struct rg_fp *w, const struct rg_fp *got,
    int control)
{
	static const char *const halves[2] = { "low", "high" };
	char reg[24];
	int i, j;

	if (control && got->fx.fx_fcw != w->fx.fx_fcw)
		differ("x87 control", w->fx.fx_fcw, got->fx.fx_fcw);
	if (got->fx.fx_fsw != w->fx.fx_fsw)
		differ("x87 status", w->fx.fx_fsw, got->fx.fx_fsw);
	if (got->fx.fx_ftw != w->fx.fx_ftw)
		differ("x87 tags", w->fx.fx_ftw, got->fx.fx_ftw);
	if (control && got->fx.fx_mxcsr != w->fx.fx_mxcsr)
		differ("mxcsr", w->fx.fx_mxcsr, got->fx.fx_mxcsr);
	for (i = 0; i < 8; i++) {
		if (got->fx.fx_st[i][0] != w->fx.fx_st[i][0]) {
			snprintf(reg, sizeof(reg), "st%d", i);
			differ(reg, w->fx.fx_st[i][0],
			    got->fx.fx_st[i][0]);
		}
		if ((got->fx.fx_st[i][1] & 0xffff) !=
		    (w->fx.fx_st[i][1] & 0xffff)) {
			snprintf(reg, sizeof(reg), "st%d exponent", i);
			differ(reg, w->fx.fx_st[i][1] & 0xffff,
			    got->fx.fx_st[i][1] & 0xffff);
		}
	}
	for (i = 0; i < 16; i++)
		for (j = 0; j < 2; j++) {
			if (got->fx.fx_xmm[i][j] != w->fx.fx_xmm[i][j]) {
				snprintf(reg, sizeof(reg), "xmm%d %s", i,
				    halves[j]);
				differ(reg, w->fx.fx_xmm[i][j],
				    got->fx.fx_xmm[i][j]);
			}
			if (rg_ymm && got->yhi[i][j] != w->yhi[i][j]) {
				snprintf(reg, sizeof(reg), "ymm%d upper %s", i,
				    halves[j]);
				differ(reg, w->yhi[i][j],
				    got->yhi[i][j]);
			}
		}
	settled(where);
}

static void
same_set(const char *where, const struct rg_set *w, const struct rg_set *got)
{
	int i;

	if (got->rsp != w->rsp)
		differ("rsp", w->rsp, got->rsp);
	for (i = 0; i < NREGS; i++)
		if (got->r[i] != w->r[i])
			differ(names[i], w->r[i], got->r[i]);
	if (got->rflags != w->rflags)
		differ("rflags", w->rflags, got->rflags);
	for (i = 0; i < 4; i++)
		if (got->seg[i] != w->seg[i])
			differ(segs[i], w->seg[i], got->seg[i]);
	if (got->ss != w->ss)
		differ("ss", w->ss, got->ss);
	if (got->fs0 != w->fs0)
		differ("the word at %fs:0", w->fs0, got->fs0);
	if (got->gsw != w->gsw)
		differ("the word read by %gs", w->gsw, got->gsw);
	settled(where);
}

/* The values of round k, and nothing expected to change. */
static void
begin(int k)
{
	uint64_t *red;
	int i;

	rounds++;
	fill_set(&rg_in, k);
	fill_fp(&rg_fxin, k);
	red = (uint64_t *)rg_in.rsp;
	for (i = 1; i <= RG_REDZONE / 8; i++)
		red[-i] = 0x7265640000000000ULL + i;
	memset(&rg_out, 0, sizeof(rg_out));
	memset(&rg_fxout, 0, sizeof(rg_fxout));
	rg_kind = RG_ONE;
	nsig = nnested = ntold = 0;
	act = GO_ON;
	hsig = hnofp = 0;
	hcode = htrap = -1;
	hrip = haddr = hflags = 0;
	hrsp = rg_in.rsp;
}

static void
go(void (*event)(void))
{
	want = rg_in;
	fxwant = rg_fxin;
	rg_event = event;
	rg_round();
	COUNT(rounds);
}

static void
compare(void)
{
	const uint64_t *red = (const uint64_t *)rg_in.rsp;
	int i;

	same_set("after", &want, &rg_out);
	same_fp("after", &fxwant, &rg_fxout, 1);
	for (i = 1; i <= RG_REDZONE / 8; i++)
		if (red[-i] != 0x7265640000000000ULL + i)
			wrong("after", "a word of the red zone",
			    0x7265640000000000ULL + i, red[-i]);
}

/* An event that only iretq can end: every register is as it was. */
static void
compare_trap(void)
{
	compare();
	COUNT(traps);
}

enum way { SYSRETQ, IRETQ, EITHER };

/*
 * What a system call leaves in `w': its result, the carry of a failed
 * one, and the two registers of the instruction, which say by which way
 * it came back in `got' wherever the carry changed.
 */
static void
called(struct rg_set *w, const struct rg_set *got, uint64_t rax, int failed,
    enum way way)
{
	w->r[RAX] = rax;
	w->r[RCX] = (uint64_t)rg_sysc_ret;
	w->rflags = failed ? w->rflags | PSL_C : w->rflags & ~(uint64_t)PSL_C;
	w->r[R11] = way == IRETQ ? rg_in.rflags : w->rflags;
	if ((way == EITHER || ticking) && got->r[R11] == rg_in.rflags)
		w->r[R11] = rg_in.rflags;
	if (w->rflags == rg_in.rflags)
		return;
	if (got->r[R11] == w->rflags)
		COUNT(sysretq);
	else if (got->r[R11] == rg_in.rflags)
		COUNT(iretq);
}

/* The system call `number', with the arguments that are not the round's. */
static void
call(long number)
{
	rg_in.r[RAX] = number;
	go(rg_sysc);
}

/*
 * The signals.
 */
static void
same_frame(const struct sigcontext *sc, const struct rg_set *w, int skip,
    uint64_t skipflags)
{
	const long got[NREGS] = { sc->sc_rax, sc->sc_rbx, sc->sc_rcx,
	    sc->sc_rdx, sc->sc_rsi, sc->sc_rdi, sc->sc_rbp, sc->sc_r8,
	    sc->sc_r9, sc->sc_r10, sc->sc_r11, sc->sc_r12, sc->sc_r13,
	    sc->sc_r14, sc->sc_r15 };
	int i;

	for (i = 0; i < NREGS; i++)
		if (i != skip && (uint64_t)got[i] != w->r[i])
			differ(names[i], w->r[i], got[i]);
	if ((uint64_t)sc->sc_rsp != w->rsp)
		differ("rsp", w->rsp, sc->sc_rsp);
	/* the processor says in a fault's frame that it is one (RF) */
	skipflags |= PSL_RF;
	if ((sc->sc_rflags & ~skipflags) != (w->rflags & ~skipflags))
		differ("rflags", w->rflags,
		    sc->sc_rflags);
	settled("a signal's frame");
}

/*
 * The two control words of a SIGFPE's handler: a new program's or those of
 * the program that was interrupted, and nobody else's.
 */
static void
fpe_words(const char *where, const struct rg_fp *fx)
{
	uint64_t cw = fx->fx.fx_fcw, mx = fx->fx.fx_mxcsr;

	if (cw != rg_fxin.fx.fx_fcw) {
		if (cw != __INITIAL_NPXCW__)
			wrong(where, "x87 control", __INITIAL_NPXCW__, cw);
		COUNT(newcw);
	} else if (cw != __INITIAL_NPXCW__)
		COUNT(oldcw);
	if (mx != rg_fxin.fx.fx_mxcsr) {
		if (mx != __INITIAL_MXCSR__)
			wrong(where, "mxcsr", __INITIAL_MXCSR__, mx);
		COUNT(newmx);
	} else if (mx != __INITIAL_MXCSR__)
		COUNT(oldmx);
}

/*
 * What every handler begins with, whatever was interrupted. Its value is
 * whether the way to it was sysretq.
 */
static int
handler_begins(const struct rg_set *h, const struct rg_fp *fx,
    const struct sigcontext *sc, int sig)
{
	static const char where[] = "a handler's start";
	static const struct rg_fp zero;
	struct rg_set w = *h;
	struct rg_fp clean = zero;
	uint64_t ret = *(const uint64_t *)h->rsp;
	int sysretq;

	w.r[RAX] = (uint64_t)rg_handler;
	w.r[RBX] = sc->sc_rbx;
	w.r[RBP] = sc->sc_rbp;
	w.r[R8] = sc->sc_r8;
	w.r[R9] = sc->sc_r9;
	w.r[R10] = sc->sc_r10;
	w.r[R12] = sc->sc_r12;
	w.r[R13] = sc->sc_r13;
	w.r[R14] = sc->sc_r14;
	w.r[R15] = sc->sc_r15;
	w.rflags = sc->sc_rflags & ~(uint64_t)(HCLEARED | PSL_RF);
	w.rsp = (uint64_t)sc - 8;	/* the signal page's call */
	w.seg[0] = w.seg[1] = w.seg[2] = w.seg[3] = UDATA;
	w.gsw = rg_magic;
	w.ss = UDATA;
	/*
	 * The signal page begins with an endbr64 and that call, and sysretq
	 * leaves its address in %rcx. A handler that came so and is interrupted
	 * by this signal has it too; but syscall writes %rcx, so a frame with
	 * that address is an interrupt's or a trap's, which iretq ends.
	 */
	sysretq = h->r[RCX] == ret - 9;
	if ((uint64_t)sc->sc_rcx == ret - 9) {
		COUNT(inhandler);
		sysretq = 0;
	}
	w.r[RCX] = sysretq ? ret - 9 : (uint64_t)sc->sc_rcx;
	w.r[R11] = sysretq ? w.rflags : (uint64_t)sc->sc_r11;
	same_set(where, &w, h);
	if (h->fs0 != (uint64_t)libctcb && h->fs0 != (uint64_t)tcbs + 2048 &&
	    h->fs0 != (uint64_t)tcbs + 4096 + 2048)
		wrong(where, "the word at %fs:0", (uint64_t)tcbs + 2048,
		    h->fs0);

	clean.fx.fx_fcw = __INITIAL_NPXCW__;
	clean.fx.fx_mxcsr = __INITIAL_MXCSR__;
	if (sig == SIGFPE)	/* OPENBSD_BUGS 1713 */
		fpe_words(where, fx);
	same_fp(where, &clean, fx, sig != SIGFPE);

	if (sc->sc_cs != UCODE)
		wrong("a signal's frame", "cs", UCODE, sc->sc_cs);
	if (sc->sc_ss != UDATA)
		wrong("a signal's frame", "ss", UDATA, sc->sc_ss);
	if ((sc->sc_ds | sc->sc_es | sc->sc_fs | sc->sc_gs) != 0)
		wrong("a signal's frame", "a data selector", 0,
		    sc->sc_ds | sc->sc_es | sc->sc_fs | sc->sc_gs);
	return sysretq;
}

static void
put_frame(struct sigcontext *sc, const struct rg_set *s,
    const struct rg_fp *f)
{
	struct fxsave64 *fx = sc->sc_fpstate;
	uint32_t mask = fx->fx_mxcsr_mask;

	sc->sc_rax = s->r[RAX]; sc->sc_rbx = s->r[RBX];
	sc->sc_rcx = s->r[RCX]; sc->sc_rdx = s->r[RDX];
	sc->sc_rsi = s->r[RSI]; sc->sc_rdi = s->r[RDI];
	sc->sc_rbp = s->r[RBP]; sc->sc_r8 = s->r[R8];
	sc->sc_r9 = s->r[R9]; sc->sc_r10 = s->r[R10];
	sc->sc_r11 = s->r[R11]; sc->sc_r12 = s->r[R12];
	sc->sc_r13 = s->r[R13]; sc->sc_r14 = s->r[R14];
	sc->sc_r15 = s->r[R15];
	sc->sc_rflags = s->rflags;
	sc->sc_rsp = s->rsp;
	memcpy(fx, &f->fx, offsetof(struct fxsave64, fx_unused3));
	fx->fx_mxcsr_mask = mask;
}

static int
within(long rip, void (*from)(void), const char *to)
{
	return (uint64_t)rip >= (uint64_t)from && (uint64_t)rip < (uint64_t)to;
}

/*
 * rg_handler's other half, in C: `h' and `fx' are what it began with. It
 * uses nothing of a thread's but what fail() does, since %fs is the
 * round's. Its value is the flags to leave with: the program's turned
 * over, but the nested task's, which sigreturn(2) wants as it is.
 */
uint64_t
rg_on_signal(struct rg_set *h, const struct rg_fp *fx)
{
	struct sigcontext *sc = (struct sigcontext *)h->r[RDX];
	const siginfo_t *si = (const siginfo_t *)h->r[RSI];
	int sig = h->r[RDI];
	int onalt = h->rsp >= (uint64_t)altstk && h->rsp < (uint64_t)altstk +
	    STACK;
	struct rg_set w;
	struct rg_fp frame;
	int sysretq, counts = 1, loop = 1;

	sysretq = handler_begins(h, fx, sc, sig);
	if (si->si_signo != sig)
		wrong("a signal", "its number", sig, si->si_signo);
	memset(&frame, 0, sizeof(frame));
	memcpy(&frame.fx, sc->sc_fpstate, sizeof(frame.fx));
	memcpy(frame.yhi, rg_fxin.yhi, sizeof(frame.yhi)); /* seen later */

	if (sig == SIGALRM) {
		nticks++;
		COUNT(ticks);
		if (within(sc->sc_rip, rg_spin, rg_spin_end - 5)) {
			same_frame(sc, &rg_in, RCX, 0);
			same_fp("a tick's frame", &rg_fxin, &frame, 1);
			COUNT(caught);
		} else if (within(sc->sc_rip, rg_spinmem, rg_spinmem_end)) {
			same_frame(sc, &rg_in, -1, PSL_C | PSL_PF | PSL_AF |
			    PSL_Z | PSL_N | PSL_V);
			same_fp("a tick's frame", &rg_fxin, &frame, 1);
			COUNT(caught);
		} else {
			/* between two rounds it may be either */
			counts = sc->sc_rcx == (long)rg_sysc_ret &&
			    (sc->sc_rip == (long)rg_sysc_insn ||
			    sc->sc_rax == EINTR);
			loop = 0;
		}
		if (loop && sysretq)
			fail("a tick in a loop came to its handler by sysretq");
		/* one that waited for this handler's end comes by iretq */
		counts = counts && ntold++ == 0;
		if (ontick != NULL)
			ontick(sc);
	} else if (sig == SIGUSR2) {
		nnested++;
	} else {
		nsig++;
		if (hsig == 0)
			fail("signal %d, code %d, trap %d, at 0x%llx", sig,
			    si->si_code, si->si_trapno,
			    (unsigned long long)sc->sc_rip);
		if (sig != hsig)
			differ("its number", hsig, sig);
		if (hcode != -1 && si->si_code != hcode)
			differ("its code", hcode, si->si_code);
		/* the processor's is T_STKFLT; QEMU's own says T_PROTFLT */
		if (htrap == T_STKFLT && si->si_trapno == T_PROTFLT)
			sh->stktrap = T_PROTFLT;
		else if (htrap == T_STKFLT && si->si_trapno == T_STKFLT)
			sh->stktrap = T_STKFLT;
		else if (htrap != -1 && si->si_trapno != htrap)
			differ("its trap", htrap, si->si_trapno);
		if (haddr != 0 && (uint64_t)si->si_addr != haddr)
			differ("its address", haddr, (uint64_t)si->si_addr);
		if (hrip != 0 && (uint64_t)sc->sc_rip != hrip)
			differ("its rip", hrip, sc->sc_rip);
		settled("a signal");
		if (onalt != hstack)
			fail("the handler is on the wrong stack");
		if (sig == SIGUSR1)	/* on the way out of kill(2) */
			called(&want, &rg_in, 0, 0, IRETQ);
		else if (sysretq)
			fail("a trap came to its handler by sysretq");
		w = want;
		w.rsp = hrsp;
		w.rflags |= hflags;
		same_frame(sc, &w, -1, 0);
		if (!hnofp)
			same_fp("a signal's frame", &rg_fxin, &frame, 1);

		switch (act) {
		case GO_ON:
			break;
		case SKIP:
			sc->sc_rip = (uint64_t)rg_back;
			sc->sc_rsp = want.rsp;
			sc->sc_rflags &= ~(uint64_t)PSL_T;
			break;
		case NEST:
			if (kill(me, SIGUSR2) == -1 || nnested != 1)
				fail("no second signal in the handler");
			break;
		case REPLACE:
			newset.rflags = (newset.rflags & ~(uint64_t)PSL_NT) |
			    (sc->sc_rflags & PSL_NT);
			put_frame(sc, &newset, &newfp);
			break;
		}
	}
	if (counts && sysretq)
		COUNT(hsysretq);
	else if (counts)
		COUNT(hiretq);
	return (((sc->sc_rflags ^ FLAGS) & (FLAGS & ~PSL_NT)) |
	    (sc->sc_rflags & PSL_NT) | RG_USERSET);
}

static void
catch(int sig, int onalt, int flags)
{
	struct sigaction sa;

	memset(&sa, 0, sizeof(sa));
	sa.sa_sigaction = (void (*)(int, siginfo_t *, void *))rg_handler;
	sa.sa_flags = SA_SIGINFO | (onalt ? SA_ONSTACK : 0) | flags;
	sigemptyset(&sa.sa_mask);
	/* or a signal that waits with it would come at its handler's start */
	if (sig == SIGALRM)
		sigfillset(&sa.sa_mask);
	if (sigaction(sig, &sa, NULL) == -1)
		fail("sigaction: errno %d", errno);
}

static void
timer(int usec)
{
	struct itimerval it = { { 0, usec }, { 0, usec } };

	if (setitimer(ITIMER_REAL, &it, NULL) == -1)
		fail("setitimer: errno %d", errno);
}

static int64_t
now(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) == -1)
		fail("clock_gettime: errno %d", errno);
	return ts.tv_sec * 1000000LL + ts.tv_nsec / 1000;
}

static char *
pages(size_t len, int prot, int flags)
{
	char *p;

	p = mmap(NULL, len, prot, MAP_ANON | MAP_PRIVATE | flags, -1, 0);
	if (p == MAP_FAILED)
		fail("mmap: errno %d", errno);
	return p;
}

/*
 * A process of a case: its stacks, and two blocks for %fs, which nobody
 * else has.
 */
static void
setup(void)
{
	stack_t ss;
	int i;

	me = getpid();
	seed = (uint64_t)me * 0x2545f4914f6cdd1dULL;
	stk = pages(STACK, PROT_READ | PROT_WRITE, MAP_STACK);
	stk2 = pages(STACK, PROT_READ | PROT_WRITE, MAP_STACK);
	altstk = pages(STACK, PROT_READ | PROT_WRITE, MAP_STACK);
	tcbs = pages(2 * 4096, PROT_READ | PROT_WRITE, 0);
	for (i = 0; i < 2; i++)
		*(uint64_t *)(tcbs + 4096 * i + 2048) = (uint64_t)tcbs +
		    4096 * i + 2048;
	ss.ss_sp = altstk;
	ss.ss_size = STACK;
	ss.ss_flags = 0;
	if (sigaltstack(&ss, NULL) == -1)
		fail("sigaltstack: errno %d", errno);
	fill_fp(&rg_fxhandler, 0);
	for (i = 0; i < 16; i++)
		rg_fxhandler.yhi[i][0] = rg_fxhandler.yhi[i][1] = any();
	libctcb = __get_tcb();
	/* errno is over this word, and nothing else of a thread's is used */
	__set_tcb(tcbs + 2048);
}

/*
 * The cases. Each does one round, the k-th.
 */
static void
c_succeeds(int k)
{
	static pid_t parent;

	if (parent == 0)
		parent = getppid();
	begin(k);
	call(SYS_getppid);
	called(&want, &rg_out, parent, 0, SYSRETQ);
	compare();
}

static void
c_fails(int k)
{
	begin(k);
	rg_in.r[RDI] |= 0x80000000ULL;	/* no descriptor: a negative int */
	call(SYS_close);
	called(&want, &rg_out, EBADF, 1, SYSRETQ);
	compare();
}

static void
c_unknown(int k)
{
	static const uint64_t numbers[] = { 0, SYS_MAXSYSCALL, 0x10000,
	    -1, 1ULL << 63, 1ULL << 32 | SYS_getppid };

	begin(k);
	call(numbers[k % (sizeof(numbers) / sizeof(numbers[0]))]);
	called(&want, &rg_out, ENOSYS, 1, SYSRETQ);
	compare();
}

/* nanosleep(2): another thread has the processor before this one again. */
static void
sleeps(int k, void (*event)(void), int usec)
{
	static struct timespec ts;
	int interrupted;

	begin(k);
	ts.tv_sec = 0;
	ts.tv_nsec = usec * 1000;
	rg_in.r[RAX] = SYS_nanosleep;
	rg_in.r[RDI] = (uint64_t)&ts;
	rg_in.r[RSI] = 0;
	go(event);
	interrupted = ticking && rg_out.r[RAX] == EINTR;
	called(&want, &rg_out, interrupted ? EINTR : 0, interrupted, SYSRETQ);
	compare();
}

static void
c_sleeps(int k)
{
	sleeps(k, rg_sysc, 1000);
}

static void
c_nosegs(int k)
{
	sleeps(k, rg_nosegs, 1000);
}

static int	pipefd[2];
static int	backed, writeat, tick0;

static void
tick_read(const struct sigcontext *sc)
{
	if (nticks - tick0 > PATIENCE * 1000000LL / TICK)
		fail("read(2) still waits after %d s", PATIENCE);
	/* %rcx: the instruction was executed, and is to be again */
	if (sc->sc_rip == (long)rg_sysc_insn && sc->sc_rax == SYS_read &&
	    sc->sc_rcx == (long)rg_sysc_ret)
		backed++;
	if (writeat != 0 && backed >= writeat) {
		timer(0);
		writeat = 0;
		if (write(pipefd[1], "r", 1) != 1)
			fail("write: errno %d", errno);
	}
}

/* read(2) of an empty pipe, made again after each of some signals. */
static void
c_restarts(int k)
{
	static char byte;

	if (pipefd[1] == 0 && pipe(pipefd) == -1)
		fail("pipe: errno %d", errno);
	catch(SIGALRM, k & 1, SA_RESTART);
	ontick = tick_read;
	backed = 0;
	tick0 = nticks;
	writeat = 2;
	byte = 0;
	begin(k);
	rg_in.r[RDI] = pipefd[0];
	rg_in.r[RSI] = (uint64_t)&byte;
	rg_in.r[RDX] = 1;
	timer(TICK);
	call(SYS_read);
	called(&want, &rg_out, 1, 0, SYSRETQ);
	compare();
	if (byte != 'r' || backed < 2)
		fail("read again %d times, not 2", backed);
	COUNT(restarted);
}

static void
c_interrupted(int k)
{
	static char byte;

	if (pipefd[1] == 0 && pipe(pipefd) == -1)
		fail("pipe: errno %d", errno);
	catch(SIGALRM, k & 1, 0);
	ontick = tick_read;
	backed = writeat = 0;
	tick0 = nticks;
	begin(k);
	rg_in.r[RDI] = pipefd[0];
	rg_in.r[RSI] = (uint64_t)&byte;
	rg_in.r[RDX] = 1;
	timer(TICK);
	call(SYS_read);
	timer(0);
	called(&want, &rg_out, EINTR, 1, IRETQ);
	compare();
	if (backed != 0)
		fail("read again after a signal that interrupts it");
}

/* Two untouched pages: one is read and then written, one only written. */
static void
c_fresh(int k)
{
	uint64_t *p = (uint64_t *)pages(2 * 4096, PROT_READ | PROT_WRITE, 0);
	uint64_t *at = p + 512 * (k & 1);

	begin(k);
	rg_in.r[RBX] = (uint64_t)at;
	go(rg_touch);
	want.r[RDX] = 0;
	compare_trap();
	if (at[1] != rg_in.r[RAX] || at[511] != 0)
		wrong("the fresh page", "its word", rg_in.r[RAX], at[1]);
	munmap(p, 2 * 4096);
}

/* The end of a child of this process, which says itself what was wrong. */
static void
reap(pid_t pid)
{
	int status;

	while (waitpid(pid, &status, 0) != pid)
		if (errno != EINTR)
			fail("waitpid: errno %d", errno);
	if (WIFSIGNALED(status))
		fail("a child was killed by signal %d", WTERMSIG(status));
	if (WEXITSTATUS(status) != 0)
		fail("a child failed");
}

/* A page of both the child and its maker, which the child writes. */
static void
c_cow(int k)
{
	enum { N = 16 };
	uint64_t *p = (uint64_t *)pages(N * 4096, PROT_READ | PROT_WRITE, 0);
	pid_t pid;
	int i;

	for (i = 0; i < N; i++) {
		p[512 * i] = any();
		p[512 * i + 1] = i;
		p[512 * i + 511] = ~p[512 * i];
	}
	if ((pid = fork()) == -1)
		fail("fork: errno %d", errno);
	for (i = 0; pid == 0 && i < N; i++) {
		begin(k + i);
		rg_in.r[RBX] = (uint64_t)&p[512 * i];
		go(rg_touch);
		want.r[RDX] = p[512 * i];
		compare_trap();
		if (p[512 * i + 1] != rg_in.r[RAX] ||
		    p[512 * i + 511] != ~p[512 * i])
			fail("the copied page is not the page");
	}
	if (pid == 0)
		_exit(0);
	reap(pid);
	for (i = 0; i < N; i++)
		if (p[512 * i + 1] != (uint64_t)i)
			fail("the child wrote its maker's page");
	munmap(p, N * 4096);
}

/* The flags that the last dec of rg_spinmem leaves: 1 - 1. */
static void
decremented(void)
{
	want.rflags &= ~(uint64_t)(PSL_AF | PSL_N | PSL_V);
	want.rflags |= PSL_Z | PSL_PF;
}

static void
spin(int k, uint64_t turns)
{
	begin(k);
	if (k & 1) {
		rg_turns = turns;
		go(rg_spinmem);
		decremented();
	} else {
		rg_in.r[RCX] = turns;
		go(rg_spin);
		want.r[RCX] = 0;
	}
	compare_trap();
}

static void
c_spins(int k)
{
	spin(k, spin_turns);
}

/* A loop of two ticks: the clock's interrupts come into it, and no signal. */
static void
c_clock(int k)
{
	int64_t t = now();

	spin(k, spin_turns * 8);
	while (now() - t < 2 * TICK)
		spin(k, spin_turns * 8);
}

/* The same with a signal at each tick. */
static void
c_ticks(int k)
{
	int64_t t = now();
	uint64_t before = sh->caught;

	catch(SIGALRM, k & 1, SA_RESTART);
	timer(TICK);
	do {
		spin(k, spin_turns * 8);
		if (now() - t > PATIENCE * 1000000LL)
			fail("no signal came into the loop in %d s", PATIENCE);
	} while (sh->caught == before);
	timer(0);
}

static void
c_signal(int k)
{
	hstack = k & 1;
	catch(SIGUSR1, hstack, 0);
	begin(k);
	hsig = SIGUSR1;
	hcode = SI_USER;
	hrip = (uint64_t)rg_sysc_ret;
	rg_in.r[RDI] = me;
	rg_in.r[RSI] = SIGUSR1;
	call(SYS_kill);
	called(&want, &rg_out, 0, 0, IRETQ);
	compare();
	if (nsig != 1)
		fail("%d signals, not 1", nsig);
}

static void
c_nested(int k)
{
	hstack = k & 1;
	catch(SIGUSR1, hstack, 0);
	catch(SIGUSR2, k >> 1 & 1, 0);
	begin(k);
	act = NEST;
	hsig = SIGUSR1;
	rg_in.r[RDI] = me;
	rg_in.r[RSI] = SIGUSR1;
	call(SYS_kill);
	called(&want, &rg_out, 0, 0, IRETQ);
	compare();
	if (nsig != 1 || nnested != 1)
		fail("%d and %d signals, not 1 and 1", nsig, nnested);
}

/* The handler writes another set of registers in its frame. */
static void
c_replaced(int k)
{
	hstack = k & 1;
	catch(SIGUSR1, hstack, 0);
	begin(k);
	fill_set(&newset, k + 1);
	fill_fp(&newfp, k + 1);
	memcpy(newfp.yhi, rg_fxin.yhi, sizeof(newfp.yhi));
	newset.rsp = rg_in.rsp + 1024;
	act = REPLACE;
	hsig = SIGUSR1;
	rg_in.r[RDI] = me;
	rg_in.r[RSI] = SIGUSR1;
	call(SYS_kill);
	if (nsig != 1)
		fail("%d signals, not 1", nsig);
	want = newset;
	fxwant = newfp;
	compare();
}

/* fork(2) or vfork(2): the child has a memory of its own after both. */
static void
forks(int k, int number)
{
	pid_t pid;

	begin(k);
	call(number);
	if ((rg_out.rflags & PSL_C) != 0)
		fail("no child: errno %llu", (unsigned long long)rg_out.r[RAX]);
	pid = rg_out.r[RAX];
	called(&want, &rg_out, pid, 0, SYSRETQ);
	compare();
	if (pid == 0)
		_exit(0);
	if (pid <= 1)
		fail("a child %d", pid);
	reap(pid);
}

static void
c_fork(int k)
{
	forks(k, SYS_fork);
}

static void
c_vfork(int k)
{
	forks(k, SYS_vfork);
}

/* What the thread found, which shares its maker's memory. */
static void
compare_child(uint64_t rsp, uint64_t fs0)
{
	struct rg_set w = rg_in;

	called(&w, &rg_out2, 0, 0, SYSRETQ);
	w.rsp = rsp;
	w.fs0 = fs0;
	same_set("the child", &w, &rg_out2);
	same_fp("the child", &rg_fxin, &rg_fxout2, 1);
}

static void
c_tfork(int k)
{
	static struct __tfork param;
	static pid_t tid;
	int64_t t;

	begin(k);
	rg_kind = RG_TFORK;
	memset(&rg_out2, 0, sizeof(rg_out2));
	memset(&rg_fxout2, 0, sizeof(rg_fxout2));
	param.tf_tcb = tcbs + 4096 + 2048;
	param.tf_tid = &tid;
	param.tf_stack = stk2 + STACK / 2 + 16;
	tid = 0;
	rg_running = 1;
	rg_in.r[RDI] = (uint64_t)&param;
	rg_in.r[RSI] = sizeof(param);
	call(SYS___tfork);
	if ((rg_out.rflags & PSL_C) != 0)
		fail("__tfork: errno %llu",
		    (unsigned long long)rg_out.r[RAX]);
	for (t = now(); rg_running != 0; sched_yield())
		if (now() - t > PATIENCE * 1000000LL)
			fail("the thread did not end in %d s", PATIENCE);
	called(&want, &rg_out, tid, 0, SYSRETQ);
	compare();
	compare_child((uint64_t)param.tf_stack, (uint64_t)param.tf_tcb);
}

static char	copy[64];	/* the program whose entry is rg_entry */

static void
c_execve(int k)
{
	static char *argv[3], *envp[1];
	pid_t pid;

	argv[0] = copy;
	argv[1] = "regs-exec";
	if ((pid = fork()) == -1)
		fail("fork: errno %d", errno);
	if (pid == 0) {
		begin(k);
		rg_in.r[RDI] = (uint64_t)copy;
		rg_in.r[RSI] = (uint64_t)argv;
		rg_in.r[RDX] = (uint64_t)envp;
		/* the new program writes `why' on its standard output */
		if (dup2(pipefd[1], STDOUT_FILENO) == -1)
			fail("dup2: errno %d", errno);
		call(SYS_execve);
		fail("execve: errno %llu", (unsigned long long)rg_out.r[RAX]);
	}
	close(pipefd[1]);
	/* nothing when all is well, and the end of the file */
	if (read(pipefd[0], sh->why, sizeof(sh->why) - 1) != 0)
		_exit(BAD);
	close(pipefd[0]);
	pipefd[0] = pipefd[1] = 0;
	reap(pid);
	COUNT(traps);
}

static void
c_execs(int k)
{
	if (pipe(pipefd) == -1)
		fail("pipe: errno %d", errno);
	c_execve(k);
}

/*
 * The traps, and what each is to the program: the signal, its code and
 * trap number, and where the program was. Those that the processor may
 * not have (QEMU's own has no SSE exceptions) say that no signal came.
 */
enum { T_NONE = -1 };
#define MAYBE	1	/* no signal is an answer */
#define PENDING	2	/* an x87 exception that the next wait reports */
#define ZERO	4	/* %rcx and %rdx are 0 */
#define NOFP	8	/* it changes the floating point, or says so there */
#define AFTER	16	/* the frame is at the next instruction */
#define STEP	32	/* after its first nop, the red zone jumped over */
#define JUMPS	64	/* to where %rbx says */
#define ONALT	128	/* there is no other stack */
#define ALIGNED	256	/* the alignment check is on */

static char	*closed, *readonly, *data, *untouched;

static const struct trap {
	const char	*name;
	void		(*event)(void);
	int		sig, code, trap, flags;
	uint64_t	at;		/* %rbx, and the address it says */
	char		**atp;
} traps[] = {
	{ "int3", rg_int3, SIGTRAP, TRAP_BRKPT, T_NONE, AFTER },
	{ "int1", rg_icebp, SIGTRAP, TRAP_BRKPT, T_NONE, AFTER },
	{ "a step", rg_step, SIGTRAP, TRAP_BRKPT, T_NONE, STEP },
	{ "ud2", rg_ud2, SIGILL, ILL_PRVOPC, T_PRIVINFLT, 0 },
	{ "a division by zero", rg_div, SIGFPE, FPE_INTDIV, T_DIVIDE, ZERO },
	{ "an x87 exception", rg_fwait, SIGFPE, FPE_FLTDIV, T_ARITHTRAP,
	    PENDING },
	{ "an SSE exception", rg_divps, SIGFPE, FPE_FLTDIV, T_XMM,
	    MAYBE | NOFP },
	{ "hlt", rg_hlt, SIGSEGV, SEGV_MAPERR, T_PROTFLT, 0 },
	{ "int 0x80", rg_int80, SIGSEGV, SEGV_MAPERR, T_PROTFLT, 0 },
	{ "inb", rg_inb, SIGSEGV, SEGV_MAPERR, T_PROTFLT, 0 },
	{ "a misaligned read", rg_load, SIGBUS, BUS_ADRALN, T_ALIGNFLT,
	    MAYBE | ALIGNED, 1, &data },
	{ "a read of no address", rg_load, SIGSEGV, SEGV_MAPERR, T_PROTFLT,
	    0, 0x800000000000ULL },
	{ "a push to no address", rg_push, SIGSEGV, SEGV_MAPERR, T_STKFLT,
	    ONALT, 0x800000000008ULL },
	/* a page fault with no stack there: sent before it is looked at */
	{ "a push over the last address", rg_push, SIGSEGV, SEGV_ACCERR, 0,
	    ONALT, 0x800000000000ULL },
	{ "a push to a closed page", rg_push, SIGSEGV, SEGV_ACCERR, T_PAGEFLT,
	    ONALT, 8, &closed },
	{ "a push to data", rg_push, SIGSEGV, SEGV_ACCERR, 0, ONALT, 8,
	    &untouched },
	{ "a read of page 0", rg_load, SIGSEGV, SEGV_MAPERR, T_PAGEFLT, 0, 8 },
	{ "a read of the kernel", rg_load, SIGSEGV, SEGV_MAPERR, T_PAGEFLT,
	    0, 0xffffffff81000000ULL },
	{ "a read of a closed page", rg_load, SIGSEGV, SEGV_ACCERR, T_PAGEFLT,
	    0, 0, &closed },
	{ "a write of a read-only page", rg_save, SIGSEGV, SEGV_ACCERR,
	    T_PAGEFLT, 0, 0, &readonly },
	{ "a jump to data", rg_jump, SIGSEGV, SEGV_ACCERR, T_PAGEFLT, JUMPS,
	    0, &data },
	{ "a jump to the kernel", rg_jump, SIGSEGV, SEGV_MAPERR, T_PAGEFLT,
	    JUMPS, 0xffffffff81000000ULL },
};
#define NTRAPS	(int)(sizeof(traps) / sizeof(traps[0]))
#define ENDBR	4
static int	trapno;		/* the one that c_trap() makes */

static void
c_trap(int k)
{
	const struct trap *t = &traps[trapno];
	uint64_t at = t->at, good;

	if (closed == NULL) {
		closed = pages(4096, PROT_NONE, 0);
		readonly = pages(4096, PROT_READ, 0);
		data = pages(4096, PROT_READ | PROT_WRITE, 0);
	}
	/* a push to a page that is there already is no fault */
	if (t->atp == &untouched) {
		if (untouched != NULL)
			munmap(untouched, 4096);
		untouched = pages(4096, PROT_READ | PROT_WRITE, 0);
	}
	if (t->atp != NULL)
		at += (uint64_t)*t->atp;
	hstack = (k & 1) || (t->flags & ONALT) != 0;
	catch(t->sig, hstack, 0);
	begin(k);
	act = SKIP;
	hsig = t->sig;
	hcode = t->code;
	htrap = t->trap;
	hnofp = (t->flags & NOFP) != 0;
	good = rg_in.rsp;
	if (at != 0) {
		rg_in.r[RBX] = at;
		if (t->trap == T_PAGEFLT)
			haddr = t->flags & ONALT ? at - 8 : at;
	}
	if (t->flags & ZERO)
		rg_in.r[RCX] = rg_in.r[RDX] = 0;
	if (t->flags & PENDING) {
		rg_fxin.fx.fx_fcw = 0x037b;
		rg_fxin.fx.fx_fsw = 0x9884;	/* ES, and B with it */
	}
	if (t->flags & NOFP) {
		rg_fxin.fx.fx_mxcsr = 0x1d80;
		memset(&rg_fxin.fx.fx_xmm[1], 0, sizeof(rg_fxin.fx.fx_xmm[1]));
	}
	if (t->flags & ONALT)
		rg_in.rsp = at;
	if (t->flags & ALIGNED)
		rg_in.rflags |= PSL_AC;
	if (t->flags & JUMPS)
		hrip = at;
	else if (t->flags & STEP)
		hrip = (uint64_t)rg_step_at;
	else
		hrip = (uint64_t)t->event + ENDBR +
		    ((t->flags & AFTER) != 0);
	hrsp = rg_in.rsp;
	if (t->flags & STEP) {
		hrsp -= RG_REDZONE;
		hflags = PSL_T;
	}

	want = rg_in;
	want.rsp = good;	/* SKIP gives it */
	fxwant = rg_fxin;
	rg_event = t->event;
	rg_round();
	COUNT(rounds);
	rg_in.rsp = good;
	if (nsig == 0 && (t->flags & MAYBE) != 0) {
		COUNT(nosignal);
		if (t->flags & ALIGNED)
			want.r[RDX] = 0;
	} else if (nsig != 1)
		fail("%d signals, not 1", nsig);
	if (t->flags & NOFP)
		fxwant = rg_fxout;
	if (t->flags & ONALT)	/* nothing was put under it: no red zone */
		same_set("after", &want, &rg_out);
	else
		compare();
	COUNT(traps);
}

/*
 * Other processes that want the processors, each with registers of its
 * own, which it compares too.
 */
#define NOISE	64
static pid_t	noise[NOISE];
static int	nnoise;

static int
ncpu(void)
{
	int mib[2] = { CTL_HW, HW_NCPUONLINE }, n;
	size_t len = sizeof(n);

	if (sysctl(mib, 2, &n, &len, NULL, 0) == -1 || n < 1)
		fail("hw.ncpuonline: errno %d", errno);
	return n;
}

static void
noise_begins(int n, int sleeps)
{
	int k;

	for (nnoise = 0; nnoise < n && nnoise < NOISE; nnoise++) {
		if ((noise[nnoise] = fork()) == -1)
			fail("fork: errno %d", errno);
		if (noise[nnoise] == 0) {
			me = getpid();
			seed ^= me;
			for (k = 0;; k++)
				if (sleeps && any() % 3 == 0)
					c_sleeps(k);
				else
					c_spins(k);
		}
	}
}

static void
noise_ends(void)
{
	int status;

	while (nnoise > 0) {
		nnoise--;
		kill(noise[nnoise], SIGKILL);
		if (waitpid(noise[nnoise], &status, 0) == -1)
			fail("waitpid: errno %d", errno);
		if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL)
			fail("another process failed");
	}
}

/* The processor this thread is on. */
static int
cpu(void)
{
	int mib[6] = { CTL_KERN, KERN_PROC, KERN_PROC_PID, me,
	    sizeof(struct kinfo_proc), 1 };
	static struct kinfo_proc kp;
	size_t len = sizeof(kp);

	if (sysctl(mib, 6, &kp, &len, NULL, 0) == -1)
		fail("kern.proc.pid: errno %d", errno);
	if (kp.p_cpuid < 64)
		__atomic_fetch_or(&sh->cpus, 1ULL << kp.p_cpuid,
		    __ATOMIC_RELAXED);
	return kp.p_cpuid;
}

static long
forced(void)
{
	struct rusage ru;

	if (getrusage(RUSAGE_SELF, &ru) == -1)
		fail("getrusage: errno %d", errno);
	return ru.ru_nivcsw;
}

/* Loops until the processor was taken away from some, and given back. */
static void
c_forced(int k)
{
	int64_t t = now();
	long before = forced();
	int i;

	noise_begins(ncpu() + 1, 0);
	for (i = k; forced() - before < 10; i++) {
		if (now() - t > PATIENCE * 1000000LL)
			fail("%ld forced switches in %d s, not 10",
			    forced() - before, PATIENCE);
		c_spins(i);
	}
	__atomic_fetch_add(&sh->forced, forced() - before, __ATOMIC_RELAXED);
	noise_ends();
}

/*
 * Loops, and a sleep now and then, until some ended on another processor,
 * a loop among them. The sleeps have the carry set, which says their way.
 * The others sleep too: a processor with nothing to do takes a thread that
 * waits for another one.
 */
static void
c_moves(int k)
{
	int64_t t = now();
	int i, from, to, moves = 0, looping = 0;

	noise_begins(ncpu() + 1, 1);
	from = cpu();
	for (i = k; moves < 4 || looping == 0; i++) {
		if (now() - t > PATIENCE * 1000000LL)
			fail("on another processor %d times in %d s, %d in a "
			    "loop, not 4 and 1", moves, PATIENCE, looping);
		if (i % 4 == 2)
			c_sleeps(i);
		else
			c_spins(i);
		if ((to = cpu()) != from) {
			moves++;
			if (i % 4 != 2)
				looping++;
			COUNT(moved);
		}
		from = to;
	}
	noise_ends();
}

/*
 * One case, its rounds in a child.
 */
struct rcase {
	const char	*name;
	void		(*round)(int);
	int		rounds;
	int		load;		/* in `regs-load' too: its share */
};

static const struct rcase cases[] = {
	{ "a call that succeeds", c_succeeds, 2000, 64 },
	{ "a call that fails", c_fails, 2000, 64 },
	{ "an unknown call", c_unknown, 2000, 16 },
	{ "a call that sleeps", c_sleeps, 60, 4 },
	{ "a call read again", c_restarts, 12, 0 },
	{ "a call interrupted", c_interrupted, 24, 0 },
	{ "a sleep without selectors", c_nosegs, 24, 0 },
	{ "a fresh page", c_fresh, 1000, 16 },
	{ "a page copied on write", c_cow, 24, 1 },
	{ "the clock's interrupts", c_clock, 12, 1 },
	{ "a tick's signals", c_ticks, 12, 0 },
	{ "one signal", c_signal, 1000, 16 },
	{ "a signal in a signal", c_nested, 500, 16 },
	{ "a frame rewritten", c_replaced, 500, 16 },
	{ "a child of fork", c_fork, 48, 2 },
	{ "a child of vfork", c_vfork, 48, 2 },
	{ "a thread", c_tfork, 48, 2 },
	{ "forced switches", c_forced, 1, 0 },
	{ "another processor", c_moves, 1, 0 },
};
#define NCASES	(int)(sizeof(cases) / sizeof(cases[0]))

static uint64_t	allsysretq, alliretq;
static int	ncases, nwhole, nnothing;

/*
 * What a case's child said at its end; 0 when all was well. One that is
 * still there after `seconds' is wrong too: a wait that nothing ends, or a
 * loop whose count was lost.
 */
static int
ended(const char *name, pid_t pid, int seconds)
{
	int64_t end = now() + seconds * 1000000LL;
	pid_t got = -1;
	int status;

	if (pid != -1)
		while ((got = waitpid(pid, &status, WNOHANG)) == 0 &&
		    now() < end)
			usleep(2000);
	if (got == 0)
		printf("%s: WRONG: no end in %d s (round %llu)%s%s\n", name,
		    seconds, (unsigned long long)sh->rounds,
		    sh->why[0] != '\0' ? ": " : "", sh->why);
	else if (got != pid || pid == -1)
		printf("%s: WRONG: errno %d\n", name, errno);
	else if (WIFSIGNALED(status))
		printf("%s: WRONG: killed by signal %d (round %llu)\n", name,
		    WTERMSIG(status), (unsigned long long)sh->rounds);
	else if (WEXITSTATUS(status) != 0)
		printf("%s: WRONG: %s\n", name, sh->why[0] != '\0' ? sh->why :
		    "a child ended and did not say why");
	else
		return 0;
	return 1;
}

static const char *
whose(uint64_t new, uint64_t old)
{
	return new != 0 && old != 0 ? "either" : new != 0 ? "new" : "kept";
}

static void
run(const char *name, void (*round)(int), int rounds)
{
	pid_t pid;
	int k;

	memset(sh, 0, sizeof(*sh));
	fflush(stdout);
	if ((pid = fork()) == 0) {
		setsid();
		setup();
		for (k = 0; k < rounds; k++)
			round(k);
		__set_tcb(libctcb);
		_exit(0);
	}
	ncases++;
	k = ended(name, pid, LIMIT);
	if (pid > 0)	/* what a case that failed left running */
		kill(-pid, SIGKILL);
	if (k != 0)
		return;
	allsysretq += sh->sysretq;
	alliretq += sh->iretq;
	if (sh->nosignal != 0) {
		printf("%s: no signal on this processor: nothing compared\n",
		    name);
		nnothing++;
		return;
	}
	nwhole++;
	printf("%s: ok", name);
	if (sh->hsysretq != 0 || sh->hiretq != 0)
		printf(", the handler by %s%s%s", sh->hsysretq ? "sysretq" : "",
		    sh->hsysretq && sh->hiretq ? " and " : "",
		    sh->hiretq ? "iretq" : "");
	if (sh->sysretq != 0 || sh->iretq != 0 || sh->traps != 0)
		printf(", back by %s%s%s", sh->sysretq ? "sysretq" : "",
		    sh->sysretq && (sh->iretq || sh->traps) ? " and " : "",
		    sh->iretq || sh->traps ? "iretq" : "");
	if (sh->stktrap != 0)
		printf(", trap %d", sh->stktrap);
	if (sh->newcw != 0 || sh->oldcw != 0)
		printf(", its x87 control %s, its mxcsr %s",
		    whose(sh->newcw, sh->oldcw), whose(sh->newmx, sh->oldmx));
	printf("\n");
}

/* Whether the kernel has the processor keep the whole %ymm registers. */
static int
has_ymm(void)
{
	uint32_t a = 1, b, c = 0, d;

	__asm volatile("cpuid" : "+a"(a), "=b"(b), "+c"(c), "=d"(d));
	if ((c & (1U << 27 | 1U << 28)) != (1U << 27 | 1U << 28))
		return 0;
	__asm volatile("xgetbv" : "=a"(a), "=d"(d) : "c"(0));
	return (a & 6) == 6;
}

/* Turns of rg_spin for about two milliseconds. */
static void
calibrate(void)
{
	struct timespec a, b;
	volatile uint64_t n;
	int64_t ns;

	clock_gettime(CLOCK_MONOTONIC, &a);
	for (n = 0; n < 2000000; n++)
		;
	clock_gettime(CLOCK_MONOTONIC, &b);
	ns = (b.tv_sec - a.tv_sec) * 1000000000LL + b.tv_nsec - a.tv_nsec;
	if (ns < 1)
		ns = 1;
	spin_turns = 2000000ULL * 2000000 / ns;
}

/* A copy of this program that begins at rg_entry. */
static int
make_copy(const char *self)
{
	char from[PATH_MAX], buf[65536];
	char *path, *dir, *last;
	uint64_t entry = (uint64_t)rg_entry - (uint64_t)__ehdr_start;
	ssize_t n;
	int in = -1, out;

	if (strchr(self, '/') != NULL)
		in = open(self, O_RDONLY);
	else if (getenv("PATH") != NULL &&
	    (path = last = strdup(getenv("PATH"))) != NULL) {
		while (in == -1 && (dir = strsep(&last, ":")) != NULL) {
			snprintf(from, sizeof(from), "%s/%s", dir, self);
			in = open(from, O_RDONLY);
		}
		free(path);
	}
	if (in == -1)
		return -1;
	strlcpy(copy, "/tmp/regs.XXXXXXXXXX", sizeof(copy));
	if ((out = mkstemp(copy)) == -1) {
		close(in);
		return -1;
	}
	while ((n = read(in, buf, sizeof(buf))) > 0)
		if (write(out, buf, n) != n)
			n = -2;
	if (n == 0 && (pwrite(out, &entry, sizeof(entry),
	    offsetof(Elf64_Ehdr, e_entry)) != sizeof(entry) ||
	    fchmod(out, 0700) == -1))
		n = -1;
	close(in);
	close(out);
	if (n != 0)
		unlink(copy);
	return n != 0 ? -1 : 0;
}

static int
prepare(void)
{
	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_SHARED, -1, 0);
	if (sh == MAP_FAILED) {
		printf("regs: mmap: errno %d\n", errno);
		return -1;
	}
	rg_ymm = has_ymm();
	calibrate();
	return 0;
}

void
regs_amd64(const char *self)
{
	char name[64];
	int i;

	if (prepare() == -1)
		return;
	printf("registers: rax-r15 rsp rflags ds es ss fs gs, the bases of fs "
	    "and gs, x87, mxcsr, xmm0-15, the red zone\n");
	printf("ymm: %s\n", rg_ymm ? "whole" : "off");
	for (i = 0; i < NCASES; i++)
		if (cases[i].round == c_moves && ncpu() == 1) {
			printf("%s: there is none: nothing compared\n",
			    cases[i].name);
			ncases++;
			nnothing++;
		} else
			run(cases[i].name, cases[i].round, cases[i].rounds);
	for (trapno = 0; trapno < NTRAPS; trapno++) {
		snprintf(name, sizeof(name), "trap: %s", traps[trapno].name);
		run(name, c_trap, 48);
	}
	if (make_copy(self) == -1) {
		printf("execve: WRONG: no copy of this program: errno %d\n",
		    errno);
		ncases++;
	} else {
		run("execve", c_execs, 24);
		unlink(copy);
	}
	printf("cases: %d, %d whole, %d with nothing compared, %d WRONG\n",
	    ncases, nwhole, nnothing, ncases - nwhole - nnothing);
	printf("ways out of a system call: sysretq %s, iretq %s\n",
	    allsysretq ? "seen" : "NEVER", alliretq ? "seen" : "NEVER");
}

/*
 * `difftest regs-exec': the program that c_execs() executes, which began
 * at rg_entry. Silent when it found a new program's registers.
 */
int
regs_exec(void)
{
	static const struct rg_fp zero;
	struct rg_shared said;
	struct rg_set w;
	struct rg_fp clean = zero;
	pid_t pid;
	int status;

	memset(&said, 0, sizeof(said));
	sh = mmap(NULL, sizeof(*sh), PROT_READ | PROT_WRITE,
	    MAP_ANON | MAP_SHARED, -1, 0);
	if (sh == MAP_FAILED || (pid = fork()) == -1)
		return 1;
	if (pid == 0) {
		memset(&w, 0, sizeof(w));
		w.rflags = RG_USERSET;
		w.rsp = rg_first.rsp;
		w.seg[0] = w.seg[1] = w.seg[2] = w.seg[3] = UDATA;
		w.ss = UDATA;
		w.fs0 = w.gsw = rg_magic;
		same_set("a new program", &w, &rg_first);
		clean.fx.fx_fcw = __INITIAL_NPXCW__;
		clean.fx.fx_mxcsr = __INITIAL_MXCSR__;
		same_fp("a new program", &clean, &rg_fxfirst, 1);
		_exit(0);
	}
	if (waitpid(pid, &status, 0) != pid)
		return 1;
	if (sh->why[0] != '\0')
		write(STDOUT_FILENO, sh->why, strlen(sh->why));
	return status != 0;
}

/*
 * `difftest regs-load [seconds]': every quick case over and over in more
 * processes than processors, each with a timer's signals on top, so that
 * all of it happens to threads that lose their processor and get another.
 */
void
regs_load(int seconds)
{
	pid_t pid[NOISE];
	int64_t end;
	int i, j, k, n, r, before, on, bad = 0;

	if (prepare() == -1)
		return;
	printf("ymm: %s\n", rg_ymm ? "whole" : "off");
	fflush(stdout);
	if ((n = 2 * ncpu() + 1) > NOISE)
		n = NOISE;
	for (i = 0; i < n; i++) {
		if ((pid[i] = fork()) != 0)
			continue;
		setsid();
		setup();
		ticking = 1;
		/* one of the traps has no other stack */
		catch(SIGALRM, 1, SA_RESTART);
		timer(TICK + 1000 * i);
		end = now() + seconds * 1000000LL;
		before = cpu();
		for (k = 0; now() < end;) {
			for (j = 0; j < NCASES; j++) {
				for (r = 0; r < cases[j].load; r++)
					cases[j].round(k++);
				if ((on = cpu()) != before)
					COUNT(moved);
				before = on;
			}
			for (trapno = 0; trapno < NTRAPS; trapno++)
				c_trap(k++);
		}
		timer(0);
		__atomic_fetch_add(&sh->forced, forced(), __ATOMIC_RELAXED);
		__set_tcb(libctcb);
		_exit(0);
	}
	/* the first to say why says it for all */
	for (i = 0; i < n && !bad; i++)
		bad = ended("load", pid[i], seconds + LIMIT);
	for (i = 0; i < n; i++)
		if (pid[i] > 0)
			kill(-pid[i], SIGKILL);
	printf("load: %d processes, %llu rounds, %llu ticks, %llu in a loop, "
	    "%llu at a handler's start\n",
	    n, (unsigned long long)sh->rounds, (unsigned long long)sh->ticks,
	    (unsigned long long)sh->caught,
	    (unsigned long long)sh->inhandler);
	printf("load: back by sysretq %llu, by iretq %llu; to a handler by "
	    "sysretq %llu, by iretq %llu\n", (unsigned long long)sh->sysretq,
	    (unsigned long long)sh->iretq, (unsigned long long)sh->hsysretq,
	    (unsigned long long)sh->hiretq);
	printf("load: %llu forced switches, %llu moves, processors 0x%llx\n",
	    (unsigned long long)sh->forced, (unsigned long long)sh->moved,
	    (unsigned long long)sh->cpus);
	/* a tenth or less of what a busy host does */
	if (sh->rounds < 200ULL * seconds || sh->forced < 10ULL * seconds ||
	    (ncpu() > 1 && sh->moved < (uint64_t)seconds)) {
		printf("load: too few rounds, forced switches or moves\n");
		bad = 1;
	}
	if (sh->sysretq == 0 || sh->iretq == 0 || sh->hsysretq == 0 ||
	    sh->hiretq == 0 || sh->caught == 0) {
		printf("load: something of these never happened\n");
		bad = 1;
	}
	printf("load: %s\n", bad ? "FAILED" : "whole");
}

#endif /* __amd64__ */
