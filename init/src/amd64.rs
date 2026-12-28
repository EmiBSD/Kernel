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

//! amd64's half of [`init`](crate): the entry point, the system call instruction, and what a program
//! sees of the kernel's door on this machine: [`registers`], [`floating_point`], [`traps`] and
//! [`ports`]; and, in [`signals`], what it sees of its signals.
//!
//! The assembly has one routine to a thing that a program does (a system call, a page not there yet,
//! a loop that the clock interrupts, an instruction that is refused) and two that go round it with
//! every register at a known value ([`Regs`], [`Fx`]) and bring back what it left in them.

pub mod signals;

use core::arch::global_asm;
use core::sync::atomic::{AtomicU8, AtomicU64, Ordering};

use crate::{
    CLOCK_MONOTONIC, EFAULT, EINVAL, KERNEL, PAGE_SIZE, SIGABRT, SYS___SET_TCB, SYS_CLOCK_GETTIME,
    SYS_FORK, SYS_GETPID, SYS_MAXSYSCALL, SYS_NANOSLEEP, SYS_WAIT4, exit, init_main, map, poke,
    say, syscall3, tls_register, write,
};

/// `SYS_mprotect`.
const SYS_MPROTECT: usize = 74;
/// `SYS_sysarch`.
const SYS_SYSARCH: usize = 165;
/// `AMD64_IOPL` (`<machine/sysarch.h>`).
const AMD64_IOPL: usize = 2;
/// `PROT_READ | PROT_EXEC`.
const PROT_READ_EXEC: usize = 5;
/// `SIGILL`, `SIGTRAP`, `SIGFPE`, `SIGSEGV`.
const SIGILL: usize = 4;
const SIGTRAP: usize = 5;
const SIGFPE: usize = 8;
const SIGSEGV: usize = 11;

/// The flags a program starts with (`PSL_USERSET`): the interrupts, and the bit that is always 1.
const PSL_USERSET: u64 = 0x202;
/// The carry, which a system call that succeeds clears.
const PSL_C: u64 = 0x1;
/// Every flag that a program may set but the trap flag: carry, parity, adjust, zero, sign, direction,
/// overflow, nested task, alignment check and identification.
const EVERY_FLAG: u64 = PSL_USERSET | 0x24_4cd5;

/// No address: bit 47 without those above it.
const NON_CANONICAL: usize = 0x0000_8000_0000_0000;

/// `%rax`, `%rbx`, `%rcx`, `%rdx`, `%rsi`, `%rdi`, `%rbp`, `%r8` to `%r15` and the flags, in this order:
/// what [`init_round`] loads and what it finds.
type Regs = [u64; 16];
/// Where [`Regs`] has the registers that a system call writes, those of [`init_sleep`]'s arguments, and
/// the flags.
const RAX: usize = 0;
const RCX: usize = 2;
const RDX: usize = 3;
const RSI: usize = 4;
const RDI: usize = 5;
const R11: usize = 10;
const FLAGS: usize = 15;

/// What `fxsave` writes, and after it what `fnstenv` does.
#[repr(C, align(64))]
struct Fx([u8; FX_SIZE]);
/// Its size, and where it has the tags, `%mxcsr`, the x87 registers and the SSE ones, and in
/// `fnstenv`'s part the x87 instruction and data pointers.
const FX_SIZE: usize = 544;
const FX_TAGS: usize = 4;
const FX_MXCSR: usize = 24;
const FX_ST: usize = 32;
const FX_XMM: usize = 160;
const FX_END: usize = 416;
const ENV_IP: usize = 512 + 12;
const ENV_DP: usize = 512 + 20;

/// [`Fx`] as the entry point fills it.
#[repr(C, align(64))]
struct FirstFx([AtomicU8; FX_SIZE]);

/// A page of bss that nothing has touched.
#[repr(C, align(4096))]
struct Page([AtomicU8; PAGE_SIZE]);

/// The registers as `execve` left them, as [`Regs`], and the floating point ones.
static FIRST: [AtomicU64; 16] = [const { AtomicU64::new(0) }; 16];
static FIRST_FX: FirstFx = FirstFx([const { AtomicU8::new(0) }; FX_SIZE]);

/// The two pages that [`init_touch`] is the first to write and to read.
static FRESH: [Page; 2] = [const { Page([const { AtomicU8::new(0) }; PAGE_SIZE]) }; 2];
/// How many turns are left of [`init_spin`]'s loop, and how many one has: some hundredths of a second
/// on an emulator, which are a few ticks of the clock.
static TURNS: AtomicU64 = AtomicU64::new(0);
const SPIN: usize = 20_000_000;
/// [`init_sleep`]'s hundredth of a second, a `struct timespec`.
static NAP: [i64; 2] = [0, 10_000_000];
/// The thread control block of [`other_process`], whose first word points at itself as `TCB`'s does.
static OTHER_TCB: AtomicU64 = AtomicU64::new(0);

// The entry point (`crate::_start`): the registers put away before anything changes them, then
// `init_main` with the stack pointer that `execve` left.
global_asm!(
    ".globl _start",
    "_start:",
    "mov qword ptr [rip + {first}], rax",
    "mov qword ptr [rip + {first} + 8], rbx",
    "mov qword ptr [rip + {first} + 16], rcx",
    "mov qword ptr [rip + {first} + 24], rdx",
    "mov qword ptr [rip + {first} + 32], rsi",
    "mov qword ptr [rip + {first} + 40], rdi",
    "mov qword ptr [rip + {first} + 48], rbp",
    "mov qword ptr [rip + {first} + 56], r8",
    "mov qword ptr [rip + {first} + 64], r9",
    "mov qword ptr [rip + {first} + 72], r10",
    "mov qword ptr [rip + {first} + 80], r11",
    "mov qword ptr [rip + {first} + 88], r12",
    "mov qword ptr [rip + {first} + 96], r13",
    "mov qword ptr [rip + {first} + 104], r14",
    "mov qword ptr [rip + {first} + 112], r15",
    "pushfq",
    "pop qword ptr [rip + {first} + 120]",
    "fxsave64 [rip + {fx}]",
    "fnstenv [rip + {fx} + 512]",
    "fldcw word ptr [rip + {fx}]", // fnstenv masks the exceptions
    "mov rdi, rsp",
    "and rsp, -16",
    "call {main}",
    "ud2",
    first = sym FIRST,
    fx = sym FIRST_FX,
    main = sym init_main,
);

// `init_syscall`: the program's only system call instruction. The kernel's `pin_check` accepts a
// system call only from the site that the executable's `PT_OPENBSD_SYSCALLS` table names for its number
// (libc's stubs each emit one `PINSYSCALL` entry); this emits one entry for each number, all of them
// for this instruction, into `.openbsd.syscalls`, which `init.ld` puts in that segment.
//
// `init_syscall6(number, args, carry)`: it from Rust, the fourth argument in `%r10`, as `Xsyscall`
// reads it. `init_unpinned`: getpid(2) from an instruction that the table does not name.
global_asm!(
    ".text",
    // What signals.rs calls too, which the compiler may put in an object of its own.
    ".globl init_syscall, init_round, init_fx_round, init_spin, init_sleep, init_divide",
    ".globl init_x87_divide, init_int3, init_step, init_ud2, init_hlt, init_int80, init_in",
    ".globl init_read, init_write, init_jump, init_push_on",
    "init_syscall:",
    "syscall",
    "ret",
    ".pushsection .openbsd.syscalls,\"a\"",
    ".set .Linit_pin_sysno, 1",
    ".rept {nsys}",
    ".long init_syscall",
    ".long .Linit_pin_sysno",
    ".set .Linit_pin_sysno, .Linit_pin_sysno + 1",
    ".endr",
    ".popsection",
    //
    "init_syscall6:",
    "push rdx",
    "mov rax, rdi",
    "mov r11, rsi",
    "mov rdi, [r11]",
    "mov rsi, [r11 + 8]",
    "mov rdx, [r11 + 16]",
    "mov r10, [r11 + 24]",
    "mov r8, [r11 + 32]",
    "mov r9, [r11 + 40]",
    "call init_syscall",
    "pop rcx",
    "setc byte ptr [rcx]",
    "ret",
    //
    "init_unpinned:",
    "mov eax, {getpid}",
    "syscall",
    "ret",
    nsys = const SYS_MAXSYSCALL - 1,
    getpid = const SYS_GETPID,
);

// `init_round(before, after, event)`: every register and flag as `before` has them, `event`, and what
// they are then in `after`.
global_asm!(
    "init_round:",
    "push rbx",
    "push rbp",
    "push r12",
    "push r13",
    "push r14",
    "push r15",
    "push rsi",
    "push rdx",
    "push qword ptr [rdi + 120]",
    "mov rax, rdi",
    "mov rbx, [rax + 8]",
    "mov rcx, [rax + 16]",
    "mov rdx, [rax + 24]",
    "mov rsi, [rax + 32]",
    "mov rdi, [rax + 40]",
    "mov rbp, [rax + 48]",
    "mov r8, [rax + 56]",
    "mov r9, [rax + 64]",
    "mov r10, [rax + 72]",
    "mov r11, [rax + 80]",
    "mov r12, [rax + 88]",
    "mov r13, [rax + 96]",
    "mov r14, [rax + 104]",
    "mov r15, [rax + 112]",
    "mov rax, [rax]",
    "popfq",
    "call [rsp]",
    "pushfq",
    "push rax",
    "mov rax, [rsp + 24]", // over %rax, the flags and the event
    "mov [rax + 8], rbx",
    "mov [rax + 16], rcx",
    "mov [rax + 24], rdx",
    "mov [rax + 32], rsi",
    "mov [rax + 40], rdi",
    "mov [rax + 48], rbp",
    "mov [rax + 56], r8",
    "mov [rax + 64], r9",
    "mov [rax + 72], r10",
    "mov [rax + 80], r11",
    "mov [rax + 88], r12",
    "mov [rax + 96], r13",
    "mov [rax + 104], r14",
    "mov [rax + 112], r15",
    "pop qword ptr [rax]",
    "pop qword ptr [rax + 120]",
    "push {flags}",
    "popfq",
    "add rsp, 16",
    "pop r15",
    "pop r14",
    "pop r13",
    "pop r12",
    "pop rbp",
    "pop rbx",
    "ret",
    flags = const PSL_USERSET,
);

// `init_fx_round(before, after, event)`: the same with the floating point registers. It leaves the unit
// as a program starts with it, its pointers clear.
global_asm!(
    "init_fx_round:",
    "push rsi",
    "push rdx",
    "sub rsp, 8",
    "fxrstor64 [rdi]",
    "call [rsp + 8]",
    "mov rax, [rsp + 16]",
    "fxsave64 [rax]",
    "fnstenv [rax + 512]",
    "fninit",
    "mov dword ptr [rsp], 0x1f80",
    "ldmxcsr dword ptr [rsp]",
    "add rsp, 24",
    "ret",
);

// The events of the two rounds.
//
// `init_touch`: the first write of a page, and the first read of another. `init_spin`: a loop with no
// system call, which only an interrupt stops. These two change no register and no flag.
//
// `init_sleep`: nanosleep(2) for a hundredth of a second, while another process has the CPU. It changes
// the three registers that it loads, and no flag.
// `init_x87_spin`: a store, which leaves this program's addresses in the x87 unit's pointers, and
// then the loop.
global_asm!(
    "init_touch:",
    "mov byte ptr [rip + {fresh}], 1",
    "push qword ptr [rip + {fresh} + 4096]",
    "lea rsp, [rsp + 8]",
    "ret",
    //
    "init_x87_spin:",
    "fst qword ptr [rsp - 8]",
    "init_spin:",
    "pushfq",
    "mov qword ptr [rip + {turns}], {spin}",
    "2:",
    "dec qword ptr [rip + {turns}]",
    "jne 2b",
    "popfq",
    "ret",
    //
    "init_sleep:",
    "mov eax, {nanosleep}",
    "lea rdi, [rip + {nap}]",
    "mov esi, 0",
    "jmp init_syscall",
    fresh = sym FRESH,
    turns = sym TURNS,
    spin = const SPIN,
    nanosleep = const SYS_NANOSLEEP,
    nap = sym NAP,
);

// What a child does that the kernel answers with a signal; each returns if it does not.
global_asm!(
    "init_divide:",
    "mov eax, 1",
    "xor edx, edx",
    "xor ecx, ecx",
    "div ecx",
    "ret",
    //
    // 1 / 0 with the exception not masked, which the next x87 instruction reports.
    "init_x87_divide:",
    "push 0x37b",
    "fldcw word ptr [rsp]",
    "fld1",
    "fldz",
    "fdivp st(1), st",
    "fwait",
    "pop rax",
    "ret",
    //
    "init_int3:",
    "int3",
    "ret",
    //
    // One instruction with the trap flag.
    "init_step:",
    "pushfq",
    "or dword ptr [rsp], 0x100",
    "popfq",
    "nop",
    "ret",
    //
    "init_ud2:",
    "ud2",
    //
    "init_hlt:",
    "hlt",
    "ret",
    //
    "init_int80:",
    "int 0x80",
    "ret",
    //
    "init_in:",
    "in al, 0x80",
    "ret",
    //
    "init_read:",
    "mov al, [rdi]",
    "ret",
    //
    "init_write:",
    "mov byte ptr [rdi], 0",
    "ret",
    //
    "init_jump:",
    "jmp rdi",
    //
    "init_push_on:",
    "mov rsp, rdi",
    "push rax",
    "ud2",
    //
    "init_syscall_on:",
    "mov rsp, rdi",
    "mov eax, {getpid}",
    "jmp init_syscall",
    getpid = const SYS_GETPID,
);

// `init_leaves_x87()`: whether the processor says that a load leaves the x87 pointers of whoever had the
// unit, as AMD's do but those whose leaf 0x80000008 says otherwise.
global_asm!(
    "init_leaves_x87:",
    "push rbx",
    "xor r8d, r8d",
    "xor eax, eax",
    "cpuid",
    "cmp ebx, 0x68747541", // "Auth"
    "jne 2f",
    "cmp edx, 0x69746e65", // "enti"
    "jne 2f",
    "cmp ecx, 0x444d4163", // "cAMD"
    "jne 2f",
    "mov eax, 0x80000008",
    "cpuid",
    "test ebx, 4",
    "setz r8b",
    "2:",
    "mov eax, r8d",
    "pop rbx",
    "ret",
);

// SAFETY: the routines above, by their symbols and with the prototypes they implement. What each does
// to this program is what its arguments say (a block read, a block written) and, for the rest, the
// kernel's doing: a system call writes where its arguments point, as in every safe function here
// that makes one, and those that a child calls end it or return with nothing of Rust's changed.
// `init_syscall6`, `init_round`, `init_fx_round`, `init_leaves_x87`, `init_has_xsave` and
// `init_ymm_round` keep the registers that a function must keep, and the direction flag clear; the
// vectors that the last changes, and `init_ymm_clear`, are nobody's here: this program is compiled
// without them.
unsafe extern "C" {
    safe fn init_syscall(arg: usize);
    safe fn init_syscall6(number: usize, args: &[usize; 6], carry: &mut u8) -> usize;
    safe fn init_unpinned(arg: usize);
    safe fn init_round(before: &Regs, after: &mut Regs, event: extern "C" fn(usize));
    safe fn init_fx_round(before: &Fx, after: &mut Fx, event: extern "C" fn(usize));
    safe fn init_touch(arg: usize);
    safe fn init_spin(arg: usize);
    safe fn init_x87_spin(arg: usize);
    safe fn init_sleep(arg: usize);
    safe fn init_leaves_x87() -> u32;
    safe fn init_divide(arg: usize);
    safe fn init_x87_divide(arg: usize);
    safe fn init_int3(arg: usize);
    safe fn init_step(arg: usize);
    safe fn init_ud2(arg: usize);
    safe fn init_hlt(arg: usize);
    safe fn init_int80(arg: usize);
    safe fn init_in(arg: usize);
    safe fn init_read(at: usize);
    safe fn init_write(at: usize);
    safe fn init_jump(to: usize);
    safe fn init_push_on(sp: usize);
    safe fn init_syscall_on(sp: usize);
    // `signals.rs`'s, but `init_handler`, which only the kernel calls.
    safe fn init_handler(sig: usize);
    safe fn init_kill(arg: usize);
    safe fn init_sse_divide(arg: usize);
    safe fn init_has_xsave() -> u32;
    safe fn init_ymm_round(event: extern "C" fn(usize)) -> u32;
    safe fn init_ymm_clear(arg: usize);
}

/// A six-argument system call: `%rax` and whether the carry was set.
pub fn syscall6(number: usize, a: [usize; 6]) -> (usize, bool) {
    let mut carry = 0;
    let ret = init_syscall6(number, &a, &mut carry);
    (ret, carry != 0)
}

/// `getpid(2)` from an instruction that the table of the pinned ones does not name: `pin_check` must
/// kill the caller with `SIGABRT`.
pub fn unpinned_getpid() {
    init_unpinned(0);
}

/// Values for the fifteen registers, no two alike and others for each round `n`, and the flags.
fn pattern(n: u64, flags: u64) -> Regs {
    let mut r = core::array::from_fn(|i| 0xa5c3_0000_0000_005a ^ (n << 32) ^ ((i as u64) << 8));
    r[FLAGS] = flags;
    r
}

/// Whether `got` is `want`, saying each register that is not: its place, what was wanted and what it
/// has.
fn same(what: &[u8], want: &Regs, got: &Regs) -> bool {
    let mut ok = true;
    for (i, (want, got)) in want.iter().zip(got).enumerate() {
        if want != got {
            say(what, &[i as u64, *want, *got]);
            ok = false;
        }
    }
    ok
}

/// The registers across the door. `execve` leaves none of the kernel's in them. A system call changes
/// `%rax`, and `%rcx` and `%r11` to its own return address and flags, which the instruction takes for
/// that; so does one that sleeps, while the CPU is another process's with other values. A page fault
/// and an interrupt change nothing, whatever flags the program runs with: the direction flag and the
/// nested task's among them, which the kernel must not have.
///
/// It prints a line before the second in which only interrupts come, so that a smoke can send one of
/// another kind then: a non-maskable one, which changes nothing either.
pub fn registers() -> bool {
    let mut want: Regs = [0; 16];
    want[FLAGS] = PSL_USERSET;
    let first = core::array::from_fn(|i| FIRST[i].load(Ordering::Relaxed));
    let mut ok = same(b"register at the start", &want, &first);

    let mut got = [0; 16];
    let mut want = pattern(1, EVERY_FLAG);
    want[RAX] = SYS_GETPID as u64;
    init_round(&want, &mut got, init_syscall);
    let (pid, _) = syscall3(SYS_GETPID, 0, 0, 0);
    called(&mut want, pid as u64);
    ok &= same(b"register after a system call", &want, &got);

    let want = pattern(2, EVERY_FLAG);
    init_round(&want, &mut got, init_touch);
    ok &= same(b"register after two page faults", &want, &got);
    ok &= FRESH[0].0[0].load(Ordering::Relaxed) == 1;

    let other = match syscall3(SYS_FORK, 0, 0, 0) {
        (0, false) => exit(usize::from(!interrupted(0x8000, 300_000_000))),
        (pid, false) => pid,
        _ => return false,
    };
    for n in 0x100..0x110 {
        let mut want = pattern(n, EVERY_FLAG);
        init_round(&want, &mut got, init_sleep);
        want[RDI] = NAP.as_ptr() as u64;
        want[RSI] = 0;
        called(&mut want, 0);
        ok &= same(b"register after a sleep", &want, &got);
    }
    ok &= wait(other) == 0;

    ok &= write(1, b"init: a second of interrupts\n").is_ok();
    ok & interrupted(0x200, 1_000_000_000)
}

/// What a system call that succeeds with `value` leaves of `r`.
fn called(r: &mut Regs, value: u64) {
    r[FLAGS] &= !PSL_C;
    r[RAX] = value;
    r[RCX] = init_syscall as *const () as u64 + 2;
    r[R11] = r[FLAGS];
}

/// Whether the registers are as they were after each of [`init_spin`]'s loops, for `time` nanoseconds.
/// The first of its values are [`pattern`]'s for `n`.
fn interrupted(mut n: u64, time: i64) -> bool {
    let mut got = [0; 16];
    let mut ok = true;
    let start = now();
    while now() - start < time {
        let want = pattern(n, EVERY_FLAG);
        init_round(&want, &mut got, init_spin);
        ok &= same(b"register after interrupts", &want, &got);
        n += 1;
    }
    ok
}

/// `CLOCK_MONOTONIC` in nanoseconds.
fn now() -> i64 {
    let mut ts = [0i64; 2];
    let at = ts.as_mut_ptr() as usize;
    let _ = syscall3(SYS_CLOCK_GETTIME, CLOCK_MONOTONIC, at, 0);
    ts[0] * 1_000_000_000 + ts[1]
}

/// A floating point state of its own for each `n`: eight x87 registers, each a number that a double
/// holds exactly, sixteen SSE ones, and a rounding mode of the SSE unit.
fn fx_pattern(n: u8) -> Fx {
    let mut fx = fx_control(0x3f80);
    fx.0[FX_TAGS] = 0xff;
    let (places, _) = fx.0[FX_ST..FX_XMM].as_chunks_mut::<16>();
    for (i, st) in places.iter_mut().enumerate() {
        st[5..8].copy_from_slice(&[n, i as u8, 0x80]);
        st[8..10].copy_from_slice(&0x3fffu16.to_le_bytes());
    }
    for (i, b) in fx.0[FX_XMM..FX_END].iter_mut().enumerate() {
        *b = n ^ i as u8;
    }
    fx
}

/// The state that a program starts with, but for `%mxcsr`: every register empty or 0, every exception
/// masked.
fn fx_control(mxcsr: u32) -> Fx {
    let mut fx = Fx([0; FX_SIZE]);
    fx.0[..2].copy_from_slice(&0x37fu16.to_le_bytes());
    fx.0[FX_MXCSR..FX_MXCSR + 4].copy_from_slice(&mxcsr.to_le_bytes());
    fx
}

/// Whether `got` is `want`, saying the first byte that is not: the control and status words, the tags,
/// `%mxcsr`, and the registers, of which an x87 one's place has six bytes more that say nothing.
fn fx_same(what: &[u8], want: &[u8; FX_SIZE], got: &[u8; FX_SIZE]) -> bool {
    let counts = |i: usize| match i {
        FX_ST..FX_XMM => (i - FX_ST) % 16 < 10,
        _ => matches!(i, 0..=FX_TAGS | FX_MXCSR..=27 | FX_XMM..FX_END),
    };
    let differs = (0..FX_END).find(|&i| counts(i) && want[i] != got[i]);
    if let Some(i) = differs {
        say(what, &[i as u64, want[i].into(), got[i].into()]);
    }
    differs.is_none()
}

/// The x87 instruction and data pointers of a block that `fnstenv` filled.
fn x87_pointers(fx: &[u8; FX_SIZE]) -> [u64; 2] {
    [ENV_IP, ENV_DP].map(|at| {
        let word = fx.get(at..at + 4).and_then(|b| b.try_into().ok());
        word.map_or(u64::MAX, |b| u32::from_le_bytes(b).into())
    })
}

/// The floating point registers and the thread control block across the door, with two processes that
/// want the CPU. `execve` leaves the unit with nobody's values in it. What each of the two has is its
/// own after its system calls, its interrupts and the other's turns.
///
/// The other's x87 instructions leave its addresses in the unit's two pointers, which some processors
/// ([`init_leaves_x87`]) do not write when a state is loaded: this one makes no such instruction, and
/// must find none there.
pub fn floating_point() -> bool {
    let first = core::array::from_fn(|i| FIRST_FX.0[i].load(Ordering::Relaxed));
    let mut ok = fx_same(b"x87 and SSE at the start", &fx_control(0x1f80).0, &first);
    ok &= x87_pointers(&first) == [0, 0];

    let tcb = tls_register();
    let other = match syscall3(SYS_FORK, 0, 0, 0) {
        (0, false) => exit(other_process()),
        (pid, false) => pid,
        _ => return false,
    };
    let mine = fx_pattern(0x3c);
    let mut got = fx_control(0);
    let mut seen = [0; 2];
    for _ in 0..30 {
        init_fx_round(&mine, &mut got, init_sleep);
        ok &= fx_same(b"x87 and SSE after a sleep", &mine.0, &got.0);
        ok &= tls_register() == tcb;
        let at = x87_pointers(&got.0);
        seen = [seen[0] | at[0], seen[1] | at[1]];
    }
    if init_leaves_x87() != 0 {
        if seen == [0, 0] {
            ok &= write(1, b"init: x87 pointers clear\n").is_ok();
        } else {
            say(b"another process's x87 pointers", &seen);
            ok = false;
        }
    }
    let status = wait(other);
    if status != 0 {
        say(b"the other process", &[status]);
    }
    ok && status == 0
}

/// [`floating_point`]'s other process, for longer than the first needs. 0 when what it had was always
/// its own, and its addresses were in the x87 pointers when nobody took the CPU meanwhile.
fn other_process() -> usize {
    let tcb = &OTHER_TCB as *const AtomicU64 as usize;
    OTHER_TCB.store(tcb as u64, Ordering::Relaxed);
    if syscall3(SYS___SET_TCB, tcb, 0, 0) != (0, false) {
        return 1;
    }
    let mine = fx_pattern(0xc3);
    let mut got = fx_control(0);
    let mut pointed = false;
    let start = now();
    while now() - start < 1_000_000_000 {
        init_fx_round(&mine, &mut got, init_x87_spin);
        if !fx_same(b"x87 and SSE after interrupts", &mine.0, &got.0) {
            return 2;
        }
        if tls_register() != tcb {
            return 3;
        }
        pointed |= x87_pointers(&got.0)[0] != 0;
    }
    if pointed { 0 } else { 4 }
}

/// What wait4(2) says of the end of the child `pid`; all ones when it says nothing.
fn wait(pid: usize) -> u64 {
    let mut status = 0u32;
    let at = &mut status as *mut u32 as usize;
    if syscall3(SYS_WAIT4, pid, at, 0) == (pid, false) {
        status.into()
    } else {
        u64::MAX
    }
}

/// `f(arg)` in a child, and what [`wait`] says of its end. It leaves no core, since nothing is written
/// to the root: the kernel looks for a place and goes on.
fn child(f: extern "C" fn(usize), arg: usize) -> u64 {
    match syscall3(SYS_FORK, 0, 0, 0) {
        (0, false) => {
            f(arg);
            exit(0)
        }
        (pid, false) => wait(pid),
        _ => u64::MAX,
    }
}

/// What the kernel makes of each thing that a program may not do: the signal that OpenBSD has for it,
/// to the process that did it, and no other end.
pub fn traps() -> bool {
    let text = init_syscall as *const () as usize;
    let data = &FRESH as *const [Page; 2] as usize;
    // A system call in a page that is not the executable's: mov $SYS_getpid,%eax; syscall; ret.
    let Some(page) = map(0, 1) else { return false };
    let code = [0xb8, SYS_GETPID as u8, 0, 0, 0, 0x0f, 0x05, 0xc3];
    let mut ok = poke(page, &code);
    ok &= syscall3(SYS_MPROTECT, page, PAGE_SIZE, PROT_READ_EXEC) == (0, false);

    let cases: [(&[u8], extern "C" fn(usize), usize, usize); 19] = [
        (b"a division by zero", init_divide, 0, SIGFPE),
        (b"an x87 division by zero", init_x87_divide, 0, SIGFPE),
        (b"a breakpoint", init_int3, 0, SIGTRAP),
        (b"a step", init_step, 0, SIGTRAP),
        (b"no instruction", init_ud2, 0, SIGILL),
        (b"a privileged instruction", init_hlt, 0, SIGSEGV),
        (b"an interrupt by software", init_int80, 0, SIGSEGV),
        (b"an i/o port", init_in, 0, SIGSEGV),
        (b"a read of page 0", init_read, 0, SIGSEGV),
        (b"a read of the kernel", init_read, KERNEL, SIGSEGV),
        (b"a read of no address", init_read, NON_CANONICAL, SIGSEGV),
        (b"a write to its text", init_write, text, SIGSEGV),
        (b"a jump to its data", init_jump, data, SIGSEGV),
        (b"a jump to the kernel", init_jump, KERNEL, SIGSEGV),
        (b"a jump to no address", init_jump, NON_CANONICAL, SIGSEGV),
        (
            b"a push to no address",
            init_push_on,
            NON_CANONICAL,
            SIGSEGV,
        ),
        (
            b"a call on no stack",
            init_syscall_on,
            NON_CANONICAL,
            SIGSEGV,
        ),
        (b"a call not pinned", init_unpinned, 0, SIGABRT),
        (b"a call from its data", init_jump, page, SIGABRT),
    ];
    for (what, f, arg, signal) in cases {
        let status = child(f, arg);
        if status != signal as u64 {
            say(what, &[status, signal as u64]);
            ok = false;
        }
    }
    ok
}

/// `sysarch(2)`'s `AMD64_IOPL`: the ports are the program's, and its children's, from the call that
/// asks for them to the one that gives them back.
pub fn ports() -> bool {
    let sysarch = |op, args| syscall3(SYS_SYSARCH, op, args, 0);
    let (on, off) = (1i32, 0i32);
    let mut ok = sysarch(AMD64_IOPL, &on as *const i32 as usize) == (0, false);
    ok &= child(init_in, 0) == 0;
    ok &= sysarch(AMD64_IOPL, &off as *const i32 as usize) == (0, false);
    ok &= child(init_in, 0) == SIGSEGV as u64;
    ok &= sysarch(AMD64_IOPL, KERNEL) == (EFAULT, true);
    ok && sysarch(99, 0) == (EINVAL, true)
}
