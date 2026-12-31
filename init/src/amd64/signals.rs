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

//! What a program sees of its signals on amd64: [`frames`], [`faults`], [`calls`], [`broken_frames`]
//! and [`core_file`].
//!
//! One handler, `init_handler` in assembly and [`on_signal`] in Rust, serves them all. It keeps what it
//! was given ([`LOG`]), looks at the registers it begins with, does what [`ACT`] says, and then leaves
//! every register of the processor with a value of its own, which the program must not find afterwards.

use core::arch::global_asm;
use core::sync::atomic::{AtomicU64, Ordering};

use super::{
    EVERY_FLAG, FLAGS, FRESH, FX_SIZE, Fx, NON_CANONICAL, PSL_C, PSL_USERSET, R11, RAX, RCX, RDI,
    RSI, Regs, SIGFPE, SIGILL, SIGSEGV, SIGTRAP, called, child, fx_control, fx_pattern, fx_same,
    init_divide, init_fx_round, init_hlt, init_in, init_int3, init_int80, init_jump, init_push_on,
    init_read, init_round, init_sleep, init_spin, init_step, init_syscall, init_ud2, init_write,
    init_x87_divide, now, pattern, same, wait, x87_pointers,
};
use super::{
    init_handler, init_has_xsave, init_kill, init_sse_divide, init_ymm_clear, init_ymm_round,
};
use crate::{
    EINTR, ITIMER_REAL, KERNEL, O_RDONLY, PAGE_SIZE, SIGALRM, SIGUSR1, SYS_CHDIR, SYS_CLOSE,
    SYS_FORK, SYS_GETPID, SYS_KILL, SYS_LSEEK, SYS_MMAP, SYS_MUNMAP, SYS_OPEN, SYS_READ,
    SYS_SETITIMER, SYS_SIGACTION, SYS_SIGPROCMASK, Sigaction, exit, map, peek, pipe, poke, say,
    syscall3, syscall6, write,
};

/// `SYS_unlink`, `SYS_mount`, `SYS_unmount`, `SYS_sigreturn` and `SYS_sigaltstack`.
const SYS_UNLINK: usize = 10;
const SYS_MOUNT: usize = 21;
const SYS_UNMOUNT: usize = 22;
const SYS_SIGRETURN: usize = 103;
const SYS_SIGALTSTACK: usize = 288;
/// `SIGKILL`, `SIGBUS` and `SIGUSR2`.
const SIGKILL: usize = 9;
const SIGBUS: usize = 10;
const SIGUSR2: usize = 31;
/// What wait4(2) adds to the signal of a process that left a core.
const WCOREFLAG: u64 = 0x80;

/// `SA_ONSTACK`, `SA_RESTART` and `SA_SIGINFO`.
const SA_ONSTACK: i32 = 0x1;
const SA_RESTART: i32 = 0x2;
const SA_SIGINFO: i32 = 0x40;
/// `SS_DISABLE`.
const SS_DISABLE: i32 = 0x4;

/// The trap flag, the I/O privilege level, the interrupt, nested task and resume flags, virtual-8086
/// mode, and the flags that a handler does not begin with: the trap flag, the direction flag, virtual-8086 mode
/// and alignment check.
const PSL_T: u64 = 0x100;
const PSL_IOPL: u64 = 0x3000;
const PSL_I: u64 = 0x200;
const PSL_NT: u64 = 0x4000;
const PSL_RF: u64 = 0x1_0000;
const PSL_VM: u64 = 0x2_0000;
const NOT_IN_A_HANDLER: u64 = PSL_T | 0x400 | PSL_VM | 0x4_0000;

/// The code and data segments that a program runs with.
const UCODE: u64 = 0x23;
const UDATA: u64 = 0x1b;

/// `struct sigcontext` in words, and where it has what is not a register of [`Regs`].
type Frame = [u64; 29];
const SC_RAX: usize = 14;
const SC_GS: usize = 15;
const SC_DS: usize = 18;
const SC_RIP: usize = 21;
const SC_CS: usize = 22;
const SC_FLAGS: usize = 23;
const SC_RSP: usize = 24;
const SC_SS: usize = 25;
const SC_FPSTATE: usize = 26;
const SC_MASK: usize = 27;
const SC_COOKIE: usize = 28;
/// Where `struct sigcontext`, and `struct reg` too, has each register of [`Regs`] but the flags.
const PLACES: [usize; 15] = [14, 13, 3, 2, 1, 0, 12, 4, 5, 6, 7, 8, 9, 10, 11];

/// `siginfo_t` in words: the signal and the code, the errno, the address (or the sender's pid and
/// uid), the trap, and nothing.
type Info = [u64; 17];

/// What the handler does ([`ACT`]'s first word): nothing; sends itself its own signal, the first time;
/// has another signal's handler run on top; writes the second number in the word of the context that
/// the first is, or flips its bits there; writes it so far into the extended state; goes back to where
/// the call that faulted came from; takes the trap flag off; says by its end whether the signal is
/// [`WANTED`]; clears the upper halves of the processor's vectors; calls sigreturn(2) itself;
/// returns on the first context that it was given; or leaves in [`STATE_WORD`] the word so far into the
/// extended state.
const GO_ON: u64 = 0;
const AGAIN: u64 = 1;
const NEST: u64 = 2;
const PUT: u64 = 3;
const FLIP: u64 = 4;
const PUT_STATE: u64 = 5;
const RETURN: u64 = 6;
const NO_STEP: u64 = 7;
const JUDGE: u64 = 8;
const CLEAR_YMM: u64 = 9;
const CALL_SIGRETURN: u64 = 10;
const RETURN_ON_FIRST: u64 = 11;
const READ_STATE: u64 = 12;
/// The status of a process whose signal was the one of [`WANTED`].
const JUDGED: usize = 42;

/// `T_ARITHTRAP` and `T_XMM`, the x87 unit's exceptions and those of SSE; and with division by zero
/// not masked, the low byte of the one's control word and the other's `%mxcsr`.
const T_ARITHTRAP: u64 = 2;
const T_XMM: u64 = 19;
const X87_DIVIDE: u8 = 0x7b;
const SSE_DIVIDE: u32 = 0x1d80;

/// What the handler was given: its context, its `siginfo_t`, and the address of the context.
struct Arrival {
    frame: [AtomicU64; 29],
    info: [AtomicU64; 17],
    at: AtomicU64,
}

/// The first two arrivals since [`expect`], how many there were, and how many did not begin as a
/// handler does.
static LOG: [Arrival; 2] = [const {
    Arrival {
        frame: [const { AtomicU64::new(0) }; 29],
        info: [const { AtomicU64::new(0) }; 17],
        at: AtomicU64::new(0),
    }
}; 2];
static ARRIVED: AtomicU64 = AtomicU64::new(0);
static WRONG: AtomicU64 = AtomicU64::new(0);
/// Those that interrupted a read(2) which was to be made again.
static RESTARTED: AtomicU64 = AtomicU64::new(0);
/// What the handler does, and what it does it with.
static ACT: [AtomicU64; 3] = [const { AtomicU64::new(GO_ON) }; 3];
/// The signal, the code, the trap and the address that [`JUDGE`] wants.
static WANTED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
/// The word that [`READ_STATE`] read.
static STATE_WORD: AtomicU64 = AtomicU64::new(0);
/// Where the handler returns when it is not where it was called: a context, whose place under it holds
/// what a call pushes.
static RETURN_ON: AtomicU64 = AtomicU64::new(0);
/// The alternate stack.
static ALTERNATE: AtomicU64 = AtomicU64::new(0);
const ALTERNATE_PAGES: usize = 8;
/// What [`init_kill`] calls kill(2) with.
static TARGET: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];

// `init_handler(sig, info, context)`: the floating point registers, the flags and the stack pointer it
// begins with, for `on_signal`; then everything that it may change is changed (the nested task's flag
// it may not), and it returns to the signal page, on the stack it came by or on `RETURN_ON`.
global_asm!(
    ".globl init_handler",
    "init_handler:",
    "push rbp",
    "mov rbp, rsp",
    "pushfq",
    "pop rax",
    "and rsp, -64",
    "sub rsp, {room}",
    "fxsave64 [rsp]",
    "fnstenv [rsp + 512]",
    "fldcw word ptr [rsp]",
    "mov [rsp + {fx}], rax",
    "lea rax, [rbp + 8]",
    "mov [rsp + {fx} + 8], rax",
    "mov rcx, rsp",
    "lea r8, [rsp + {fx}]",
    "call {on_signal}",
    "mov r9, [rsp + {fx}]",
    "and r9d, {nested}",
    "or r9, {flags}",
    "mov rcx, [rbp + 8]",
    "lea rdx, [rbp + 16]",
    "mov rax, [rip + {return_on}]",
    "test rax, rax",
    "cmovz rax, rdx",
    "mov rsp, rax",
    "push rcx",
    "push 0x5f80",
    "ldmxcsr dword ptr [rsp]",
    "mov dword ptr [rsp], 0x27f",
    "fldcw word ptr [rsp]",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7",
    "pcmpeqd mm\\n, mm\\n",
    ".endr",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
    "pcmpeqd xmm\\n, xmm\\n",
    ".endr",
    "mov [rsp], r9",
    "movabs rax, 0x5555555555555555",
    ".irp reg, rbx, rcx, rdx, rsi, rdi, rbp, r8, r9, r10, r11, r12, r13, r14, r15",
    "mov \\reg, rax",
    ".endr",
    "popfq",
    "ret",
    room = const 640,
    fx = const FX_SIZE,
    nested = const PSL_NT,
    flags = const EVERY_FLAG & !PSL_NT,
    on_signal = sym on_signal,
    return_on = sym RETURN_ON,
);

// `init_kill`: kill(2) with `TARGET`. `init_sse_divide`: 1 / 0 with the exception not masked.
//
// `init_has_xsave()`: whether the kernel has the processor save the extended state by XSAVE.
// `init_ymm_round(event)`: `event` with the sixteen vectors of AVX at a known value: 0 when it is
// there afterwards, 1 when it is not, 2 without AVX. `init_ymm_clear`: they are 0.
global_asm!(
    ".globl init_kill",
    "init_kill:",
    "mov eax, {kill}",
    "mov rdi, [rip + {target}]",
    "mov rsi, [rip + {target} + 8]",
    "jmp init_syscall",
    //
    ".globl init_sse_divide",
    "init_sse_divide:",
    "push {sse_divide}",
    "ldmxcsr dword ptr [rsp]",
    "mov eax, 1",
    "cvtsi2ss xmm0, eax",
    "xorps xmm1, xmm1",
    "divss xmm0, xmm1",
    "pop rax",
    "ret",
    //
    ".globl init_has_xsave",
    "init_has_xsave:",
    "push rbx",
    "mov eax, 1",
    "xor ecx, ecx",
    "cpuid",
    "xor eax, eax",
    "bt ecx, 27",
    "setc al",
    "pop rbx",
    "ret",
    //
    ".globl init_ymm_round",
    "init_ymm_round:",
    "push rbx",
    "push rdi",
    "sub rsp, 40",
    "mov eax, 1",
    "xor ecx, ecx",
    "cpuid",
    "and ecx, 0x18000000",
    "cmp ecx, 0x18000000",
    "jne 3f",
    "xor ecx, ecx",
    "xgetbv",
    "and eax, 6",
    "cmp eax, 6",
    "jne 3f",
    "movabs rax, 0x3c5a69960ff01234",
    "mov [rsp], rax",
    "not rax",
    "mov [rsp + 8], rax",
    "rol rax, 12",
    "mov [rsp + 16], rax",
    "not rax",
    "mov [rsp + 24], rax",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
    "vmovups ymm\\n, ymmword ptr [rsp]",
    ".endr",
    "call [rsp + 40]",
    ".irp n, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
    "vxorps ymm\\n, ymm\\n, ymmword ptr [rsp]",
    ".endr",
    ".irp n, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15",
    "vorps ymm0, ymm0, ymm\\n",
    ".endr",
    "xor eax, eax",
    "vptest ymm0, ymm0",
    "setnz al",
    "vzeroupper",
    "2:",
    "add rsp, 48",
    "pop rbx",
    "ret",
    "3:",
    "mov eax, 2",
    "jmp 2b",
    //
    ".globl init_ymm_clear",
    "init_ymm_clear:",
    "vzeroall",
    "ret",
    kill = const SYS_KILL,
    sse_divide = const SSE_DIVIDE,
    target = sym TARGET,
);

/// The handler in Rust. `fx` and `begin` are what `init_handler` found: the floating point registers, the
/// flags, and the stack pointer.
extern "C" fn on_signal(
    sig: usize,
    info: Option<&Info>,
    sc: &mut Frame,
    fx: &Fx,
    begin: &[u64; 2],
) {
    let n = ARRIVED.fetch_add(1, Ordering::Relaxed);
    let at = sc.as_ptr() as u64;
    if let Some(log) = usize::try_from(n).ok().and_then(|n| LOG.get(n)) {
        store(&log.frame, sc);
        store(&log.info, info.unwrap_or(&[0; 17]));
        log.at.store(at, Ordering::Relaxed);
    }
    if sc[SC_RIP] == init_syscall as *const () as u64 && sc[SC_RAX] == SYS_READ as u64 {
        RESTARTED.fetch_add(1, Ordering::Relaxed);
    }

    // A handler begins with the state of a new program, on a stack that a call left. After an
    // exception of the x87 unit or of SSE, the control word is the one that let it come: those of
    // `init_x87_divide` and `init_sse_divide`; but where the kernel saves by `xsaves`, whose state is
    // in the compact form, it is a new program's then too.
    let trap = match info.map_or(0, |info| info[3]) {
        T_ARITHTRAP | T_XMM if compact(sc[SC_FPSTATE]) => 0,
        trap => trap,
    };
    let mut start = fx_control(if trap == T_XMM { SSE_DIVIDE } else { 0x1f80 });
    if trap == T_ARITHTRAP {
        start.0[0] = X87_DIVIDE;
    }
    let mut ok = fx_same(b"x87 and SSE in a handler", &start.0, &fx.0);
    ok &= x87_pointers(&fx.0) == [0, 0];
    ok &= begin[0] & (NOT_IN_A_HANDLER | PSL_USERSET) == PSL_USERSET;
    ok &= begin[1] == at - 8 && at.is_multiple_of(16);
    if !ok {
        say(b"a handler's start", &[sig as u64, begin[0], begin[1], at]);
        WRONG.fetch_add(1, Ordering::Relaxed);
    }

    let [act, a, b] = [0, 1, 2].map(|i| ACT[i].load(Ordering::Relaxed));
    let word = sc.get_mut(a as usize);
    match act {
        AGAIN if n == 0 => {
            init_kill(0);
        }
        NEST if sig == SIGUSR1 => {
            if !round_a_kill(0x4e, SIGUSR2) {
                WRONG.fetch_add(1, Ordering::Relaxed);
            }
        }
        PUT if sig == SIGUSR1 => {
            if let Some(word) = word {
                *word = b;
                log_word(a as usize, b);
            }
        }
        FLIP => {
            if let Some(word) = word {
                *word ^= b;
            }
        }
        PUT_STATE => {
            if !poke((sc[SC_FPSTATE] + a) as usize, &b.to_le_bytes()) {
                exit(97)
            }
        }
        RETURN => {
            let to = peek::<8>(sc[SC_RSP] as usize).map_or(0, u64::from_le_bytes);
            sc[SC_RIP] = to;
            sc[SC_RSP] += 8;
        }
        NO_STEP => sc[SC_FLAGS] &= !PSL_T,
        // The address that the program was sent to, and every register as it was then.
        PUT => exit(usize::from(
            !(sig == SIGSEGV && a >= SC_RIP as u64 && same_program(&load(&LOG[0].frame), sc)),
        )),
        JUDGE => exit(if ok && wanted(sc, info) { JUDGED } else { 1 }),
        CLEAR_YMM => init_ymm_clear(0),
        READ_STATE => STATE_WORD.store(state_word(sc[SC_FPSTATE] + a), Ordering::Relaxed),
        CALL_SIGRETURN => {
            syscall6(SYS_SIGRETURN, [at as usize, 0, 0, 0, 0, 0]);
        }
        RETURN_ON_FIRST if n == 1 => {
            RETURN_ON.store(LOG[0].at.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        _ => {}
    }
}

/// The word of an extended state at `at`; all ones when it cannot be read.
fn state_word(at: u64) -> u64 {
    peek::<8>(at as usize).map_or(!0, u64::from_le_bytes)
}

/// Whether the extended state at `fpstate` is in the compact form, which the second word of its header
/// says, where there is a header.
fn compact(fpstate: u64) -> bool {
    init_has_xsave() != 0 && state_word(fpstate + 512 + 8) >> 63 != 0
}

/// `from` in `to`.
fn store(to: &[AtomicU64], from: &[u64]) {
    for (to, from) in to.iter().zip(from) {
        to.store(*from, Ordering::Relaxed);
    }
}

/// The words of `from`.
fn load<const N: usize>(from: &[AtomicU64; N]) -> [u64; N] {
    core::array::from_fn(|i| from[i].load(Ordering::Relaxed))
}

/// The first context's word `at` is `value`, for what comes after it.
fn log_word(at: usize, value: u64) {
    if let Some(word) = LOG[0].frame.get(at) {
        word.store(value, Ordering::Relaxed);
    }
}

/// Whether two contexts are of a program with the same registers, segments, address and stack.
fn same_program(want: &Frame, got: &Frame) -> bool {
    let mut ok = true;
    for i in (0..SC_GS).chain(SC_RIP..=SC_SS) {
        let mask = if i == SC_FLAGS { !PSL_RF } else { !0 };
        if (want[i] ^ got[i]) & mask != 0 {
            say(b"a word of the next context", &[i as u64, want[i], got[i]]);
            ok = false;
        }
    }
    ok
}

/// Whether the signal is the one of [`WANTED`]. An address of all ones is the instruction's.
fn wanted(sc: &Frame, info: Option<&Info>) -> bool {
    let [sig, code, trap, at] = load(&WANTED);
    let at = if at == u64::MAX { sc[SC_RIP] } else { at };
    let mut want = [0; 17];
    want[..4].copy_from_slice(&[sig | code << 32, 0, at, trap]);
    info.is_some_and(|got| info_same(&want, got))
}

/// Whether `got` is `want`, saying the words that are not.
fn info_same(want: &Info, got: &Info) -> bool {
    let mut ok = true;
    for (i, (want, got)) in want.iter().zip(got).enumerate() {
        if want != got {
            say(b"a word of the siginfo", &[i as u64, *want, *got]);
            ok = false;
        }
    }
    ok
}

/// What the handler does from now on, with nothing of what it did before.
fn expect(act: u64, a: u64, b: u64) {
    store(&ACT, &[act, a, b]);
    ARRIVED.store(0, Ordering::Relaxed);
    WRONG.store(0, Ordering::Relaxed);
    RETURN_ON.store(0, Ordering::Relaxed);
}

/// Whether the handler ran `n` times since [`expect`], each as it should.
fn arrived(n: u64) -> bool {
    let got = ARRIVED.load(Ordering::Relaxed);
    if got != n {
        say(b"signals that arrived", &[n, got]);
    }
    got == n && WRONG.load(Ordering::Relaxed) == 0
}

/// `sigaction(2)`: `init_handler` for `sig`, with a `siginfo_t` and `flags`.
fn handle(sig: usize, flags: i32) -> bool {
    action(sig, init_handler as *const () as usize, SA_SIGINFO | flags)
}

/// `sigaction(2)`.
fn action(sig: usize, sa_handler: usize, sa_flags: i32) -> bool {
    let sa = Sigaction {
        sa_handler,
        sa_mask: 0,
        sa_flags,
    };
    syscall3(SYS_SIGACTION, sig, &sa as *const Sigaction as usize, 0) == (0, false)
}

/// The alternate stack, for good: what is mapped after it is not.
fn alternate_stack() -> bool {
    let len = ALTERNATE_PAGES * PAGE_SIZE;
    let Some(at) = map(0, ALTERNATE_PAGES + 1) else {
        return false;
    };
    ALTERNATE.store(at as u64, Ordering::Relaxed);
    let ss = [at, len, 0];
    syscall3(SYS_MUNMAP, at + len, PAGE_SIZE, 0) == (0, false)
        && syscall3(SYS_SIGALTSTACK, ss.as_ptr() as usize, 0, 0) == (0, false)
}

/// Whether the address is of the alternate stack.
fn on_alternate(at: u64) -> bool {
    at.wrapping_sub(ALTERNATE.load(Ordering::Relaxed)) < (ALTERNATE_PAGES * PAGE_SIZE) as u64
}

/// The process's number, and `sig`, for [`init_kill`].
fn aim(sig: usize) {
    let (pid, _) = syscall3(SYS_GETPID, 0, 0, 0);
    store(&TARGET, &[pid as u64, sig as u64]);
}

/// What a kill(2) of itself leaves of the registers `before`, when its signal was delivered on the
/// way out of the call: `%r11` has the flags that the call was made with.
fn after_a_kill(before: &Regs) -> Regs {
    let mut want = *before;
    let [pid, sig] = load(&TARGET);
    want[RDI] = pid;
    want[RSI] = sig;
    called(&mut want, 0);
    want[R11] = before[FLAGS];
    want
}

/// `sig` sent to itself with every register at the values of `n`, all there afterwards.
fn round_a_kill(n: u64, sig: usize) -> bool {
    aim(sig);
    let before = pattern(n, EVERY_FLAG);
    let mut got = [0; 16];
    init_round(&before, &mut got, init_kill);
    same(b"register after a signal", &after_a_kill(&before), &got)
}

/// Whether the first context has the registers `want`, and the rest as the kernel writes it: the
/// segments of a program, no word that it does not fill, the state on its boundary, and all of it below
/// the red zone of the program's stack.
fn context_ok(want: &Regs, on_stack: bool) -> bool {
    let got = load(&LOG[0].frame);
    let mut ok = true;
    for (i, at) in PLACES.into_iter().enumerate() {
        if got[at] != want[i] {
            say(b"a register of the context", &[i as u64, want[i], got[at]]);
            ok = false;
        }
    }
    ok &= got[SC_FLAGS] & !PSL_RF == want[FLAGS];
    ok &= got[SC_GS..=SC_DS] == [0; 4] && got[SC_CS] == UCODE && got[SC_SS] == UDATA;
    ok &= got[SC_MASK] == 0 && got[SC_COOKIE] != 0;

    let at = LOG[0].at.load(Ordering::Relaxed);
    ok &= got[SC_FPSTATE].is_multiple_of(16) && got[SC_FPSTATE] == at + 240 + 144;
    ok &= on_alternate(at) == on_stack;
    ok &= on_stack || got[SC_FPSTATE] + 512 <= got[SC_RSP] - 128;
    if !ok {
        say(b"a context", &[at, got[SC_FPSTATE], got[SC_RSP]]);
        say(
            b"its flags, segments and mask",
            &[got[SC_FLAGS], got[SC_CS], got[SC_SS], got[SC_MASK]],
        );
    }
    ok
}

/// A handler's frame, on the program's stack and on the alternate one: what the handler is given, and
/// that the program has every register afterwards, whatever the handler did with them. The signal is
/// one that the program sends itself; one more that comes as the handler returns; another's on top;
/// and those of a timer, which come between any two instructions.
pub fn frames() -> bool {
    let mut ok = alternate_stack();
    for flags in [0, SA_ONSTACK] {
        ok &= handle(SIGUSR1, flags) && handle(SIGUSR2, flags) && handle(SIGALRM, flags);
        for (n, act, times) in [(0x40, GO_ON, 1), (0x41, AGAIN, 2), (0x42, NEST, 2)] {
            expect(act, 0, 0);
            let before = pattern(n, EVERY_FLAG);
            let mut got = [0; 16];
            aim(SIGUSR1);
            let want = after_a_kill(&before);
            init_round(&before, &mut got, init_kill);
            ok &= same(b"register after its signal", &want, &got);
            ok &= arrived(times) && context_ok(&want, flags != 0);

            // SI_USER, which says no more.
            let mut info = [0; 17];
            info[0] = SIGUSR1 as u64;
            ok &= info_same(&info, &load(&LOG[0].info));
        }
        // The nested one's is below the first, on the same stack.
        let [first, second] = [0, 1].map(|i: usize| LOG[i].at.load(Ordering::Relaxed));
        ok &= second < first && on_alternate(second) == (flags != 0);

        let mine = fx_pattern(0x69);
        let mut got = fx_control(0);
        expect(GO_ON, 0, 0);
        aim(SIGUSR1);
        init_fx_round(&mine, &mut got, init_kill);
        ok &= arrived(1) && fx_same(b"x87 and SSE after a signal", &mine.0, &got.0);

        // The handler clears the vectors of a processor that has them, and only then.
        expect(GO_ON, 0, 0);
        if init_ymm_round(init_kill) != 2 {
            expect(CLEAR_YMM, 0, 0);
            ok &= init_ymm_round(init_kill) == 0 && arrived(1);
        }
        ok &= alarms();
    }
    ok
}

/// [`frames`]' timer: a signal every hundredth of a second, for three tenths, in a loop that has the
/// registers at known values, and then the floating point ones.
fn alarms() -> bool {
    expect(GO_ON, 0, 0);
    let timer = |us: i64| {
        let itv = [0, us, 0, us];
        syscall3(SYS_SETITIMER, ITIMER_REAL, itv.as_ptr() as usize, 0) == (0, false)
    };
    let mut ok = timer(10_000);
    let start = now();
    let mut n = 0x50;
    while now() - start < 300_000_000 {
        let want = pattern(n, EVERY_FLAG);
        let mut got = [0; 16];
        init_round(&want, &mut got, init_spin);
        ok &= same(b"register after a timer's signals", &want, &got);

        let mine = fx_pattern(n as u8);
        let mut got = fx_control(0);
        init_fx_round(&mine, &mut got, init_spin);
        ok &= fx_same(b"x87 and SSE after a timer's signals", &mine.0, &got.0);
        n += 1;
    }
    ok &= timer(0);
    ok & (ARRIVED.load(Ordering::Relaxed) > 0 && WRONG.load(Ordering::Relaxed) == 0)
}

/// The signal of each trap, with its code, its trap number and its address, on both stacks; and the
/// program's registers when the handler goes back to where the instruction was called from.
pub fn faults() -> bool {
    let text = init_syscall as *const () as usize;
    let data = &FRESH as *const [super::Page; 2] as usize;
    let of = |f: extern "C" fn(usize)| f as *const () as u64;

    // What, how, with what, the signal, its code, the trap, the address; and where the program is then,
    // if that is not the address: 0 is anywhere.
    type Fault<'a> = (&'a [u8], extern "C" fn(usize), usize, [u64; 3], u64, u64);
    const ILL: u64 = SIGILL as u64;
    const TRAP: u64 = SIGTRAP as u64;
    const SEGV: u64 = SIGSEGV as u64;
    let k = KERNEL as u64;
    let cases: [Fault<'_>; 12] = [
        // ILL_PRVOPC, T_PRIVINFLT.
        (
            b"no instruction",
            init_ud2,
            0,
            [ILL, 5, 0],
            of(init_ud2),
            of(init_ud2),
        ),
        // TRAP_BRKPT, T_BPTFLT and T_TRCTRAP: the address is the next instruction's.
        (
            b"a breakpoint",
            init_int3,
            0,
            [TRAP, 1, 1],
            of(init_int3) + 1,
            of(init_int3) + 1,
        ),
        (b"a step", init_step, 0, [TRAP, 1, 5], 0, 0),
        // SEGV_MAPERR, T_PROTFLT.
        (
            b"a privileged instruction",
            init_hlt,
            0,
            [SEGV, 1, 4],
            of(init_hlt),
            of(init_hlt),
        ),
        (
            b"an interrupt by software",
            init_int80,
            0,
            [SEGV, 1, 4],
            of(init_int80),
            of(init_int80),
        ),
        (
            b"an i/o port",
            init_in,
            0,
            [SEGV, 1, 4],
            of(init_in),
            of(init_in),
        ),
        (
            b"a read of no address",
            init_read,
            NON_CANONICAL,
            [SEGV, 1, 4],
            of(init_read),
            of(init_read),
        ),
        // SEGV_MAPERR and SEGV_ACCERR, T_PAGEFLT.
        (
            b"a read of page 0",
            init_read,
            8,
            [SEGV, 1, 6],
            8,
            of(init_read),
        ),
        (
            b"a read of the kernel",
            init_read,
            KERNEL,
            [SEGV, 1, 6],
            k,
            of(init_read),
        ),
        (
            b"a write to its text",
            init_write,
            text,
            [SEGV, 2, 6],
            text as u64,
            of(init_write),
        ),
        (
            b"a jump to its data",
            init_jump,
            data,
            [SEGV, 2, 6],
            data as u64,
            data as u64,
        ),
        (
            b"a jump to the kernel",
            init_jump,
            KERNEL,
            [SEGV, 1, 6],
            k,
            k,
        ),
    ];
    let mut ok = true;
    for flags in [0, SA_ONSTACK] {
        for sig in [SIGILL, SIGTRAP, SIGSEGV, SIGFPE, SIGBUS] {
            ok &= handle(sig, flags);
        }
        for (what, event, arg, [sig, code, trap], addr, rip) in cases {
            // What is not refused but reported afterwards goes on by itself.
            let act = match (sig, trap) {
                (TRAP, 5) => NO_STEP,
                (TRAP, _) => GO_ON,
                _ => RETURN,
            };
            expect(act, 0, 0);
            let mut before = pattern(0x60 + trap, EVERY_FLAG);
            before[RDI] = arg as u64;
            let mut got = [0; 16];
            init_round(&before, &mut got, event);

            let sc = load(&LOG[0].frame);
            let mut good = same(what, &before, &got) && arrived(1);
            good &= rip == 0 || sc[SC_RIP] == rip;
            let at = if addr == 0 { sc[SC_RIP] } else { addr };
            let mut info = [0; 17];
            info[0] = sig | code << 32;
            // A SIGTRAP says no more.
            if sig != TRAP {
                info[2..4].copy_from_slice(&[at, trap]);
            }
            good &= info_same(&info, &load(&LOG[0].info));
            if !good {
                say(what, &[sc[SC_RIP], rip]);
            }
            ok &= good;
        }
        ok &= last_faults(flags != 0);
    }
    ok
}

/// [`faults`]' other half: those after which there is nowhere to go back to, each in a child.
fn last_faults(alternate: bool) -> bool {
    let past_the_end = past_the_file();
    let instruction = u64::MAX;
    const FPE: u64 = SIGFPE as u64;
    const SEGV: u64 = SIGSEGV as u64;
    type Fault<'a> = (&'a [u8], extern "C" fn(usize), usize, [u64; 4], bool);
    let cases: [Fault<'_>; 7] = [
        // FPE_INTDIV, T_DIVIDE; FPE_FLTDIV, T_ARITHTRAP and T_XMM.
        (
            b"a division by zero",
            init_divide,
            0,
            [FPE, 1, 8, instruction],
            false,
        ),
        (
            b"an x87 division by zero",
            init_x87_divide,
            0,
            [FPE, 3, T_ARITHTRAP, instruction],
            false,
        ),
        (
            b"an SSE division by zero",
            init_sse_divide,
            0,
            [FPE, 3, T_XMM, instruction],
            false,
        ),
        // BUS_OBJERR, T_PAGEFLT.
        (
            b"a read past the file",
            init_read,
            past_the_end,
            [SIGBUS as u64, 3, 6, past_the_end as u64],
            false,
        ),
        // SEGV_MAPERR, T_PROTFLT.
        (
            b"a jump to no address",
            init_jump,
            NON_CANONICAL,
            [SEGV, 1, 4, instruction],
            false,
        ),
        // The stack is gone: only the alternate one holds a frame. SEGV_ACCERR of the check that the
        // stack is one, which is not a trap's: over the last word of the lower half, and over the text.
        (
            b"a push to the last word",
            init_push_on,
            NON_CANONICAL,
            [SEGV, 2, 0, instruction],
            true,
        ),
        (
            b"a push over the text",
            init_push_on,
            0x40_1000,
            [SEGV, 2, 0, instruction],
            true,
        ),
    ];
    let mut ok = past_the_end != 0;
    for (what, event, arg, want, no_stack) in cases {
        expect(JUDGE, 0, 0);
        store(&WANTED, &want);
        // A handler that has nowhere for its frame: the process ends by SIGILL.
        let end = if no_stack && !alternate {
            SIGILL as u64
        } else {
            (JUDGED as u64) << 8
        };
        let status = child(event, arg);
        if status == 0 && want[2] == T_XMM {
            // QEMU's own processor has none of SSE's exceptions: the program goes on.
            ok &= write(1, b"init: no SSE exceptions\n").is_ok();
        } else if status != end {
            say(what, &[status, end]);
            ok = false;
        }
    }
    ok
}

/// The address of a page mapped past the end of `/sbin/init`; 0 when it cannot be had.
fn past_the_file() -> usize {
    static AT: AtomicU64 = AtomicU64::new(0);
    /// `PROT_READ`, `MAP_PRIVATE` and `SEEK_END`.
    const PROT_READ: usize = 1;
    const MAP_PRIVATE: usize = 2;
    const SEEK_END: usize = 2;
    let at = AT.load(Ordering::Relaxed);
    if at != 0 {
        return at as usize;
    }
    let (fd, _) = syscall3(SYS_OPEN, c"/sbin/init".as_ptr() as usize, O_RDONLY, 0);
    let (size, failed) = syscall3(SYS_LSEEK, fd, 0, SEEK_END);
    let end = size.next_multiple_of(PAGE_SIZE);
    let args = [0, end + PAGE_SIZE, PROT_READ, MAP_PRIVATE, fd, 0];
    let (base, refused) = syscall6(SYS_MMAP, args);
    let _ = syscall3(SYS_CLOSE, fd, 0, 0);
    if failed || refused {
        return 0;
    }
    AT.store((base + end) as u64, Ordering::Relaxed);
    base + end
}

/// A read(2) of an empty pipe that a signal finds asleep: it answers `EINTR`, or, for a handler with
/// `SA_RESTART`, is made again with the registers it was made with, and then gets its byte.
pub fn calls() -> bool {
    let Some([r, w]) = pipe(None) else {
        return false;
    };
    let mut byte = 0u8;
    let mut before = pattern(0x70, EVERY_FLAG);
    before[RAX] = SYS_READ as u64;
    before[RDI] = r as u64;
    before[RSI] = &raw mut byte as u64;
    before[super::RDX] = 1;
    let mut ok = true;
    for restart in [false, true] {
        ok &= handle(SIGUSR1, if restart { SA_RESTART } else { 0 });
        expect(GO_ON, 0, 0);
        RESTARTED.store(0, Ordering::Relaxed);
        aim(SIGUSR1);
        let other = match syscall3(SYS_FORK, 0, 0, 0) {
            (0, false) => sender(w, restart),
            (pid, false) => pid,
            _ => return false,
        };
        let mut got = [0; 16];
        init_round(&before, &mut got, init_syscall);
        // No signal of the other's breaks what follows.
        ok &= handle(SIGUSR1, SA_RESTART);
        ok &= syscall3(SYS_KILL, other, SIGKILL, 0) == (0, false) || restart;
        let status = wait(other);
        ok &= status == SIGKILL as u64 || (restart && status == 0);

        let mut want = before;
        want[RCX] = init_syscall as *const () as u64 + 2;
        if restart {
            // The last time, no signal came between.
            called(&mut want, 1);
            ok &= byte == 0x5a && RESTARTED.load(Ordering::Relaxed) > 0;
        } else {
            want[RAX] = EINTR as u64;
            want[FLAGS] |= PSL_C;
            want[R11] = before[FLAGS];
            ok &= RESTARTED.load(Ordering::Relaxed) == 0;
        }
        // A signal between the byte and the end of the call leaves the flags that it was made with.
        if restart && got[R11] == before[FLAGS] {
            want[R11] = got[R11];
        }
        ok &= same(b"register after a read", &want, &got);
        ok &= ARRIVED.load(Ordering::Relaxed) > 0 && WRONG.load(Ordering::Relaxed) == 0;
    }
    ok &= syscall3(SYS_CLOSE, r, 0, 0) == (0, false);
    ok & (syscall3(SYS_CLOSE, w, 0, 0) == (0, false))
}

/// [`calls`]' other process: a signal every hundredth of a second, for ever or, when the read is to go
/// on, for half a second and then the byte.
fn sender(w: usize, stop: bool) -> ! {
    let mut sent = 0;
    while !(stop && sent == 50) {
        init_sleep(0);
        init_kill(0);
        sent += 1;
    }
    exit(usize::from(write(w, &[0x5a]) != Ok(1)))
}

/// A context that the handler changed. One whose cookie is not the kernel's ends the process with
/// `SIGILL`, and so does one that was used, and the call from anywhere but the signal page. One with
/// flags or a code segment that no program has, or an extended state that cannot be read, is
/// refused: the call returns to the signal page's breakpoint, `SIGTRAP`. What the kernel does not take
/// from it changes nothing. And an address that no program has is the program's fault, not the
/// kernel's, at that address and with its registers.
pub fn broken_frames() -> bool {
    const TRAP: u64 = SIGTRAP as u64;
    const ILL: u64 = SIGILL as u64;
    let mut ok = handle(SIGUSR1, 0) && handle(SIGSEGV, SA_ONSTACK);
    ok &= action(SIGTRAP, 0, 0) && action(SIGILL, 0, 0);

    let k = KERNEL as u64;
    let hole = ALTERNATE.load(Ordering::Relaxed) + (ALTERNATE_PAGES * PAGE_SIZE) as u64;
    let cases: [(u64, usize, u64, u64); 21] = [
        (FLIP, SC_COOKIE, 1, ILL),
        (PUT, SC_COOKIE, 0, ILL),
        (FLIP, SC_FLAGS, PSL_IOPL, TRAP),
        (FLIP, SC_FLAGS, PSL_VM, TRAP),
        (FLIP, SC_FLAGS, PSL_I, TRAP),
        (FLIP, SC_FLAGS, 1 << 1, TRAP),
        (FLIP, SC_FLAGS, 1 << 19, TRAP),
        (PUT, SC_CS, 0, TRAP),
        (PUT, SC_CS, 8, TRAP),
        (PUT, SC_FPSTATE, k, TRAP),
        (PUT, SC_FPSTATE, 64, TRAP),
        (PUT, SC_FPSTATE, hole - 64, TRAP),
        (PUT, SC_FPSTATE, NON_CANONICAL as u64, TRAP),
        (PUT, SC_CS, 0xffff_0003, 0),
        (PUT, SC_SS, 0xffff, 0),
        (PUT, SC_GS, 0xffff, 0),
        (PUT, SC_GS + 1, 0xffff, 0),
        (PUT, SC_GS + 2, 0xffff, 0),
        (PUT, SC_DS, 0xffff, 0),
        (PUT, SC_DS + 1, !0, 0),
        (PUT, SC_DS + 2, !0, 0),
    ];
    let mut check = |what: &[u8], act: (u64, usize, u64), f: extern "C" fn(usize), want: u64| {
        expect(act.0, act.1 as u64, act.2);
        let status = child(f, 0);
        if status != want {
            say(what, &[act.1 as u64, act.2, status, want]);
            ok = false;
        }
    };
    for (act, word, value, want) in cases {
        check(b"a broken context", (act, word, value), one_signal, want);
    }

    // No extended state is the one of a new program. A component that the processor does not have is
    // refused where there is a header to say so, and is nothing's where there is none.
    check(
        b"no extended state",
        (PUT, SC_FPSTATE, 0),
        clean_afterwards,
        0,
    );
    let header = if init_has_xsave() != 0 { TRAP } else { 0 };
    check(
        b"no such component",
        (PUT_STATE, 512, 1 << 62),
        one_signal,
        header,
    );

    check(
        b"a call from elsewhere",
        (CALL_SIGRETURN, 0, 0),
        one_signal,
        ILL,
    );
    check(
        b"a context used again",
        (RETURN_ON_FIRST, 0, 0),
        two_signals,
        ILL,
    );
    check(
        b"a context that ends nowhere",
        (GO_ON, 0, 0),
        on_the_edge,
        TRAP,
    );

    for to in [
        0x7fff_ffff_ffff,
        NON_CANONICAL as u64,
        0xffff_7fff_ffff_ffff,
        k,
    ] {
        check(
            b"an address of no program",
            (PUT, SC_RIP, to),
            with_registers,
            0,
        );
    }
    check(
        b"a stack of no program",
        (PUT, SC_RSP, NON_CANONICAL as u64),
        stack_gone,
        0,
    );
    ok
}

/// The words of an extended state's header past those that name states are zero in the frame of the next
/// signal, whatever the handler wrote in one of them. `None` without a header.
pub fn state_header() -> Option<bool> {
    const WORD: u64 = 512 + 24;
    if init_has_xsave() == 0 {
        return None;
    }
    let mut ok = handle(SIGUSR1, 0);
    expect(PUT_STATE, WORD, !0);
    one_signal(0);
    ok &= arrived(1);
    expect(READ_STATE, WORD, 0);
    one_signal(0);
    let left = STATE_WORD.load(Ordering::Relaxed);
    ok &= arrived(1);
    if left != 0 {
        say(b"a word of the state's header", &[left]);
    }
    Some(ok && left == 0)
}

/// `SIGUSR1` to itself, once.
extern "C" fn one_signal(_: usize) {
    aim(SIGUSR1);
    init_kill(0);
}

/// The state after a context without one: a new program's.
extern "C" fn clean_afterwards(_: usize) {
    let mut got = fx_control(0);
    aim(SIGUSR1);
    init_fx_round(&fx_pattern(0x96), &mut got, init_kill);
    let clean = fx_same(b"x87 and SSE after no state", &fx_control(0x1f80).0, &got.0);
    exit(usize::from(!clean))
}

/// The second handler returns on the first's context, which the first wrote on the alternate stack.
/// The kernel has cleared the cookie of a context that came back.
extern "C" fn two_signals(_: usize) {
    if !handle(SIGUSR1, SA_ONSTACK) {
        exit(1)
    }
    one_signal(0);
    let cookie = LOG[0].at.load(Ordering::Relaxed) as usize + 8 * SC_COOKIE;
    if peek::<8>(cookie) != Some([0; 8]) || !handle(SIGUSR1, 0) {
        exit(2)
    }
    one_signal(0);
}

/// The handler returns where the alternate stack ends before a context does.
extern "C" fn on_the_edge(_: usize) {
    let end = ALTERNATE.load(Ordering::Relaxed) + (ALTERNATE_PAGES * PAGE_SIZE) as u64;
    RETURN_ON.store(end - 64, Ordering::Relaxed);
    one_signal(0);
}

/// The signal with every register at a known value; the program is not to come back from it.
extern "C" fn with_registers(_: usize) {
    aim(SIGUSR1);
    init_round(&pattern(0x7a, EVERY_FLAG), &mut [0; 16], init_kill);
    exit(3)
}

/// The same, the next use of the stack being what cannot be.
extern "C" fn stack_gone(_: usize) {
    one_signal(0);
    exit(3)
}

/// Where the core is written, a file system in memory over what init has read.
const CORE_DIR: &core::ffi::CStr = c"/sbin";
/// What a core's header and its notes take, and more.
const HEAD: usize = 16 * 1024;
static HEAD_OF_CORE: [AtomicU64; HEAD / 8] = [const { AtomicU64::new(0) }; HEAD / 8];

/// The registers of a process that ends with a core, read back from the notes of the file: those of
/// the program when it did what ended it, and the floating point ones that were in the processor.
pub fn core_file() -> bool {
    // struct tmpfs_args: the version, no limits, and root's directory.
    let args = [1u64, 0, 0, 0, 0o755, 0];
    let dir = CORE_DIR.as_ptr() as usize;
    let mount = [
        c"tmpfs".as_ptr() as usize,
        dir,
        0,
        args.as_ptr() as usize,
        0,
        0,
    ];
    let mounted = syscall6(SYS_MOUNT, mount);
    if mounted != (0, false) {
        say(b"a place for the core", &[mounted.0 as u64]);
        return false;
    }
    let status = match syscall3(SYS_FORK, 0, 0, 0) {
        (0, false) => leave_a_core(),
        (pid, false) => wait(pid),
        _ => u64::MAX,
    };
    let mut ok = status == SIGILL as u64 | WCOREFLAG;
    if !ok {
        say(b"the end that leaves a core", &[status]);
    }
    ok = ok && read_core();
    let name = c"/sbin/init.core".as_ptr() as usize;
    ok &= syscall3(SYS_UNLINK, name, 0, 0) == (0, false);
    ok & (syscall3(SYS_UNMOUNT, dir, 0, 0) == (0, false))
}

/// [`core_file`]'s child: an instruction that is none, with every register at a known value.
fn leave_a_core() -> ! {
    if !action(SIGILL, 0, 0) || syscall3(SYS_CHDIR, CORE_DIR.as_ptr() as usize, 0, 0) != (0, false)
    {
        exit(1)
    }
    extern "C" fn round(_: usize) {
        init_round(&pattern(0xc0, EVERY_FLAG), &mut [0; 16], init_ud2);
    }
    init_fx_round(&fx_pattern(0xc1), &mut fx_control(0), round);
    exit(2)
}

/// The notes of the core.
fn read_core() -> bool {
    let name = c"/sbin/init.core".as_ptr() as usize;
    let (fd, failed) = syscall3(SYS_OPEN, name, O_RDONLY, 0);
    if failed {
        say(b"no core", &[fd as u64]);
        return false;
    }
    let (len, _) = syscall3(SYS_READ, fd, HEAD_OF_CORE.as_ptr() as usize, HEAD);
    let _ = syscall3(SYS_CLOSE, fd, 0, 0);
    let long = |at: usize| {
        HEAD_OF_CORE
            .get(at / 8)
            .map_or(0, |w| w.load(Ordering::Relaxed))
    };
    let word = |at: usize| (long(at & !7) >> (8 * (at & 4))) as u32;

    // The program header of the notes (PT_NOTE, 4): e_phoff, 56 bytes to each of e_phnum.
    let count = (long(56) & 0xffff) as usize;
    let headers = long(32) as usize;
    let Some(notes) = (0..count)
        .map(|i| headers + 56 * i)
        .find(|&ph| word(ph) == 4)
    else {
        say(b"a core without notes", &[len as u64, count as u64]);
        return false;
    };
    let mut at = long(notes + 8) as usize;
    let end = at + long(notes + 32) as usize;

    // NT_OPENBSD_REGS and NT_OPENBSD_FPREGS.
    let (mut regs, mut fpregs) = (None, None);
    while at + 12 <= end.min(len) {
        let [name, desc, ty] = [0, 4, 8].map(|i| word(at + i) as usize);
        let body = at + 12 + name.next_multiple_of(4);
        match (ty, desc) {
            (20, 192) => regs = Some(body),
            (21, 512) => fpregs = Some(body),
            (20 | 21, _) => say(b"a note's size", &[ty as u64, desc as u64]),
            _ => {}
        }
        at = body + desc.next_multiple_of(4);
    }
    let (Some(regs), Some(fpregs)) = (regs, fpregs) else {
        say(b"a core without registers", &[end as u64, len as u64]);
        return false;
    };
    let long4 = |at: usize| u64::from(word(at)) | u64::from(word(at + 4)) << 32;
    let reg = |i: usize| long4(regs + 8 * i);

    let mut got: Regs = [0; 16];
    for (i, place) in PLACES.into_iter().enumerate() {
        got[i] = reg(place);
    }
    // r_rflags, r_rip, r_cs and r_ss.
    got[FLAGS] = reg(17) & !PSL_RF;
    let mut ok = same(b"register in a core", &pattern(0xc0, EVERY_FLAG), &got);
    ok &= reg(16) == init_ud2 as *const () as u64 && reg(18) == UCODE && reg(19) == UDATA;
    let mut fx = fx_control(0);
    for (i, b) in fx.0[..512].iter_mut().enumerate() {
        *b = (word(fpregs + (i & !3)) >> (8 * (i & 3))) as u8;
    }
    ok & fx_same(b"x87 and SSE in a core", &fx_pattern(0xc1).0, &fx.0)
}

/// Every signal as it was, and no alternate stack.
pub fn as_before() -> bool {
    let used = [
        SIGILL, SIGTRAP, SIGFPE, SIGBUS, SIGSEGV, SIGALRM, SIGUSR1, SIGUSR2,
    ];
    let mut ok = used
        .into_iter()
        .fold(true, |ok, sig| ok & action(sig, 0, 0));
    let off = [0, 0, SS_DISABLE as usize];
    ok &= syscall3(SYS_SIGALTSTACK, off.as_ptr() as usize, 0, 0) == (0, false);
    ok &= syscall3(SYS_SIGPROCMASK, crate::SIG_SETMASK, 0, 0) == (0, false);
    if !ok {
        say(b"the signals as they were before", &[]);
    }
    ok
}
