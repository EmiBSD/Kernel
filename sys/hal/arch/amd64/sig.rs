/* <LICENSES> */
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

/*-
 * Copyright (c) 1996, 1997, 1998, 2000 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Charles M. Hannum and by Jason R. Thorpe of the Numerical Aerospace
 * Simulation Facility, NASA Ames Research Center.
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
 * Copyright (c) 1982, 1987, 1990 The Regents of the University of California.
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
 *	@(#)machdep.c	7.4 (Berkeley) 6/3/91
 */
/* </LICENSES> */

/* <CODE> */
//! amd64's signal frame: `machdep.c`'s `sendsig` and the machine half of `sys_sigreturn`, on the
//! running thread's user frame ([`UserFrame`]), behind `hal::cpu::sig`.
//!
//! Upstream: sys/arch/amd64/amd64/machdep.c @ 3ce1f3f79392
//! LZ: sys/arch/amd64/amd64/machdep.rs@e8249449d905
//!
//! From the top down, below the red zone of the program's stack or from the top of the alternate
//! one: the extended state as the processor saves it, a `siginfo_t` if the action wants it, and
//! `struct sigcontext`, where the handler's stack begins. The trampoline (`sigcode.S`) calls the
//! handler that it finds in `%rax` and gives the context back with sigreturn(2).
//!
//! What comes back is a program's word. It is read once, into the kernel, and checked there: the
//! context is the one written for that address and not used before, the flags are the program's
//! own but for those that it may change itself, the code segment is a program's, and the processor
//! takes the extended state. The segments that a program runs with, and an address that it cannot
//! run at, are the way out's (`vector.S`): it has the two selectors itself, and goes by `iretq`,
//! whose fault is the program's.
//!
//! ## Redesign
//! - As arm64's `sig.rs`: the process's members come in a [`SigDelivery`]; the frame is borrowed to
//!   read the registers and again to write them, never across a user copy, so there is no `unsafe`
//!   here (LZ: 2, the frame's pointer); the check of the trampoline's address, `sigexit` and the mask
//!   are the kernel's.
//! - Where things go, what the context holds, what the handler begins with and the checks are
//!   functions of a frame and a context alone, which the host tests run.
//! - The extended state's two copies are `fpu.rs`'s, which owns it.
//!
//! ## Deviations
//! - A program's state has no user control-flow enforcement to turn on again
//!   (`maybe_enable_user_cet`, N10.7.6).

use super::include::frame::Trapframe;
use super::include::psl::{PSL_AC, PSL_D, PSL_T, PSL_USERSTATIC, PSL_VM};
use super::include::segments::{GUCODE_SEL, GUDATA_SEL, SEL_UPL, gsel, usermode};
use crate::cpu::sig::{SigDelivery, SigreturnError};
use sysdefs::base::param::PAGE_MASK;
use sysdefs::sig::amd64::Sigcontext;
use sysdefs::sig::siginfo::Siginfo;
use sysdefs::sig::signal::SS_DISABLE;

#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use super::{fpu, switch::leave_by_iretq, trap::UserFrame};
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use crate::user::UserPtr;
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
use sysdefs::{base::errno::Errno, sig::signal::Sigset};

/// What a program's compiler keeps below `%rsp` without moving it.
const RED_ZONE: usize = 128;

/// `(size + 15) & ~15`.
const fn round16(size: usize) -> usize {
    (size + 15) & !15
}

/// Where the parts of a handler's frame are, as user addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Places {
    /// The extended state (`sc_fpstate`).
    fpstate: usize,
    /// The `siginfo_t`, 0 without one: the handler's second argument.
    sip: usize,
    /// The context: its third, and its stack.
    scp: usize,
}

/// The places for a program whose stack pointer is `rsp`, with a state of `len` bytes on a boundary
/// of `align`.
fn places(rsp: usize, d: &SigDelivery<'_>, (len, align): (usize, usize)) -> Places {
    let ss = &d.sigstk;
    let enabled = ss.ss_flags & SS_DISABLE == 0;
    // sigonstack(tf->tf_rsp)
    let on_it = enabled && rsp.wrapping_sub(ss.ss_sp) < ss.ss_size;

    // Allocate space for the signal handler context.
    let sp = if enabled && !on_it && d.onstack {
        ss.ss_sp.wrapping_add(ss.ss_size) & !PAGE_MASK
    } else {
        rsp.wrapping_sub(RED_ZONE)
    };
    let fpstate = sp.wrapping_sub(len) & !(align - 1); // just in case
    let below = match d.info {
        Some(_) => fpstate.wrapping_sub(round16(size_of::<Siginfo>())),
        None => fpstate,
    };
    Places {
        fpstate,
        sip: if d.info.is_some() { below } else { 0 },
        scp: below.wrapping_sub(round16(size_of::<Sigcontext>())),
    }
}

/// The context of the program that `tf` is of, for `at.scp`. What the C leaves zero is: `sc_gs`,
/// `sc_fs`, `sc_es`, `sc_ds`, `sc_trapno` and `sc_err`.
fn context(tf: &Trapframe, d: &SigDelivery<'_>, at: &Places) -> Sigcontext {
    Sigcontext {
        sc_rdi: tf.tf_rdi,
        sc_rsi: tf.tf_rsi,
        sc_rdx: tf.tf_rdx,
        sc_rcx: tf.tf_rcx,
        sc_r8: tf.tf_r8,
        sc_r9: tf.tf_r9,
        sc_r10: tf.tf_r10,
        sc_r11: tf.tf_r11,
        sc_r12: tf.tf_r12,
        sc_r13: tf.tf_r13,
        sc_r14: tf.tf_r14,
        sc_r15: tf.tf_r15,
        sc_rbx: tf.tf_rbx,
        sc_rax: tf.tf_rax,
        sc_rbp: tf.tf_rbp,
        sc_rip: tf.tf_rip,
        sc_cs: tf.tf_cs,
        sc_rflags: tf.tf_rflags,
        sc_rsp: tf.tf_rsp,
        sc_ss: tf.tf_ss,
        sc_mask: d.mask.cast_signed(),
        sc_fpstate: at.fpstate,
        sc_cookie: cookie_of(at.scp, d.cookie),
        ..Sigcontext::default()
    }
}

/// The cookie of a context at `scp` in a process whose own is `cookie`.
fn cookie_of(scp: usize, cookie: u64) -> i64 {
    (scp as u64 ^ cookie).cast_signed()
}

/// The user frame `tf` made the handler's, once its context is written. The other registers stay.
fn enter_handler(tf: &mut Trapframe, d: &SigDelivery<'_>, at: &Places) {
    tf.tf_rax = d.catcher.cast_signed() as i64;
    tf.tf_rdi = d.sig.into();
    tf.tf_rsi = at.sip.cast_signed() as i64;
    tf.tf_rdx = at.scp.cast_signed() as i64;

    tf.tf_rip = d.sigcode.cast_signed() as i64;
    tf.tf_cs = gsel(GUCODE_SEL, SEL_UPL).into();
    tf.tf_rflags &= !(PSL_T | PSL_D | PSL_VM | PSL_AC).cast_signed();
    tf.tf_rsp = at.scp.cast_signed() as i64;
    tf.tf_ss = gsel(GUDATA_SEL, SEL_UPL).into();
}

/// The context copied in from `scp` carries the cookie `sendsig` wrote for that address.
fn check_cookie(ksc: &Sigcontext, scp: usize, cookie: u64) -> Result<(), SigreturnError> {
    if ksc.sc_cookie != cookie_of(scp, cookie) {
        return Err(SigreturnError::Cookie);
    }
    Ok(())
}

/// The flags that a program may not change are those it called with, and its code segment is a
/// program's.
fn check_mode(ksc: &Sigcontext, tf: &Trapframe) -> Result<(), SigreturnError> {
    if (ksc.sc_rflags ^ tf.tf_rflags).cast_unsigned() & PSL_USERSTATIC != 0
        || !usermode(ksc.sc_cs.cast_unsigned())
    {
        return Err(SigreturnError::Mode);
    }
    Ok(())
}

/// The registers of `ksc`, all of them the program's. `sc_gs` to `sc_err` are not looked at.
fn restore(tf: &mut Trapframe, ksc: &Sigcontext) {
    tf.tf_rdi = ksc.sc_rdi;
    tf.tf_rsi = ksc.sc_rsi;
    tf.tf_rdx = ksc.sc_rdx;
    tf.tf_rcx = ksc.sc_rcx;
    tf.tf_r8 = ksc.sc_r8;
    tf.tf_r9 = ksc.sc_r9;
    tf.tf_r10 = ksc.sc_r10;
    tf.tf_r11 = ksc.sc_r11;
    tf.tf_r12 = ksc.sc_r12;
    tf.tf_r13 = ksc.sc_r13;
    tf.tf_r14 = ksc.sc_r14;
    tf.tf_r15 = ksc.sc_r15;
    tf.tf_rbx = ksc.sc_rbx;
    tf.tf_rax = ksc.sc_rax;
    tf.tf_rbp = ksc.sc_rbp;
    tf.tf_rip = ksc.sc_rip;
    tf.tf_cs = ksc.sc_cs;
    tf.tf_rflags = ksc.sc_rflags;
    tf.tf_rsp = ksc.sc_rsp;
    tf.tf_ss = ksc.sc_ss;
}

/// `sendsig`: the handler's frame on the running thread's stack, and the thread made to run the
/// trampoline on it. An `Err` when it cannot be written: the thread's registers are as they were.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) fn sendsig(d: &SigDelivery<'_>) -> Result<(), Errno> {
    let Some(frame) = UserFrame::current() else {
        return Err(Errno::EFAULT);
    };
    let (at, ksc) = frame.with(|tf| {
        let at = places(tf.tf_rsp.cast_unsigned() as usize, d, fpu::user_area());
        (at, context(tf, d, &at))
    });

    fpu::copyout_state(at.fpstate)?;
    // The handler begins with the clean one.
    fpu::initialize_thread_xstate();

    if let Some(info) = d.info {
        UserPtr::<Siginfo>::new(at.sip).copyout(info)?;
    }
    UserPtr::<Sigcontext>::new(at.scp).copyout(&ksc)?;

    frame.with(|tf| enter_handler(tf, d, &at));
    Ok(())
}

/// `sys_sigreturn`'s machine half: the running thread's registers and extended state from the
/// context at `scp`, after checking carefully that the program has not modified the flags to gain
/// improper privileges or to cause a machine fault. The mask the context carries is the answer.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub(crate) fn sigreturn(scp: usize, cookie: u64) -> Result<Sigset, SigreturnError> {
    let ksc = UserPtr::<Sigcontext>::new(scp)
        .copyin()
        .map_err(|_| SigreturnError::Fault)?;

    check_cookie(&ksc, scp, cookie)?;

    // Prevent reuse of the sigcontext cookie
    let at = scp.wrapping_add(core::mem::offset_of!(Sigcontext, sc_cookie));
    let _ = UserPtr::<i64>::new(at).copyout(&0);

    let Some(frame) = UserFrame::current() else {
        return Err(SigreturnError::Fault);
    };
    frame.with(|tf| check_mode(&ksc, tf))?;

    fpu::copyin_state(ksc.sc_fpstate)?;
    frame.with(|tf| restore(tf, &ksc));

    // By `iretq`: a program that was interrupted, not in a system call, when the signal was
    // delivered gets everything back, `%rcx` and `%r11` too, which `sysretq` cannot restore.
    #[cfg(feature = "qemu")]
    if super::qemu::judge_by_address(ksc.sc_rip.cast_unsigned()) {
        return Ok(ksc.sc_mask.cast_unsigned());
    }
    leave_by_iretq();

    Ok(ksc.sc_mask.cast_unsigned())
}

const _: () = {
    // Both are what the handler's stack begins with, on the boundary that the ABI wants.
    assert!(round16(size_of::<Sigcontext>()) == 240 && round16(size_of::<Siginfo>()) == 144);
};
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The host compiles this file with amd64's headers, `arch/host/mod.rs`.
    use std::format;

    use super::*;
    use crate::arch::host::amd64_headers::include::psl::{
        PSL_C, PSL_I, PSL_ID, PSL_IOPL, PSL_MBO, PSL_NT, PSL_RF, PSL_USERSET, PSL_VIF, PSL_VIP,
        PSL_Z,
    };
    use crate::arch::host::amd64_headers::include::segments::{GCODE_SEL, SEL_KPL};
    use sysdefs::sig::signal::{SIGSEGV, SIGUSR1, Sigaltstack};

    const COOKIE: u64 = 0x5a5a_1234_dead_beef;
    const FXSAVE: (usize, usize) = (512, 16);
    const XSAVES: (usize, usize) = (576, 64);

    /// A frame with a number of its own in every register, as a system call leaves it.
    fn user_frame(rsp: usize) -> Trapframe {
        Trapframe {
            tf_rdi: 1,
            tf_rsi: 2,
            tf_rdx: 3,
            tf_r10: 4,
            tf_r8: 5,
            tf_r9: 6,
            tf_rcx: 7,
            tf_r11: 8,
            tf_r12: 9,
            tf_r13: 10,
            tf_r14: 11,
            tf_r15: 12,
            tf_err: 13,
            tf_rbx: 14,
            tf_rax: 15,
            tf_trapno: 16,
            tf_rbp: 17,
            tf_rip: 0x4000_1000,
            tf_cs: gsel(GUCODE_SEL, SEL_UPL).into(),
            tf_rflags: (PSL_USERSET | PSL_C | PSL_T | PSL_D | PSL_AC).cast_signed(),
            tf_rsp: rsp as i64,
            tf_ss: gsel(GUDATA_SEL, SEL_UPL).into(),
        }
    }

    fn delivery(info: Option<&Siginfo>, onstack: bool, sigstk: Sigaltstack) -> SigDelivery<'_> {
        SigDelivery {
            catcher: 0x2000_0abc,
            sig: SIGUSR1,
            mask: 0x8000_8005,
            info,
            onstack,
            sigstk,
            sigcode: 0x7f7f_f000,
            cookie: COOKIE,
        }
    }

    const NO_ALTSTACK: Sigaltstack = Sigaltstack {
        ss_sp: 0,
        ss_size: 0,
        ss_flags: SS_DISABLE,
        _pad: 0,
    };

    /// Below the red zone: the state, the `siginfo_t` when it is asked for, the context; each on its
    /// boundary, with room for itself.
    #[test]
    fn the_frame_goes_below_the_red_zone() {
        let si = Siginfo::zeroed();
        for rsp in [0x7f00_0000, 0x7f00_0f39, 0x7f00_0fff] {
            for area in [FXSAVE, XSAVES] {
                let at = places(rsp, &delivery(None, false, NO_ALTSTACK), area);
                assert!(at.fpstate + area.0 + RED_ZONE <= rsp, "{rsp:#x} {area:?}");
                assert!(rsp - at.fpstate < area.0 + RED_ZONE + area.1);
                assert_eq!(at.fpstate % area.1, 0);
                assert_eq!((at.sip, at.scp), (0, at.fpstate - 240));

                let with = places(rsp, &delivery(Some(&si), false, NO_ALTSTACK), area);
                assert_eq!(with.fpstate, at.fpstate);
                assert_eq!(with.sip, at.fpstate - 144);
                assert_eq!(with.scp, with.sip - 240);
                assert_eq!(with.scp % 16, 0);
            }
        }
    }

    /// The alternate stack's top, down to a page, when the action asks for it, it is on, and the
    /// program is not on it already; no red zone there.
    #[test]
    fn the_alternate_stack_is_used_when_asked_and_not_on_it() {
        let alt = Sigaltstack {
            ss_sp: 0x5000_0000,
            ss_size: 0x2_0800,
            ss_flags: 0,
            _pad: 0,
        };
        let off = Sigaltstack {
            ss_flags: SS_DISABLE,
            ..alt
        };
        let at =
            |rsp, onstack, sigstk| places(rsp, &delivery(None, onstack, sigstk), FXSAVE).fpstate;
        let sp = 0x7f00_0f40;
        let below = |sp| (sp - RED_ZONE - 512) & !15;
        assert_eq!(at(sp, true, alt), 0x5002_0000 - 512);
        assert_eq!(at(sp, false, alt), below(sp), "not asked");
        assert_eq!(at(sp, true, off), below(sp), "disabled");
        for on_it in [0x5000_1000, 0x5002_07ff] {
            assert_eq!(at(on_it, true, alt), below(on_it), "on it already");
        }
        assert_eq!(at(0x5002_0800, true, alt), 0x5002_0000 - 512, "at its end");
    }

    /// A stack pointer is any number: the places wrap, and the copy refuses them.
    #[test]
    fn a_stack_pointer_near_zero_wraps() {
        let si = Siginfo::zeroed();
        for rsp in [0, 1, 127, 700] {
            let at = places(rsp, &delivery(Some(&si), false, NO_ALTSTACK), FXSAVE);
            assert!(at.scp > usize::MAX - 0x1000, "{rsp}: {at:x?}");
        }
        let alt = Sigaltstack {
            ss_sp: usize::MAX,
            ss_size: 0x3000,
            ss_flags: 0,
            _pad: 0,
        };
        let at = places(0x7f00_0000, &delivery(None, true, alt), FXSAVE);
        assert_eq!(at.fpstate, 0x2000 - 512);
    }

    /// The context has every register of the program, the mask, where the state is and a cookie bound
    /// to its own address; what the C leaves zero is.
    #[test]
    fn the_context_is_the_programs_registers() {
        let tf = user_frame(0x7f00_0f40);
        let d = delivery(None, false, NO_ALTSTACK);
        let at = places(0x7f00_0f40, &d, FXSAVE);
        let ksc = context(&tf, &d, &at);
        let mut back = Trapframe::default();
        restore(&mut back, &ksc);
        let mut want = tf;
        // no program sees these two there
        (want.tf_err, want.tf_trapno) = (0, 0);
        assert_eq!(format!("{back:?}"), format!("{want:?}"));
        assert_eq!(ksc.sc_mask, 0x8000_8005_u32.cast_signed());
        assert_eq!(ksc.sc_fpstate, at.fpstate);
        assert_eq!(ksc.sc_cookie.cast_unsigned(), at.scp as u64 ^ COOKIE);
        assert_eq!([ksc.sc_gs, ksc.sc_fs, ksc.sc_es, ksc.sc_ds], [0; 4]);
        assert_eq!((ksc.sc_trapno, ksc.sc_err, ksc.__sc_unused), (0, 0, 0));
    }

    /// The handler begins at the trampoline, with its address and its three arguments, on the
    /// context, with a program's selectors and without the four flags; the rest is as it was.
    #[test]
    fn the_handler_begins_at_the_trampoline() {
        let mut si = Siginfo::zeroed();
        si.si_signo = SIGSEGV;
        for info in [None, Some(&si)] {
            let mut tf = user_frame(0x7f00_0f40);
            (tf.tf_cs, tf.tf_ss) = (0, 0);
            let d = delivery(info, false, NO_ALTSTACK);
            let at = places(0x7f00_0f40, &d, FXSAVE);
            let mut want = tf;
            enter_handler(&mut tf, &d, &at);
            want.tf_rax = 0x2000_0abc;
            want.tf_rdi = SIGUSR1.into();
            want.tf_rsi = at.sip as i64;
            want.tf_rdx = at.scp as i64;
            want.tf_rip = 0x7f7f_f000;
            want.tf_rsp = at.scp as i64;
            want.tf_cs = gsel(GUCODE_SEL, SEL_UPL).into();
            want.tf_ss = gsel(GUDATA_SEL, SEL_UPL).into();
            want.tf_rflags = (PSL_USERSET | PSL_C).cast_signed();
            assert_eq!(format!("{tf:?}"), format!("{want:?}"));
        }
    }

    /// The cookie is good for the address it was written for alone, and once.
    #[test]
    fn a_context_is_good_once_and_in_one_place() {
        let d = delivery(None, false, NO_ALTSTACK);
        let at = places(0x7f00_0f40, &d, FXSAVE);
        let mut ksc = context(&user_frame(0x7f00_0f40), &d, &at);
        assert_eq!(check_cookie(&ksc, at.scp, COOKIE), Ok(()));
        for (scp, cookie) in [(at.scp + 16, COOKIE), (at.scp, COOKIE ^ 1), (at.scp, 0)] {
            assert_eq!(check_cookie(&ksc, scp, cookie), Err(SigreturnError::Cookie));
        }
        ksc.sc_cookie = 0;
        assert_eq!(
            check_cookie(&ksc, at.scp, COOKIE),
            Err(SigreturnError::Cookie)
        );
    }

    /// Each bit of the flags: the ones that a program may change itself come back changed, every
    /// other of the low half is refused; and the code segment is a program's.
    #[test]
    fn the_flags_and_the_segment_are_checked() {
        let tf = user_frame(0x7f00_0f40);
        let d = delivery(None, false, NO_ALTSTACK);
        let at = places(0x7f00_0f40, &d, FXSAVE);
        let good = context(&tf, &d, &at);
        assert_eq!(check_mode(&good, &tf), Ok(()));

        let own = 0x0cd5 | PSL_T | PSL_RF | PSL_AC | PSL_ID;
        assert!(own & (PSL_I | PSL_IOPL | PSL_NT | PSL_VM | PSL_VIF | PSL_VIP | PSL_MBO) == 0);
        assert!(own & PSL_Z != 0);
        for bit in 0..32 {
            let mut ksc = good;
            ksc.sc_rflags ^= 1 << bit;
            let want = if own & (1 << bit) != 0 {
                Ok(())
            } else {
                Err(SigreturnError::Mode)
            };
            assert_eq!(check_mode(&ksc, &tf), want, "bit {bit}");
        }
        for (cs, want) in [
            (gsel(GUCODE_SEL, SEL_UPL), Ok(())),
            (gsel(GCODE_SEL, SEL_KPL), Err(SigreturnError::Mode)),
            (gsel(GUCODE_SEL, 1), Err(SigreturnError::Mode)),
            (gsel(GUCODE_SEL, 2), Err(SigreturnError::Mode)),
            (0, Err(SigreturnError::Mode)),
        ] {
            let ksc = Sigcontext {
                sc_cs: cs.into(),
                ..good
            };
            assert_eq!(check_mode(&ksc, &tf), want, "cs {cs:#x}");
        }
    }
}
/* </TESTS> */
