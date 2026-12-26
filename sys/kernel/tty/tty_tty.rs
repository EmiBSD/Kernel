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
 * Copyright (c) 1982, 1986, 1991, 1993
 *	The Regents of the University of California.  All rights reserved.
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
 *	@(#)tty_tty.c	8.2 (Berkeley) 9/23/93
 */
/* </LICENSES> */

/* <CODE> */
//! Indirect driver for the controlling terminal (`/dev/tty`): `kern/tty_tty.c`.
//!
//! Upstream: sys/kern/tty_tty.c @ 3ce1f3f79392
//! LZ: sys/kern/tty_tty.rs@e8249449d905
//!
//! [`CttyDev`] is the device's row of the switch (`cdev_ctty_init(1,ctty)`, major 1). Every
//! entry works on the vnode of the calling process's controlling terminal, which `vn_ioctl`'s
//! `TIOCSCTTY` records in the session (`s_ttyvp`): the opens, reads, writes, ioctls and
//! filters are passed on to it with `NOCRED`, so the test for a controlling terminal is the
//! whole access check. Three ioctls are answered here, the session's verified authentication
//! (`TIOCSETVERAUTH`, `TIOCCLRVERAUTH`, `TIOCCHKVERAUTH`: doas(1)'s `persist`), and so is
//! `TIOCNOTTY`.
//!
//! ## Deviations
//! - The terminal's vnode is counted for each call that uses it (OPENBSD_BUGS 610). The C
//!   sleeps with the bare pointer it read from the session: the leader's exit (`killjobc`) or
//!   the last close of the terminal drops the session's use count meanwhile, and `getnewvnode`
//!   may then give the vnode to another file, which the sleeper would read or write with
//!   `NOCRED`. Here it wakes with the dead vnode it had. `spec_close` leaves these calls out of
//!   its count (`kernel::fs::subr::vcount_less_ctty`), so a terminal still closes at its last
//!   descriptor, and a call asleep in it still wakes then, as in the C. The calls are counted
//!   on the vnode, not on the session: a session may be given a new terminal while a call is
//!   still leaving the old one, and a count in the session would then hide a descriptor of the
//!   new terminal from its `spec_close`.
//! - An armed authentication timeout holds its session (the deviation of
//!   `kernel::proc`, `verauth_set`).
//!
//! ## Redesign
//! - LZ's five entry points in `bsd`'s `cdevsw[]` are the methods of [`CttyDev`], a
//!   zero-sized `kernel::dev::conf::CharDevice`; `nullop` for `d_close` and `d_stop` is
//!   `Ok(())`.
//! - The macro `cttyvp(p)` (LZ: a function that answers the vnode) is [`with_cttyvp`], which
//!   lends the vnode to one call and holds the use count around it; the errno of a process
//!   without a terminal stays each entry's own.
//! - `s_verauthto` and the two words it clears are worked by `kernel::proc`
//!   (`verauth_set`, `verauth_clear`): the ioctls here keep the C's checks and their order.

use core::marker::PhantomData;
use core::sync::atomic::Ordering;

use hal::sync::klock;
use hal::user::pod_from_bytes;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::Dev;
use sysdefs::dev::termios::{TIOCCHKVERAUTH, TIOCCLRVERAUTH, TIOCNOTTY, TIOCSCTTY, TIOCSETVERAUTH};
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::proc::proc_::PS_CONTROLT;

use super::Tty;
use crate::dev::conf::{CharDevice, DevKind};
use crate::file::event::{__EV_POLL, __EV_SELECT, Knote, seltrue_kqfilter};
use crate::file::uio::Uio;
use crate::fs::subr::{vref, vrele};
use crate::fs::vnode::{LK_EXCLUSIVE, LK_RETRY, Vnode, vn_lock};
use crate::fs::vops::{Cred, vop_ioctl, vop_kqfilter, vop_open, vop_read, vop_unlock, vop_write};
use crate::proc::{ProcGlue, Thread, suser, verauth_clear, verauth_set};

/// `/dev/tty`'s row of the device switch, `cdev_ctty_init(1,ctty)`.
pub struct CttyDev<G>(PhantomData<fn() -> G>);

impl<G> CttyDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `cttyvp(p)`: lends `f` the vnode of `p`'s controlling terminal, with a use count of its own
/// that is given back when `f` returns; `None`, and `f` not called, when `p` has none. Under
/// the kernel lock, as every entry of the row runs; `f` may sleep (no witness is out), and so
/// may the count's return, when the session let the vnode go meanwhile (`VOP_INACTIVE`).
fn with_cttyvp<G: ProcGlue, R>(p: &Thread<G>, f: impl FnOnce(&'static Vnode<G>) -> R) -> Option<R> {
    let pr = p.process();
    if pr.ps_flags.load(Ordering::Relaxed) & PS_CONTROLT == 0 {
        return None;
    }
    let ttyvp = {
        let r = klock::reader();
        pr.session(&r)?.ttyvp.get()?
    };
    vref(ttyvp);
    ttyvp.ctty_enter();
    let ret = f(ttyvp);
    ttyvp.ctty_leave();
    let _ = vrele(ttyvp);
    Some(ret)
}

impl<G: ProcGlue> CharDevice<G> for CttyDev<G> {
    /// `cttyopen`.
    fn open(&self, _dev: Dev, oflags: i32, _devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        with_cttyvp(p, |ttyvp| {
            let _ = vn_lock(ttyvp, LK_EXCLUSIVE | LK_RETRY);
            let error = vop_open(ttyvp, oflags, Cred::NOCRED, p);
            let _ = vop_unlock(ttyvp);
            error
        })
        .unwrap_or(Err(Errno::ENXIO))
    }

    /// `nullop`: the terminal's own descriptors close it.
    fn close(
        &self,
        _dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        Ok(())
    }

    /// `cttyread`.
    fn read(&self, _dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        let Some(p) = uio.uio_procp else {
            return Err(Errno::EIO);
        };
        with_cttyvp(p, |ttyvp| {
            let _ = vn_lock(ttyvp, LK_EXCLUSIVE | LK_RETRY);
            let error = vop_read(ttyvp, uio, ioflag, Cred::NOCRED);
            let _ = vop_unlock(ttyvp);
            error
        })
        .unwrap_or(Err(Errno::EIO))
    }

    /// `cttywrite`.
    fn write(&self, _dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        let Some(p) = uio.uio_procp else {
            return Err(Errno::EIO);
        };
        with_cttyvp(p, |ttyvp| {
            let _ = vn_lock(ttyvp, LK_EXCLUSIVE | LK_RETRY);
            let error = vop_write(ttyvp, uio, ioflag, Cred::NOCRED);
            let _ = vop_unlock(ttyvp);
            error
        })
        .unwrap_or(Err(Errno::EIO))
    }

    /// `cttyioctl`.
    fn ioctl(
        &self,
        _dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        let pr = p.process();
        with_cttyvp(p, |ttyvp| match cmd {
            // XXX
            TIOCSCTTY => Err(Errno::EINVAL),
            TIOCNOTTY => {
                if pr.sess_leader(&klock::reader()) {
                    return Err(Errno::EINVAL);
                }
                pr.ps_flags.fetch_and(!PS_CONTROLT, Ordering::SeqCst);
                Ok(())
            }
            TIOCSETVERAUTH => {
                suser(p)?;
                // The ioctl's size makes the argument an int.
                let secs = pod_from_bytes::<i32>(data).ok_or(Errno::EINVAL)?;
                if !(1..=3600).contains(&secs) {
                    return Err(Errno::EINVAL);
                }
                let sess = pr.session_ref(&klock::reader()).ok_or(Errno::EINVAL)?;
                verauth_set(&sess, p.ucred().cr_ruid.get(), pr.ps_ppid.get(), secs)
            }
            TIOCCLRVERAUTH => {
                if let Some(sess) = pr.session(&klock::reader()) {
                    verauth_clear(sess);
                }
                Ok(())
            }
            TIOCCHKVERAUTH => {
                // It's not clear when or what these checks are for. How can we reach this code
                // with a different ruid? The ppid check is also more porous than desired.
                // Nevertheless, the checks reflect the original intention; namely, that it be
                // the same user using the same shell.
                let same = pr.session(&klock::reader()).is_some_and(|sess| {
                    sess.s_verauthuid.get() == p.ucred().cr_ruid.get()
                        && sess.s_verauthppid.get() == pr.ps_ppid.get()
                });
                if same { Ok(()) } else { Err(Errno::EPERM) }
            }
            _ => vop_ioctl(ttyvp, cmd, data, fflag, Cred::NOCRED, p),
        })
        .unwrap_or(Err(Errno::EIO))
    }

    /// `nullop`: the terminal's own row stops its output.
    fn stop(&self, _tp: &Tty<G>, _rw: i32) -> Result<(), Errno> {
        Ok(())
    }

    /// `D_TTY`.
    fn kind(&self) -> DevKind {
        DevKind::Tty
    }

    /// `cttykqfilter`: the running thread's terminal's; without one, poll(2) and select(2) see
    /// a device that is always ready and kevent(2) gets `ENXIO`.
    fn kqfilter(&self, _dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        G::with_curproc(|p| with_cttyvp(p?, |ttyvp| vop_kqfilter(ttyvp, FREAD | FWRITE, kn)))
            .unwrap_or_else(|| {
                if kn.has_flags(__EV_POLL | __EV_SELECT) {
                    seltrue_kqfilter(kn)
                } else {
                    Err(Errno::ENXIO)
                }
            })
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // /dev/tty over the kernel's test file system: a pty's slave, a real device vnode, is the
    // terminal of a session led by the test thread; a second process of the session and one
    // of another play the other sides. A call "in flight" is the closure `with_cttyvp` runs,
    // inside which the test does what other processes do while the call sleeps.

    use std::sync::MutexGuard;

    use super::*;
    use crate::file::event::{KqRef, kqueue_alloc, kqueue_init, test_knote, test_knote_drop};
    use crate::fs::subr::{cdevvp, checkalias, getnewvnode_id, vfs};
    use crate::fs::testfs::{self, TestGlue};
    use crate::fs::vnode::{IO_NDELAY, REVOKEALL, VT_NON, VnodeKind, VopsId, Vtype::VCHR};
    use crate::fs::vops::{vop_close, vop_revoke};
    use crate::proc::cred::{CredRef, Ucred};
    use crate::proc::prot::sys_setsid;
    use crate::proc::{
        SessionRef, enternewpgrp, enterthispgrp, killjobc, pgrp_alloc, process_alloc,
        session_alloc, thread_alloc,
    };
    use crate::tty::TtyRef;
    use crate::tty::pty::{PtcDev, PtsDev, ptyattach};
    use sysdefs::base::types::makedev;
    use sysdefs::dev::termios::{TIOCGPGRP, TIOCGWINSZ};
    use sysdefs::dev::tty::TS_ISOPEN;
    use sysdefs::file::event::EVFILT_READ;
    use sysdefs::file::uio::Iovec;

    type G = TestGlue;
    type T = &'static Thread<G>;
    type V = &'static Vnode<G>;

    /// `/dev/tty`.
    const CTTY: Dev = makedev(1, 0);
    /// The terminal: the first pty's slave, and its master.
    const SLAVE: Dev = makedev(5, 0);
    const MASTER: Dev = makedev(6, 0);

    /// The row under test.
    const ROW: &dyn CharDevice<G> = &CttyDev::<G>::NEW;

    /// `p`'s process ready for signals, its thread where they find it, its parent `ppid`.
    fn ready(p: T, ppid: i32) -> T {
        let pr = p.process();
        crate::sig::test_sigacts(pr);
        crate::sig::siginit(pr);
        let mut g = pr.ps_mtx.lock();
        pr.ps_threads
            .insert_tail(&mut g, hal::ds::pin::pin_static(p));
        drop(g);
        pr.ps_threadcnt.set(1);
        pr.ps_ppid.set(ppid);
        p
    }

    /// `setsid(2)` of `p`'s process.
    fn setsid(p: T) {
        enternewpgrp(
            p.process_ref(),
            pgrp_alloc::<G>(),
            Some(session_alloc::<G>()),
        );
    }

    /// Another process, `pid`, root's.
    fn process(pid: i32, ppid: i32) -> T {
        let pr = process_alloc::<G>(pid);
        drop(pr.set_ucred(CredRef::new(Ucred::new())));
        let t = thread_alloc::<G>(&pr);
        drop(t.set_cred(pr.ucred()));
        core::mem::forget(pr);
        ready(hal::mem::pool::PoolBox::leak(t), ppid)
    }

    /// A process of `leader`'s session and group, with its terminal, as a fork makes it.
    fn member(leader: T, pid: i32) -> T {
        let p = process(pid, leader.process().ps_pid);
        let pgrp = {
            let r = klock::reader();
            leader.process().pgrp(&r).cloned().unwrap()
        };
        enterthispgrp(p.process_ref(), pgrp);
        p.process().ps_flags.fetch_or(PS_CONTROLT, Ordering::SeqCst);
        p
    }

    /// The leader of a session of its own without a terminal: the test thread, its parent 77.
    fn leader() -> (MutexGuard<'static, ()>, T) {
        let (g, p) = testfs::test_thread();
        // EBUSY when an earlier test of the process made the pools.
        let _ = kqueue_init::<G>();
        ready(p, 77);
        ptyattach::<G>(1);
        setsid(p);
        (g, p)
    }

    /// The leader's terminal, as `open(2)` of the slave and `TIOCSCTTY` leave it: the
    /// descriptor's use count and the session's.
    fn terminal(p: T) -> V {
        terminal_of(p, SLAVE, MASTER)
    }

    /// [`terminal`] of the pty `slave` and `master`.
    fn terminal_of(p: T, slave: Dev, master: Dev) -> V {
        // `VOP_OPEN` and `VOP_IOCTL` are `p`'s own calls (vfs_vops.c's `p == curproc`).
        TestGlue::set_curproc(Some(p));
        assert_eq!(PtcDev::<G>::NEW.open(master, FREAD | FWRITE, 0, p), Ok(()));
        let vp = cdevvp::<G>(slave).unwrap().unwrap();
        open(vp, p);
        assert_eq!(
            vop_ioctl(vp, TIOCSCTTY, &mut [], 0, Cred::NOCRED, p),
            Ok(())
        );
        session(p).ttyvp.set(Some(vp));
        vref(vp);
        assert_eq!(vp.usecount(), 2);
        vp
    }

    /// `VOP_OPEN` of a descriptor of `vp`.
    fn open(vp: V, p: T) {
        let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
        assert_eq!(vop_open(vp, FREAD | FWRITE, Cred::NOCRED, p), Ok(()));
        let _ = vop_unlock(vp);
    }

    /// `vn_close` of a descriptor of `vp` by `p`.
    fn close(vp: V, p: T) {
        TestGlue::set_curproc(Some(p));
        let _ = vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
        assert_eq!(vop_close(vp, FREAD | FWRITE, Cred::NOCRED, Some(p)), Ok(()));
        let _ = vop_unlock(vp);
        let _ = vrele(vp);
    }

    fn session(p: T) -> SessionRef<G> {
        p.process().session_ref(&klock::reader()).unwrap()
    }

    /// The tty of the pty `slave`.
    fn tty(slave: Dev) -> TtyRef<G> {
        PtsDev::<G>::NEW.tty(slave).unwrap()
    }

    fn row_open(p: T) -> Result<(), Errno> {
        TestGlue::set_curproc(Some(p));
        ROW.open(CTTY, FREAD | FWRITE, 0, p)
    }

    /// A read that never waits: the result and what it read.
    fn row_read(p: T) -> (Result<(), Errno>, std::vec::Vec<u8>) {
        TestGlue::set_curproc(Some(p));
        // The test glue's uiomove counts a kernel iovec's bytes and copies them only if asked.
        crate::testutil::set_copy_kernel(true);
        let mut buf = [0u8; 32];
        let mut iov = [Iovec::default()];
        let mut uio = Uio::kernel_read(&mut iov, &mut buf, Some(p));
        let r = ROW.read(CTTY, &mut uio, IO_NDELAY);
        crate::testutil::set_copy_kernel(false);
        let n = 32 - uio.uio_resid;
        (r, buf[..n].to_vec())
    }

    fn row_write(p: T, s: &[u8]) -> (Result<(), Errno>, usize) {
        TestGlue::set_curproc(Some(p));
        let mut iov = [Iovec::default()];
        let mut uio = Uio::kernel_write(&mut iov, s, Some(p));
        let r = ROW.write(CTTY, &mut uio, IO_NDELAY);
        (r, s.len() - uio.uio_resid)
    }

    fn row_ioctl(p: T, cmd: u64, v: i32) -> Result<(), Errno> {
        TestGlue::set_curproc(Some(p));
        ROW.ioctl(CTTY, cmd, &mut v.to_ne_bytes(), 0, p)
    }

    /// `d_kqfilter` for a knote of `EVFILT_READ` with `flags`, given back.
    fn row_kqfilter(p: T, kq: &KqRef<G>, flags: u16) -> Result<(), Errno> {
        TestGlue::set_curproc(Some(p));
        let h = test_knote(kq, 1);
        h.kn().kn_kevent.filter.set(EVFILT_READ);
        h.kn().set_flags(flags);
        let r = ROW.kqfilter(CTTY, h.kn());
        if r.is_ok()
            && let Some(detach) = h.kn().fop().f_detach
        {
            detach(h.kn());
        }
        test_knote_drop(kq, h);
        r
    }

    /// T1: a process without a controlling terminal, at every entry; the ioctls the driver
    /// answers itself too (`EIO` comes before their own checks).
    #[test]
    fn a_process_without_a_terminal_gets_each_entry_s_errno() {
        let (_g, p) = leader();
        let kq = kqueue_alloc::<G>(p.process().fd_ref()).unwrap();
        let refused = |p: T| {
            assert_eq!(row_open(p), Err(Errno::ENXIO));
            assert_eq!(row_read(p), (Err(Errno::EIO), std::vec![]));
            assert_eq!(row_write(p, b"x"), (Err(Errno::EIO), 0));
            for cmd in [
                TIOCSCTTY,
                TIOCNOTTY,
                TIOCSETVERAUTH,
                TIOCCLRVERAUTH,
                TIOCCHKVERAUTH,
                TIOCGWINSZ,
            ] {
                assert_eq!(row_ioctl(p, cmd, 60), Err(Errno::EIO), "{cmd:#x}");
            }
            assert_eq!(row_kqfilter(p, &kq, 0), Err(Errno::ENXIO));
            assert_eq!(row_kqfilter(p, &kq, __EV_POLL), Ok(()));
            assert_eq!(row_kqfilter(p, &kq, __EV_SELECT), Ok(()));
        };
        refused(p);
        // The session has one, and this process gave it up (`PS_CONTROLT`).
        let vp = terminal(p);
        let m = member(p, 9);
        m.process()
            .ps_flags
            .fetch_and(!PS_CONTROLT, Ordering::SeqCst);
        refused(m);
        assert_eq!((vp.usecount(), vp.ctty_calls()), (2, 0));
        // The flag without the session's vnode.
        TestGlue::set_curproc(Some(p));
        killjobc(p.process_ref());
        refused(p);
        // The row's constant entries.
        assert_eq!(ROW.close(CTTY, 0, 0, None), Ok(()));
        assert_eq!(ROW.stop(&tty(SLAVE), 0), Ok(()));
        assert_eq!(ROW.kind(), DevKind::Tty);
        assert_eq!(ROW.flags(), 0);
        assert!(ROW.tty(CTTY).is_none());
        assert!(ROW.mmap(CTTY, 0, 0).is_none());
    }

    /// T2: with a terminal, every entry reaches its line discipline, and no call leaves a use
    /// count behind.
    #[test]
    fn a_process_with_a_terminal_reaches_it() {
        let (_g, p) = leader();
        let kq = kqueue_alloc::<G>(p.process().fd_ref()).unwrap();
        let vp = terminal(p);
        let m = member(p, 9);
        for q in [p, m] {
            assert_eq!(row_open(q), Ok(()));
            assert_eq!(row_write(q, b"hello"), (Ok(()), 5));
            assert_eq!(tty(SLAVE).t_outq.c_cc.get(), 5);
            crate::tty::ttyflush(&tty(SLAVE), FREAD | FWRITE);
            for &c in b"in\n" {
                crate::tty::ttyinput(i32::from(c), &tty(SLAVE));
            }
            assert_eq!(row_read(q), (Ok(()), b"in\n".to_vec()));
            assert_eq!(row_read(q), (Err(Errno::EWOULDBLOCK), std::vec![]));
            crate::tty::ttyflush(&tty(SLAVE), FREAD | FWRITE);
            // One of the terminal's own ioctls: its foreground group.
            TestGlue::set_curproc(Some(q));
            let mut pg = [0u8; 4];
            assert_eq!(ROW.ioctl(CTTY, TIOCGPGRP, &mut pg, 0, q), Ok(()));
            assert_eq!(i32::from_ne_bytes(pg), p.process().ps_pid);
            assert_eq!(row_ioctl(q, TIOCSCTTY, 0), Err(Errno::EINVAL));
            assert_eq!(row_kqfilter(q, &kq, 0), Ok(()));
            assert_eq!((vp.usecount(), vp.ctty_calls()), (2, 0));
        }
        // TIOCNOTTY: refused to the leader, which keeps its terminal; another process loses it.
        assert_eq!(row_ioctl(p, TIOCNOTTY, 0), Err(Errno::EINVAL));
        assert_eq!(row_open(p), Ok(()));
        assert_eq!(row_ioctl(m, TIOCNOTTY, 0), Ok(()));
        assert_eq!(
            m.process().ps_flags.load(Ordering::Relaxed) & PS_CONTROLT,
            0
        );
        assert_eq!(row_open(m), Err(Errno::ENXIO));
        assert_eq!(row_ioctl(m, TIOCNOTTY, 0), Err(Errno::EIO));
        assert_eq!(row_open(p), Ok(()));
    }

    /// T3: the verified authentication: root's to set (`EPERM` before the range's `EINVAL`),
    /// for 1 to 3600 seconds, and good for the same real uid under the same parent.
    #[test]
    fn verified_authentication_is_root_s_and_one_shell_s() {
        let (_g, p) = leader();
        let _vp = terminal(p);
        let as_user = |uid: u32, ruid: u32| {
            let mut ids = Ucred::new();
            ids.cr_uid.set(uid);
            ids.cr_ruid.set(ruid);
            drop(p.set_cred(CredRef::new(ids)));
        };
        assert_eq!(
            row_ioctl(p, TIOCCHKVERAUTH, 0),
            Err(Errno::EPERM),
            "never set"
        );
        as_user(1000, 1000);
        for secs in [0, 1, 60, 3600, 3601] {
            assert_eq!(row_ioctl(p, TIOCSETVERAUTH, secs), Err(Errno::EPERM));
        }
        // doas(1): the effective user root, the real one the caller.
        as_user(0, 1000);
        for secs in [i32::MIN, -1, 0, 3601, i32::MAX] {
            assert_eq!(row_ioctl(p, TIOCSETVERAUTH, secs), Err(Errno::EINVAL));
        }
        assert_eq!(
            ROW.ioctl(CTTY, TIOCSETVERAUTH, &mut [0; 3], 0, p),
            Err(Errno::EINVAL),
            "not an int"
        );
        assert!(!session(p).s_verauthto.pending());
        assert_eq!(row_ioctl(p, TIOCCHKVERAUTH, 0), Err(Errno::EPERM));
        for secs in [1, 3600] {
            assert_eq!(row_ioctl(p, TIOCSETVERAUTH, secs), Ok(()));
            assert!(session(p).s_verauthto.pending());
            assert_eq!(row_ioctl(p, TIOCCHKVERAUTH, 0), Ok(()));
        }
        let m = member(p, 9);
        assert_eq!(
            row_ioctl(m, TIOCCHKVERAUTH, 0),
            Err(Errno::EPERM),
            "root's uid"
        );
        as_user(0, 1001);
        assert_eq!(row_ioctl(p, TIOCCHKVERAUTH, 0), Err(Errno::EPERM));
        as_user(1000, 1000);
        assert_eq!(row_ioctl(p, TIOCCHKVERAUTH, 0), Ok(()));
        p.process().ps_ppid.set(78);
        assert_eq!(row_ioctl(p, TIOCCHKVERAUTH, 0), Err(Errno::EPERM));
        p.process().ps_ppid.set(77);
        assert_eq!(row_ioctl(p, TIOCCHKVERAUTH, 0), Ok(()));
        // Anyone of the session clears it.
        assert_eq!(row_ioctl(m, TIOCCLRVERAUTH, 0), Ok(()));
        assert_eq!(row_ioctl(p, TIOCCHKVERAUTH, 0), Err(Errno::EPERM));
        assert!(!session(p).s_verauthto.pending());
        assert_eq!(row_ioctl(m, TIOCCLRVERAUTH, 0), Ok(()), "again");
    }

    /// OPENBSD_BUGS 611: a session that ends verified leaves nothing to the next one made on
    /// its pool item, a refused `setsid(2)`'s included.
    #[test]
    fn a_new_session_on_a_used_item_verifies_nobody() {
        let (_g, p) = leader();
        crate::testutil::set_pool_recycle_here(true);
        // Sessions as the C's SESSRELE leaves them: the timeout gone, the two words not.
        let ended: std::vec::Vec<_> = (0..64).map(|_| session_alloc::<G>()).collect();
        let used: std::vec::Vec<_> = ended
            .iter()
            .map(|sess| {
                sess.s_verauthuid.set(1000);
                sess.s_verauthppid.set(77);
                sess.addr()
            })
            .collect();
        drop(ended);
        assert_eq!(sys_setsid(p), Err(Errno::EPERM), "p leads its group");
        // The pool chooses the item, so as many are taken again and one on a used item kept.
        let mut again: std::vec::Vec<_> = (0..64).map(|_| session_alloc::<G>()).collect();
        for sess in &again {
            assert_eq!((sess.s_verauthuid.get(), sess.s_verauthppid.get()), (0, 0));
        }
        let i = again.iter().position(|sess| used.contains(&sess.addr()));
        let sess = again.swap_remove(i.expect("a used item taken again"));
        drop(again);
        crate::testutil::set_pool_recycle_here(false);
        // The same user under the same parent, in that session.
        let q = process(9, 77);
        let mut ids = Ucred::new();
        ids.cr_ruid.set(1000);
        drop(q.set_cred(CredRef::new(ids)));
        enternewpgrp(q.process_ref(), pgrp_alloc::<G>(), Some(sess));
        let _vp = terminal(q);
        assert_eq!(row_ioctl(q, TIOCCHKVERAUTH, 0), Err(Errno::EPERM));
        // The words are what the ioctl reads.
        session(q).s_verauthuid.set(1000);
        session(q).s_verauthppid.set(77);
        assert_eq!(row_ioctl(q, TIOCCHKVERAUTH, 0), Ok(()));
    }

    /// T5: the leader's exit revokes the terminal: the session has none left, whoever still
    /// holds `/dev/tty` is refused as a process without one, and the terminal's own
    /// descriptors are the dead file system's.
    #[test]
    fn the_leader_s_exit_takes_the_terminal_away() {
        let (_g, p) = leader();
        let vp = terminal(p);
        let m = member(p, 9);
        assert_eq!(row_open(m), Ok(()));
        TestGlue::set_curproc(Some(p));
        killjobc(p.process_ref());
        assert!(session(m).ttyvp.is_none());
        assert_eq!(session(m).leader_pid(), None);
        assert_eq!(vp.kind(), VnodeKind::Dead);
        assert_eq!(vp.usecount(), 1, "the descriptor's alone");
        assert!(!tty(SLAVE).t_state_isset(TS_ISOPEN), "closed by the revoke");
        assert_ne!(
            m.process().ps_siglist.load(Ordering::Relaxed) | m.p_siglist.load(Ordering::Relaxed),
            0,
            "SIGHUP to the foreground group"
        );
        assert_eq!(row_open(m), Err(Errno::ENXIO));
        assert_eq!(row_read(m).0, Err(Errno::EIO));
        assert_eq!(row_write(m, b"x").0, Err(Errno::EIO));
        assert_eq!(row_ioctl(m, TIOCCHKVERAUTH, 0), Err(Errno::EIO));
    }

    /// A terminal revoked with its session still pointing at it (`revoke(2)`): the calls reach
    /// the dead file system, never the device.
    #[test]
    fn a_revoked_terminal_answers_as_the_dead_file_system() {
        let (_g, p) = leader();
        let vp = terminal(p);
        TestGlue::set_curproc(Some(p));
        assert_eq!(vop_revoke(vp, REVOKEALL), Ok(()));
        assert!(session(p).ttyvp.points_to(vp));
        assert_eq!(row_open(p), Err(Errno::ENXIO));
        assert_eq!(row_read(p), (Ok(()), std::vec![]), "end of file");
        assert_eq!(row_write(p, b"x"), (Err(Errno::EIO), 0));
        assert_eq!(row_ioctl(p, TIOCGWINSZ, 0), Err(Errno::EBADF));
        assert_eq!((vp.usecount(), vp.ctty_calls()), (2, 0));
    }

    /// T6 (OPENBSD_BUGS 610): the leader exits, and the last descriptor closes, while another
    /// process is inside a call: the vnode it works on stays its own dead one until it leaves,
    /// however short of vnodes the system is; after it, the vnode may be recycled.
    #[test]
    fn a_vnode_in_use_by_a_call_is_never_given_to_another_file() {
        let (_g, p) = leader();
        let vp = terminal(p);
        let m = member(p, 9);
        TestGlue::set_curproc(Some(m));
        let other = |why: &str| {
            let nvp = getnewvnode_id::<G>(VT_NON, None, VopsId::SPEC).unwrap();
            assert_eq!(nvp.usecount(), 1, "{why}");
            nvp
        };
        let ran = with_cttyvp(m, |ttyvp| {
            assert!(core::ptr::eq(ttyvp, vp));
            TestGlue::set_curproc(Some(p));
            killjobc(p.process_ref());
            let _ = vrele(vp);
            assert_eq!(vp.usecount(), 1, "the call's");
            vfs::<G>().maxvnodes.store(1, Ordering::SeqCst);
            for _ in 0..4 {
                assert!(!core::ptr::eq(other("not the call's"), vp));
            }
            TestGlue::set_curproc(Some(m));
            assert_eq!(ttyvp.kind(), VnodeKind::Dead);
            let mut iov = [Iovec::default()];
            let mut uio = Uio::kernel_write(&mut iov, b"x", Some(m));
            assert_eq!(
                vop_write(ttyvp, &mut uio, IO_NDELAY, Cred::NOCRED),
                Err(Errno::EIO)
            );
        });
        assert!(ran.is_some());
        assert_eq!((vp.usecount(), vp.ctty_calls()), (0, 0));
        assert!(
            core::ptr::eq(other("free"), vp),
            "what the C's sleeper would have written to"
        );
    }

    /// A close of one of the terminal's two descriptors, then of the last, by `closer`, with
    /// `calls` calls of the session at work on it: what `spec_close` does, against the C's.
    fn last_close_under(calls: u32, stranger: bool) {
        let (_g, p) = leader();
        let vp = terminal(p);
        let m = member(p, 9);
        let closer = if stranger {
            let q = process(20, 1);
            setsid(q);
            q
        } else {
            p
        };
        let shut = || {
            // Another descriptor's close first: never the last.
            vref(vp);
            open(vp, p);
            close(vp, closer);
            assert!(session(p).ttyvp.points_to(vp));
            assert!(tty(SLAVE).t_state_isset(TS_ISOPEN));
            close(vp, closer);
        };
        match calls {
            0 => shut(),
            1 => with_cttyvp(m, |_| shut()).unwrap(),
            _ => with_cttyvp(m, |_| with_cttyvp(p, |_| shut()))
                .flatten()
                .unwrap(),
        }
        assert_eq!(session(p).ttyvp.is_none(), !stranger, "{calls} calls");
        assert_eq!(
            tty(SLAVE).t_state_isset(TS_ISOPEN),
            stranger,
            "{calls} calls"
        );
        assert_eq!(
            (vp.usecount(), vp.ctty_calls()),
            (u32::from(stranger), 0),
            "{calls} calls"
        );
    }

    /// T7: `spec_close` counts as the C does, whatever calls are in flight: the last
    /// descriptor's close by a process of the session gives the session's reference back and
    /// closes the device; one by a stranger does neither.
    #[test]
    fn the_last_close_closes_the_terminal_under_a_call() {
        for calls in 0..3 {
            for stranger in [false, true] {
                // A thread of its own: the ptys and the processes are the thread's.
                std::thread::spawn(move || last_close_under(calls, stranger))
                    .join()
                    .unwrap();
            }
        }
    }

    /// The calls are left out of the sum over a device's aliases too: with a second node of the
    /// terminal, the last descriptor's close is still found under a call.
    #[test]
    fn a_call_is_left_out_of_the_aliases_sum() {
        let (_g, p) = leader();
        let vp = terminal(p);
        // A second node of the same device, with a descriptor of its own.
        let alias = getnewvnode_id::<G>(VT_NON, None, VopsId::SPEC).unwrap();
        alias.set_vtype(VCHR);
        assert!(checkalias(alias, SLAVE, None).is_none());
        open(alias, p);
        with_cttyvp(p, |_| {
            close(alias, p);
            assert!(session(p).ttyvp.points_to(vp));
            assert!(tty(SLAVE).t_state_isset(TS_ISOPEN));
            close(vp, p);
            assert!(session(p).ttyvp.is_none());
            assert!(!tty(SLAVE).t_state_isset(TS_ISOPEN));
        })
        .unwrap();
    }

    /// A call that is still leaving the session's old terminal, closed under it, takes nothing
    /// from the count of the new one the leader has meanwhile: why the calls are counted on the
    /// vnode and not on the session, whose count would be one too low for the new terminal, so
    /// that the close of one of its two descriptors would close it.
    #[test]
    fn a_call_leaving_the_old_terminal_does_not_close_the_new_one() {
        const SLAVE2: Dev = makedev(5, 1);
        let (_g, p) = leader();
        let old = terminal(p);
        let m = member(p, 9);
        let new = with_cttyvp(m, |vp| {
            assert!(core::ptr::eq(vp, old));
            close(old, p);
            assert!(session(p).ttyvp.is_none());
            assert!(!tty(SLAVE).t_state_isset(TS_ISOPEN));
            // The leader takes another terminal, with two descriptors.
            let new = terminal_of(p, SLAVE2, makedev(6, 1));
            vref(new);
            open(new, p);
            assert_eq!((old.ctty_calls(), new.ctty_calls()), (1, 0));
            close(new, p);
            assert!(session(p).ttyvp.points_to(new));
            assert!(tty(SLAVE2).t_state_isset(TS_ISOPEN));
            assert_eq!(new.usecount(), 2);
            new
        })
        .unwrap();
        assert_eq!((old.usecount(), old.ctty_calls()), (0, 0));
        assert!(session(p).ttyvp.points_to(new));
        // And the last close of the new one is the last.
        close(new, p);
        assert!(session(p).ttyvp.is_none());
        assert!(!tty(SLAVE2).t_state_isset(TS_ISOPEN));
    }
}
/* </TESTS> */
