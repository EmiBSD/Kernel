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

/*
 * Copyright (c) 1982, 1986, 1989, 1993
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
 *	@(#)tty_pty.c	8.4 (Berkeley) 2/20/95
 */
/* </LICENSES> */

/* <CODE> */
//! The pseudo-teletype driver (actually two drivers, requiring two entries in `cdevsw`):
//! `kern/tty_pty.c`, the kernel half (the `/dev/ptm` cloning ioctl's file and vnode work is
//! `bsd`'s, `sys/kern/tty_pty.rs`, N5).
//!
//! Upstream: sys/kern/tty_pty.c @ 3ce1f3f79392
//! LZ: sys/kern/tty_pty.rs@3c62ede68802
//!
//! `pts` is `/dev/tty[p-zP-T][0-9a-zA-Z]`, the slave side a program uses as its terminal;
//! `ptc` is `/dev/pty[p-zP-T][0-9a-zA-Z]`, the master side (`sshd`, `xterm`, `script`) that
//! sees the slave's output and feeds its input.
//!
//! ## Deviations
//! - `ptsclose` ORs the errnos of the line discipline's close and `ttyclose` in C; here the
//!   first error wins (LZ's).
//! - `ptsread`'s remote mode tests `ureadc(..) < 0`, which no errno is, so the C ignores a
//!   copy error there; so does this port (LZ's).
//! - The entry points answer `ENXIO` for a minor without a softc, where the C would
//!   dereference NULL (LZ's).
//! - `NPTY` (`pty.h`, which `config(8)` writes from `pseudo-device pty 16`) is a constant
//!   (LZ's).
//!
//! ## Redesign
//! - LZ's `pt_softc[]` was a raw `malloc(M_DEVBUF)` array of `Option<&'static PtSoftc>`
//!   grown by `copy_nonoverlapping` under `pt_softc_lock`, read by an `unsafe` index, its
//!   softcs written into raw blocks and shared under an `unsafe impl Sync` (8 `unsafe`). Here
//!   the slots are a table of `OnceStatic`s in the glue's tables ([`PtyTables`], `NPTY_MAX` of
//!   them, set once each under `pt_softc_lock` and read without it, as the C reads a slot it
//!   made): `npty` still grows by powers of two (it is what `pty_getfree` scans and where a new
//!   pty's minor comes from), the array's reallocation is gone. A softc is an `MBox` of
//!   `M_DEVBUF` leaked for the kernel's life (the C never frees one), its tty a counted
//!   handle, its flags atomic words.
//! - `t_oproc = ptsstart` is the [`PtsDriver`] the master's open sets ([`TtyDriver`],
//!   decision 46); `t_oproc != NULL`, "the controller is still around", is
//!   `Tty::has_driver`.
//! - `ptcread_filtops`, `ptcwrite_filtops` and `ptcexcept_filtops` are [`PtcRead`],
//!   [`PtcWrite`] and [`PtcExcept`], `impl kernel::file::event::Filter`s; a master knote's hook is
//!   the minor, a word compared and never followed (the softc found again in the table).
//! - `ptyioctl` is told which side it was called for (`master`), where the C compares
//!   `cdevsw[major(dev)].d_open` with `ptcopen`: the rows are two types (N8.8b), [`PtsDev`]
//!   (`cdev_tty_init(NPTY,pts)`) and [`PtcDev`] (`cdev_ptc_init(NPTY,ptc)`), and each names
//!   its side. Their `d_tty` (`ptstty`, `ptctty`) answers a counted handle.
//! - `/dev/ptm` ([`PtmDev`], `cdev_ptm_init(NPTY,ptm)`) is here whole since N8.8b
//!   (LZ's N4.7b left `PTMGET`'s file and vnode work in `bsd`): [`ptmioctl`] holds the two
//!   descriptors and undoes them in one place, [`ptm_open_pair`] is the C's body between
//!   `retry:` and the names, its `goto bad` a `?`. The root credentials of the two opens and
//!   of the slave's `VOP_SETATTR` live for that one call each, as the C's `crget`/`crfree`.
//!   [`ptmattach`] finds the slaves' major by their row's type (`chr_major_of`).

use core::marker::PhantomData;
use core::ptr;
use core::sync::atomic::{AtomicI32, Ordering};

use hal::mem::malloc::{M_WAITOK, MBox};
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::RawRwlock;
use hal::sync::sleep::PCATCH;
use hal::user::{pod_from_bytes, pod_to_bytes};
use sysdefs::base::errno::Errno;
use sysdefs::base::types::{Dev, major, makedev, minor};
use sysdefs::file::fcntl::{FNONBLOCK, FREAD, FWRITE};
use sysdefs::file::filio::FIONREAD;
use sysdefs::file::stat::{ALLPERMS, S_IRUSR, S_IWGRP, S_IWUSR};
use sysdefs::fs::mount::MNT_RDONLY;
use sysdefs::proc::pledge::{PLEDGE_RPATH, PLEDGE_WPATH};
use sysdefs::sig::signal::{NSIG, SIGINFO, SIGTTIN};

use crate::assert::kpanic;
use crate::base::sysctl::SysctlReq;
use crate::dev::conf::{CharDevice, DevKind};
use crate::file::descrip::{closef, falloc, fdinsert, fdplock, fdpunlock, fdremove};
use crate::file::event::{
    __EV_HUP, __EV_POLL, __EV_SELECT, EV_EOF, EVFILT_EXCEPT, EVFILT_READ, EVFILT_WRITE,
    FILTEROP_ISFD, Filter, Filterops, Knote, NOTE_OOB,
};
use crate::file::select::{Selinfo, selwakeup};
use crate::file::uio::{Uio, UioMove};
use crate::file::{DTYPE_VNODE, FileGlue, FileRef};
use crate::fs::lookup::{namei, ndinit};
use crate::fs::namei::{KERNELPATH, LOCKLEAF, LOOKUP, NOFOLLOW, Nameidata, NiDirp};
use crate::fs::spec::chr_major_of;
use crate::fs::subr::{vattr_null, vput, vrele};
use crate::fs::vnode::{REVOKEALL, VA_UTIMES_NULL, VALIASED, VCHR, Vattr, Vnode};
use crate::fs::vops::{Cred, vop_open, vop_revoke, vop_setattr, vop_unlock};
use crate::proc::cred::crget;
use crate::proc::{I32Word, PS_PPWAIT, ProcGlue, Thread, U8Word, suser};
use crate::sig::sigio::TIOCGPGRP;
use crate::sig::{pgsignal, sigismasked};
use crate::time::tc::getnanotime;
use crate::tty::termios::{
    B115200, EXTPROC, ICANON, IXON, NOFLSH, NOKERNINFO, TIOCCBRK, TIOCEXT, TIOCPKT, TIOCPKT_DOSTOP,
    TIOCPKT_IOCTL, TIOCPKT_NOSTOP, TIOCPKT_START, TIOCPKT_STOP, TIOCREMOTE, TIOCSBRK, TIOCSETA,
    TIOCSETAF, TIOCSETAW, TIOCSETD, TIOCSIG, TIOCUCNTL, TIOCUCNTL_CBRK, TIOCUCNTL_SBRK,
    TTYDEF_CFLAG, TTYDEF_IFLAG, TTYDEF_LFLAG, TTYDEF_OFLAG, VSTART, VSTOP, cceq, ctrl, uioccmd,
};
use crate::tty::{
    IO_NDELAY, PTMGET, Ptmget, TS_CARR_ON, TS_ISOPEN, TS_TTSTOP, TS_WOPEN, TS_XCLUDE, TTIPRI,
    TTOPEN, TTOPRI, TTY_GID, TTYBG, TTYIN, TTYOUT, Tty, TtyDriver, TtyRef, isbackground, linesw,
    ttioctl, ttkqfilter_row, ttsetwater, ttwakeup, ttwakeupwr, ttychars, ttyclose, ttyflush,
    ttyinfo, ttymalloc, ttysleep, ttysleep_nsec,
};

/// Chunk size iomoved to/from user.
const BUFSIZ: usize = 100;

// XXX this needs to come from somewhere sane, and work with MAKEDEV

/// The letters of the pty names.
const TTY_LETTERS: &[u8] = b"pqrstuvwxyzPQRST";
/// The suffixes of the pty names.
const TTY_SUFFIX: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";

/// `NPTY`: `pseudo-device pty 16` (MI `conf/GENERIC`).
pub const NPTY: i32 = 16;

/// Number of initial ptys.
pub const NPTY_MIN: i32 = 8;
/// Maximum number of ptys supported.
pub const NPTY_MAX: i32 = 992;

/// Packet mode.
pub const PF_PKT: i32 = 0x08;
/// User told stopped.
pub const PF_STOPPED: i32 = 0x10;
/// Remote and flow controlled input.
pub const PF_REMOTE: i32 = 0x20;
/// No ^S/^Q flow control.
pub const PF_NOSTOP: i32 = 0x40;
/// User control mode.
pub const PF_UCNTL: i32 = 0x80;

/// `M_DEVBUF`: device driver memory (`vmstat -m`'s `devbuf`).
const M_DEVBUF: i32 = 2;

/// A second in nanoseconds.
const SEC_NSEC: u64 = 1_000_000_000;

/// `struct pt_softc`: one pseudo-terminal.
pub struct PtSoftc<G: ProcGlue> {
    /// `pt_tty`.
    pub pt_tty: TtyRef<G>,
    /// `pt_flags` (`PF_*`).
    pub pt_flags: I32Word,
    /// `pt_selr`.
    pub pt_selr: Selinfo<G>,
    /// `pt_selw`.
    pub pt_selw: Selinfo<G>,
    /// `pt_send`: the `TIOCPKT_*` byte the master reads next in packet mode.
    pub pt_send: U8Word,
    /// `pt_ucntl`: the user control byte the master reads next.
    pub pt_ucntl: U8Word,
    /// `pty_pn`: the master's path, NUL-terminated.
    pub pty_pn: [u8; 11],
    /// `pty_sn`: the slave's path, NUL-terminated.
    pub pty_sn: [u8; 11],
}

/// The ptys of one glue: `pt_softc[]`, `npty`, `pt_softc_lock`, `pts_major`.
pub struct PtyTables<G: ProcGlue> {
    /// `pt_softc_lock`: for pty array (the growth and the slots' filling).
    lock: RawRwlock,
    /// `npty`: size of pty array (grown by powers of two up to `maxptys`).
    npty: AtomicI32,
    /// `pt_softc[]`: each slot set once, for the kernel's life.
    slots: [OnceStatic<&'static PtSoftc<G>>; NPTY_MAX as usize],
    /// `pts_major`.
    pts_major: AtomicI32,
}

impl<G: ProcGlue> PtyTables<G> {
    /// No pty yet (`ptyattach` sets `npty`).
    pub const fn new() -> Self {
        Self {
            lock: RawRwlock::new("ptarrlk"),
            npty: AtomicI32::new(0),
            slots: [const { OnceStatic::new() }; NPTY_MAX as usize],
            pts_major: AtomicI32::new(0),
        }
    }
}

impl<G: ProcGlue> Default for PtyTables<G> {
    fn default() -> Self {
        Self::new()
    }
}

/// `t_oproc = ptsstart`: the pty's driver of its slave's tty.
pub struct PtsDriver<G>(PhantomData<fn() -> G>);

/// The slaves' row of the device switch, `cdev_tty_init(NPTY,pts)`.
pub struct PtsDev<G>(PhantomData<fn() -> G>);

impl<G> PtsDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// The masters' row of the device switch, `cdev_ptc_init(NPTY,ptc)`.
pub struct PtcDev<G>(PhantomData<fn() -> G>);

impl<G> PtcDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `/dev/ptm`'s row of the device switch, `cdev_ptm_init(NPTY,ptm)`: the ioctl that opens a pair.
pub struct PtmDev<G>(PhantomData<fn() -> G>);

impl<G> PtmDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

/// `ptcread_filtops`: `EVFILT_READ` on the master.
pub struct PtcRead;
/// `ptcwrite_filtops`: `EVFILT_WRITE` on the master.
pub struct PtcWrite;
/// `ptcexcept_filtops`: `EVFILT_EXCEPT` on the master.
pub struct PtcExcept;

/// The erased tables of the master's filters (`kn_fop`'s targets).
struct PtcFiltops<G>(PhantomData<fn() -> G>);

impl<G: ProcGlue> PtcFiltops<G> {
    /// `&ptcread_filtops`.
    const READ: Filterops<G> = Filterops::of::<PtcRead>();
    /// `&ptcwrite_filtops`.
    const WRITE: Filterops<G> = Filterops::of::<PtcWrite>();
    /// `&ptcexcept_filtops`.
    const EXCEPT: Filterops<G> = Filterops::of::<PtcExcept>();
}

/// `maxptys`: maximum number of ptys.
const MAXPTYS: i32 = NPTY_MAX;

/// The glue's pty tables.
fn tables<G: ProcGlue>() -> &'static PtyTables<G> {
    &G::tables().pty
}

/// `pt_softc[minor]`, `None` for a slot not made yet.
pub fn pt_softc<G: ProcGlue>(minor: u32) -> Option<&'static PtSoftc<G>> {
    let t = tables::<G>();
    if minor as i32 >= t.npty.load(Ordering::Acquire) {
        return None;
    }
    t.slots.get(minor as usize)?.get().copied()
}

/// The softc and tty of `dev`, for the entry points (`ENXIO` for a slot never made).
fn pty_of<G: ProcGlue>(dev: Dev) -> Result<(&'static PtSoftc<G>, &'static Tty<G>), Errno> {
    let pti = pt_softc::<G>(minor(dev)).ok_or(Errno::ENXIO)?;
    Ok((pti, &pti.pt_tty))
}

/// `ptydevname`: the names of pty `minor` (master, slave), empty past the letters.
pub fn ptydevname(minor: i32) -> ([u8; 11], [u8; 11]) {
    let mut buf = *b"/dev/XtyXX\0";

    let i = minor as usize / TTY_SUFFIX.len();
    let j = minor as usize % TTY_SUFFIX.len();
    if i >= TTY_LETTERS.len() {
        return ([0; 11], [0; 11]);
    }
    buf[5] = b'p';
    buf[8] = TTY_LETTERS[i];
    buf[9] = TTY_SUFFIX[j];
    let pn = buf;
    buf[5] = b't';
    (pn, buf)
}

/// `check_pty`: check if the minor is correct and ensure necessary structures are properly
/// allocated.
pub fn check_pty<G: ProcGlue>(dev: Dev) -> Result<(), Errno> {
    let t = tables::<G>();
    let minor = minor(dev) as i32;

    let w = t.lock.write();
    let npty = t.npty.load(Ordering::Relaxed);
    if minor >= npty {
        // check if the requested pty can be granted
        if minor >= MAXPTYS {
            drop(w);
            // tablefull("pty"): log(LOG_ERR, "%s: table is full\n", tab)
            crate::base::prf::log(
                crate::base::log::LOG_ERR,
                format_args!("pty: table is full\n"),
            );
            return Err(Errno::ENXIO);
        }

        // grow pty array by powers of two, up to maxptys
        let mut newnpty = npty.max(1);
        while newnpty <= minor {
            newnpty *= 2;
        }

        if newnpty > MAXPTYS {
            newnpty = MAXPTYS;
        }
        t.npty.store(newnpty, Ordering::Release);
    }

    // If the entry is not yet allocated, allocate one.
    let slot = &t.slots[minor as usize];
    if slot.get().is_none() {
        let tp = ttymalloc::<G>(1_000_000);
        tp.t_dev.set(dev);
        let (pty_pn, pty_sn) = ptydevname(minor);
        let Some(pti) = MBox::new(
            M_DEVBUF,
            M_WAITOK,
            PtSoftc {
                pt_tty: tp,
                pt_flags: I32Word::new(0),
                pt_selr: Selinfo::new(),
                pt_selw: Selinfo::new(),
                pt_send: U8Word::new(0),
                pt_ucntl: U8Word::new(0),
                pty_pn,
                pty_sn,
            },
        ) else {
            kpanic(format_args!("check_pty: out of memory"));
        };
        let _ = slot.set(MBox::leak(pti));
    }
    drop(w);
    Ok(())
}

/// `ptyattach`: establish `n` (or default if `n` is 1) ptys in the system.
pub fn ptyattach<G: ProcGlue>(n: i32) {
    // maybe should allow 0 => none?
    let n = if n <= 1 { NPTY_MIN } else { n };
    tables::<G>().npty.store(n.min(MAXPTYS), Ordering::Release);

    // If we have pty, we need ptm too.
    ptmattach::<G>(1);
}

/// `ptsopen`: open the slave side.
pub fn ptsopen<G: ProcGlue>(
    dev: Dev,
    flag: i32,
    _devtype: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    check_pty::<G>(dev)?;

    let (_pti, tp) = pty_of::<G>(dev)?;
    if !tp.t_state_isset(TS_ISOPEN) {
        tp.t_state_set(TS_WOPEN);
        ttychars(tp); // Set up default chars
        tp.set_t_iflag(TTYDEF_IFLAG);
        tp.set_t_oflag(TTYDEF_OFLAG);
        tp.set_t_lflag(TTYDEF_LFLAG);
        tp.set_t_cflag(TTYDEF_CFLAG);
        tp.set_t_ispeed(B115200 as i32);
        tp.set_t_ospeed(B115200 as i32);
        ttsetwater(tp); // would be done in xxparam()
    } else if tp.t_state_isset(TS_XCLUDE) && suser(p).is_err() {
        return Err(Errno::EBUSY);
    }
    if tp.has_driver() {
        // Ctrlr still around.
        tp.t_state_set(TS_CARR_ON);
    }
    while !tp.t_state_isset(TS_CARR_ON) {
        tp.t_state_set(TS_WOPEN);
        if flag & FNONBLOCK != 0 {
            break;
        }
        ttysleep(
            tp,
            ptr::from_ref(&tp.t_rawq).cast(),
            TTIPRI | PCATCH,
            TTOPEN,
        )?;
    }
    let error = linesw(tp).open(dev, tp, p);
    ptcwakeup(tp, FREAD | FWRITE);
    error
}

/// `ptsclose`: close the slave side.
pub fn ptsclose<G: ProcGlue>(
    dev: Dev,
    flag: i32,
    _mode: i32,
    p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let (_pti, tp) = pty_of::<G>(dev)?;

    let error = linesw(tp).close(tp, flag, p);
    let error = error.and(ttyclose(tp));
    ptcwakeup(tp, FREAD | FWRITE);
    error
}

/// `ptsread`: read from the slave side.
pub fn ptsread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let (pti, tp) = pty_of::<G>(dev)?;
    let mut error = Ok(());

    loop {
        // again:
        if pti.pt_flags.get() & PF_REMOTE != 0 {
            loop {
                let bg = G::with_curproc(|p| {
                    let p = p?;
                    let pr = p.process();
                    if !isbackground(pr, tp) {
                        return None;
                    }
                    // A process in the background of a tty is in a process group.
                    let pg = {
                        let r = hal::sync::klock::reader();
                        pr.pgrp(&r).cloned()
                    };
                    if sigismasked(p, SIGTTIN)
                        || pg.as_ref().is_none_or(|pg| pg.pg_jobc.get() == 0)
                        || pr.ps_flags.load(Ordering::Relaxed) & PS_PPWAIT != 0
                    {
                        return Some(Err(Errno::EIO));
                    }
                    pgsignal(pg.as_deref(), SIGTTIN, true);
                    Some(Ok(()))
                });
                match bg {
                    None => break,
                    Some(Err(e)) => return Err(e),
                    Some(Ok(())) => ttysleep_nsec(
                        tp,
                        ptr::from_ref(&crate::sched::NOWAKE).cast(),
                        TTIPRI | PCATCH,
                        TTYBG,
                        SEC_NSEC,
                    )?,
                }
            }
            if tp.t_canq.c_cc.get() == 0 {
                if flag & IO_NDELAY != 0 {
                    return Err(Errno::EWOULDBLOCK);
                }
                ttysleep(tp, ptr::from_ref(&tp.t_canq).cast(), TTIPRI | PCATCH, TTYIN)?;
                continue;
            }
            while tp.t_canq.c_cc.get() > 1 && uio.resid() > 0 {
                // The C's `ureadc(..) < 0` is never true (see the module's deviations).
                let c = tp.t_canq.getc();
                let _ = uio.uiomove(&mut [c as u8]);
            }
            if tp.t_canq.c_cc.get() == 1 {
                let _ = tp.t_canq.getc();
            }
            if tp.t_canq.c_cc.get() != 0 {
                return error;
            }
        } else if tp.has_driver() {
            error = linesw(tp).read(tp, uio, flag);
        }
        break;
    }
    ptcwakeup(tp, FWRITE);
    error
}

/// `ptswrite`: write to pseudo-tty. Wakeups of controlling tty will happen indirectly, when
/// tty driver calls `ptsstart`.
pub fn ptswrite<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let (_pti, tp) = pty_of::<G>(dev)?;

    if !tp.has_driver() {
        return Err(Errno::EIO);
    }
    linesw(tp).write(tp, uio, flag)
}

/// `ptsstart`: start output on pseudo-tty. Wake up process polling or sleeping for input
/// from controlling tty.
pub fn ptsstart<G: ProcGlue>(tp: &Tty<G>) {
    let Some(pti) = pt_softc::<G>(minor(tp.t_dev.get())) else {
        return;
    };

    if tp.t_state_isset(TS_TTSTOP) {
        return;
    }
    if pti.pt_flags.get() & PF_STOPPED != 0 {
        pti.pt_flags.set(pti.pt_flags.get() & !PF_STOPPED);
        pti.pt_send.set(TIOCPKT_START as u8);
    }
    ptcwakeup(tp, FREAD);
}

impl<G: ProcGlue> TtyDriver<G> for PtsDriver<G> {
    /// `ptsstart`.
    fn start(&self, tp: &Tty<G>) {
        ptsstart(tp);
    }
}

/// `ptsstop`: stop output on the slave side (the `d_stop` of `pts`).
pub fn ptsstop<G: ProcGlue>(tp: &Tty<G>, flush: i32) -> Result<(), Errno> {
    let Some(pti) = pt_softc::<G>(minor(tp.t_dev.get())) else {
        return Ok(());
    };
    let mut flush = flush;

    // note: FLUSHREAD and FLUSHWRITE already ok
    if flush == 0 {
        flush = TIOCPKT_STOP;
        pti.pt_flags.set(pti.pt_flags.get() | PF_STOPPED);
    } else {
        pti.pt_flags.set(pti.pt_flags.get() & !PF_STOPPED);
    }
    pti.pt_send.set(pti.pt_send.get() | flush as u8);
    // change of perspective
    let mut flag = 0;
    if flush & FREAD != 0 {
        flag |= FWRITE;
    }
    if flush & FWRITE != 0 {
        flag |= FREAD;
    }
    ptcwakeup(tp, flag);
    Ok(())
}

/// `ptcwakeup`: wake up the master's readers (`FREAD`) or writers (`FWRITE`).
pub fn ptcwakeup<G: ProcGlue>(tp: &Tty<G>, flag: i32) {
    let Some(pti) = pt_softc::<G>(minor(tp.t_dev.get())) else {
        return;
    };

    if flag & FREAD != 0 {
        selwakeup(&pti.pt_selr);
        hal::sync::sleep::wakeup(tp.t_outq.cf_chan());
    }
    if flag & FWRITE != 0 {
        selwakeup(&pti.pt_selw);
        hal::sync::sleep::wakeup(tp.t_rawq.cf_chan());
    }
}

/// `ptcopen`: open the master side.
pub fn ptcopen<G: ProcGlue>(
    dev: Dev,
    _flag: i32,
    _devtype: i32,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    check_pty::<G>(dev)?;

    let (pti, tp) = pty_of::<G>(dev)?;
    if tp.has_driver() {
        return Err(Errno::EIO);
    }
    tp.set_driver(&PtsDriver::<G>(PhantomData));
    let _ = linesw(tp).modem(tp, true);
    tp.t_lflag_clr(EXTPROC);
    pti.pt_flags.set(0);
    pti.pt_send.set(0);
    pti.pt_ucntl.set(0);
    Ok(())
}

/// `ptcclose`: close the master side.
pub fn ptcclose<G: ProcGlue>(
    dev: Dev,
    _flag: i32,
    _devtype: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    let (_pti, tp) = pty_of::<G>(dev)?;

    let _ = linesw(tp).modem(tp, false);
    tp.t_state_clr(TS_CARR_ON);
    tp.clear_driver(); // mark closed
    Ok(())
}

/// `ptcread`: read the slave's output from the master side.
pub fn ptcread<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let (pti, tp) = pty_of::<G>(dev)?;
    let mut buf = [0u8; BUFSIZ];
    let mut bufcc = 0;

    // We want to block until the slave is open, and there's something to read; but if we
    // lost the slave or we're NBIO, then return the appropriate error instead.
    loop {
        if tp.t_state_isset(TS_ISOPEN) {
            if pti.pt_flags.get() & PF_PKT != 0 && pti.pt_send.get() != 0 {
                uio.uiomove(&mut [pti.pt_send.get()])?;
                if i32::from(pti.pt_send.get()) & TIOCPKT_IOCTL != 0 {
                    let cc = uio.resid().min(size_of::<crate::tty::termios::Termios>());
                    let mut t = [0u8; size_of::<crate::tty::termios::Termios>()];
                    let _ = pod_to_bytes(&tp.termios(), &mut t);
                    uio.uiomove(&mut t[..cc])?;
                }
                pti.pt_send.set(0);
                return Ok(());
            }
            if pti.pt_flags.get() & PF_UCNTL != 0 && pti.pt_ucntl.get() != 0 {
                uio.uiomove(&mut [pti.pt_ucntl.get()])?;
                pti.pt_ucntl.set(0);
                return Ok(());
            }
            if tp.t_outq.c_cc.get() != 0 && !tp.t_state_isset(TS_TTSTOP) {
                break;
            }
        }
        if !tp.t_state_isset(TS_CARR_ON) {
            return Ok(()); // EOF
        }
        if flag & IO_NDELAY != 0 {
            return Err(Errno::EWOULDBLOCK);
        }
        hal::sync::sleep::tsleep_nsec(
            tp.t_outq.cf_chan(),
            TTIPRI | PCATCH,
            TTYIN,
            hal::sync::sleep::INFSLP,
        )?;
    }
    let mut error = Ok(());
    if pti.pt_flags.get() & (PF_PKT | PF_UCNTL) != 0 {
        error = uio.uiomove(&mut [0]);
    }
    while uio.resid() > 0 && error.is_ok() {
        let cc = uio.resid().min(BUFSIZ);
        let cc = tp.t_outq.q_to_b(&mut buf[..cc]);
        if cc > bufcc {
            bufcc = cc;
        }
        if cc == 0 {
            break;
        }
        error = uio.uiomove(&mut buf[..cc]);
    }
    ttwakeupwr(tp);
    if bufcc != 0 {
        hal::mem::explicit_bzero(&mut buf[..bufcc]);
    }
    error
}

/// How `ptcwrite` ends.
enum PtcExit {
    /// `goto block`.
    Block,
    /// `goto interrupt`.
    Interrupt,
    /// `goto done` with this result.
    Done(Result<(), Errno>),
}

/// `ptcwrite`: feed the slave's input from the master side.
pub fn ptcwrite<G: ProcGlue>(dev: Dev, uio: &mut dyn UioMove, flag: i32) -> Result<(), Errno> {
    let (pti, tp) = pty_of::<G>(dev)?;
    let mut buf = [0u8; BUFSIZ];
    let mut cp = 0usize;
    let mut cc = 0usize;
    let mut bufcc = 0usize;
    let mut cnt = 0usize;

    let error = 'done: loop {
        // again:
        let exit = 'body: {
            if !tp.t_state_isset(TS_ISOPEN) {
                break 'body PtcExit::Block;
            }
            if pti.pt_flags.get() & PF_REMOTE != 0 {
                if tp.t_canq.c_cc.get() != 0 {
                    break 'body PtcExit::Block;
                }
                while uio.resid() > 0 && tp.t_canq.c_cc.get() < tp.ttyhog() - 1 {
                    if cc == 0 {
                        cc = uio.resid().min(BUFSIZ);
                        cc = cc.min((tp.ttyhog() - 1 - tp.t_canq.c_cc.get()) as usize);
                        if cc > bufcc {
                            bufcc = cc;
                        }
                        cp = 0;
                        if let Err(e) = uio.uiomove(&mut buf[..cc]) {
                            break 'body PtcExit::Done(Err(e));
                        }
                        // check again for safety
                        if !tp.t_state_isset(TS_ISOPEN) {
                            break 'body PtcExit::Done(Err(Errno::EIO));
                        }
                    }
                    if cc != 0 {
                        let _ = tp.t_canq.b_to_q(&buf[cp..cp + cc]);
                    }
                    cc = 0;
                }
                let _ = tp.t_canq.putc(0);
                ttwakeup(tp);
                hal::sync::sleep::wakeup(ptr::from_ref(&tp.t_canq));
                break 'body PtcExit::Done(Ok(()));
            }
            loop {
                if cc == 0 {
                    cc = uio.resid().min(BUFSIZ);
                    if cc > bufcc {
                        bufcc = cc;
                    }
                    cp = 0;
                    if let Err(e) = uio.uiomove(&mut buf[..cc]) {
                        break 'body PtcExit::Done(Err(e));
                    }
                    // check again for safety
                    if !tp.t_state_isset(TS_ISOPEN) {
                        break 'body PtcExit::Done(Err(Errno::EIO));
                    }
                }
                bufcc = cc;
                while cc > 0 {
                    if tp.t_rawq.c_cc.get() + tp.t_canq.c_cc.get() >= tp.ttyhog() - 2
                        && (tp.t_canq.c_cc.get() > 0 || tp.t_lflag() & ICANON == 0)
                    {
                        hal::sync::sleep::wakeup(ptr::from_ref(&tp.t_rawq));
                        break 'body PtcExit::Block;
                    }
                    let c = i32::from(buf[cp]);
                    cp += 1;
                    if linesw(tp).rint(c, tp) == 1
                        && hal::sync::sleep::tsleep_nsec(
                            ptr::from_ref(tp),
                            TTIPRI | PCATCH,
                            "ttyretype",
                            // tsleep(.., 1): one tick
                            crate::time::timeout::tick() as u64 * 1000,
                        ) == Err(Errno::EINTR)
                    {
                        break 'body PtcExit::Interrupt;
                    }
                    cnt += 1;
                    cc -= 1;
                }
                cc = 0;
                if uio.resid() == 0 {
                    break;
                }
            }
            PtcExit::Done(Ok(()))
        };

        match exit {
            PtcExit::Done(e) => break 'done e,
            PtcExit::Interrupt => {
                // adjust for data copied in but not written
                uio.set_resid(uio.resid() + cc);
                break 'done Ok(());
            }
            PtcExit::Block => {
                // Come here to wait for slave to open, for space in outq, or space in rawq.
                if !tp.t_state_isset(TS_CARR_ON) {
                    break 'done Err(Errno::EIO);
                }
                if flag & IO_NDELAY != 0 {
                    // adjust for data copied in but not written
                    uio.set_resid(uio.resid() + cc);
                    break 'done if cnt == 0 {
                        Err(Errno::EWOULDBLOCK)
                    } else {
                        Ok(())
                    };
                }
                if let Err(e) = hal::sync::sleep::tsleep_nsec(
                    tp.t_rawq.cf_chan(),
                    TTOPRI | PCATCH,
                    TTYOUT,
                    hal::sync::sleep::INFSLP,
                ) {
                    // interrupt: adjust for data copied in but not written
                    uio.set_resid(uio.resid() + cc);
                    break 'done Err(e);
                }
            }
        }
    };
    // done:
    if bufcc != 0 {
        hal::mem::explicit_bzero(&mut buf[..bufcc]);
    }
    error
}

/// `kn->kn_hook` of a master-side knote: its pty (the minor the hook holds).
fn kn_pti<G: ProcGlue>(kn: &Knote<G>) -> &'static PtSoftc<G> {
    match pt_softc::<G>(kn.kn_hook.get().addr() as u32) {
        Some(pti) => pti,
        None => kpanic(format_args!("knote {kn:p}: no pty")),
    }
}

/// `filt_ptcrdetach`: unhooks a read or except knote.
fn filt_ptcrdetach<G: ProcGlue>(kn: &Knote<G>) {
    let pti = kn_pti(kn);
    let _s = hal::cpu::intr::splraise(hal::cpu::intr::IPL_TTY);
    pti.pt_selr.si_note.remove_legacy(kn);
}

impl<G: ProcGlue> Filter<G> for PtcRead {
    const FLAGS: i32 = FILTEROP_ISFD;

    /// `filt_ptcrdetach`.
    fn detach(kn: &Knote<G>) {
        filt_ptcrdetach(kn);
    }

    /// `filt_ptcread`: the master is readable when the slave has output (or a packet-mode or
    /// user-control byte) for it; EOF (and, for poll, a hang-up) once the carrier is gone.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        let pti = kn_pti(kn);
        let tp = &pti.pt_tty;
        kn.kn_data().set(0);

        if tp.t_state_isset(TS_ISOPEN) {
            if !tp.t_state_isset(TS_TTSTOP) {
                kn.kn_data().set(i64::from(tp.t_outq.c_cc.get()));
            }
            if (pti.pt_flags.get() & PF_PKT != 0 && pti.pt_send.get() != 0)
                || (pti.pt_flags.get() & PF_UCNTL != 0 && pti.pt_ucntl.get() != 0)
            {
                kn.kn_data().set(kn.kn_data().get() + 1);
            }
        }
        let mut active = kn.kn_data().get() > 0;

        if tp.t_state_isset(TS_CARR_ON) {
            kn.clear_flags(EV_EOF | __EV_HUP);
        } else {
            kn.set_flags(EV_EOF);
            if kn.has_flags(__EV_POLL) {
                kn.set_flags(__EV_HUP);
            }
            active = true;
        }

        active
    }
}

impl<G: ProcGlue> Filter<G> for PtcWrite {
    const FLAGS: i32 = FILTEROP_ISFD;

    /// `filt_ptcwdetach`.
    fn detach(kn: &Knote<G>) {
        let pti = kn_pti(kn);
        let _s = hal::cpu::intr::splraise(hal::cpu::intr::IPL_TTY);
        pti.pt_selw.si_note.remove_legacy(kn);
    }

    /// `filt_ptcwrite`: the master is writable when the slave's input has room.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        let pti = kn_pti(kn);
        let tp = &pti.pt_tty;
        kn.kn_data().set(0);

        if tp.t_state_isset(TS_ISOPEN) {
            let (rawcc, cancc) = (tp.t_rawq.c_cc.get(), tp.t_canq.c_cc.get());
            if pti.pt_flags.get() & PF_REMOTE != 0 {
                if cancc == 0 {
                    kn.kn_data().set(i64::from(tp.t_canq.c_cn.get()));
                }
            } else if rawcc + cancc < tp.ttyhog() - 2 || (cancc == 0 && tp.t_lflag() & ICANON != 0)
            {
                kn.kn_data()
                    .set(i64::from(tp.t_canq.c_cn.get() - (rawcc + cancc)));
            }
        }
        let mut active = kn.kn_data().get() > 0;

        // Write-side HUP condition is only for poll(2) and select(2).
        if kn.has_flags(__EV_POLL | __EV_SELECT) {
            if tp.t_state_isset(TS_CARR_ON) {
                kn.clear_flags(__EV_HUP);
            } else {
                kn.set_flags(__EV_HUP);
                active = true;
            }
        }

        active
    }
}

impl<G: ProcGlue> Filter<G> for PtcExcept {
    const FLAGS: i32 = FILTEROP_ISFD;

    /// `filt_ptcrdetach`.
    fn detach(kn: &Knote<G>) {
        filt_ptcrdetach(kn);
    }

    /// `filt_ptcexcept`: out-of-band data (packet or user-control mode) and, for poll, the
    /// hang-up.
    fn event(kn: &Knote<G>, _hint: i64) -> bool {
        let pti = kn_pti(kn);
        let tp = &pti.pt_tty;
        let mut active = false;

        if kn.kn_sfflags.get() & NOTE_OOB != 0 {
            // If in packet or user control mode, check for data.
            if (pti.pt_flags.get() & PF_PKT != 0 && pti.pt_send.get() != 0)
                || (pti.pt_flags.get() & PF_UCNTL != 0 && pti.pt_ucntl.get() != 0)
            {
                kn.kn_fflags().set(kn.kn_fflags().get() | NOTE_OOB);
                kn.kn_data().set(1);
                active = true;
            }
        }

        if kn.has_flags(__EV_POLL) {
            if tp.t_state_isset(TS_CARR_ON) {
                kn.clear_flags(__EV_HUP);
            } else {
                kn.set_flags(__EV_HUP);
                active = true;
            }
        }

        active
    }
}

/// `ptckqfilter`: attaches a kqueue filter to the master side.
pub fn ptckqfilter<G: ProcGlue>(dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
    let Some(pti) = pt_softc::<G>(minor(dev)) else {
        return Err(Errno::ENXIO);
    };

    let klist = match kn.kn_filter().get() {
        EVFILT_READ => {
            kn.kn_fop.set(Some(&PtcFiltops::<G>::READ));
            &pti.pt_selr.si_note
        }
        EVFILT_WRITE => {
            kn.kn_fop.set(Some(&PtcFiltops::<G>::WRITE));
            &pti.pt_selw.si_note
        }
        EVFILT_EXCEPT => {
            kn.kn_fop.set(Some(&PtcFiltops::<G>::EXCEPT));
            &pti.pt_selr.si_note
        }
        _ => return Err(Errno::EINVAL),
    };

    // kn->kn_hook = pti: its minor, compared and never followed.
    kn.kn_hook
        .set(ptr::without_provenance_mut(minor(dev) as usize));

    let _s = hal::cpu::intr::splraise(hal::cpu::intr::IPL_TTY);
    klist.insert_legacy(kn);
    Ok(())
}

/// `ptytty` (also `ptstty` and `ptctty`): the tty of a pty.
pub fn ptytty<G: ProcGlue>(dev: Dev) -> Option<&'static Tty<G>> {
    pt_softc::<G>(minor(dev)).map(|pti| &*pti.pt_tty)
}

/// The `int` an ioctl's argument holds.
fn int_arg(data: &[u8]) -> Result<i32, Errno> {
    pod_from_bytes::<i32>(data).ok_or(Errno::EINVAL)
}

/// `ptyioctl` (also `ptsioctl` and `ptcioctl`): ioctls on either side of a pty; `master` is
/// the C's `cdevsw[major(dev)].d_open == ptcopen`, which each side's row answers for itself.
pub fn ptyioctl<G: ProcGlue>(
    dev: Dev,
    master: bool,
    cmd: u64,
    data: &mut [u8],
    flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    let (pti, tp) = pty_of::<G>(dev)?;
    let mut cmd = cmd;

    // IF CONTROLLER STTY THEN MUST FLUSH TO PREVENT A HANG. ttywflush(tp) will hang if
    // there are characters in the outq.
    if cmd == TIOCEXT {
        // When the EXTPROC bit is being toggled, we need to send an TIOCPKT_IOCTL if the
        // packet driver is turned on.
        if int_arg(data)? != 0 {
            if pti.pt_flags.get() & PF_PKT != 0 {
                pti.pt_send.set(pti.pt_send.get() | TIOCPKT_IOCTL as u8);
                ptcwakeup(tp, FREAD);
            }
            tp.t_lflag_set(EXTPROC);
        } else {
            if tp.t_lflag() & EXTPROC != 0 && pti.pt_flags.get() & PF_PKT != 0 {
                pti.pt_send.set(pti.pt_send.get() | TIOCPKT_IOCTL as u8);
                ptcwakeup(tp, FREAD);
            }
            tp.t_lflag_clr(EXTPROC);
        }
        return Ok(());
    } else if master {
        match cmd {
            TIOCGPGRP => {
                // We avoid calling ttioctl on the controller since, in that case, tp must
                // be the controlling terminal.
                let _ = pod_to_bytes(&tp.pgrp_id(), data);
                return Ok(());
            }
            TIOCPKT => {
                if int_arg(data)? != 0 {
                    if pti.pt_flags.get() & PF_UCNTL != 0 {
                        return Err(Errno::EINVAL);
                    }
                    pti.pt_flags.set(pti.pt_flags.get() | PF_PKT);
                } else {
                    pti.pt_flags.set(pti.pt_flags.get() & !PF_PKT);
                }
                return Ok(());
            }
            TIOCUCNTL => {
                if int_arg(data)? != 0 {
                    if pti.pt_flags.get() & PF_PKT != 0 {
                        return Err(Errno::EINVAL);
                    }
                    pti.pt_flags.set(pti.pt_flags.get() | PF_UCNTL);
                } else {
                    pti.pt_flags.set(pti.pt_flags.get() & !PF_UCNTL);
                }
                return Ok(());
            }
            TIOCREMOTE => {
                if int_arg(data)? != 0 {
                    pti.pt_flags.set(pti.pt_flags.get() | PF_REMOTE);
                } else {
                    pti.pt_flags.set(pti.pt_flags.get() & !PF_REMOTE);
                }
                ttyflush(tp, FREAD | FWRITE);
                return Ok(());
            }
            TIOCSETD | TIOCSETA | TIOCSETAW | TIOCSETAF => {
                tp.t_outq.ndflush(tp.t_outq.c_cc.get());
            }
            TIOCSIG => {
                let sig = int_arg(data)? as u32;
                if sig >= NSIG as u32 || sig == 0 {
                    return Err(Errno::EINVAL);
                }
                if tp.t_lflag() & NOFLSH == 0 {
                    ttyflush(tp, FREAD | FWRITE);
                }
                let pg = tp.pgrp();
                pgsignal(pg.as_deref(), sig as i32, true);
                drop(pg);
                if sig as i32 == SIGINFO && tp.t_lflag() & NOKERNINFO == 0 {
                    ttyinfo(tp);
                }
                return Ok(());
            }
            FIONREAD => {
                // FIONREAD on the master side must return the amount in the output queue
                // rather than the input.
                let _ = pod_to_bytes(&tp.t_outq.c_cc.get(), data);
                return Ok(());
            }
            _ => {}
        }
    }
    let mut error = linesw(tp).ioctl(tp, cmd, data, flag, p);
    if error == Ok(false) {
        error = ttioctl(tp, cmd, data, flag, p);
    }
    let error = match error {
        Ok(true) => Ok(()),
        Err(e) => Err(e),
        Ok(false) => 'notty: {
            // Translate TIOCSBRK/TIOCCBRK to user mode ioctls to let the master interpret
            // BREAK conditions.
            match cmd {
                TIOCSBRK => cmd = uioccmd(TIOCUCNTL_SBRK as u8),
                TIOCCBRK => cmd = uioccmd(TIOCUCNTL_CBRK as u8),
                _ => {}
            }
            if pti.pt_flags.get() & PF_UCNTL != 0 && (cmd & !0xff) == uioccmd(0) {
                if cmd & 0xff != 0 {
                    pti.pt_ucntl.set(cmd as u8);
                    ptcwakeup(tp, FREAD);
                }
                return Ok(());
            }
            break 'notty Err(Errno::ENOTTY);
        }
    };
    // If external processing and packet mode send ioctl packet.
    if tp.t_lflag() & EXTPROC != 0
        && pti.pt_flags.get() & PF_PKT != 0
        && matches!(cmd, TIOCSETA | TIOCSETAW | TIOCSETAF)
    {
        pti.pt_send.set(pti.pt_send.get() | TIOCPKT_IOCTL as u8);
        ptcwakeup(tp, FREAD);
    }
    let stop = tp.t_iflag() & IXON != 0
        && cceq(tp.t_cc(VSTOP), ctrl(b's'))
        && cceq(tp.t_cc(VSTART), ctrl(b'q'));
    if pti.pt_flags.get() & PF_NOSTOP != 0 {
        if stop {
            pti.pt_send
                .set((pti.pt_send.get() & !(TIOCPKT_NOSTOP as u8)) | TIOCPKT_DOSTOP as u8);
            pti.pt_flags.set(pti.pt_flags.get() & !PF_NOSTOP);
            ptcwakeup(tp, FREAD);
        }
    } else if !stop {
        pti.pt_send
            .set((pti.pt_send.get() & !(TIOCPKT_DOSTOP as u8)) | TIOCPKT_NOSTOP as u8);
        pti.pt_flags.set(pti.pt_flags.get() | PF_NOSTOP);
        ptcwakeup(tp, FREAD);
    }
    error
}

impl<G: ProcGlue> CharDevice<G> for PtsDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        ptsopen(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        ptsclose(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        ptsread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        ptswrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        ptyioctl(dev, false, cmd, data, fflag, p)
    }

    fn stop(&self, tp: &Tty<G>, rw: i32) -> Result<(), Errno> {
        ptsstop(tp, rw)
    }

    fn tty(&self, dev: Dev) -> Option<TtyRef<G>> {
        pt_softc::<G>(minor(dev)).map(|pti| pti.pt_tty.clone())
    }

    fn kind(&self) -> DevKind {
        DevKind::Tty
    }

    /// `ttkqfilter`.
    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        ttkqfilter_row(self, dev, kn)
    }
}

impl<G: ProcGlue> CharDevice<G> for PtcDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        ptcopen(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        ptcclose(dev, fflag, devtype, p)
    }

    fn read(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        ptcread::<G>(dev, uio, ioflag)
    }

    fn write(&self, dev: Dev, uio: &mut Uio<'_, G>, ioflag: i32) -> Result<(), Errno> {
        ptcwrite::<G>(dev, uio, ioflag)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        ptyioctl(dev, true, cmd, data, fflag, p)
    }

    /// `nullop`.
    fn stop(&self, _tp: &Tty<G>, _rw: i32) -> Result<(), Errno> {
        Ok(())
    }

    fn tty(&self, dev: Dev) -> Option<TtyRef<G>> {
        pt_softc::<G>(minor(dev)).map(|pti| pti.pt_tty.clone())
    }

    fn kind(&self) -> DevKind {
        DevKind::Tty
    }

    fn kqfilter(&self, dev: Dev, kn: &Knote<G>) -> Result<(), Errno> {
        ptckqfilter(dev, kn)
    }
}

/// `sysctl_pty`: return pty-related information (`kern.tty` names `sysctl_tty` does not
/// know): none since `KERN_TTY_MAXPTYS` and `KERN_TTY_NPTYS` went.
pub fn sysctl_pty(name: &[i32], _req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    if name.len() != 1 {
        return Err(Errno::ENOTDIR);
    }

    Err(Errno::EOPNOTSUPP)
}

/// `pty_isfree_locked`: check if a pty is free to use.
fn pty_isfree_locked<G: ProcGlue>(minor: u32) -> bool {
    match pt_softc::<G>(minor) {
        None => true,
        Some(pt) => !pt.pt_tty.has_driver(),
    }
}

/// `pty_isfree`.
pub fn pty_isfree<G: ProcGlue>(minor: u32) -> bool {
    let _r = tables::<G>().lock.read();
    pty_isfree_locked::<G>(minor)
}

/// `pty_getfree`: the first free pty, or the one past the array.
pub fn pty_getfree<G: ProcGlue>() -> Dev {
    let t = tables::<G>();
    let r = t.lock.read();
    let npty = t.npty.load(Ordering::Relaxed).max(0) as u32;
    let mut i = 0;
    while i < npty {
        if pty_isfree_locked::<G>(i) {
            break;
        }
        i += 1;
    }
    drop(r);
    makedev(t.pts_major.load(Ordering::Relaxed) as u32, i)
}

/// `ptm_vn_open`: hacked up version of `vn_open`. We _only_ handle ptys and only open them
/// with `FREAD|FWRITE` and never deal with creat or stuff like that. The vnode is returned
/// locked, its write count taken.
///
/// We need it because we have to fake up root credentials to open the pty.
fn ptm_vn_open<G: ProcGlue>(
    ndp: &mut Nameidata<'_, G>,
    p: &Thread<G>,
) -> Result<&'static Vnode<G>, Errno> {
    let vp = namei_vnode(ndp)?;
    if vp.vtype() != VCHR {
        vput(vp);
        return Err(Errno::EINVAL);
    }

    // Get us a fresh cred with root privileges: for the open alone.
    let cred = crget();
    let error = vop_open(vp, FREAD | FWRITE, Cred::real(&cred), p);
    if error.is_ok() {
        // update atime/mtime, as the caller
        let mut vattr = Vattr::new();
        vattr_null(&mut vattr);
        vattr.va_atime = getnanotime();
        vattr.va_mtime = vattr.va_atime;
        vattr.va_vaflags |= VA_UTIMES_NULL;
        let _ = vop_setattr(vp, &mut vattr, Cred::real(p.ucred()), p);
    }
    drop(cred);

    if let Err(e) = error {
        vput(vp);
        return Err(e);
    }

    vp.set_writecount(vp.writecount() + 1);

    Ok(vp)
}

/// `namei(ndp)` of a `LOOKUP | LOCKLEAF`: the vnode, referenced and locked.
fn namei_vnode<G: ProcGlue>(ndp: &mut Nameidata<'_, G>) -> Result<&'static Vnode<G>, Errno> {
    namei(ndp)?;
    match ndp.ni_vp {
        Some(vp) => Ok(vp),
        // A LOOKUP that succeeded names a vnode; the C reads it without a test.
        None => kpanic(format_args!("ptm: namei gave no vnode")),
    }
}

/// `NDINIT(&nd, LOOKUP, NOFOLLOW|LOCKLEAF|KERNELPATH, UIO_SYSSPACE, path, p)` with the pledge
/// the pty nodes ask.
fn pty_nd<'a, G: ProcGlue>(path: &'a [u8], p: &'a Thread<G>) -> Nameidata<'a, G> {
    let mut nd = ndinit(
        LOOKUP,
        NOFOLLOW | LOCKLEAF | KERNELPATH,
        NiDirp::Sys(path),
        p,
    );
    nd.ni_pledge = PLEDGE_RPATH | PLEDGE_WPATH;
    nd
}

/// `ptmattach`: find the major of the pty devices, the slaves' (their row's type, where the
/// C compares `d_open` with `ptsopen`).
pub fn ptmattach<G: ProcGlue>(_n: i32) {
    let Some(maj) = chr_major_of::<G, PtsDev<G>>() else {
        kpanic(format_args!("ptmattach: Can't find pty slave in cdevsw"));
    };

    tables::<G>().pts_major.store(maj as i32, Ordering::Relaxed);
}

/// `ptmopen`.
pub fn ptmopen<G: ProcGlue>(
    _dev: Dev,
    _flag: i32,
    _mode: i32,
    _p: &Thread<G>,
) -> Result<(), Errno> {
    Ok(())
}

/// `ptmclose`.
pub fn ptmclose<G: ProcGlue>(
    _dev: Dev,
    _flag: i32,
    _mode: i32,
    _p: Option<&Thread<G>>,
) -> Result<(), Errno> {
    Ok(())
}

/// `ptmioctl`: `PTMGET` hands out a free master/slave pair, opened, at two new descriptors.
pub fn ptmioctl<G: ProcGlue>(
    _dev: Dev,
    cmd: u64,
    data: &mut [u8],
    _flag: i32,
    p: &Thread<G>,
) -> Result<(), Errno> {
    if cmd != PTMGET {
        return Err(Errno::EINVAL);
    }

    let fdp = p.fd();
    let mut g = fdplock(fdp);
    // Grab two filedescriptors.
    let (cfp, cindx) = falloc(p, &mut g)?;
    let (sfp, sindx) = match falloc(p, &mut g) {
        Ok(r) => r,
        Err(e) => {
            let _ = fdremove(&mut g, cindx);
            fdpunlock(g);
            let _ = closef(cfp, Some(p));
            return Err(e);
        }
    };
    fdpunlock(g);

    let done = ptm_open_pair(p, &cfp, &sfp).and_then(|pti| {
        // now, put the indexen and names into struct ptmget
        let mut ptm = Ptmget {
            cfd: cindx,
            sfd: sindx,
            ..Ptmget::default()
        };
        ptm.cn[..pti.pty_pn.len()].copy_from_slice(&pti.pty_pn);
        ptm.sn[..pti.pty_sn.len()].copy_from_slice(&pti.pty_sn);
        if pod_to_bytes(&ptm, data) {
            Ok(())
        } else {
            Err(Errno::EINVAL)
        }
    });

    let mut g = fdplock(fdp);
    if done.is_ok() {
        // insert files now that we've passed all errors
        fdinsert(&mut g, cindx, 0, &cfp);
        fdinsert(&mut g, sindx, 0, &sfp);
        fdpunlock(g);
        let _ = cfp.frele(Some(p));
        let _ = sfp.frele(Some(p));
    } else {
        // bad:
        let _ = fdremove(&mut g, cindx);
        let _ = fdremove(&mut g, sindx);
        fdpunlock(g);
        let _ = closef(cfp, Some(p));
        let _ = closef(sfp, Some(p));
    }
    done
}

/// `PTMGET`'s two opens: a free pty's master becomes the file `cfp`, its slave, given to the
/// caller and taken from everyone else, the file `sfp`. An error leaves in the files what
/// was opened, for the caller's `closef`.
fn ptm_open_pair<G: ProcGlue>(
    p: &Thread<G>,
    cfp: &FileRef<G::FileGlue>,
    sfp: &FileRef<G::FileGlue>,
) -> Result<&'static PtSoftc<G>, Errno> {
    let (pti, cvp) = loop {
        // Find and open a free master pty.
        let newdev = pty_getfree::<G>();
        check_pty::<G>(newdev)?;
        let (pti, _) = pty_of::<G>(newdev)?;
        match ptm_vn_open(&mut pty_nd(&pti.pty_pn, p), p) {
            Ok(vp) => break (pti, vp),
            // Check if the master open failed because we lost the race to grab it.
            Err(Errno::EIO) if !pty_isfree::<G>(minor(newdev)) => {}
            Err(e) => return Err(e),
        }
    };
    ptm_file(cfp, cvp);

    // Open the slave.
    // namei -> setattr -> unlock -> revoke -> vrele -> namei -> open -> unlock
    // Three stage rocket:
    // 1. Change the owner and permissions on the slave.
    // 2. Revoke all the users of the slave.
    // 3. open the slave.
    let svp = namei_vnode(&mut pty_nd(&pti.pty_sn, p))?;
    if svp.mount().is_some_and(|mp| mp.flag() & MNT_RDONLY == 0) {
        let mut vattr = Vattr::new();
        vattr_null(&mut vattr);
        // get real uid
        vattr.va_uid = p.ucred().cr_ruid.get();
        vattr.va_gid = TTY_GID;
        vattr.va_mode = (S_IRUSR | S_IWUSR | S_IWGRP) & ALLPERMS;
        // Get a fake cred to pretend we're root.
        let cred = crget();
        let error = vop_setattr(svp, &mut vattr, Cred::real(&cred), p);
        drop(cred);
        if let Err(e) = error {
            vput(svp);
            return Err(e);
        }
    }
    let _ = vop_unlock(svp);
    if svp.usecount() > 1 || svp.flag() & VALIASED != 0 {
        let _ = vop_revoke(svp, REVOKEALL);
    }

    // The vnode is useless after the revoke, we need to namei again.
    vrele(svp);

    // now open it
    let svp = ptm_vn_open(&mut pty_nd(&pti.pty_sn, p), p)?;
    ptm_file(sfp, svp);
    Ok(pti)
}

/// Makes `fp` the file of the opened pty node `vp` (locked, unlocked here), read and write.
fn ptm_file<G: ProcGlue>(fp: &FileRef<G::FileGlue>, vp: &'static Vnode<G>) {
    fp.f_flag.store((FREAD | FWRITE) as u32, Ordering::SeqCst);
    let (ops, data) = <G::FileGlue as FileGlue>::vnode_file(vp);
    fp.install(DTYPE_VNODE, ops, data);
    let _ = vop_unlock(vp);
}

impl<G: ProcGlue> CharDevice<G> for PtmDev<G> {
    fn open(&self, dev: Dev, oflags: i32, devtype: i32, p: &Thread<G>) -> Result<(), Errno> {
        ptmopen(dev, oflags, devtype, p)
    }

    fn close(
        &self,
        dev: Dev,
        fflag: i32,
        devtype: i32,
        p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        ptmclose(dev, fflag, devtype, p)
    }

    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        ptmioctl(dev, cmd, data, fflag, p)
    }

    /// NULL in the C's row: what `spec_kqfilter` answers for it.
    fn kqfilter(&self, _dev: Dev, _kn: &Knote<G>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
}

/// `pts_major`'s value (`ptmattach` set it).
pub fn pts_major<G: ProcGlue>() -> i32 {
    tables::<G>().pts_major.load(Ordering::Relaxed)
}

/// `major(dev) == pts_major`: whether `dev` names a slave (`ptmioctl`'s checks).
pub fn is_pts<G: ProcGlue>(dev: Dev) -> bool {
    major(dev) as i32 == pts_major::<G>()
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The ptys over the kernel's test glue: a master and its slave passing lines each way
    // through the line discipline, packet and user-control modes, remote mode, the master's
    // filters, the names, the table's growth and limit, the carrier at the master's close.

    use std::boxed::Box;
    use std::vec::Vec;

    use super::*;
    use crate::file::event::tests::{Kg, T, new_kqueue, setup};
    use crate::file::event::{test_knote, test_knote_drop};
    use crate::fs::spec::RowSwitch;

    use crate::tty::termios::{TIOCGETA, TIOCSTART, TIOCSTOP};

    /// `cdevsw[5]` and `cdevsw[6]` of the tests: the slaves' and the masters' rows.
    static PTS_ROW: PtsDev<Kg> = PtsDev::NEW;
    static PTC_ROW: PtcDev<Kg> = PtcDev::NEW;

    fn world(pid: i32) -> T {
        let p = setup(pid);
        crate::sig::test_sigacts(p.process());
        Kg::set_curproc(Some(p));
        RowSwitch::register(&[(5, &PTS_ROW), (6, &PTC_ROW)]);
        // ptmattach finds the slaves' row: major 5.
        ptyattach::<Kg>(1);
        assert_eq!(pts_major::<Kg>(), 5);
        p
    }

    /// A uio over a buffer.
    struct Buf {
        data: Vec<u8>,
        pos: usize,
        write: bool,
    }

    impl UioMove for Buf {
        fn resid(&self) -> usize {
            self.data.len() - self.pos
        }
        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let n = buf.len().min(self.resid());
            let user = &mut self.data[self.pos..self.pos + n];
            if self.write {
                buf[..n].copy_from_slice(user);
            } else {
                user.copy_from_slice(&buf[..n]);
            }
            self.pos += n;
            Ok(())
        }
        fn nonblock(&self) -> bool {
            false
        }
        fn is_write(&self) -> bool {
            self.write
        }
        fn set_resid(&mut self, resid: usize) {
            self.pos = self.data.len().saturating_sub(resid);
        }
    }

    type Io = fn(Dev, &mut dyn UioMove, i32) -> Result<(), Errno>;

    fn write(f: Io, dev: Dev, s: &[u8]) -> (Result<(), Errno>, usize) {
        let mut b = Buf {
            data: s.to_vec(),
            pos: 0,
            write: true,
        };
        let r = f(dev, &mut b, IO_NDELAY);
        (r, b.pos)
    }

    fn read(f: Io, dev: Dev) -> (Result<(), Errno>, Vec<u8>) {
        let mut b = Buf {
            data: std::vec![0; 64],
            pos: 0,
            write: false,
        };
        let r = f(dev, &mut b, IO_NDELAY);
        let n = b.pos;
        b.data.truncate(n);
        (r, b.data)
    }

    fn ioctl_int(dev: Dev, master: bool, cmd: u64, v: i32, p: T) -> (Result<(), Errno>, i32) {
        let mut d = v.to_ne_bytes();
        let r = ptyioctl::<Kg>(dev, master, cmd, &mut d, 0, p);
        (r, i32::from_ne_bytes(d))
    }

    /// `PTMGET` over the kernel's test file system: `/dev/ptyp0` and `/dev/ttyp0`, the first
    /// pair, opened as root for a caller who is not; the slave given to the caller's real uid,
    /// group tty, mode 620, before it is opened; two descriptors and the two names.
    #[test]
    fn ptmget_opens_a_pair_at_two_descriptors() {
        use crate::fs::testfs::{self, DEV, Kind, NodeOp, TTY, TestFiles, TestGlue};
        let (_g, p) = testfs::test_thread();
        ptyattach::<TestGlue>(1);
        assert_eq!(pts_major::<TestGlue>(), 5);
        let ptyp0 = testfs::tree_add(b"ptyp0", DEV, Kind::Chr, Some(makedev(6, 0)));
        let mut ids = crate::proc::cred::Ucred::new();
        ids.cr_uid.set(1000);
        ids.cr_ruid.set(1001);
        let root = p.set_cred(crate::proc::cred::CredRef::new(ids));
        let row: &dyn CharDevice<TestGlue> = &PtmDev::<TestGlue>::NEW;
        let ptm = makedev(81, 0);
        let mut data = [0u8; size_of::<Ptmget>()];
        let _ = testfs::take_ops();

        assert_eq!(row.open(ptm, FREAD | FWRITE, 0, p), Ok(()));
        assert_eq!(
            row.ioctl(ptm, PTMGET + 1, &mut data, 0, p),
            Err(Errno::EINVAL)
        );
        assert_eq!(row.ioctl(ptm, PTMGET, &mut data, 0, p), Ok(()));
        let got: Ptmget = pod_from_bytes(&data).expect("a ptmget");
        assert_eq!((got.cfd, got.sfd), (0, 1));
        assert_eq!(&got.cn, b"/dev/ptyp0\0\0\0\0\0\0");
        assert_eq!(&got.sn, b"/dev/ttyp0\0\0\0\0\0\0");
        for (fd, node) in [(0, ptyp0), (1, TTY)] {
            let fp = crate::file::descrip::fd_getfile::<TestFiles>(p.fd(), fd).expect("inserted");
            assert_eq!(fp.f_type(), DTYPE_VNODE);
            assert_eq!(
                fp.f_flag.load(Ordering::SeqCst) as i32 & (FREAD | FWRITE),
                FREAD | FWRITE
            );
            assert_eq!(fp.count(), 2, "the slot's and this one");
            let vp = testfs::vnode_of(node).expect("open");
            assert_eq!((vp.writecount(), vp.usecount()), (1, 1));
            drop(fp);
        }
        assert!(!testfs::any_locked());

        // The order and the credentials: root's for the opens and the owner's change, the
        // caller's for the times.
        let ops = testfs::take_ops();
        let seen: Vec<(&str, usize, u32)> = ops.iter().map(|o| (o.op, o.idx, o.uid)).collect();
        assert_eq!(
            seen,
            [
                ("open", ptyp0, 0),
                ("setattr", ptyp0, 1000),
                ("setattr", TTY, 0),
                ("open", TTY, 0),
                ("setattr", TTY, 1000),
            ]
        );
        let given = |o: &NodeOp| o.vattr.map(|a| (a.va_uid, a.va_gid, a.va_mode));
        assert_eq!(given(&ops[2]), Some((1001, TTY_GID, 0o620)));
        let times = ops[1].vattr.expect("setattr");
        assert_eq!(times.va_vaflags & VA_UTIMES_NULL, VA_UTIMES_NULL);

        for fd in [0, 1] {
            assert_eq!(crate::file::descrip::sys_close(p, fd), Ok(()));
        }
        assert_eq!(row.close(ptm, FREAD | FWRITE, 0, Some(p)), Ok(()));
        drop(p.set_cred(root.expect("root's")));
    }

    /// `PTMGET`'s errors (`bad:`): the open's comes back, both descriptors are free again and
    /// no vnode stays referenced; a slave another file holds is revoked; a read-only `/dev`
    /// keeps the slave's owner.
    #[test]
    fn ptmget_undoes_what_it_opened() {
        use crate::fs::testfs::{self, DEV, Kind, TTY, TestGlue};
        let (_g, p) = testfs::test_thread();
        ptyattach::<TestGlue>(1);
        let mut data = [0u8; size_of::<Ptmget>()];
        let ask = |data: &mut [u8]| ptmioctl::<TestGlue>(makedev(81, 0), PTMGET, data, 0, p);
        // No /dev/ptyp0 at all.
        assert_eq!(ask(&mut data), Err(Errno::ENOENT));
        let ptyp0 = testfs::tree_add(b"ptyp0", DEV, Kind::Chr, Some(makedev(6, 0)));
        // As the create that makes the node: the name cache forgets that it was missing.
        crate::fs::cache::cache_purge(testfs::vnode_of(DEV).expect("looked up"));
        // The master's open fails and the pty is free: no race, no retry.
        testfs::set_open_error(Errno::EIO, None);
        assert_eq!(ask(&mut data), Err(Errno::EIO));
        assert!(!testfs::any_locked());
        assert_eq!(testfs::vnode_of(ptyp0).map_or(0, |v| v.usecount()), 0);
        assert_eq!(data, [0u8; size_of::<Ptmget>()]);

        // Someone has the slave: revoked before it is handed out.
        let vp = testfs::vnode_of(TTY).unwrap_or_else(|| {
            let mut nd = pty_nd(b"/dev/ttyp0", p);
            let vp = namei_vnode(&mut nd).expect("ttyp0");
            let _ = vop_unlock(vp);
            vp
        });
        let _ = testfs::take_ops();
        assert_eq!(ask(&mut data), Ok(()));
        let ops: Vec<(&str, usize)> = testfs::take_ops().iter().map(|o| (o.op, o.idx)).collect();
        assert_eq!(
            ops,
            [
                ("open", ptyp0),
                ("setattr", ptyp0),
                ("setattr", TTY),
                ("revoke", TTY),
                ("open", TTY),
                ("setattr", TTY),
            ]
        );
        // The failed asks left no descriptor behind: these are the first two.
        let got: Ptmget = pod_from_bytes(&data).expect("a ptmget");
        assert_eq!((got.cfd, got.sfd), (0, 1));
        let mp = vp.mount().expect("mounted");
        mp.flag_set(MNT_RDONLY);
        assert_eq!(ask(&mut data), Ok(()));
        let owners = testfs::take_ops()
            .iter()
            .filter(|o| o.op == "setattr")
            .count();
        assert_eq!(owners, 2, "the two times, no owner");
        mp.flag_clr(MNT_RDONLY);
        vrele(vp);
    }

    /// The two rows of the switch: each names its side to `ptyioctl` (an ioctl only the
    /// master knows is `ENOTTY` through the slave's row), both answer the pair's one tty,
    /// counted, `ptc`'s stop is `nullop`, and the filters are the slave's tty's and the
    /// master's own.
    #[test]
    fn each_side_s_row_names_its_side() {
        let p = world(9120);
        let (master, slave) = (makedev(6, 4), makedev(5, 4));
        let (pts, ptc): (&dyn CharDevice<Kg>, &dyn CharDevice<Kg>) = (&PTS_ROW, &PTC_ROW);
        assert_eq!((pts.kind(), ptc.kind()), (DevKind::Tty, DevKind::Tty));
        assert!(pts.tty(makedev(5, 20)).is_none());
        let (_kfd, kq) = new_kqueue(p);
        let h = test_knote(&kq, 1);
        h.kn().kn_kevent.filter.set(EVFILT_READ);
        assert_eq!(pts.kqfilter(makedev(5, 20), h.kn()), Err(Errno::ENXIO));

        assert_eq!(ptc.open(master, FREAD | FWRITE, 0, p), Ok(()));
        assert_eq!(pts.open(slave, FREAD | FWRITE, 0, p), Ok(()));
        let tp = pts.tty(slave).expect("the slot is made");
        assert!(ptr::eq(&*tp, &*ptc.tty(master).expect("the same tty")));
        assert_eq!(ptc.stop(&tp, 0), Ok(()));

        // TIOCREMOTE is the master's.
        let mut on = 1i32.to_ne_bytes();
        let pti = pt_softc::<Kg>(4).expect("open");
        assert_eq!(
            pts.ioctl(slave, TIOCREMOTE, &mut on, 0, p),
            Err(Errno::ENOTTY)
        );
        assert_eq!(pti.pt_flags.get() & PF_REMOTE, 0);
        assert_eq!(ptc.ioctl(master, TIOCREMOTE, &mut on, 0, p), Ok(()));
        assert_ne!(pti.pt_flags.get() & PF_REMOTE, 0);

        // The master's filter hangs on the pty's select list, not on the tty's.
        assert_eq!(ptc.kqfilter(master, h.kn()), Ok(()));
        assert!(tp.t_rsel.si_note.is_empty());
        (h.kn().fop().f_detach.unwrap())(h.kn());
        assert_eq!(pts.kqfilter(slave, h.kn()), Ok(()));
        assert!(!tp.t_rsel.si_note.is_empty());
        (h.kn().fop().f_detach.unwrap())(h.kn());
        test_knote_drop(&kq, h);

        assert_eq!(pts.close(slave, FREAD | FWRITE, 0, Some(p)), Ok(()));
        assert_eq!(ptc.close(master, FREAD | FWRITE, 0, Some(p)), Ok(()));
    }

    #[test]
    fn a_line_each_way_between_master_and_slave() {
        let p = world(9101);
        assert_eq!(pty_getfree::<Kg>(), makedev(5, 0));

        let master = makedev(6, 3);
        let slave = makedev(5, 3);
        // The slave waits for its master: without one, a non-blocking open stays WOPEN.
        assert_eq!(ptcopen::<Kg>(master, FREAD | FWRITE, 0, p), Ok(()));
        assert_eq!(
            ptcopen::<Kg>(master, FREAD | FWRITE, 0, p),
            Err(Errno::EIO),
            "busy"
        );
        assert!(!pty_isfree::<Kg>(3));
        assert_eq!(ptsopen::<Kg>(slave, FREAD | FWRITE, 0, p), Ok(()));
        let pti = pt_softc::<Kg>(3).expect("check_pty made the slot");
        assert_eq!(&pti.pty_pn, b"/dev/ptyp3\0");
        assert_eq!(&pti.pty_sn, b"/dev/ttyp3\0");
        assert_eq!(pti.pt_tty.t_dev.get(), slave);

        // Typed on the master: the slave reads the line, the master reads the echo.
        assert_eq!(write(ptcwrite::<Kg>, master, b"hello\n"), (Ok(()), 6));
        assert_eq!(read(ptsread::<Kg>, slave), (Ok(()), b"hello\n".to_vec()));
        assert_eq!(read(ptcread::<Kg>, master), (Ok(()), b"hello\r\n".to_vec()));

        // Written by the slave: output processing, then the master reads it.
        assert_eq!(write(ptswrite::<Kg>, slave, b"out\n"), (Ok(()), 4));
        assert_eq!(read(ptcread::<Kg>, master), (Ok(()), b"out\r\n".to_vec()));
        assert_eq!(read(ptcread::<Kg>, master).0, Err(Errno::EWOULDBLOCK));

        // The slave is a tty: TIOCGETA answers; the master's FIONREAD is the output queue.
        let mut t = [0u8; size_of::<crate::tty::termios::Termios>()];
        assert_eq!(ptyioctl::<Kg>(slave, false, TIOCGETA, &mut t, 0, p), Ok(()));
        assert_eq!(write(ptswrite::<Kg>, slave, b"ab").1, 2);
        assert_eq!(ioctl_int(master, true, FIONREAD, 0, p), (Ok(()), 2));
        // An ioctl neither knows: ENOTTY.
        assert_eq!(
            ioctl_int(slave, false, 0x2000_7400, 0, p).0,
            Err(Errno::ENOTTY)
        );

        // The master's close: the carrier goes, the slave reads EOF, the pty is free.
        assert_eq!(ptsclose::<Kg>(slave, FREAD | FWRITE, 0, Some(p)), Ok(()));
        assert_eq!(ptcclose::<Kg>(master, FREAD | FWRITE, 0, Some(p)), Ok(()));
        assert!(pty_isfree::<Kg>(3));
        assert!(!pti.pt_tty.t_state_isset(TS_CARR_ON));
        assert_eq!(write(ptswrite::<Kg>, slave, b"x").0, Err(Errno::EIO));
    }

    #[test]
    fn packet_mode_reports_stop_start_and_flushes() {
        let p = world(9102);
        let master = makedev(6, 4);
        let slave = makedev(5, 4);
        assert_eq!(ptcopen::<Kg>(master, FREAD | FWRITE, 0, p), Ok(()));
        assert_eq!(ptsopen::<Kg>(slave, FREAD | FWRITE, 0, p), Ok(()));
        assert_eq!(ioctl_int(master, true, TIOCPKT, 1, p).0, Ok(()));
        // TIOCUCNTL refuses while in packet mode.
        assert_eq!(
            ioctl_int(master, true, TIOCUCNTL, 1, p).0,
            Err(Errno::EINVAL)
        );
        // The slave's ^S (TIOCSTOP): the master reads TIOCPKT_STOP alone.
        assert_eq!(ioctl_int(slave, false, TIOCSTOP, 0, p).0, Ok(()));
        let (r, got) = read(ptcread::<Kg>, master);
        assert_eq!(r, Ok(()));
        assert_eq!(got, [TIOCPKT_STOP as u8]);
        // ^Q: TIOCPKT_START.
        assert_eq!(ioctl_int(slave, false, TIOCSTART, 0, p).0, Ok(()));
        assert_eq!(read(ptcread::<Kg>, master).1, [TIOCPKT_START as u8]);
        // Data in packet mode comes after a 0 byte.
        assert_eq!(write(ptswrite::<Kg>, slave, b"d").1, 1);
        assert_eq!(read(ptcread::<Kg>, master).1, [0, b'd']);
        // A flush of the slave's input and output is FLUSHREAD|FLUSHWRITE.
        assert_eq!(
            ioctl_int(slave, false, crate::tty::termios::TIOCFLUSH, 0, p).0,
            Ok(())
        );
        assert_eq!(read(ptcread::<Kg>, master).1, [(FREAD | FWRITE) as u8]);
        // IXON off: NOSTOP reported once.
        let tp = &pt_softc::<Kg>(4).unwrap().pt_tty;
        tp.set_t_iflag(tp.t_iflag() & !IXON);
        assert_eq!(
            ioctl_int(slave, false, TIOCGETA, 0, p).0,
            Err(Errno::EINVAL)
        );
        let got = read(ptcread::<Kg>, master).1;
        assert_eq!(got[0] as i32 & TIOCPKT_NOSTOP, TIOCPKT_NOSTOP);
    }

    #[test]
    fn user_control_and_remote_modes() {
        let p = world(9103);
        let master = makedev(6, 5);
        let slave = makedev(5, 5);
        assert_eq!(ptcopen::<Kg>(master, FREAD | FWRITE, 0, p), Ok(()));
        assert_eq!(ptsopen::<Kg>(slave, FREAD | FWRITE, 0, p), Ok(()));
        assert_eq!(ioctl_int(master, true, TIOCUCNTL, 1, p).0, Ok(()));
        assert_eq!(ioctl_int(master, true, TIOCPKT, 1, p).0, Err(Errno::EINVAL));
        // TIOCSBRK on the slave becomes a user-control byte for the master.
        assert_eq!(ioctl_int(slave, false, TIOCSBRK, 0, p).0, Ok(()));
        assert_eq!(read(ptcread::<Kg>, master).1, [TIOCUCNTL_SBRK as u8]);
        assert_eq!(ioctl_int(master, true, TIOCUCNTL, 0, p).0, Ok(()));
        // Remote mode: the master's write is one record in the canonical queue, read whole,
        // its NUL terminator dropped.
        assert_eq!(ioctl_int(master, true, TIOCREMOTE, 1, p).0, Ok(()));
        assert_eq!(write(ptcwrite::<Kg>, master, b"rec"), (Ok(()), 3));
        assert_eq!(read(ptsread::<Kg>, slave).1, b"rec");
        assert_eq!(read(ptsread::<Kg>, slave).0, Err(Errno::EWOULDBLOCK));
        // TIOCSIG: a signal number in range, else EINVAL.
        assert_eq!(ioctl_int(master, true, TIOCSIG, 0, p).0, Err(Errno::EINVAL));
        assert_eq!(
            ioctl_int(master, true, TIOCSIG, NSIG, p).0,
            Err(Errno::EINVAL)
        );
        assert_eq!(ioctl_int(master, true, TIOCSIG, 30, p).0, Ok(()));
        // TIOCGPGRP on the master: the slave's group (none: 0).
        assert_eq!(ioctl_int(master, true, TIOCGPGRP, 7, p), (Ok(()), 0));
    }

    #[test]
    fn the_master_filters_follow_the_slave() {
        let p = world(9104);
        let (_kfd, kq) = new_kqueue(p);
        let master = makedev(6, 6);
        let slave = makedev(5, 6);
        assert_eq!(ptcopen::<Kg>(master, FREAD | FWRITE, 0, p), Ok(()));
        assert_eq!(ptsopen::<Kg>(slave, FREAD | FWRITE, 0, p), Ok(()));

        let h = test_knote(&kq, 1);
        let kn = h.kn();
        kn.kn_kevent.filter.set(EVFILT_READ);
        assert_eq!(ptckqfilter::<Kg>(master, kn), Ok(()));
        assert_eq!(kn.kn_hook.get().addr(), 6, "the hook is the minor");
        let event = kn.fop().f_event.unwrap();
        assert!(!event(kn, 0));
        assert_eq!(write(ptswrite::<Kg>, slave, b"xy").1, 2);
        assert!(event(kn, 0));
        assert_eq!(kn.kn_data().get(), 2);
        (kn.fop().f_detach.unwrap())(kn);
        test_knote_drop(&kq, h);

        let h = test_knote(&kq, 2);
        let kn = h.kn();
        kn.kn_kevent.filter.set(EVFILT_WRITE);
        assert_eq!(ptckqfilter::<Kg>(master, kn), Ok(()));
        assert!((kn.fop().f_event.unwrap())(kn, 0));
        assert!(kn.kn_data().get() > 0);
        (kn.fop().f_detach.unwrap())(kn);
        test_knote_drop(&kq, h);

        let h = test_knote(&kq, 3);
        let kn = h.kn();
        kn.kn_kevent.filter.set(-13);
        assert_eq!(ptckqfilter::<Kg>(master, kn), Err(Errno::EINVAL));
        test_knote_drop(&kq, h);
        // No softc: ENXIO.
        let h = test_knote(&kq, 4);
        assert_eq!(
            ptckqfilter::<Kg>(makedev(6, 900), h.kn()),
            Err(Errno::ENXIO)
        );
        test_knote_drop(&kq, h);
    }

    #[test]
    fn names_the_table_and_its_limit() {
        let _p = world(9105);
        assert_eq!(ptydevname(0), (*b"/dev/ptyp0\0", *b"/dev/ttyp0\0"));
        assert_eq!(ptydevname(62), (*b"/dev/ptyq0\0", *b"/dev/ttyq0\0"));
        assert_eq!(ptydevname(16 * 62), ([0; 11], [0; 11]), "past the letters");
        // The table grows by powers of two up to maxptys.
        assert_eq!(check_pty::<Kg>(makedev(5, 20)), Ok(()));
        assert_eq!(tables::<Kg>().npty.load(Ordering::Relaxed), 32);
        let full = crate::testutil::printf_count("<3>pty: table is full\n");
        assert_eq!(
            check_pty::<Kg>(makedev(5, NPTY_MAX as u32)),
            Err(Errno::ENXIO)
        );
        // tablefull(): log(9) at LOG_ERR, not printf
        assert!(crate::testutil::printf_count("<3>pty: table is full\n") > full);
        assert!(pt_softc::<Kg>(19).is_none());
        assert!(pt_softc::<Kg>(20).is_some());
        // sysctl_pty knows no name.
        let mut len = 0;
        let mut req = SysctlReq {
            oldp: 0,
            oldlenp: &mut len,
            newp: 0,
            newlen: 0,
        };
        assert_eq!(sysctl_pty(&[6], &mut req), Err(Errno::EOPNOTSUPP));
        assert_eq!(sysctl_pty(&[6, 1], &mut req), Err(Errno::ENOTDIR));
        // kern.tty's unknown names reach it.
        assert_eq!(
            crate::tty::sysctl_tty::<Kg>(&[7], &mut req),
            Err(Errno::EOPNOTSUPP)
        );
    }

    #[test]
    fn the_softc_is_shared() {
        const fn shared<T: Send + Sync>() {}
        shared::<PtSoftc<Kg>>();
        shared::<PtyTables<Kg>>();
        let _ = Box::new(PtyTables::<Kg>::new());
    }
}
/* </TESTS> */
