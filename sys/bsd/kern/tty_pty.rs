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
//! The pseudo-teletype driver's `bsd` side, `kern/tty_pty.c`: the names the legacy device
//! switch table's rows of `pts` (5), `ptc` (6) and `/dev/ptm` (81) are written with, thunks
//! over `kernel::tty::pty`, which holds the whole driver (N4.7b, N8.8b). They go with the table.
//!
//! Upstream: sys/kern/tty_pty.c @ 3ce1f3f79392
//! LZ: sys/kern/tty_pty.rs@3c62ede68802
//!
//! ## Deviations
//! - The table's `ptyioctl` recognises the master by comparing `cdevsw[major(dev)].d_open`
//!   with `ptcopen` as the C does, with `ptr::fn_addr_eq` (LZ's); the kernel's rows, which
//!   the switch calls (N8.8b), are a type a side.
//!
//! ## Redesign
//! - N4.7b: the softcs, the slave and master entry points, the filters and `ptyioctl`'s body
//!   are the kernel's (`kernel::tty::pty`'s documentation has the shape); LZ's eight `unsafe` (the
//!   softc array and its raw slots, the softcs' `Sync`, `kn_pti`, `ptm_vn_open`'s detached
//!   `&Proc`) are gone: the array is the kernel's table, and `ptm_vn_open` takes the thread
//!   as a parameter of its own instead of re-borrowing it out of the `Nameidata`.
//! - N8.8b: `PTMGET` (the descriptors, the three-stage rocket on the slave's vnode,
//!   `ptm_vn_open`'s root credentials) and `ptmattach` are the kernel's; what stays is the
//!   thunks of the table's rows.

use core::ptr;

use crate::kern::proc_glue::BsdProcGlue;
use crate::kern::tty::TtyUio;
use crate::machine::conf::cdevsw;
use crate::sys::conf::DevTypeOpen;
use crate::sys::errno::Errno;
use crate::sys::event::Knote;
use crate::sys::proc::Proc;
use crate::sys::tty::Tty;
use crate::sys::types::{Dev, major};
use crate::sys::uio::Uio;

pub use kernel::tty::pty::{
    NPTY, NPTY_MAX, NPTY_MIN, PF_NOSTOP, PF_PKT, PF_REMOTE, PF_STOPPED, PF_UCNTL,
};

/// `ptyattach`: establish `n` (or default if `n` is 1) ptys in the system.
pub fn ptyattach(n: i32) {
    kernel::tty::pty::ptyattach::<BsdProcGlue>(n);
}

/// `ptsopen`: open the slave side.
pub fn ptsopen(dev: Dev, flag: i32, devtype: i32, p: &Proc) -> Result<(), Errno> {
    kernel::tty::pty::ptsopen::<BsdProcGlue>(dev, flag, devtype, p)
}

/// `ptsclose`: close the slave side.
pub fn ptsclose(dev: Dev, flag: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kernel::tty::pty::ptsclose::<BsdProcGlue>(dev, flag, mode, p)
}

/// `ptsread`: read from the slave side.
pub fn ptsread(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kernel::tty::pty::ptsread::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `ptswrite`: write to pseudo-tty.
pub fn ptswrite(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kernel::tty::pty::ptswrite::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `ptsstop`: stop output on the slave side (`cdevsw[5].d_stop`).
pub fn ptsstop(tp: &Tty, flush: i32) -> Result<(), Errno> {
    kernel::tty::pty::ptsstop(tp, flush)
}

/// `ptcopen`: open the master side (its address is what `kern_pledge` and `ptyioctl`
/// compare).
pub fn ptcopen(dev: Dev, flag: i32, devtype: i32, p: &Proc) -> Result<(), Errno> {
    kernel::tty::pty::ptcopen::<BsdProcGlue>(dev, flag, devtype, p)
}

/// `ptcclose`: close the master side.
pub fn ptcclose(dev: Dev, flag: i32, devtype: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kernel::tty::pty::ptcclose::<BsdProcGlue>(dev, flag, devtype, p)
}

/// `ptcread`: read the slave's output from the master side.
pub fn ptcread(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kernel::tty::pty::ptcread::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `ptcwrite`: feed the slave's input from the master side.
pub fn ptcwrite(dev: Dev, uio: &mut Uio<'_>, flag: i32) -> Result<(), Errno> {
    kernel::tty::pty::ptcwrite::<BsdProcGlue>(dev, &mut TtyUio { uio }, flag)
}

/// `ptckqfilter`: attaches a kqueue filter to the master side.
pub fn ptckqfilter(dev: Dev, kn: &Knote) -> Result<(), Errno> {
    kernel::tty::pty::ptckqfilter::<BsdProcGlue>(dev, kn)
}

/// `ptytty` (also `ptstty` and `ptctty`): the tty of a pty.
pub fn ptytty(dev: Dev) -> Option<&'static Tty> {
    kernel::tty::pty::ptytty::<BsdProcGlue>(dev)
}

/// `ptyioctl` (also `ptsioctl` and `ptcioctl`): the master is the device whose switch row
/// opens with `ptcopen`.
pub fn ptyioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    let master = ptr::fn_addr_eq(cdevsw(major(dev)).d_open, ptcopen as DevTypeOpen);
    kernel::tty::pty::ptyioctl::<BsdProcGlue>(dev, master, cmd, data, flag, p)
}

/// `ptmopen`.
pub fn ptmopen(dev: Dev, flag: i32, mode: i32, p: &Proc) -> Result<(), Errno> {
    kernel::tty::pty::ptmopen::<BsdProcGlue>(dev, flag, mode, p)
}

/// `ptmclose`.
pub fn ptmclose(dev: Dev, flag: i32, mode: i32, p: Option<&Proc>) -> Result<(), Errno> {
    kernel::tty::pty::ptmclose::<BsdProcGlue>(dev, flag, mode, p)
}

/// `ptmioctl`: `PTMGET` hands out a free master/slave pair, opened, at two new descriptors.
pub fn ptmioctl(dev: Dev, cmd: u64, data: &mut [u8], flag: i32, p: &Proc) -> Result<(), Errno> {
    kernel::tty::pty::ptmioctl::<BsdProcGlue>(dev, cmd, data, flag, p)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // The glue's device switch work: ptmattach finds the slave's major by its row's type (the
    // pty itself is kernel::tty::pty's, tested there).

    use super::*;

    #[test]
    fn ptmattach_finds_the_slave_s_major_and_ptcopen_is_the_master_s_open() {
        let (_g, _p) = crate::kern::vfs_subr::tests::setup();
        // The host's switch has amd64's slots: pts at 5, ptc at 6, ptm at 81.
        ptyattach(1);
        assert_eq!(kernel::tty::pty::pts_major::<BsdProcGlue>(), 5);
        assert!(ptr::fn_addr_eq(cdevsw(6).d_open, ptcopen as DevTypeOpen));
        assert!(!ptr::fn_addr_eq(cdevsw(5).d_open, ptcopen as DevTypeOpen));
        assert!(ptr::fn_addr_eq(cdevsw(81).d_open, ptmopen as DevTypeOpen));
    }
}
/* </TESTS> */
