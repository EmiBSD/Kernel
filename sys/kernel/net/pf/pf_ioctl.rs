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
 * Copyright (c) 2001 Daniel Hartmeier
 * Copyright (c) 2002 - 2018 Henning Brauer <henning@openbsd.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 *
 *    - Redistributions of source code must retain the above copyright
 *      notice, this list of conditions and the following disclaimer.
 *    - Redistributions in binary form must reproduce the above
 *      copyright notice, this list of conditions and the following
 *      disclaimer in the documentation and/or other materials provided
 *      with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
 * "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
 * LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS
 * FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE
 * COPYRIGHT HOLDERS OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING,
 * BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER
 * CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN
 * ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 *
 * Effort sponsored in part by the Defense Advanced Research Projects
 * Agency (DARPA) and Air Force Research Laboratory, Air Force
 * Materiel Command, USAF, under agreement number F30602-01-2-0537.
 *
 */
/* </LICENSES> */

/* <CODE> */
//! pf's device, `/dev/pf` (`pf_ioctl.c`, N8.5h): its opens and closes, who may run which of the
//! 69 `DIOC*` ([`PF_IOCTLS`]), and the ioctls themselves. What an ioctl does to a rule, a
//! limiter or a queue is `net::pf::{ioctl_rule, ioctl_limit, ioctl_queue}`'s; the arm here
//! checks what the caller gave, in the C's order, and takes the locks. The arms of states,
//! source nodes, queues, tables and interfaces are `net::pf::ioctl_state`'s.
//!
//! Every ioctl holds [`PF_IOCTL`] for writing, so no two run together. Lock order: it, then the
//! net lock, then `PF_LOCK`.
//!
//! Upstream: sys/net/pf_ioctl.c @ 3ce1f3f79392
//! LZ: sys/net/pf_ioctl.rs@e8249449d905
//!
//! ## Deviations
//! - `DIOCGETRULE` answers `EBUSY` when the walk's rule has left its ruleset, whatever the
//!   version says: the C reads the rule, and clears its counters, in memory a commit has freed
//!   (OPENBSD_BUGS 890).
//! - A `DIOCGETRULES` that finds the opener with 512 transactions keeps no reference to the
//!   anchor (OPENBSD_BUGS 891).
//! - A commit purges at once when the interval itself fell; the C asks it of a timeout whose new
//!   value is the interval's index (OPENBSD_BUGS 892).
//! - `DIOCCLRSTATUS` clears the limits' counters with the others; the C leaves them
//!   (OPENBSD_BUGS 874, decision 68).
//! - `DIOCXBEGIN` of the main ruleset forgets the limiters and the queues of a transaction
//!   nobody ended; the C keeps them for the next (OPENBSD_BUGS 836, decision 68).
//! - `kern.pfstatus` tests no name (OPENBSD_BUGS 831).
//! - Kept as the C: a transaction's ticket has 64 bits and the ioctls hold 32 of it, so after
//!   2^32 of them none is found; `DIOCXEND` is refused above `securelevel` 1 though
//!   `DIOCGETRULES` is not; `DIOCSTART` runs pf without the queues that could not be made;
//!   `DIOCGETRULESET` past the last anchor answers a caller that gave a name with that name;
//!   `DIOCXCOMMIT` reads its array twice, and a change in between leaves half of it committed;
//!   the anchor a transaction's rules made outlives it (873); above `securelevel` 1 the ioctls
//!   of settings answer 0 and stage what no commit may apply (875, decision 71).
//! - `DIOCCHANGERULE` refuses a rule whose source or destination is of no kind (`PF_ADDR_NONE`),
//!   as `DIOCADDRULE` does; the C's takes it, and it matches every address (OPENBSD_BUGS 876,
//!   decision 71).
//!
//! ## Redesign
//! - The two lists of commands `pfioctl` opens with are one table, a row per command.
//! - The argument is read and written in place, as its own type, in the copy `sys_ioctl` made
//!   of it. A short one is `EINVAL`: a command's number holds its size, so only a caller in the
//!   kernel can give one.
//! - The settings that wait for a commit (`pf_trans_set`, `pf_default_rule_new`) are one
//!   [`PfTransSet`], inside what `pfioctl_rw` guards. An `Option` a setting takes the place of
//!   the mask's bits; of the second default rule only the timeouts were read, so only they are.
//! - The three ioctls over an array of transactions share its element ([`TransElem`]): its
//!   buffers, its copy in and what each does to it.
//! - `pfioctl`'s body is a function per command, or per family of them.

use core::marker::PhantomData;
use core::slice::{from_mut, from_ref};
use core::sync::atomic::Ordering;

use hal::ds::pin::pin_static;
use hal::ds::pinlist::PinList;
use hal::mem::kmbuf::KmBuf;
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::mem::pod::{self, view, view_mut};
use hal::mem::pool::PoolArc;
use hal::sync::netlock::{NETLOCK, NetHeld};
use hal::user::{UserPtr, bytes_of, zeroed};
use hal::vm::param::atop;
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::syslog::LOG_NOTICE;
use sysdefs::base::types::{Dev, Pid, Uid, minor};
use sysdefs::file::fcntl::FWRITE;
use sysdefs::net::if_::IFNAMSIZ;
#[allow(
    clippy::wildcard_imports,
    reason = "pfvar.h's constants and structures, named as the C names them"
)]
use sysdefs::net::pfvar::*;
use sysdefs::netinet::ip_icmp::ICMP_MAXTYPE;

use crate::assert::kpanic;
use crate::base::sysctl::{SECURELEVEL, SysctlReq, physmem, rdstruct};
use crate::base::task::{SYSTQMP, task_add};
use crate::dev::conf::{CharDevice, D_CLONE};
use crate::dev::rnd::arc4random;
use crate::file::event::Knote;
use crate::fs::spec::CLONE_SHIFT;
use crate::net::hfsc::hfsc_initialize;
use crate::net::if_var::AtomicCell;
use crate::net::mbuf::nmbclust;
use crate::net::pf::ioctl_limit::{
    pf_source_clr, pf_source_get, pf_sourcelim_add, pf_sourcelim_get, pf_statelim_add,
    pf_statelim_get, pf_status_clear, pf_status_init, pf_status_read,
};
use crate::net::pf::ioctl_queue::{pf_create_queues, pf_remove_queues};
use crate::net::pf::ioctl_rule::{
    PF_IOCTL, PfIoctl, PfRuleNew, PfRuleWalk, PfTransKind, pf_begin_rules, pf_close_trans,
    pf_commit_rules, pf_rollback_rules, pf_rule_append, pf_rule_checkaf, pf_rule_copyin,
    pf_rule_copyout, pf_rule_setup,
};
use crate::net::pf::ioctl_state::state_add;
use crate::net::pf::ioctl_state::{
    iface_clear_flags, iface_set_flags, ifaces_get, natlook, queue_add, queue_get, queue_stats,
    queues_get, src_nodes_clear, src_nodes_get, src_nodes_kill, state_get, states_clear,
    states_get, states_kill, table_ioctl,
};
use crate::net::pf::pf_if::{pfi_initialize, pfi_update_status, pfi_xcommit};
use crate::net::pf::pf_norm::{pf_frag_lock, pf_normalize_init, pf_normalize_pools_init};
use crate::net::pf::pf_osfp::{pf_osfp_add, pf_osfp_flush, pf_osfp_get, pf_osfp_initialize};
use crate::net::pf::pf_ruleset::{
    dpfprintf, is_main, pf_find_ruleset, pf_init_ruleset, pf_remove_if_empty_ruleset,
};
use crate::net::pf::pf_syncookies::{
    pf_syncookies_getwats, pf_syncookies_init, pf_syncookies_setmode, pf_syncookies_setwats,
};
use crate::net::pf::pf_table::pfr_initialize;
use crate::net::pf::pf_table_ioctl::{PfrArray, pfr_ina_begin, pfr_ina_commit, pfr_ina_rollback};
use crate::net::pf::pf_test::pf_test_attach;
use crate::net::pf::pfvar::{
    M_PF, PF_ANCHORS, PF_POOL_LIMITS, PF_STATUS, PfAnchor, PfAnchorRef, PfName, PfRuleEntries,
    PfRulesetQ, cstr, made, pf_pool_limits_init, pf_pools_init,
};
use crate::net::pf::pfvar_priv::{PfWrite, pf_lock};
use crate::net::pf::purge::{PF_PURGE_STATES_TO, PF_PURGE_TASK, PF_PURGE_TO, pf_purge_init};
use crate::net::pf::rule::{
    PF_DEFAULT_TIMEOUT, pf_calc_skip_steps, pf_default_rule_init, pf_default_timeout_set,
    pf_rm_rule,
};
use crate::proc::{ProcGlue, Thread};
use crate::time::tc::{gettime, getuptime};
use crate::vm::km::request_pages;

/// Whether one of `pfioctl`'s two filters lets a command by.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum PfPass {
    /// Always.
    Yes,
    /// Never.
    No,
    /// A table command, when it only says what it would do (`PFR_FLAG_DUMMY`).
    Dummy,
    /// `DIOCGETRULE`, unless it clears the rule's counters (`PF_GET_CLR_CNTR`).
    NoClear,
}

impl PfPass {
    /// Whether the command with the argument `data` goes by.
    fn lets(self, data: &[u8]) -> bool {
        match self {
            Self::Yes => true,
            Self::No => false,
            Self::Dummy => {
                view::<PfiocTable>(data, 0).is_some_and(|io| io.pfrio_flags & PFR_FLAG_DUMMY != 0)
            }
            Self::NoClear => {
                view::<PfiocRule>(data, 0).is_some_and(|pr| pr.action != PF_GET_CLR_CNTR)
            }
        }
    }
}

/// Who may run the ioctl `cmd`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PfPerm {
    /// `DIOC*`.
    pub cmd: u64,
    /// Anyone, once `securelevel` is above 1.
    pub secured: PfPass,
    /// An opener that did not ask to write.
    pub reader: PfPass,
}

/// A row of [`PF_IOCTLS`].
const fn perm(cmd: u64, secured: PfPass, reader: PfPass) -> PfPerm {
    PfPerm {
        cmd,
        secured,
        reader,
    }
}

/// `pfioctl`'s two filters: every command of the device, by number.
pub(crate) const PF_IOCTLS: [PfPerm; 69] = {
    use PfPass::{Dummy, No, NoClear, Yes};
    [
        perm(DIOCSTART, No, No),
        perm(DIOCSTOP, No, No),
        perm(DIOCADDRULE, No, No),
        perm(DIOCGETRULES, Yes, Yes),
        perm(DIOCGETRULE, Yes, NoClear),
        perm(DIOCCLRSTATES, No, No),
        perm(DIOCGETSTATE, Yes, Yes),
        perm(DIOCSETSTATUSIF, Yes, No),
        perm(DIOCGETSTATUS, Yes, Yes),
        perm(DIOCCLRSTATUS, Yes, No),
        perm(DIOCNATLOOK, Yes, Yes),
        perm(DIOCSETDEBUG, Yes, No),
        perm(DIOCGETSTATES, Yes, Yes),
        perm(DIOCCHANGERULE, No, No),
        perm(DIOCSETTIMEOUT, No, No),
        perm(DIOCGETTIMEOUT, Yes, Yes),
        perm(DIOCADDSTATE, No, No),
        perm(DIOCGETLIMIT, Yes, Yes),
        perm(DIOCSETLIMIT, No, No),
        perm(DIOCKILLSTATES, No, No),
        perm(DIOCGETRULESETS, Yes, Yes),
        perm(DIOCGETRULESET, Yes, Yes),
        perm(DIOCRCLRTABLES, Dummy, Dummy),
        perm(DIOCRADDTABLES, Dummy, Dummy),
        perm(DIOCRDELTABLES, Dummy, Dummy),
        perm(DIOCRGETTABLES, Yes, Yes),
        perm(DIOCRGETTSTATS, Yes, Yes),
        perm(DIOCRCLRTSTATS, Yes, Dummy),
        perm(DIOCRCLRADDRS, Yes, Dummy),
        perm(DIOCRADDADDRS, Yes, Dummy),
        perm(DIOCRDELADDRS, Yes, Dummy),
        perm(DIOCRSETADDRS, Yes, Dummy),
        perm(DIOCRGETADDRS, Yes, Yes),
        perm(DIOCRGETASTATS, Yes, Yes),
        perm(DIOCRCLRASTATS, Yes, No),
        perm(DIOCRTSTADDRS, Yes, Yes),
        perm(DIOCRSETTFLAGS, Dummy, Dummy),
        perm(DIOCRINADEFINE, No, No),
        perm(DIOCOSFPFLUSH, No, No),
        perm(DIOCOSFPADD, No, No),
        perm(DIOCOSFPGET, Yes, Yes),
        perm(DIOCXBEGIN, No, No),
        perm(DIOCXCOMMIT, No, No),
        perm(DIOCXROLLBACK, No, No),
        perm(DIOCGETSRCNODES, Yes, Yes),
        perm(DIOCCLRSRCNODES, Yes, No),
        perm(DIOCSETHOSTID, No, No),
        perm(DIOCIGETIFACES, Yes, Yes),
        perm(DIOCSETIFFLAG, Yes, No),
        perm(DIOCCLRIFFLAG, Yes, No),
        perm(DIOCKILLSRCNODES, No, No),
        perm(DIOCSETREASS, No, No),
        perm(DIOCADDQUEUE, No, No),
        perm(DIOCGETQUEUES, Yes, Yes),
        perm(DIOCGETQUEUE, Yes, Yes),
        perm(DIOCGETQSTATS, Yes, Yes),
        perm(DIOCSETSYNFLWATS, No, No),
        perm(DIOCSETSYNCOOKIES, No, No),
        perm(DIOCGETSYNFLWATS, Yes, Yes),
        perm(DIOCXEND, No, Yes),
        perm(DIOCADDSTATELIM, No, No),
        perm(DIOCADDSOURCELIM, No, No),
        perm(DIOCGETSTATELIM, Yes, Yes),
        perm(DIOCGETSOURCELIM, Yes, Yes),
        perm(DIOCGETSOURCE, Yes, Yes),
        perm(DIOCGETNSTATELIM, Yes, Yes),
        perm(DIOCGETNSOURCELIM, Yes, Yes),
        perm(DIOCGETNSOURCE, Yes, Yes),
        perm(DIOCCLRSOURCE, No, No),
    ]
};

/// `pfioctl`'s filters: whether `cmd` with the argument `data` may run at `securelevel` for an
/// opener of `flags`. `EPERM`, then `EACCES`; a command that is not pf's fails them both, and
/// is `ENODEV` past them.
pub(crate) fn pf_ioctl_permitted(
    cmd: u64,
    data: &[u8],
    securelevel: i32,
    flags: i32,
) -> Result<(), Errno> {
    let secured = securelevel > 1;
    let reader = flags & FWRITE == 0;
    if !secured && !reader {
        return Ok(());
    }
    let perm = PF_IOCTLS.iter().find(|p| p.cmd == cmd);
    if secured && !perm.is_some_and(|p| p.secured.lets(data)) {
        return Err(Errno::EPERM);
    }
    if reader && !perm.is_some_and(|p| p.reader.lets(data)) {
        return Err(Errno::EACCES);
    }
    Ok(())
}

/// pf(4)'s row of the device switch, `cdev_pf_init(NPF,pf)` (`D_CLONE`: each open its own
/// transactions). Its type is what pledge(2)'s "pf" promise asks a node's row for.
pub struct PfDev<G>(PhantomData<fn() -> G>);

impl<G> PfDev<G> {
    /// The row (zero-sized), for the machine's table.
    pub const NEW: Self = Self(PhantomData);
}

impl<G: ProcGlue> CharDevice<G> for PfDev<G> {
    /// `pfopen`: `ENXIO` for a minor that is not a clone's.
    fn open(&self, dev: Dev, _oflags: i32, _devtype: i32, _p: &Thread<G>) -> Result<(), Errno> {
        if minor(dev) & ((1 << CLONE_SHIFT) - 1) != 0 {
            return Err(Errno::ENXIO);
        }
        Ok(())
    }

    /// `pfclose`: the opener's transactions end.
    fn close(
        &self,
        dev: Dev,
        _fflag: i32,
        _devtype: i32,
        _p: Option<&Thread<G>>,
    ) -> Result<(), Errno> {
        pf_close_trans(minor(dev));
        Ok(())
    }

    /// `pfioctl`.
    fn ioctl(
        &self,
        dev: Dev,
        cmd: u64,
        data: &mut [u8],
        fflag: i32,
        p: &Thread<G>,
    ) -> Result<(), Errno> {
        pf_ioctl_permitted(cmd, data, SECURELEVEL.load(Ordering::Relaxed), fflag)?;
        let who = PfCaller {
            uid: p.ucred().cr_ruid.get(),
            pid: p.process().ps_pid,
        };
        pfioctl_locked(&mut PF_IOCTL.write(), minor(dev), cmd, data, &who)
    }

    fn flags(&self) -> u32 {
        D_CLONE
    }

    /// NULL in the C's row: what `spec_kqfilter` answers for it.
    fn kqfilter(&self, _dev: Dev, _kn: &Knote<G>) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
}

/// Who runs an ioctl, for the rules it loads.
pub(crate) struct PfCaller {
    /// `p->p_ucred->cr_ruid`.
    pub uid: Uid,
    /// `p->p_p->ps_pid`.
    pub pid: Pid,
}

/// The argument of an ioctl, in place in `sys_ioctl`'s copy of it.
fn arg<T: AbiPod>(data: &mut [u8]) -> Result<&mut T, Errno> {
    view_mut(data, 0).ok_or(Errno::EINVAL)
}

/// The name or path in `a`, without its NUL; `ENAMETOOLONG` when it has none.
pub(super) fn named(a: &[u8]) -> Result<&[u8], Errno> {
    let name = cstr(a);
    if name.len() == a.len() {
        return Err(Errno::ENAMETOOLONG);
    }
    Ok(name)
}

/// `f` with `NET_LOCK` and `PF_LOCK`.
pub(super) fn under_net<R>(f: impl FnOnce(&mut PfWrite, &NetHeld<'_>) -> R) -> R {
    let net = NETLOCK.write();
    let Some(net) = NetHeld::of(&net) else {
        kpanic(format_args!("pf: the net lock is not the net lock"));
    };
    f(&mut pf_lock(), &net)
}

/// What an answer gets for a start, before it is known under the locks how many elements there
/// are: 64 KB of them.
pub(super) const fn first_room<T>() -> usize {
    64 * 1024 / size_of::<T>()
}

/// An ioctl's array while the locks are held: `n` elements in pages of the kernel's
/// ([`request_pages`]), zeros at first. The memory of a process is read before [`under_net`] and
/// written after it, never inside: a fault there on a page of a file reads it in, which the net
/// lock may not be held for (`uvn_io`).
pub(super) struct Staged<T> {
    mem: KmBuf,
    n: usize,
    elements: PhantomData<T>,
}

impl<T: AbiPod> Staged<T> {
    /// Room for `n` elements; `ENOMEM` without the pages for them.
    pub(super) fn new(n: usize) -> Result<Self, Errno> {
        let len = n.checked_mul(size_of::<T>()).ok_or(Errno::ENOMEM)?;
        let (mem, elements) = (request_pages(len)?, PhantomData);
        Ok(Self { mem, n, elements })
    }

    /// How many elements it has.
    pub(super) fn len(&self) -> usize {
        self.n
    }

    /// The bytes of its first `n` elements to the process's array at `to`.
    fn copyout(&self, n: usize, to: usize) -> Result<(), Errno> {
        UserPtr::<u8>::new(to).copyout_slice(&self.mem[..n * size_of::<T>()])
    }
}

impl<T: AbiPod> PfrArray<T> for Staged<T> {
    fn get(&self, i: usize) -> Option<T> {
        if i >= self.n {
            return None;
        }
        pod::at(&self.mem, i * size_of::<T>())
    }

    fn set(&mut self, i: usize, x: &T) -> bool {
        i < self.n && pod::put(&mut self.mem, i * size_of::<T>(), x)
    }
}

/// How many of the elements `0..n` can be copied: all of them when `whole` says so, else as many
/// as `one` copies.
fn copied(n: usize, whole: Result<(), Errno>, mut one: impl FnMut(usize) -> bool) -> usize {
    match whole {
        Ok(()) => n,
        Err(_) => (0..n).take_while(|&i| one(i)).count(),
    }
}

/// The array at a user address, copied in ([`Staged`]).
pub(super) struct UserArray<T> {
    at: UserPtr<T>,
    /// The elements, for the locks' holder.
    pub(super) v: Staged<T>,
}

impl<T: AbiPod> UserArray<T> {
    /// The `n` elements at `from`, up to the first that cannot be read: a request meets `EFAULT`
    /// at that one, as the C, which copies each when it comes to it. With `back` the request
    /// answers in the array: every element is written back as it is, and one that cannot be
    /// ends the array too, so that nothing is changed for an answer that has no place.
    pub(super) fn copyin(from: usize, n: usize, back: bool) -> Result<Self, Errno> {
        let at = UserPtr::<T>::new(from);
        let mut v = Staged::<T>::new(n)?;
        let whole = UserPtr::<u8>::new(from).copyin_slice(&mut v.mem[..n * size_of::<T>()]);
        v.n = copied(n, whole, |i| {
            let x = at.checked_add(i).and_then(|p| p.copyin().ok());
            x.is_some_and(|x| v.set(i, &x))
        });
        if back {
            let whole = v.copyout(v.n, from);
            v.n = copied(v.n, whole, |i| {
                let to = at.checked_add(i).zip(v.get(i));
                to.is_some_and(|(p, x)| p.copyout(&x).is_ok())
            });
        }
        Ok(Self { at, v })
    }

    /// The first `n` elements back to the process.
    pub(super) fn copyout(&self, n: usize) -> Result<(), Errno> {
        self.v.copyout(n.min(self.v.n), self.at.addr())
    }
}

/// An array that an ioctl answers with, at the user address `to`, which has room for `room`
/// elements. `fill` runs [`under_net`]: it says how many there are, and has written them when
/// they fit the array it is given; when they do not and the process has room for them it is
/// called again with a longer one. How many there are, copied out unless they are more than
/// `room`.
///
/// With `once` the request changes something too when it answers: it is counted first, and the
/// place of the answer is written with zeros before the change, which is not made (`EFAULT`)
/// when that fails, as the C, which copies first.
pub(super) fn answer_array<T: AbiPod>(
    to: usize,
    room: usize,
    once: bool,
    mut fill: impl FnMut(&mut PfWrite, &mut Staged<T>) -> Result<usize, Errno>,
) -> Result<usize, Errno> {
    let first = if once { 0 } else { first_room::<T>() };
    let mut v = Staged::<T>::new(room.min(first))?;
    loop {
        let n = under_net(|w, _| fill(w, &mut v))?;
        if n > room {
            return Ok(n);
        }
        if n <= v.len() {
            v.copyout(n, to)?;
            return Ok(n);
        }
        v = Staged::new(n)?;
        if once {
            v.copyout(n, to)?;
        }
    }
}

/// `pfioctl` past its filters, with `pfioctl_rw` held (`ioc`): the ioctl `cmd` of the opener
/// `unit`.
pub(super) fn pfioctl_locked(
    ioc: &mut PfIoctl,
    unit: u32,
    cmd: u64,
    data: &mut [u8],
    who: &PfCaller,
) -> Result<(), Errno> {
    match cmd {
        DIOCSTART => pf_start(),
        DIOCSTOP => pf_stop(),

        DIOCADDRULE => rule_add(who, arg(data)?),
        DIOCGETRULES => rules_get(ioc, unit, arg(data)?),
        DIOCGETRULE => rule_get(ioc, unit, arg(data)?),
        DIOCCHANGERULE => rule_change(who, arg(data)?),
        DIOCGETRULESETS => rulesets_get(arg(data)?),
        DIOCGETRULESET => ruleset_get(arg(data)?),
        DIOCXBEGIN => trans_begin(ioc, arg(data)?),
        DIOCXROLLBACK => trans_rollback(arg(data)?),
        DIOCXCOMMIT => trans_commit(ioc, arg(data)?),
        DIOCXEND => trans_end(ioc, unit, arg(data)?),

        DIOCGETSTATUS => status_get(arg(data)?),
        DIOCSETSTATUSIF => status_set_if(ioc, arg(data)?),
        DIOCCLRSTATUS => status_clear(arg(data)?),
        DIOCSETTIMEOUT => timeout_set(ioc, arg(data)?),
        DIOCGETTIMEOUT => timeout_get(arg(data)?),
        DIOCGETLIMIT => limit_get(arg(data)?),
        DIOCSETLIMIT => limit_set(arg(data)?),
        DIOCSETDEBUG => {
            let level = *arg(data)?;
            under_net(|_, _| ioc.trans_set.debug = Some(level));
            Ok(())
        }
        DIOCSETHOSTID => {
            let id = *arg(data)?;
            under_net(|_, _| {
                let id = if id == 0 { arc4random() } else { id };
                ioc.trans_set.hostid = Some(id);
            });
            Ok(())
        }
        DIOCSETREASS => {
            let reass = *arg(data)?;
            under_net(|_, _| ioc.trans_set.reass = Some(reass));
            Ok(())
        }
        DIOCSETSYNFLWATS => {
            let io: &mut PfiocSynflwats = arg(data)?;
            under_net(|_, _| pf_syncookies_setwats(io.hiwat, io.lowat))
        }
        DIOCGETSYNFLWATS => {
            let io: &mut PfiocSynflwats = arg(data)?;
            (io.hiwat, io.lowat) = under_net(|_, _| pf_syncookies_getwats());
            Ok(())
        }
        DIOCSETSYNCOOKIES => {
            let mode = *arg(data)?;
            under_net(|_, _| pf_syncookies_setmode(mode))
        }

        DIOCCLRSTATES => states_clear(arg(data)?),
        DIOCKILLSTATES => states_kill(arg(data)?),
        DIOCGETSTATE => state_get(arg(data)?),
        DIOCGETSTATES => states_get(arg(data)?),
        DIOCADDSTATE => state_add(arg(data)?),
        DIOCNATLOOK => natlook(arg(data)?),
        DIOCGETSRCNODES => src_nodes_get(arg(data)?),
        DIOCCLRSRCNODES => {
            src_nodes_clear();
            Ok(())
        }
        DIOCKILLSRCNODES => {
            src_nodes_kill(arg(data)?);
            Ok(())
        }

        DIOCADDSTATELIM => pf_statelim_add(arg(data)?),
        DIOCGETSTATELIM => pf_statelim_get(arg(data)?, false),
        DIOCGETNSTATELIM => pf_statelim_get(arg(data)?, true),
        DIOCADDSOURCELIM => pf_sourcelim_add(arg(data)?),
        DIOCGETSOURCELIM => pf_sourcelim_get(arg(data)?, false),
        DIOCGETNSOURCELIM => pf_sourcelim_get(arg(data)?, true),
        DIOCGETSOURCE => pf_source_get(arg(data)?, false),
        DIOCGETNSOURCE => pf_source_get(arg(data)?, true),
        DIOCCLRSOURCE => pf_source_clr(arg(data)?),

        DIOCADDQUEUE => queue_add(arg(data)?),
        DIOCGETQUEUES => {
            queues_get(arg(data)?);
            Ok(())
        }
        DIOCGETQUEUE => queue_get(arg(data)?),
        DIOCGETQSTATS => queue_stats(arg(data)?),

        DIOCRCLRTABLES | DIOCRADDTABLES | DIOCRDELTABLES | DIOCRGETTABLES | DIOCRGETTSTATS
        | DIOCRCLRTSTATS | DIOCRSETTFLAGS | DIOCRCLRADDRS | DIOCRADDADDRS | DIOCRDELADDRS
        | DIOCRSETADDRS | DIOCRGETADDRS | DIOCRGETASTATS | DIOCRCLRASTATS | DIOCRTSTADDRS
        | DIOCRINADEFINE => table_ioctl(cmd, arg(data)?),
        DIOCOSFPFLUSH => {
            pf_osfp_flush();
            Ok(())
        }
        DIOCOSFPADD => pf_osfp_add(arg(data)?),
        DIOCOSFPGET => pf_osfp_get(arg(data)?),
        DIOCIGETIFACES => ifaces_get(arg(data)?),
        DIOCSETIFFLAG => iface_set_flags(arg(data)?),
        DIOCCLRIFFLAG => iface_clear_flags(arg(data)?),

        _ => Err(Errno::ENODEV),
    }
}

/// `DIOCSTART`: pf's hooks on, its purges and its queues with them; `EEXIST` when it runs.
fn pf_start() -> Result<(), Errno> {
    under_net(|w, _| {
        let s = &PF_STATUS;
        if s.running.get() != 0 {
            return Err(Errno::EEXIST);
        }
        s.running.set(1);
        s.since.set(getuptime());
        if s.stateid() == 0 {
            s.set_stateid(w, (gettime() as u64) << 32);
        }
        pin_static(&PF_PURGE_STATES_TO).add_sec(1);
        pin_static(&PF_PURGE_TO).add_sec(1);
        // Queues that cannot be made do not keep pf from running.
        let _ = pf_create_queues(w);
        dpfprintf(LOG_NOTICE, format_args!("pf: started"));
        Ok(())
    })
}

/// `DIOCSTOP`; `ENOENT` when pf does not run.
fn pf_stop() -> Result<(), Errno> {
    under_net(|w, _| {
        if PF_STATUS.running.get() == 0 {
            return Err(Errno::ENOENT);
        }
        PF_STATUS.running.set(0);
        PF_STATUS.since.set(getuptime());
        pf_remove_queues(w);
        dpfprintf(LOG_NOTICE, format_args!("pf: stopped"));
        Ok(())
    })
}

/// The queue of `rs` that `rules`, one of its two, runs on.
fn queue<'a>(rs: &'a PfAnchor, rules: &PfRulesetQ) -> &'a PinList<PfRuleEntries> {
    &rs.ruleset.queues[usize::from(rules.ptr.get())]
}

/// The ruleset at `path`; `EINVAL` when there is none.
fn ruleset(w: &PfWrite, path: &[u8]) -> Result<PfAnchorRef, Errno> {
    pf_find_ruleset(w, path).ok_or(Errno::EINVAL)
}

/// `EINVAL` for a rule that answers with an ICMP type there is not.
fn answer_exists(rule: &PfRuleWire) -> Result<(), Errno> {
    if rule.return_icmp >> 8 > u16::from(ICMP_MAXTYPE) {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// What `DIOCADDRULE` and `DIOCCHANGERULE` ask of a rule copied in: families pf can match and
/// translate, a source and a destination of some kind (the C's `DIOCCHANGERULE` does not ask,
/// OPENBSD_BUGS 876), and a direction when it routes.
fn makes_sense(new: &PfRuleNew) -> Result<(), Errno> {
    let rule = new.wire();
    pf_rule_checkaf(rule)?;
    if [&rule.src, &rule.dst]
        .iter()
        .any(|a| a.addr.type_ == PF_ADDR_NONE)
    {
        return Err(Errno::EINVAL);
    }
    if rule.rt != 0 && rule.direction == 0 {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// `DIOCADDRULE`: a rule at the end of the transaction `ticket` of the ruleset at `anchor`.
fn rule_add(who: &PfCaller, pr: &mut PfiocRule) -> Result<(), Errno> {
    let anchor = named(&pr.anchor)?;
    let call = named(&pr.anchor_call)?;

    let mut new = pf_rule_copyin(&pr.rule)?;
    answer_exists(&pr.rule)?;
    makes_sense(&new)?;
    new.set_owner(who.uid, who.pid);

    under_net(|w, net| {
        let rs = ruleset(w, anchor)?;
        if pr.ticket != rs.ruleset.rules.get(&**w).inactive.version.get() {
            return Err(Errno::EBUSY);
        }
        let rule = pf_rule_setup(w, net, &rs, new, call)?;
        pf_rule_append(w, &rs, &rule);
        Ok(())
    })
}

/// `DIOCGETRULES`: how many rules the ruleset at `anchor` has, and a transaction that walks
/// them, for `DIOCGETRULE`; `EBUSY` when the opener has 512.
fn rules_get(ioc: &mut PfIoctl, unit: u32, pr: &mut PfiocRule) -> Result<(), Errno> {
    let anchor = named(&pr.anchor)?;
    let walk = under_net(|w, _| {
        let rs = ruleset(w, anchor)?;
        let active = &rs.ruleset.rules.get(&**w).active;
        let rules = queue(&rs, active);
        pr.nr = rules
            .last(&**w)
            .map_or(0, |tail| tail.nr.get().wrapping_add(1));
        let version = active.version.get();
        let first = rules.first(&**w).and_then(PoolArc::from_ref);
        Ok(PfRuleWalk::new(rs, version, first))
    })?;
    let ticket = ioc
        .open_trans(unit, PfTransKind::GetRule(walk))
        .ok_or(Errno::EBUSY)?;
    // All the argument has room for.
    pr.ticket = ticket as u32;
    Ok(())
}

/// `DIOCGETRULE`: the walk's rule, and the walk on to the next; `ENOENT` past the last one,
/// `EBUSY` once the rules are not those the walk began with.
fn rule_get(ioc: &mut PfIoctl, unit: u32, pr: &mut PfiocRule) -> Result<(), Errno> {
    let t = ioc
        .find_trans(unit, u64::from(pr.ticket))
        .ok_or(Errno::ENXIO)?;
    let PfTransKind::GetRule(walk) = &mut t.kind;

    under_net(|w, _| {
        let rs = walk.anchor();
        let active = &rs.ruleset.rules.get(&**w).active;
        if walk.version() != active.version.get() {
            return Err(Errno::EBUSY);
        }
        let rule = walk.rule().ok_or(Errno::ENOENT)?;
        // `PF_CHANGE_GET_TICKET` raises the version of the active rules alone, so a commit can
        // bring it back to the walk's, with other rules.
        if !rule.entries.is_linked() {
            return Err(Errno::EBUSY);
        }
        let clear = pr.action == PF_GET_CLR_CNTR;
        pf_rule_copyout(w, rs, rule, clear, pr)?;
        let next = queue(rs, active)
            .next(&**w, rule)
            .and_then(PoolArc::from_ref);
        walk.set_rule(next);
        Ok(())
    })
}

/// `DIOCCHANGERULE`: one rule into the active ones of the ruleset at `anchor`, or out of them;
/// or the ticket that asks for.
fn rule_change(who: &PfCaller, pcr: &mut PfiocRule) -> Result<(), Errno> {
    let anchor = named(&pcr.anchor)?;
    let call = named(&pcr.anchor_call)?;
    if !(PF_CHANGE_ADD_HEAD..=PF_CHANGE_GET_TICKET).contains(&pcr.action) {
        return Err(Errno::EINVAL);
    }

    if pcr.action == PF_CHANGE_GET_TICKET {
        return under_net(|w, _| {
            let rs = ruleset(w, anchor)?;
            pcr.ticket = next_version(&rs.ruleset.rules.get(&**w).active);
            Ok(())
        });
    }

    let new = if pcr.action == PF_CHANGE_REMOVE {
        None
    } else {
        answer_exists(&pcr.rule)?;
        let mut new = pf_rule_copyin(&pcr.rule)?;
        makes_sense(&new)?;
        new.set_owner(who.uid, who.pid);
        Some(new)
    };

    under_net(|w, net| {
        let rs = ruleset(w, anchor)?;
        if pcr.ticket != rs.ruleset.rules.get(&**w).active.version.get() {
            return Err(Errno::EINVAL);
        }
        let new = match new {
            Some(new) => Some(pf_rule_setup(w, net, &rs, new, call)?),
            None => None,
        };

        let rules = queue(&rs, &rs.ruleset.rules.get(&**w).active);
        let (old, named_by_nr) = match pcr.action {
            PF_CHANGE_ADD_HEAD => (rules.first(&**w), false),
            PF_CHANGE_ADD_TAIL => (rules.last(&**w), false),
            _ => (rules.iter(&**w).find(|r| r.nr.get() == pcr.nr), true),
        };
        let added = match (new, old.and_then(PoolArc::from_ref)) {
            (None, None) => return Err(Errno::EINVAL),
            (Some(new), None) if named_by_nr => {
                pf_rm_rule(w, None, &new);
                return Err(Errno::EINVAL);
            }
            (None, Some(old)) => {
                pf_rm_rule(w, Some(rules), &old);
                false
            }
            (Some(new), old) => {
                let after = match old {
                    Some(old)
                        if matches!(pcr.action, PF_CHANGE_ADD_HEAD | PF_CHANGE_ADD_BEFORE) =>
                    {
                        rules.prev(&**w, &old).and_then(PoolArc::from_ref)
                    }
                    old => old,
                };
                // The queue's reference.
                PoolArc::park(&new);
                match after {
                    Some(after) => rules.insert_after(&mut **w, &after, new.as_pin()),
                    None => rules.insert_head(&mut **w, new.as_pin()),
                }
                true
            }
        };

        let active = &rs.ruleset.rules.get(&**w).active;
        let rcount = active.rcount.get();
        active
            .rcount
            .set(if added { rcount + 1 } else { rcount - 1 });
        for (nr, rule) in (0..).zip(rules.iter(&**w)) {
            rule.nr.set(nr);
        }
        next_version(active);
        pf_calc_skip_steps(w, rules);
        pf_remove_if_empty_ruleset(w, rs);
        Ok(())
    })
}

/// `++rules.version`.
fn next_version(rules: &PfRulesetQ) -> u32 {
    let version = rules.version.get().wrapping_add(1);
    rules.version.set(version);
    version
}

/// The anchors right under the ruleset `rs`, by path.
fn children<'a>(w: &'a PfWrite, rs: &'a PfAnchorRef) -> impl Iterator<Item = &'a PfAnchor> {
    let main = is_main(rs);
    // The main ruleset keeps no list of its children: they are the anchors with no parent.
    let top = main.then(|| {
        let all = PF_ANCHORS.iter(&**w);
        all.filter(|a| a.parent.get(&**w).is_none())
    });
    let under = (!main).then(|| rs.children.iter(&**w));
    top.into_iter().flatten().chain(under.into_iter().flatten())
}

/// `DIOCGETRULESETS`: how many anchors are right under the ruleset at `path`.
fn rulesets_get(pr: &mut PfiocRuleset) -> Result<(), Errno> {
    let path = named(&pr.path)?;
    let w = pf_lock();
    let rs = ruleset(&w, path)?;
    pr.nr = children(&w, &rs).count() as u32;
    Ok(())
}

/// `DIOCGETRULESET`: the name of the `nr`th of those anchors; `EBUSY` when there is none, but
/// for a caller that gave a name, which is its own answer then.
fn ruleset_get(pr: &mut PfiocRuleset) -> Result<(), Errno> {
    let path = named(&pr.path)?;
    named(&pr.name)?;
    let w = pf_lock();
    let rs = ruleset(&w, path)?;
    if let Some(anchor) = children(&w, &rs).nth(pr.nr as usize) {
        strlcpy(&mut pr.name, &anchor.name);
    }
    if pr.name[0] == 0 {
        return Err(Errno::EBUSY);
    }
    Ok(())
}

/// `pf_trans_set` with the timeouts of `pf_default_rule_new`: the settings that a transaction
/// stages, for `DIOCXCOMMIT` to apply. They stay staged after it, until the next `DIOCXBEGIN`.
pub(super) struct PfTransSet {
    /// `statusif`.
    statusif: Option<PfName<IFNAMSIZ>>,
    /// `debug`.
    debug: Option<u32>,
    /// `hostid`.
    hostid: Option<u32>,
    /// `reass`.
    reass: Option<u32>,
    /// `pf_default_rule_new.timeout`.
    timeout: [u32; PFTM_MAX],
}

impl PfTransSet {
    /// Nothing staged, before [`pfattach`].
    pub(super) const fn new() -> Self {
        Self {
            statusif: None,
            debug: None,
            hostid: None,
            reass: None,
            timeout: [0; PFTM_MAX],
        }
    }

    /// Nothing staged: the timeouts are those in force.
    fn reset(&mut self) {
        *self = Self::new();
        self.timeout = PF_DEFAULT_TIMEOUT.each_ref().map(AtomicCell::get);
    }

    /// The end of `DIOCXCOMMIT`: the timeouts in force, with a purge at once when they are
    /// purged more often from now on, the interfaces' flags and `pf_trans_set_commit`.
    fn commit(&self, w: &PfWrite) {
        for (i, &new) in self.timeout.iter().enumerate() {
            let old = PF_DEFAULT_TIMEOUT[i].get();
            pf_default_timeout_set(w, i, new);
            if i == PFTM_INTERVAL && new < old && PF_PURGE_TO.del() {
                task_add(&SYSTQMP, pin_static(&PF_PURGE_TASK));
            }
        }
        pfi_xcommit(w);

        if let Some(name) = &self.statusif {
            PF_STATUS.ifname.set(*name.array());
        }
        for (new, word) in [
            (self.debug, &PF_STATUS.debug),
            (self.hostid, &PF_STATUS.hostid),
            (self.reass, &PF_STATUS.reass),
        ] {
            if let Some(new) = new {
                word.set(new);
            }
        }
    }
}

/// The two buffers of an ioctl over a `struct pfioc_trans`: an element of its array at a time,
/// and the table that names an element's anchor to `net::pf::pf_table_ioctl`.
struct TransElem {
    e: MBox<PfiocTransE>,
    table: MBox<PfrTable>,
}

impl TransElem {
    /// The buffers for `io`; `ENODEV` when its elements are not the size of ours. May sleep.
    fn new(io: &PfiocTrans) -> Result<Self, Errno> {
        if io.esize != size_of::<PfiocTransE>() as i32 {
            return Err(Errno::ENODEV);
        }
        Ok(Self {
            e: MBox::new(M_PF, M_WAITOK, zeroed()).ok_or(Errno::ENOMEM)?,
            table: MBox::new(M_PF, M_WAITOK, PfrTable::zeroed()).ok_or(Errno::ENOMEM)?,
        })
    }

    /// Element `i` of `io`'s array, copied in with its anchor's name checked; where it is.
    fn fetch(&mut self, io: &PfiocTrans, i: i32) -> Result<UserPtr<PfiocTransE>, Errno> {
        let i = usize::try_from(i).map_err(|_| Errno::EFAULT)?;
        let at = UserPtr::new(io.array).checked_add(i).ok_or(Errno::EFAULT)?;
        at.copyin_slice(from_mut(&mut *self.e))
            .map_err(|_| Errno::EFAULT)?;
        let anchor = named(&self.e.anchor)?;
        self.table.pfrt_anchor.fill(0);
        strlcpy(&mut self.table.pfrt_anchor, anchor);
        Ok(at)
    }

    /// `DIOCXBEGIN` of the element: its transaction opened, its ticket in it.
    fn begin(&mut self, w: &mut PfWrite, net: &NetHeld<'_>) -> Result<(), Errno> {
        match self.e.type_ {
            PF_TRANS_TABLE => {
                if let (Some(ticket), _) = pfr_ina_begin(w, &self.table, 0)? {
                    self.e.ticket = ticket;
                }
            }
            PF_TRANS_RULESET => self.e.ticket = pf_begin_rules(w, net, &self.e.anchor)?,
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// `DIOCXROLLBACK` of the element. A ruleset's wrong ticket is no error, nor a table's.
    fn rollback(&self, w: &mut PfWrite, net: &NetHeld<'_>) -> Result<(), Errno> {
        match self.e.type_ {
            PF_TRANS_TABLE => {
                pfr_ina_rollback(w, &self.table, self.e.ticket, 0)?;
            }
            PF_TRANS_RULESET => pf_rollback_rules(w, net, self.e.ticket, &self.e.anchor),
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }

    /// Whether the element's transaction is open: `EBUSY` when it is not.
    fn check(&self, w: &PfWrite) -> Result<(), Errno> {
        let ours = |open: i32, ticket: u32| open != 0 && ticket == self.e.ticket;
        let rs = pf_find_ruleset(w, &self.e.anchor);
        let rules = rs.as_ref().map(|rs| rs.ruleset.rules.get(&**w));
        let open = match self.e.type_ {
            PF_TRANS_TABLE => rules.is_some_and(|r| ours(r.topen.get(), r.tticket.get())),
            PF_TRANS_RULESET => {
                rules.is_some_and(|r| ours(r.inactive.open.get(), r.inactive.version.get()))
            }
            _ => return Err(Errno::EINVAL),
        };
        if open { Ok(()) } else { Err(Errno::EBUSY) }
    }

    /// `DIOCXCOMMIT` of the element.
    fn commit(&self, w: &mut PfWrite, net: &NetHeld<'_>) -> Result<(), Errno> {
        match self.e.type_ {
            PF_TRANS_TABLE => {
                pfr_ina_commit(w, &self.table, self.e.ticket, 0)?;
            }
            PF_TRANS_RULESET => pf_commit_rules(w, net, self.e.ticket, &self.e.anchor)?,
            _ => return Err(Errno::EINVAL),
        }
        Ok(())
    }
}

/// `DIOCXBEGIN`: a transaction on each ruleset of `io`'s array, or on its tables, the tickets
/// copied back one by one. A failure leaves those before it open.
fn trans_begin(ioc: &mut PfIoctl, io: &mut PfiocTrans) -> Result<(), Errno> {
    let mut elem = TransElem::new(io)?;
    under_net(|_, _| ioc.trans_set.reset());
    for i in 0..io.size {
        let at = elem.fetch(io, i)?;
        under_net(|w, net| elem.begin(w, net))?;
        at.copyout(&elem.e).map_err(|_| Errno::EFAULT)?;
    }
    Ok(())
}

/// `DIOCXROLLBACK`: ends the transactions of `io`'s array, up to the first error.
fn trans_rollback(io: &mut PfiocTrans) -> Result<(), Errno> {
    let mut elem = TransElem::new(io)?;
    for i in 0..io.size {
        elem.fetch(io, i)?;
        under_net(|w, net| elem.rollback(w, net))?;
    }
    Ok(())
}

/// `DIOCXCOMMIT`: the transactions of `io`'s array in force, once all of them are known to be
/// open, and the settings staged since they began.
///
/// Userland may change the array between the check and the commit, so the commit asks each
/// element's ticket again. The locks go between two elements, and stay from the last one on:
/// its rules are not seen with the settings of before.
fn trans_commit(ioc: &mut PfIoctl, io: &mut PfiocTrans) -> Result<(), Errno> {
    let mut elem = TransElem::new(io)?;
    for i in 0..io.size {
        elem.fetch(io, i)?;
        under_net(|w, _| elem.check(w))?;
    }

    let last = io.size.checked_sub(1).filter(|&last| last >= 0);
    for i in 0..last.unwrap_or(0) {
        elem.fetch(io, i)?;
        under_net(|w, net| elem.commit(w, net))?;
    }
    if let Some(last) = last {
        elem.fetch(io, last)?;
    }
    under_net(|w, net| {
        if last.is_some() {
            elem.commit(w, net)?;
        }
        ioc.trans_set.commit(w);
        Ok(())
    })
}

/// `DIOCXEND`: ends the opener's transaction `ticket`, of which the ioctl holds 32 bits.
fn trans_end(ioc: &mut PfIoctl, unit: u32, ticket: &mut u32) -> Result<(), Errno> {
    if ioc.rollback_trans(unit, u64::from(*ticket)) {
        Ok(())
    } else {
        Err(Errno::ENXIO)
    }
}

/// `DIOCGETSTATUS`. The name in the argument is not used, but it must be one.
fn status_get(pfs: &mut PfStatusWire) -> Result<(), Errno> {
    named(&pfs.ifname)?;
    *pfs = pf_status_read();
    Ok(())
}

/// `DIOCSETSTATUSIF`: the interface whose packets pf counts, from the next commit on; none, from
/// now on, for no name.
fn status_set_if(ioc: &mut PfIoctl, pi: &mut PfiocIface) -> Result<(), Errno> {
    let name = PfName::new(&pi.pfiio_name)?;
    under_net(|_, _| {
        if name.is_empty() {
            PF_STATUS.ifname.set([0; IFNAMSIZ]);
        } else {
            ioc.trans_set.statusif = Some(name);
        }
    });
    Ok(())
}

/// `DIOCCLRSTATUS`: the counters of the interface named back to 0, or pf's own, the limits'
/// among them (`docs/OPENBSD_BUGS.md` 874).
fn status_clear(pi: &mut PfiocIface) -> Result<(), Errno> {
    let name = PfName::new(&pi.pfiio_name)?;
    under_net(|w, net| {
        if !name.is_empty() {
            pfi_update_status(w, net, name.array(), None);
            return;
        }
        let s = &PF_STATUS;
        pf_status_clear(w);
        let limits = s.lcounters.iter();
        let counters = s.counters.iter().chain(limits).chain(&s.scounters);
        counters.for_each(|c| c.set(0));
        {
            let _frag = pf_frag_lock();
            s.ncounters.iter().for_each(|c| c.set(0));
        }
        s.since.set(getuptime());
    });
    Ok(())
}

/// The timeout `timeout` of the default rule; `EINVAL` for none of them.
fn timeout_index(timeout: i32) -> Result<usize, Errno> {
    let i = usize::try_from(timeout).ok().filter(|&i| i < PFTM_MAX);
    i.ok_or(Errno::EINVAL)
}

/// `DIOCSETTIMEOUT`: a timeout from the next commit on; the one in force in the answer.
fn timeout_set(ioc: &mut PfIoctl, pt: &mut PfiocTm) -> Result<(), Errno> {
    let i = timeout_index(pt.timeout)?;
    let mut seconds = u32::try_from(pt.seconds).map_err(|_| Errno::EINVAL)?;
    if i == PFTM_INTERVAL {
        seconds = seconds.max(1);
    }
    under_net(|_, _| {
        ioc.trans_set.timeout[i] = seconds;
        pt.seconds = PF_DEFAULT_TIMEOUT[i].get() as i32;
    });
    Ok(())
}

/// `DIOCGETTIMEOUT`.
fn timeout_get(pt: &mut PfiocTm) -> Result<(), Errno> {
    let i = timeout_index(pt.timeout)?;
    let _w = pf_lock();
    pt.seconds = PF_DEFAULT_TIMEOUT[i].get() as i32;
    Ok(())
}

/// The limit `index` of pf's pools; `EINVAL` for none of them.
fn limit_index(index: i32) -> Result<usize, Errno> {
    let i = usize::try_from(index).ok().filter(|&i| i < PF_LIMIT_MAX);
    i.ok_or(Errno::EINVAL)
}

/// `DIOCGETLIMIT`.
fn limit_get(pl: &mut PfiocLimit) -> Result<(), Errno> {
    let i = limit_index(pl.index)?;
    let _w = pf_lock();
    pl.limit = PF_POOL_LIMITS[i].limit.load(Ordering::Relaxed);
    Ok(())
}

/// `DIOCSETLIMIT`: at once, not with a commit; `EBUSY` when the pool has more items out.
fn limit_set(pl: &mut PfiocLimit) -> Result<(), Errno> {
    let i = limit_index(pl.index)?;
    let _w = pf_lock();
    let pool = &PF_POOL_LIMITS[i];
    // `pf_attach_pools` registers every pool before there is a device to open.
    let pp = pool.pp.get().ok_or(Errno::EINVAL)?;
    if pp.nout() > u64::from(pl.limit) {
        return Err(Errno::EBUSY);
    }
    // Fragments hold mbuf clusters.
    if i == PF_LIMIT_FRAGS && i64::from(pl.limit) > nmbclust() {
        return Err(Errno::EINVAL);
    }
    pp.set_hardlimit(pl.limit)?;
    pool.limit_new.store(pl.limit, Ordering::Relaxed);
    pool.limit.store(pl.limit, Ordering::Relaxed);
    Ok(())
}

/// `pf_sysctl` (`kern.pfstatus`): `pf_status`, read-only.
pub fn pf_sysctl(req: &mut SysctlReq<'_>) -> Result<(), Errno> {
    let pfs = pf_status_read();
    rdstruct(req, bytes_of(from_ref(&pfs)))
}

/// `pfattach`'s pools, each made where the C makes it: `vmstat -m` lists the pools in the order
/// they were made in. A second call leaves them as they are.
///
/// It must not be the first call at the same time as another first one (`pfi_initialize`'s rule);
/// pf's boot and the tests that hold the memory's lock are one thread each.
pub fn pf_attach_pools() -> Result<(), Errno> {
    pf_pools_init()?;
    made(hfsc_initialize())?;
    pfr_initialize()?;
    pfi_initialize();
    pf_osfp_initialize()?;
    pf_normalize_pools_init()
}

/// `pfattach`: pf's pools with their limits, its lists' first objects and its settings, once, at
/// boot, before `/dev/pf` can be opened. A pool that cannot be made is `panic(9)`: nothing here
/// would work.
pub fn pfattach<G: ProcGlue>(_num: i32) {
    let must = |what, r: Result<(), Errno>| {
        if let Err(e) = r {
            kpanic(format_args!("pfattach: {what}: error {e:?}"));
        }
    };
    must("pools", pf_attach_pools());
    pf_syncookies_init();

    for i in [PF_LIMIT_STATES, PF_LIMIT_ANCHORS] {
        let pool = &PF_POOL_LIMITS[i];
        if let Some(pp) = pool.pp.get() {
            // The pools are empty: no limit is too low for them.
            let _ = pp.set_hardlimit(pool.limit.load(Ordering::Relaxed));
        }
    }
    // `NMBCLUSTERS`: nobody has raised the clusters' limit yet.
    let nmbclusters = u32::try_from(nmbclust()).unwrap_or(u32::MAX);
    let small_memory = physmem() <= atop(100 * 1024 * 1024) as i64;
    pf_pool_limits_init(nmbclusters, small_memory);

    must("main ruleset", pf_init_ruleset());
    must("default rule", pf_default_rule_init(&mut pf_lock()));
    must("fragments", pf_normalize_init(nmbclusters));
    pf_status_init();
    pf_test_attach::<G>();
    PF_IOCTL.write().trans_set.reset();
    pf_purge_init::<G>();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::sync::atomic::AtomicU32;
    use std::boxed::Box;
    use std::collections::{BTreeMap, BTreeSet};
    use std::string::String;
    use std::sync::{MutexGuard, PoisonError};
    use std::vec;
    use std::vec::Vec;

    use hal::arch::host::copy::{USER_BASE, USER_LEN, user_bytes};
    use hal::user::bytes_of_mut;
    use sysdefs::base::types::makedev;
    use sysdefs::file::fcntl::FREAD;

    use super::*;
    use crate::base::task::task_del;
    use crate::base::task::{SystqmpHeld, systqmp_hold};
    use crate::net::pf::ioctl_rule::pf_ioctl_test_reset;
    use crate::net::pf::pd::testpd::Rng;
    use crate::net::pf::pf_table::PFR_KENTRY_PL;
    use crate::net::pf::pfvar::{
        PF_ANCHOR_PL, PF_QUEUE_PL, PF_RULE_PL, PF_SRC_TREE_PL, PFI_ADDR_PL, PFI_KIF_PL,
        PFR_KTABLE_PL,
    };
    use crate::net::pf::pfvar_priv::{PF_SOURCELIM_PL, PF_STATE_PL, PF_STATELIM_PL, testpf};
    use crate::net::pf::purge::PF_PURGE_STATES_TASK;
    use crate::net::pf::rule::testrule;
    use crate::net::unix::tests::G;
    use crate::time::timeout;

    const RW: i32 = FREAD | FWRITE;

    /// The pf tests' turn, and a unit no other test uses.
    const UNIT: u32 = 7 << CLONE_SHIFT;

    /// The commands of `pfioctl`'s two lists, as they are written there: those that go by at
    /// `securelevel` 2, those that do as a dummy, then the same of an opener that reads.
    const SECURED: &[u64] = &[
        DIOCGETRULES,
        DIOCGETRULE,
        DIOCGETSTATE,
        DIOCSETSTATUSIF,
        DIOCGETSTATUS,
        DIOCCLRSTATUS,
        DIOCNATLOOK,
        DIOCSETDEBUG,
        DIOCGETSTATES,
        DIOCGETTIMEOUT,
        DIOCGETLIMIT,
        DIOCGETSTATELIM,
        DIOCGETNSTATELIM,
        DIOCGETSOURCELIM,
        DIOCGETNSOURCELIM,
        DIOCGETSOURCE,
        DIOCGETNSOURCE,
        DIOCGETRULESETS,
        DIOCGETRULESET,
        DIOCGETQUEUES,
        DIOCGETQUEUE,
        DIOCGETQSTATS,
        DIOCRGETTABLES,
        DIOCRGETTSTATS,
        DIOCRCLRTSTATS,
        DIOCRCLRADDRS,
        DIOCRADDADDRS,
        DIOCRDELADDRS,
        DIOCRSETADDRS,
        DIOCRGETADDRS,
        DIOCRGETASTATS,
        DIOCRCLRASTATS,
        DIOCRTSTADDRS,
        DIOCOSFPGET,
        DIOCGETSRCNODES,
        DIOCCLRSRCNODES,
        DIOCIGETIFACES,
        DIOCSETIFFLAG,
        DIOCCLRIFFLAG,
        DIOCGETSYNFLWATS,
    ];
    const SECURED_DUMMY: &[u64] = &[
        DIOCRCLRTABLES,
        DIOCRADDTABLES,
        DIOCRDELTABLES,
        DIOCRSETTFLAGS,
    ];
    const READER: &[u64] = &[
        DIOCGETRULES,
        DIOCGETSTATE,
        DIOCGETSTATUS,
        DIOCGETSTATES,
        DIOCGETTIMEOUT,
        DIOCGETLIMIT,
        DIOCGETSTATELIM,
        DIOCGETNSTATELIM,
        DIOCGETSOURCELIM,
        DIOCGETNSOURCELIM,
        DIOCGETSOURCE,
        DIOCGETNSOURCE,
        DIOCGETRULESETS,
        DIOCGETRULESET,
        DIOCGETQUEUES,
        DIOCGETQUEUE,
        DIOCGETQSTATS,
        DIOCNATLOOK,
        DIOCRGETTABLES,
        DIOCRGETTSTATS,
        DIOCRGETADDRS,
        DIOCRGETASTATS,
        DIOCRTSTADDRS,
        DIOCOSFPGET,
        DIOCGETSRCNODES,
        DIOCIGETIFACES,
        DIOCGETSYNFLWATS,
        DIOCXEND,
    ];
    const READER_DUMMY: &[u64] = &[
        DIOCRCLRTABLES,
        DIOCRADDTABLES,
        DIOCRDELTABLES,
        DIOCRCLRTSTATS,
        DIOCRCLRADDRS,
        DIOCRADDADDRS,
        DIOCRDELADDRS,
        DIOCRSETADDRS,
        DIOCRSETTFLAGS,
    ];

    /// An argument the size of the largest, for any command.
    fn data() -> Box<PfiocRule> {
        Box::new(zeroed())
    }

    /// Every command against both lists: which goes by, and with what error the others stop.
    #[test]
    fn each_command_passes_the_filters_the_c_s_lists_let_it() {
        let eperm = |ok| if ok { Ok(()) } else { Err(Errno::EPERM) };
        let eacces = |ok| if ok { Ok(()) } else { Err(Errno::EACCES) };
        let numbers: BTreeSet<u64> = PF_IOCTLS.iter().map(|p| p.cmd).collect();
        assert_eq!(numbers.len(), PF_IOCTLS.len());
        // Two numbers that are none of pf's: of another device, and one pf no longer has.
        for cmd in numbers.into_iter().chain([0, DIOCSTOP + 1]) {
            for dummy in [false, true] {
                let mut table = Box::new(zeroed::<PfiocTable>());
                table.pfrio_flags = if dummy {
                    PFR_FLAG_DUMMY | 1
                } else {
                    !PFR_FLAG_DUMMY
                };
                let table = bytes_of(from_ref(&*table));
                let secured = SECURED.contains(&cmd) || dummy && SECURED_DUMMY.contains(&cmd);
                let reader = READER.contains(&cmd) || dummy && READER_DUMMY.contains(&cmd);
                if cmd == DIOCGETRULE {
                    continue;
                }
                let run = |level, flags| pf_ioctl_permitted(cmd, table, level, flags);
                for level in [-1, 0, 1] {
                    assert_eq!(run(level, RW), Ok(()), "{cmd:#x}");
                    assert_eq!(run(level, FREAD), eacces(reader), "{cmd:#x} {dummy}");
                }
                assert_eq!(run(2, RW), eperm(secured), "{cmd:#x} {dummy}");
                // `EPERM` comes first.
                let both = eperm(secured).and(eacces(reader));
                assert_eq!(run(2, FREAD), both, "{cmd:#x} {dummy}");
            }
        }
        // A reader reads a rule, and leaves its counters.
        let mut pr = data();
        for (action, reader) in [(PF_GET_NONE, true), (PF_GET_CLR_CNTR, false), (2, true)] {
            pr.action = action;
            let run = |level, flags| {
                pf_ioctl_permitted(DIOCGETRULE, bytes_of(from_ref(&*pr)), level, flags)
            };
            assert_eq!((run(2, RW), run(0, RW)), (Ok(()), Ok(())));
            assert_eq!(
                (run(2, FREAD), run(0, FREAD)),
                (eacces(reader), eacces(reader))
            );
        }
        // An argument too short to say so is no dummy, and may clear.
        assert_eq!(
            pf_ioctl_permitted(DIOCRADDTABLES, &[0; 8], 2, RW),
            eperm(false)
        );
        assert_eq!(
            pf_ioctl_permitted(DIOCGETRULE, &[0; 8], 0, FREAD),
            eacces(false)
        );
    }

    /// `PF_IOCTLS` against `pfioctl`'s own switches.
    #[test]
    #[ignore = "reads $OPENBSD_SRC: just test-ref"]
    fn the_filters_are_the_c_s_switches() {
        let path = crate::reftest::openbsd_src().join("sys/net/pf_ioctl.c");
        let text = std::fs::read_to_string(path).unwrap();
        let body = text.split("\npfioctl(dev_t dev").nth(1).unwrap();
        let (filters, arms) = body.split_once("rw_enter_write(&pfioctl_rw)").unwrap();
        let arms = arms.split("\nfail:").next().unwrap();
        let (secured, reader) = filters.split_once("if (!(flags & FWRITE))").unwrap();
        // The commands of each run of labels with what the statements after them say, up to
        // the `default:` of their own switch: an arm may have a switch inside.
        fn runs(text: &str) -> Vec<(BTreeSet<String>, String)> {
            let mut out: Vec<(BTreeSet<String>, String)> = Vec::new();
            let first = text.lines().find(|l| l.trim().starts_with("case DIOC"));
            let (indent, _) = first.unwrap().split_once("case").unwrap();
            for line in text.lines() {
                let rest = line.strip_prefix(indent);
                if rest.is_some_and(|l| l.starts_with("default:")) {
                    break;
                }
                let line = line.trim();
                if let Some(cmd) = line.strip_prefix("case DIOC") {
                    if out.last().is_none_or(|(_, code)| !code.is_empty()) {
                        out.push((BTreeSet::new(), String::new()));
                    }
                    let cmd = cmd.split(':').next().unwrap();
                    out.last_mut().unwrap().0.insert(cmd.into());
                } else if let Some((_, code)) = out.last_mut() {
                    code.push_str(line);
                }
            }
            out
        }
        macro_rules! named {
            ($($cmd:ident)*) => { [$((stringify!($cmd).strip_prefix("DIOC").unwrap(), $cmd)),*] };
        }
        let names = named!(
            DIOCSTART DIOCSTOP DIOCADDRULE DIOCGETRULES DIOCGETRULE DIOCCLRSTATES DIOCGETSTATE
            DIOCSETSTATUSIF DIOCGETSTATUS DIOCCLRSTATUS DIOCNATLOOK DIOCSETDEBUG DIOCGETSTATES
            DIOCCHANGERULE DIOCSETTIMEOUT DIOCGETTIMEOUT DIOCADDSTATE DIOCGETLIMIT DIOCSETLIMIT
            DIOCKILLSTATES DIOCGETRULESETS DIOCGETRULESET DIOCRCLRTABLES DIOCRADDTABLES
            DIOCRDELTABLES DIOCRGETTABLES DIOCRGETTSTATS DIOCRCLRTSTATS DIOCRCLRADDRS
            DIOCRADDADDRS DIOCRDELADDRS DIOCRSETADDRS DIOCRGETADDRS DIOCRGETASTATS
            DIOCRCLRASTATS DIOCRTSTADDRS DIOCRSETTFLAGS DIOCRINADEFINE DIOCOSFPFLUSH DIOCOSFPADD
            DIOCOSFPGET DIOCXBEGIN DIOCXCOMMIT DIOCXROLLBACK DIOCGETSRCNODES DIOCCLRSRCNODES
            DIOCSETHOSTID DIOCIGETIFACES DIOCSETIFFLAG DIOCCLRIFFLAG DIOCKILLSRCNODES
            DIOCSETREASS DIOCADDQUEUE DIOCGETQUEUES DIOCGETQUEUE DIOCGETQSTATS DIOCSETSYNFLWATS
            DIOCSETSYNCOOKIES DIOCGETSYNFLWATS DIOCXEND DIOCADDSTATELIM DIOCADDSOURCELIM
            DIOCGETSTATELIM DIOCGETSOURCELIM DIOCGETSOURCE DIOCGETNSTATELIM DIOCGETNSOURCELIM
            DIOCGETNSOURCE DIOCCLRSOURCE
        );
        let there: BTreeSet<String> = runs(arms).into_iter().flat_map(|(c, _)| c).collect();
        assert_eq!(there, names.iter().map(|&(n, _)| n.into()).collect());
        let (secured, reader) = (runs(secured), runs(reader));
        let pass = |runs: &[(BTreeSet<String>, String)], name: &str| {
            let run = runs.iter().find(|(c, _)| c.contains(name));
            run.map_or(PfPass::No, |(_, code)| match code {
                c if c.starts_with("break;") => PfPass::Yes,
                c if c.contains("PFR_FLAG_DUMMY") => PfPass::Dummy,
                c if c.contains("PF_GET_CLR_CNTR") => PfPass::NoClear,
                c => panic!("{name}: {c}"),
            })
        };
        for (name, cmd) in names {
            let row = PF_IOCTLS.iter().find(|p| p.cmd == cmd).unwrap();
            let want = (pass(&secured, name), pass(&reader, name));
            assert_eq!((row.secured, row.reader), want, "{name}");
        }
    }

    /// An open is a clone's; what is past the filters and not pf's is `ENODEV`; a close ends
    /// what the opener left.
    #[test]
    fn the_device_opens_clones_and_refuses_what_it_does_not_know() {
        let _turn = testpf::setup();
        let (_g, p) = crate::net::unix::tests::setup();
        let dev = PfDev::NEW;
        assert_eq!(dev.flags(), D_CLONE);
        for (unit, answer) in [(0, Ok(())), (UNIT, Ok(())), (UNIT | 1, Err(Errno::ENXIO))] {
            assert_eq!(dev.open(makedev(73, unit), RW, 0, p), answer);
        }
        let unit = makedev(73, UNIT);
        let mut data = data();
        let mut run =
            |cmd, flags| dev.ioctl(unit, cmd, bytes_of_mut(from_mut(&mut *data)), flags, p);
        assert_eq!(run(DIOCSTOP + 1, RW), Err(Errno::ENODEV));
        assert_eq!(run(DIOCSTOP + 1, FREAD), Err(Errno::EACCES));
        assert_eq!(run(DIOCSTART, FREAD), Err(Errno::EACCES));
        assert_eq!(run(DIOCXEND, FREAD), Err(Errno::ENXIO));
        assert_eq!(
            dev.ioctl(unit, DIOCXEND, &mut [0; 2], RW, p),
            Err(Errno::EINVAL)
        );
        assert_eq!(dev.close(unit, RW, 0, Some(p)), Ok(()));
        assert_eq!(dev.close(unit, RW, 0, None), Ok(()));
    }

    /// The user memory of these tests, under the memory lock.
    const USER: usize = USER_BASE + 0x2_8000;
    /// Another opener.
    const OTHER: u32 = 8 << CLONE_SHIFT;
    const WHO: PfCaller = PfCaller { uid: 1000, pid: 42 };

    /// pf attached, with no anchor, no rule and no transaction there, and stopped. The end puts
    /// back every setting of the process, and the pools have the items they had.
    struct Fix {
        limits: [(u32, u32); PF_LIMIT_MAX],
        timeouts: [u32; PFTM_MAX],
        words: [u32; 4],
        since: i64,
        stateid: u64,
        ifname: [u8; IFNAMSIZ],
        wats: (u32, u32),
        out: [i64; 11],
        /// What asks for a purge finds it pending, whether or not `systqmp` has a thread.
        _queue: SystqmpHeld,
        _setup: testrule::Setup,
        _wheel: MutexGuard<'static, ()>,
    }

    /// `running`, `debug`, `hostid` and `reass`.
    fn words() -> [&'static AtomicCell<u32>; 4] {
        let s = &PF_STATUS;
        [&s.running, &s.debug, &s.hostid, &s.reass]
    }

    fn nout() -> [i64; 11] {
        [
            PF_RULE_PL.nout(),
            PFI_KIF_PL.nout(),
            PFR_KTABLE_PL.nout(),
            PF_ANCHOR_PL.nout(),
            PFI_ADDR_PL.nout(),
            PF_QUEUE_PL.nout(),
            PF_SRC_TREE_PL.nout(),
            PF_STATE_PL.nout(),
            PF_STATELIM_PL.nout(),
            PF_SOURCELIM_PL.nout(),
            PFR_KENTRY_PL.iter().map(|p| p.nout()).sum(),
        ]
        .map(|n| i64::try_from(n).unwrap())
    }

    /// Nothing of pf's purge waits to run.
    fn purges_off() {
        for to in [&PF_PURGE_TO, &PF_PURGE_STATES_TO] {
            let _ = pin_static(to).del();
        }
        for task in [&PF_PURGE_TASK, &PF_PURGE_STATES_TASK] {
            let _ = task_del(&SYSTQMP, task);
        }
    }

    fn setup() -> Fix {
        let wheel = timeout::tests::LOCK
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        timeout::startup(100, 10_000, 10_000_000);
        let setup = testrule::setup();
        pf_ioctl_test_reset();
        let limits = PF_POOL_LIMITS.each_ref().map(|l| {
            let read = |v: &AtomicU32| v.load(Ordering::Relaxed);
            (read(&l.limit), read(&l.limit_new))
        });
        let s = &PF_STATUS;
        let mut fix = Fix {
            limits,
            timeouts: PF_DEFAULT_TIMEOUT.each_ref().map(AtomicCell::get),
            words: words().map(AtomicCell::get),
            since: s.since.get(),
            stateid: s.stateid(),
            ifname: s.ifname.get(),
            wats: pf_syncookies_getwats(),
            out: [0; 11],
            _queue: systqmp_hold(),
            _setup: setup,
            _wheel: wheel,
        };
        pfattach::<G>(1);
        PF_STATUS.running.set(0);
        assert!(PF_ANCHORS.is_empty(&*pf_lock()));
        clear("");
        fix.out = nout();
        fix
    }

    impl Drop for Fix {
        fn drop(&mut self) {
            // A test that failed may hold the locks.
            if std::thread::panicking() {
                return;
            }
            purges_off();
            for (l, (limit, new)) in PF_POOL_LIMITS.iter().zip(self.limits) {
                l.limit.store(limit, Ordering::Relaxed);
                l.limit_new.store(new, Ordering::Relaxed);
                if let Some(pp) = l.pp.get() {
                    pp.set_hardlimit(u32::MAX).unwrap();
                }
            }
            let w = pf_lock();
            for (i, t) in self.timeouts.into_iter().enumerate() {
                pf_default_timeout_set(&w, i, t);
            }
            for (word, was) in words().into_iter().zip(self.words) {
                word.set(was);
            }
            PF_STATUS.since.set(self.since);
            PF_STATUS.set_stateid(&w, self.stateid);
            PF_STATUS.ifname.set(self.ifname);
            pf_syncookies_setwats(self.wats.0, self.wats.1).unwrap();
            assert!(PF_ANCHORS.is_empty(&*w));
            drop(w);
            PF_IOCTL.write().trans_set.reset();
            assert_eq!(nout(), self.out);
        }
    }

    /// The ioctl `cmd` of the opener `unit`, past the filters.
    fn on<T: AbiPod>(unit: u32, cmd: u64, arg: &mut T) -> Result<(), Errno> {
        let data = bytes_of_mut(from_mut(arg));
        pfioctl_locked(&mut PF_IOCTL.write(), unit, cmd, data, &WHO)
    }

    fn run<T: AbiPod>(cmd: u64, arg: &mut T) -> Result<(), Errno> {
        on(UNIT, cmd, arg)
    }

    fn name<const N: usize>(s: &str) -> [u8; N] {
        let mut n = [0; N];
        n[..s.len()].copy_from_slice(s.as_bytes());
        n
    }

    fn text(s: &[u8]) -> String {
        String::from_utf8(cstr(s).to_vec()).unwrap()
    }

    /// Where element `i` of the transactions' array is in user memory.
    fn elem(i: usize) -> UserPtr<PfiocTransE> {
        UserPtr::new(USER).checked_add(i).unwrap()
    }

    fn put(i: usize, type_: i32, anchor: &str, ticket: u32) {
        let mut e = Box::new(zeroed::<PfiocTransE>());
        (e.type_, e.anchor, e.ticket) = (type_, name(anchor), ticket);
        elem(i).copyout(&e).unwrap();
    }

    fn ticket(i: usize) -> u32 {
        elem(i).copyin().unwrap().ticket
    }

    /// The argument that names the first `n` elements.
    fn array(n: usize) -> PfiocTrans {
        PfiocTrans {
            size: n as i32,
            esize: size_of::<PfiocTransE>() as i32,
            array: USER,
        }
    }

    /// A transaction on each of the rulesets `anchors`; the tickets, which are in the array too.
    fn begin(anchors: &[&str]) -> Vec<u32> {
        for (i, a) in anchors.iter().enumerate() {
            put(i, PF_TRANS_RULESET, a, 0);
        }
        assert_eq!(run(DIOCXBEGIN, &mut array(anchors.len())), Ok(()));
        (0..anchors.len()).map(ticket).collect()
    }

    /// `pass all` for the ruleset `anchor`, labelled.
    fn rule(anchor: &str, ticket: u32, label: &str) -> Box<PfiocRule> {
        let mut pr = data();
        (pr.anchor, pr.ticket) = (name(anchor), ticket);
        (pr.rule.rtableid, pr.rule.onrdomain) = (-1, -1);
        pr.rule.action = PF_PASS;
        pr.rule.label = name(label);
        pr
    }

    /// The rules `labels` in force in the ruleset `anchor`.
    fn load(anchor: &str, labels: &[&str]) {
        let t = begin(&[anchor])[0];
        for l in labels {
            assert_eq!(run(DIOCADDRULE, &mut *rule(anchor, t, l)), Ok(()));
        }
        assert_eq!(run(DIOCXCOMMIT, &mut array(1)), Ok(()));
    }

    /// No rule in the ruleset `anchor`, which goes with its last.
    fn clear(anchor: &str) {
        load(anchor, &[]);
    }

    /// `DIOCGETRULES` of the ruleset `anchor`.
    fn walk(unit: u32, anchor: &str) -> Result<Box<PfiocRule>, Errno> {
        let mut pr = data();
        pr.anchor = name(anchor);
        on(unit, DIOCGETRULES, &mut *pr).map(|()| pr)
    }

    fn end(unit: u32, ticket: u32) -> Result<(), Errno> {
        on(unit, DIOCXEND, &mut { ticket })
    }

    /// The labels of the rules in force in the ruleset `anchor`, whose numbers are their places.
    fn labels(anchor: &str) -> Vec<String> {
        let mut pr = walk(UNIT, anchor).unwrap();
        let (n, ticket) = (pr.nr, pr.ticket);
        let mut out = Vec::new();
        let last = loop {
            match run(DIOCGETRULE, &mut *pr) {
                Ok(()) => {
                    assert_eq!(pr.nr as usize, out.len());
                    assert_eq!((pr.rule.cuid, pr.rule.cpid), (WHO.uid, WHO.pid));
                    out.push(text(&pr.rule.label));
                }
                Err(e) => break e,
            }
        };
        assert_eq!((last, n as usize), (Errno::ENOENT, out.len()));
        assert_eq!(end(UNIT, ticket), Ok(()));
        let w = pf_lock();
        let rs = pf_find_ruleset(&w, anchor.as_bytes()).unwrap();
        let rcount = rs.ruleset.rules.get(&*w).active.rcount.get();
        assert_eq!(usize::try_from(rcount).unwrap(), out.len());
        out
    }

    /// Rules go in by a transaction and come out by a walk; anchors are listed under their
    /// parent, and leave with their last rule.
    #[test]
    fn rulesets_load_and_read_back() {
        let _fix = setup();
        let t = begin(&["", "a/b", "a/c"]);
        for (anchor, t, l) in [
            ("", t[0], "one"),
            ("", t[0], "two"),
            ("a/b", t[1], "in b"),
            ("a/c", t[2], "in c"),
        ] {
            assert_eq!(run(DIOCADDRULE, &mut *rule(anchor, t, l)), Ok(()));
        }
        assert!(labels("").is_empty() && labels("a/b").is_empty());
        assert_eq!(run(DIOCXCOMMIT, &mut array(3)), Ok(()));
        assert_eq!(labels(""), ["one", "two"]);
        assert_eq!(
            (labels("a/b"), labels("/a/c")),
            (vec!["in b".into()], vec!["in c".into()])
        );
        assert!(labels("a").is_empty());

        let mut rs = Box::new(zeroed::<PfiocRuleset>());
        for (path, want) in [("", &["a"][..]), ("a", &["b", "c"]), ("a/b", &[])] {
            rs.path = name(path);
            assert_eq!(run(DIOCGETRULESETS, &mut *rs), Ok(()));
            assert_eq!(rs.nr as usize, want.len());
            for (nr, want) in (0..).zip(want) {
                (rs.nr, rs.name) = (nr, name(""));
                assert_eq!(run(DIOCGETRULESET, &mut *rs), Ok(()));
                assert_eq!(text(&rs.name), *want);
            }
            (rs.nr, rs.name) = (want.len() as u32, name(""));
            assert_eq!(run(DIOCGETRULESET, &mut *rs), Err(Errno::EBUSY));
            // The caller's own name, as in the C (`docs/OPENBSD_BUGS.md` 896).
            rs.name = name("mine");
            assert_eq!(run(DIOCGETRULESET, &mut *rs), Ok(()));
            assert_eq!(text(&rs.name), "mine");
        }
        rs.path = name("none");
        assert_eq!(run(DIOCGETRULESETS, &mut *rs), Err(Errno::EINVAL));
        assert_eq!(run(DIOCGETRULESET, &mut *rs), Err(Errno::EINVAL));
        rs.name.fill(b'x');
        assert_eq!(run(DIOCGETRULESET, &mut *rs), Err(Errno::ENAMETOOLONG));
        assert_eq!(run(DIOCGETRULESETS, &mut *rs), Err(Errno::EINVAL));
        rs.path.fill(b'x');
        rs.name = name("");
        for cmd in [DIOCGETRULESETS, DIOCGETRULESET] {
            assert_eq!(run(cmd, &mut *rs), Err(Errno::ENAMETOOLONG));
        }

        // A reader may clear nothing, a writer the counters of the rule it reads.
        let mut pr = walk(UNIT, "a/b").unwrap();
        let first = {
            let w = pf_lock();
            let rs = pf_find_ruleset(&w, b"a/b").unwrap();
            let active = &rs.ruleset.rules.get(&*w).active;
            queue(&rs, active).first(&*w).and_then(PoolArc::from_ref)
        };
        let first = first.unwrap();
        let evaluations = || first.run.get(&*pf_lock()).evaluations.get();
        first.run.get(&*pf_lock()).evaluations.set(9);
        pr.action = PF_GET_CLR_CNTR;
        assert_eq!(run(DIOCGETRULE, &mut *pr), Ok(()));
        assert_eq!(pr.rule.evaluations, 9);
        assert_eq!(evaluations(), 0);
        drop(first);
        assert_eq!(end(UNIT, pr.ticket), Ok(()));

        clear("a/b");
        assert_eq!(walk(UNIT, "a/b").err(), Some(Errno::EINVAL));
        clear("a/c");
        assert_eq!(walk(UNIT, "a").err(), Some(Errno::EINVAL));
        clear("");
    }

    /// What spoils a rule's argument, and what for.
    type Spoil = (fn(&mut PfiocRule), Errno);

    /// `cmd` with `good` spoilt by each of `spoils` alone, and by it and all that come after it:
    /// the first thing wrong is the answer.
    fn refused_for_the_first(cmd: u64, good: &PfiocRule, spoils: &[Spoil]) {
        for (i, (spoil, errno)) in spoils.iter().enumerate() {
            let mut pr = Box::new(*good);
            spoil(&mut pr);
            assert_eq!(run(cmd, &mut *pr), Err(*errno), "{i} alone");
            let mut pr = Box::new(*good);
            // The one under test last: two of them may spoil the same member.
            for (later, _) in spoils[i..].iter().rev() {
                later(&mut pr);
            }
            assert_eq!(run(cmd, &mut *pr), Err(*errno), "{i} and the rest");
        }
    }

    #[test]
    fn a_rule_to_add_is_refused_for_the_first_thing_wrong() {
        let _fix = setup();
        let t = begin(&[""])[0];
        let good = rule("", t, "good");
        refused_for_the_first(
            DIOCADDRULE,
            &good,
            &[
                (|pr| pr.anchor.fill(b'x'), Errno::ENAMETOOLONG),
                (|pr| pr.anchor_call.fill(b'x'), Errno::ENAMETOOLONG),
                // The copy-in's.
                (|pr| pr.rule.rtableid = 200, Errno::EBUSY),
                (
                    |pr| pr.rule.return_icmp = (u16::from(ICMP_MAXTYPE) + 1) << 8,
                    Errno::EINVAL,
                ),
                (|pr| pr.rule.rule_flag |= PFRULE_AFTO, Errno::EPFNOSUPPORT),
                (|pr| pr.rule.src.addr.type_ = PF_ADDR_NONE, Errno::EINVAL),
                (|pr| pr.rule.dst.addr.type_ = PF_ADDR_NONE, Errno::EINVAL),
                (|pr| pr.rule.rt = PF_ROUTETO, Errno::EINVAL),
                (|pr| pr.anchor = name("none"), Errno::EINVAL),
                (|pr| pr.ticket = pr.ticket.wrapping_add(1), Errno::EBUSY),
                // The setup's: there is no such place.
                (|pr| pr.anchor_call = name("../x"), Errno::EINVAL),
            ],
        );
        let mut pr = Box::new(*good);
        assert_eq!(run(DIOCADDRULE, &mut *pr), Ok(()));
        assert_eq!(run(DIOCXCOMMIT, &mut array(1)), Ok(()));
        assert_eq!(labels(""), ["good"]);
        clear("");
    }

    #[test]
    fn a_rule_to_change_is_refused_for_the_first_thing_wrong() {
        let _fix = setup();
        load("", &["a"]);
        let mut good = rule("", 0, "good");
        good.action = PF_CHANGE_GET_TICKET;
        assert_eq!(run(DIOCCHANGERULE, &mut *good), Ok(()));
        good.action = PF_CHANGE_ADD_BEFORE;
        refused_for_the_first(
            DIOCCHANGERULE,
            &good,
            &[
                (|pr| pr.anchor.fill(b'x'), Errno::ENAMETOOLONG),
                (|pr| pr.anchor_call.fill(b'x'), Errno::ENAMETOOLONG),
                (|pr| pr.action = PF_CHANGE_NONE, Errno::EINVAL),
                (|pr| pr.action = PF_CHANGE_GET_TICKET + 1, Errno::EINVAL),
                // Before the copy-in here.
                (
                    |pr| pr.rule.return_icmp = (u16::from(ICMP_MAXTYPE) + 1) << 8,
                    Errno::EINVAL,
                ),
                (|pr| pr.rule.rtableid = 200, Errno::EBUSY),
                (|pr| pr.rule.rule_flag |= PFRULE_AFTO, Errno::EPFNOSUPPORT),
                (|pr| pr.rule.src.addr.type_ = PF_ADDR_NONE, Errno::EINVAL),
                (|pr| pr.rule.dst.addr.type_ = PF_ADDR_NONE, Errno::EINVAL),
                (|pr| pr.rule.rt = PF_ROUTETO, Errno::EINVAL),
                (|pr| pr.anchor = name("none"), Errno::EINVAL),
                (|pr| pr.ticket = pr.ticket.wrapping_add(1), Errno::EINVAL),
                (|pr| pr.anchor_call = name("../x"), Errno::EINVAL),
                (|pr| pr.nr = 1, Errno::EINVAL),
            ],
        );
        for (action, anchor) in [(PF_CHANGE_GET_TICKET, "none"), (PF_CHANGE_REMOVE, "none")] {
            let mut pr = Box::new(*good);
            (pr.action, pr.anchor) = (action, name(anchor));
            assert_eq!(run(DIOCCHANGERULE, &mut *pr), Err(Errno::EINVAL));
        }
        // What is refused changes nothing, the ticket neither; a removal looks at no rule.
        assert_eq!(labels(""), ["a"]);
        let mut pr = Box::new(*good);
        (pr.action, pr.rule.rtableid) = (PF_CHANGE_REMOVE, 200);
        assert_eq!(run(DIOCCHANGERULE, &mut *pr), Ok(()));
        assert!(labels("").is_empty());
    }

    /// One change of the rules in force in the ruleset `anchor`, with a ticket of its own.
    fn change(anchor: &str, action: u32, nr: u32, label: &str) -> Result<(), Errno> {
        let mut pr = rule(anchor, 0, label);
        pr.action = PF_CHANGE_GET_TICKET;
        run(DIOCCHANGERULE, &mut *pr)?;
        // An address of no kind is refused with nothing changed, but by a removal, which looks
        // at no rule (`docs/OPENBSD_BUGS.md` 876).
        if action != PF_CHANGE_REMOVE {
            let before = labels(anchor);
            (pr.action, pr.nr) = (action, nr);
            let kind = core::mem::replace(&mut pr.rule.src.addr.type_, PF_ADDR_NONE);
            assert_eq!(run(DIOCCHANGERULE, &mut *pr), Err(Errno::EINVAL));
            pr.rule.src.addr.type_ = kind;
            assert_eq!(labels(anchor), before);
        }
        (pr.action, pr.nr) = (action, nr);
        run(DIOCCHANGERULE, &mut *pr)?;
        // The ticket is good for one change.
        assert_eq!(run(DIOCCHANGERULE, &mut *pr), Err(Errno::EINVAL));
        Ok(())
    }

    #[test]
    fn rules_change_in_place() {
        let _fix = setup();
        // On nothing: at either end, but by no rule.
        for action in [PF_CHANGE_ADD_HEAD, PF_CHANGE_ADD_TAIL] {
            assert_eq!(change("", action, 7, "a"), Ok(()));
            assert_eq!(labels(""), ["a"]);
            assert_eq!(change("", PF_CHANGE_REMOVE, 0, ""), Ok(()));
        }
        for action in [PF_CHANGE_ADD_BEFORE, PF_CHANGE_ADD_AFTER, PF_CHANGE_REMOVE] {
            assert_eq!(change("", action, 0, "a"), Err(Errno::EINVAL));
        }
        load("a", &["1", "2", "3"]);
        for (action, nr, label, want) in [
            (PF_CHANGE_ADD_HEAD, 9, "h", &["h", "1", "2", "3"][..]),
            (PF_CHANGE_ADD_TAIL, 9, "t", &["h", "1", "2", "3", "t"]),
            (
                PF_CHANGE_ADD_BEFORE,
                0,
                "b",
                &["b", "h", "1", "2", "3", "t"],
            ),
            (
                PF_CHANGE_ADD_BEFORE,
                3,
                "m",
                &["b", "h", "1", "m", "2", "3", "t"],
            ),
            (
                PF_CHANGE_ADD_AFTER,
                6,
                "e",
                &["b", "h", "1", "m", "2", "3", "t", "e"],
            ),
            (
                PF_CHANGE_REMOVE,
                1,
                "",
                &["b", "1", "m", "2", "3", "t", "e"],
            ),
            (
                PF_CHANGE_ADD_AFTER,
                0,
                "h",
                &["b", "h", "1", "m", "2", "3", "t", "e"],
            ),
            (
                PF_CHANGE_REMOVE,
                7,
                "",
                &["b", "h", "1", "m", "2", "3", "t"],
            ),
            (PF_CHANGE_REMOVE, 0, "", &["h", "1", "m", "2", "3", "t"]),
        ] {
            assert_eq!(change("a", action, nr, label), Ok(()), "{want:?}");
            assert_eq!(labels("a"), want);
        }
        for action in [PF_CHANGE_ADD_BEFORE, PF_CHANGE_ADD_AFTER, PF_CHANGE_REMOVE] {
            assert_eq!(change("a", action, 6, "x"), Err(Errno::EINVAL));
        }
        // A walk stops at a change.
        let mut pr = walk(UNIT, "a").unwrap();
        assert_eq!(run(DIOCGETRULE, &mut *pr), Ok(()));
        for _ in 0..6 {
            assert_eq!(change("a", PF_CHANGE_REMOVE, 0, ""), Ok(()));
        }
        assert_eq!(run(DIOCGETRULE, &mut *pr), Err(Errno::EBUSY));
        // The anchor left with its last rule: the walk held no more than its memory.
        assert!(PF_ANCHORS.is_empty(&*pf_lock()));
        assert_eq!(end(UNIT, pr.ticket), Ok(()));
    }

    /// `docs/OPENBSD_BUGS.md` 890: a ticket for a change, or a change, which raises the version
    /// alone, a walk, then as many commits: the version is the walk's again, and its rule is
    /// gone. The walk may be of another opener, that only reads.
    #[test]
    fn a_walk_does_not_read_a_rule_a_commit_freed() {
        let _fix = setup();
        let version = || {
            let w = pf_lock();
            let rs = pf_find_ruleset(&w, b"").unwrap();
            rs.ruleset.rules.get(&*w).active.version.get()
        };
        for (action, unit, changed) in [
            (PF_GET_NONE, UNIT, false),
            (PF_GET_CLR_CNTR, UNIT, false),
            (PF_GET_NONE, OTHER, false),
            (PF_GET_NONE, UNIT, true),
        ] {
            load("", &["old", "older", "oldest"]);
            if changed {
                assert_eq!(change("", PF_CHANGE_REMOVE, 2, ""), Ok(()));
            } else {
                let mut pr = rule("", 0, "");
                pr.action = PF_CHANGE_GET_TICKET;
                assert_eq!(run(DIOCCHANGERULE, &mut *pr), Ok(()));
            }
            let was = version();
            let mut pr = walk(unit, "").unwrap();
            assert_eq!(on(unit, DIOCGETRULE, &mut *pr), Ok(()));
            // The change took a ticket and made a change: two.
            for _ in 0..if changed { 2 } else { 1 } {
                load("", &["new"]);
            }
            assert_eq!(version(), was, "the case");
            pr.action = action;
            assert_eq!(on(unit, DIOCGETRULE, &mut *pr), Err(Errno::EBUSY));
            assert_eq!(end(unit, pr.ticket), Ok(()));
        }
        clear("");
    }

    /// A walk is its opener's, of 512 at most; the close ends them all. One refused keeps no
    /// hold of the anchor (`docs/OPENBSD_BUGS.md` 891).
    #[test]
    fn an_opener_has_its_own_transactions() {
        let _fix = setup();
        load("a", &["1"]);
        let anchor = pf_find_ruleset(&pf_lock(), b"a").unwrap();
        let counts = || PoolArc::count(&anchor);
        let held = counts();
        let mut walks = Vec::new();
        for _ in 0..512 {
            walks.push(walk(UNIT, "a").unwrap());
        }
        assert_eq!(counts(), held + 512);
        for _ in 0..3 {
            assert_eq!(walk(UNIT, "a").err(), Some(Errno::EBUSY));
        }
        assert_eq!(counts(), held + 512);
        let tickets: BTreeSet<u32> = walks.iter().map(|pr| pr.ticket).collect();
        assert_eq!(tickets.len(), 512);

        let theirs = walk(OTHER, "a").unwrap();
        for (unit, pr) in [(UNIT, &theirs), (OTHER, &walks[0])] {
            let mut pr = Box::new(**pr);
            assert_eq!(on(unit, DIOCGETRULE, &mut *pr), Err(Errno::ENXIO));
            assert_eq!(end(unit, pr.ticket), Err(Errno::ENXIO));
        }
        assert_eq!(end(UNIT, walks[7].ticket), Ok(()));
        assert_eq!(end(UNIT, walks[7].ticket), Err(Errno::ENXIO));
        assert!(walk(UNIT, "a").is_ok());
        pf_close_trans(UNIT);
        assert_eq!(counts(), held + 1);
        assert_eq!(run(DIOCGETRULE, &mut *walks[0]), Err(Errno::ENXIO));
        assert_eq!(on(OTHER, DIOCGETRULE, &mut *Box::new(*theirs)), Ok(()));
        pf_close_trans(OTHER);
        clear("a");
        assert_eq!(counts(), 1);
        drop(anchor);

        let mut pr = data();
        pr.anchor.fill(b'x');
        assert_eq!(run(DIOCGETRULES, &mut *pr), Err(Errno::ENAMETOOLONG));
        assert_eq!(walk(UNIT, "a").err(), Some(Errno::EINVAL));
    }

    const TRANS: [u64; 3] = [DIOCXBEGIN, DIOCXROLLBACK, DIOCXCOMMIT];

    /// What the three ioctls over an array ask of it: its elements' size first, then one element
    /// after another.
    #[test]
    fn an_array_of_transactions_is_checked_an_element_at_a_time() {
        let _fix = setup();
        let wild = [0, usize::MAX, USER_BASE + USER_LEN - 8, usize::MAX - 2000];
        for cmd in TRANS {
            for esize in [0, -1, size_of::<PfiocTransE>() as i32 - 1] {
                let mut io = PfiocTrans {
                    esize,
                    array: 0,
                    ..array(1)
                };
                assert_eq!(run(cmd, &mut io), Err(Errno::ENODEV));
            }
            for size in [0, -1, i32::MIN] {
                let mut io = PfiocTrans {
                    size,
                    array: 0,
                    ..array(1)
                };
                assert_eq!(run(cmd, &mut io), Ok(()), "no element, no address");
            }
            for at in wild {
                let mut io = PfiocTrans {
                    size: i32::MAX,
                    array: at,
                    ..array(1)
                };
                assert_eq!(run(cmd, &mut io), Err(Errno::EFAULT), "{at:#x}");
            }
            let mut e = Box::new(zeroed::<PfiocTransE>());
            (e.type_, e.anchor) = (9, [b'x'; _]);
            elem(0).copyout(&e).unwrap();
            assert_eq!(run(cmd, &mut array(1)), Err(Errno::ENAMETOOLONG));
            for type_ in [2, 3, -1] {
                put(0, type_, "", 0);
                assert_eq!(run(cmd, &mut array(1)), Err(Errno::EINVAL));
            }
        }
        // What is before the bad one has begun, and has its ticket.
        let was = begin(&[""])[0];
        put(1, 9, "", 0);
        assert_eq!(run(DIOCXBEGIN, &mut array(2)), Err(Errno::EINVAL));
        assert_eq!(ticket(0), was + 1);
        assert_eq!(run(DIOCXROLLBACK, &mut array(1)), Ok(()));
    }

    /// The commit is of all or of none, by the tickets of open transactions; a rollback of
    /// another's ticket is no error, and ends nothing.
    #[test]
    fn a_commit_asks_every_ticket_first() {
        let _fix = setup();
        load("", &["main"]);
        load("a", &["in a"]);
        let t = begin(&["", "a"]);
        assert_eq!(run(DIOCADDRULE, &mut *rule("", t[0], "new")), Ok(()));
        for (anchor, ticket) in [("a", t[1] + 1), ("a", t[1] - 1), ("none", t[1])] {
            put(1, PF_TRANS_RULESET, anchor, ticket);
            assert_eq!(run(DIOCXCOMMIT, &mut array(2)), Err(Errno::EBUSY));
            assert_eq!(run(DIOCXROLLBACK, &mut array(2)), Ok(()));
            put(0, PF_TRANS_RULESET, "", 0);
            let again = begin(&[""])[0];
            assert_eq!(run(DIOCADDRULE, &mut *rule("", again, "new")), Ok(()));
        }
        assert_eq!(
            (labels(""), labels("a")),
            (vec!["main".into()], vec!["in a".into()])
        );

        // Rolled back: the ticket is no longer good for anything.
        let old = ticket(0);
        assert_eq!(run(DIOCXROLLBACK, &mut array(1)), Ok(()));
        assert_eq!(run(DIOCXCOMMIT, &mut array(1)), Err(Errno::EBUSY));
        // As in the C, a rule is still taken for it: it goes with the next beginning.
        assert_eq!(run(DIOCADDRULE, &mut *rule("", old, "lost")), Ok(()));
        // And one committed is not committed twice.
        clear("a");
        clear("");
        assert_eq!(run(DIOCXCOMMIT, &mut array(1)), Err(Errno::EBUSY));
        assert!(labels("").is_empty());
    }

    /// `docs/OPENBSD_BUGS.md` 898: the array is read again to commit, and each ticket asked
    /// again. What is no longer good stops the commit there, with what went before it in force
    /// and the settings as they were.
    #[test]
    fn a_ticket_is_asked_again_at_its_commit() {
        let _fix = setup();
        load("a", &["old"]);
        // The same transaction twice: open at both checks, over at its second commit.
        let t = begin(&["a"])[0];
        assert_eq!(run(DIOCADDRULE, &mut *rule("a", t, "new")), Ok(()));
        put(1, PF_TRANS_RULESET, "a", t);
        let debug = PF_STATUS.debug.get();
        assert_eq!(run(DIOCSETDEBUG, &mut (debug + 1)), Ok(()));
        assert_eq!(run(DIOCXCOMMIT, &mut array(2)), Err(Errno::EBUSY));
        assert_eq!(labels("a"), ["new"]);
        assert_eq!(PF_STATUS.debug.get(), debug);

        // An array that changes between the two passes.
        let t = begin(&["a"])[0];
        let io = array(1);
        let mut e = TransElem::new(&io).unwrap();
        e.fetch(&io, 0).unwrap();
        assert_eq!(under_net(|w, _| e.check(w)), Ok(()));
        for (type_, anchor, ticket, errno) in [
            (PF_TRANS_RULESET, "a", t + 1, Errno::EBUSY),
            (PF_TRANS_RULESET, "none", t, Errno::EBUSY),
            (9, "a", t, Errno::EINVAL),
        ] {
            put(0, type_, anchor, ticket);
            e.fetch(&io, 0).unwrap();
            assert_eq!(under_net(|w, net| e.commit(w, net)), Err(errno), "{anchor}");
        }
        assert_eq!(labels("a"), ["new"]);
        clear("a");
    }

    /// The tables of a ruleset have a transaction and a ticket of their own.
    #[test]
    fn tables_and_rules_commit_together() {
        let _fix = setup();
        put(0, PF_TRANS_TABLE, "", 0);
        put(1, PF_TRANS_RULESET, "", 0);
        assert_eq!(run(DIOCXBEGIN, &mut array(2)), Ok(()));
        let (tables, rules) = (ticket(0), ticket(1));
        put(0, PF_TRANS_TABLE, "", tables.wrapping_add(1));
        assert_eq!(run(DIOCXCOMMIT, &mut array(2)), Err(Errno::EBUSY));
        put(0, PF_TRANS_TABLE, "none", tables);
        assert_eq!(run(DIOCXCOMMIT, &mut array(2)), Err(Errno::EBUSY));
        put(0, PF_TRANS_TABLE, "", tables);
        assert_eq!(run(DIOCADDRULE, &mut *rule("", rules, "r")), Ok(()));
        assert_eq!(run(DIOCXCOMMIT, &mut array(2)), Ok(()));
        assert_eq!(labels(""), ["r"]);
        assert_eq!(run(DIOCXCOMMIT, &mut array(1)), Err(Errno::EBUSY));

        assert_eq!(run(DIOCXBEGIN, &mut array(1)), Ok(()));
        assert_eq!(run(DIOCXROLLBACK, &mut array(1)), Ok(()));
        assert_eq!(run(DIOCXCOMMIT, &mut array(1)), Err(Errno::EBUSY));
        clear("");
    }

    /// The timeout `t` in force.
    fn in_force(t: usize) -> i32 {
        let mut pt = PfiocTm {
            timeout: t as i32,
            seconds: 0,
        };
        assert_eq!(run(DIOCGETTIMEOUT, &mut pt), Ok(()));
        pt.seconds
    }

    /// `DIOCSETTIMEOUT`, which answers the one in force.
    fn stage(t: usize, seconds: i32) {
        let mut pt = PfiocTm {
            timeout: t as i32,
            seconds,
        };
        assert_eq!(run(DIOCSETTIMEOUT, &mut pt), Ok(()));
        assert_eq!(pt.seconds, in_force(t));
    }

    fn status() -> Box<PfStatusWire> {
        let mut pfs = Box::new(PfStatusWire::zeroed());
        assert_eq!(run(DIOCGETSTATUS, &mut *pfs), Ok(()));
        pfs
    }

    /// The settings wait for the commit, and stay staged after it until the next beginning.
    #[test]
    fn settings_wait_for_the_commit() {
        let _fix = setup();
        let commit = || assert_eq!(run(DIOCXCOMMIT, &mut array(0)), Ok(()));
        // Before any beginning, a commit changes nothing.
        let before = status();
        let timeouts: Vec<i32> = (0..PFTM_MAX).map(in_force).collect();
        commit();
        assert_eq!((0..PFTM_MAX).map(in_force).collect::<Vec<_>>(), timeouts);

        begin(&[]);
        let mut pi = PfiocIface {
            pfiio_name: name("em0"),
            ..PfiocIface::default()
        };
        assert_eq!(run(DIOCSETSTATUSIF, &mut pi), Ok(()));
        assert_eq!(run(DIOCSETDEBUG, &mut 7u32), Ok(()));
        assert_eq!(run(DIOCSETHOSTID, &mut 0x1234u32), Ok(()));
        assert_eq!(run(DIOCSETREASS, &mut 0u32), Ok(()));
        stage(PFTM_TCP_ESTABLISHED, 3600);
        stage(PFTM_INTERVAL, 0);
        let seen = |s: &PfStatusWire| (text(&s.ifname), s.debug, s.hostid, s.reass);
        assert_eq!(seen(&status()), seen(&before));
        assert_eq!(
            in_force(PFTM_TCP_ESTABLISHED),
            timeouts[PFTM_TCP_ESTABLISHED]
        );

        let new = ("em0".into(), 7, 0x1234, 0);
        commit();
        assert_eq!(seen(&status()), new);
        assert_eq!(in_force(PFTM_TCP_ESTABLISHED), 3600);
        assert_eq!(in_force(PFTM_INTERVAL), 1, "a second at the least");
        // Still staged: a commit without a beginning asks for them again.
        PF_STATUS.debug.set(2);
        commit();
        assert_eq!(seen(&status()), new);
        begin(&[]);
        PF_STATUS.debug.set(2);
        commit();
        assert_eq!(seen(&status()), ("em0".into(), 2, 0x1234, 0));

        // No interface: at once.
        pi.pfiio_name = name("");
        assert_eq!(run(DIOCSETSTATUSIF, &mut pi), Ok(()));
        assert_eq!(status().ifname, [0; IFNAMSIZ]);
        // No id: one of pf's choice.
        assert_eq!(run(DIOCSETHOSTID, &mut 0u32), Ok(()));
        commit();
        assert_ne!(status().hostid, 0x1234);

        pi.pfiio_name.fill(b'x');
        for cmd in [DIOCSETSTATUSIF, DIOCCLRSTATUS] {
            assert_eq!(run(cmd, &mut pi), Err(Errno::ENAMETOOLONG));
        }
        for (timeout, seconds) in [(-1, 1), (PFTM_MAX as i32, 1), (i32::MAX, 1), (0, -1)] {
            let mut pt = PfiocTm { timeout, seconds };
            assert_eq!(run(DIOCSETTIMEOUT, &mut pt), Err(Errno::EINVAL));
            if seconds > 0 {
                assert_eq!(run(DIOCGETTIMEOUT, &mut pt), Err(Errno::EINVAL));
            }
        }
    }

    /// A shorter interval does not wait for the longer one's end; no other timeout moves the
    /// purge (`docs/OPENBSD_BUGS.md` 892).
    #[test]
    fn a_shorter_interval_purges_at_once() {
        let _fix = setup();
        let purges = || (PF_PURGE_TASK.pending(), PF_PURGE_TO.pending());
        let commit = |t, seconds| {
            begin(&[]);
            stage(t, seconds);
            assert_eq!(run(DIOCXCOMMIT, &mut array(0)), Ok(()));
        };
        commit(PFTM_INTERVAL, 100);
        assert_eq!(purges(), (false, false));
        assert_eq!(run(DIOCSTART, &mut 0u32), Ok(()));
        assert_eq!(purges(), (false, true));
        // A timeout whose new value is the interval's number, and a longer interval.
        commit(PFTM_TCP_CLOSED, PFTM_INTERVAL as i32);
        commit(PFTM_INTERVAL, 200);
        assert_eq!(purges(), (false, true));
        commit(PFTM_INTERVAL, 50);
        assert_eq!(purges(), (true, false));
        purges_off();
        // Nothing waits: nothing to bring forward.
        commit(PFTM_INTERVAL, 20);
        assert_eq!(purges(), (false, false));
        assert_eq!(run(DIOCSTOP, &mut 0u32), Ok(()));
    }

    #[test]
    fn pf_starts_stops_and_counts() {
        let _fix = setup();
        PF_STATUS.set_stateid(&pf_lock(), 0);
        assert_eq!(run(DIOCSTOP, &mut 0u32), Err(Errno::ENOENT));
        assert_eq!(run(DIOCSTART, &mut 0u32), Ok(()));
        let s = status();
        assert_eq!((s.running, s.since), (1, PF_STATUS.since.get()));
        assert_eq!(PF_STATUS.stateid() as u32, 0, "a time in the high half");
        assert!(PF_PURGE_STATES_TO.pending() && PF_PURGE_TO.pending());
        assert_eq!(run(DIOCSTART, &mut 0u32), Err(Errno::EEXIST));

        let s = &PF_STATUS;
        let set = || {
            s.counters[1].set(5);
            s.scounters[1].set(6);
            s.ncounters[1].set(7);
            s.lcounters.iter().for_each(|c| c.set(8));
        };
        let seen = || {
            let s = status();
            [
                s.counters[1],
                s.scounters[1],
                s.ncounters[1],
                s.lcounters[1],
            ]
        };
        set();
        // Of an interface there is not: nothing.
        let mut pi = PfiocIface {
            pfiio_name: name("none0"),
            ..PfiocIface::default()
        };
        assert_eq!(run(DIOCCLRSTATUS, &mut pi), Ok(()));
        assert_eq!(seen(), [5, 6, 7, 8]);
        pi.pfiio_name = name("");
        s.since.set(-1);
        assert_eq!(run(DIOCCLRSTATUS, &mut pi), Ok(()));
        assert_eq!(seen(), [0; 4]);
        assert_eq!(status().lcounters, [0; _], "decision 68: the C leaves them");
        assert_ne!(s.since.get(), -1);

        assert_eq!(run(DIOCSTOP, &mut 0u32), Ok(()));
        assert_eq!(status().running, 0);
        assert_eq!(run(DIOCSTOP, &mut 0u32), Err(Errno::ENOENT));

        let mut pfs = Box::new(PfStatusWire::zeroed());
        pfs.ifname.fill(b'x');
        assert_eq!(run(DIOCGETSTATUS, &mut *pfs), Err(Errno::ENAMETOOLONG));
    }

    #[test]
    fn limits_are_set_at_once() {
        let _fix = setup();
        let get = |i: usize| {
            let mut pl = PfiocLimit {
                index: i as i32,
                limit: 0,
            };
            assert_eq!(run(DIOCGETLIMIT, &mut pl), Ok(()));
            pl.limit
        };
        let set = |i: usize, limit| {
            let mut pl = PfiocLimit {
                index: i as i32,
                limit,
            };
            run(DIOCSETLIMIT, &mut pl)
        };
        for i in 0..PF_LIMIT_MAX {
            assert_eq!(set(i, 1000), Ok(()), "{i}");
            assert_eq!(get(i), 1000);
        }
        let clusters = u32::try_from(nmbclust()).unwrap();
        assert_eq!(set(PF_LIMIT_FRAGS, clusters + 1), Err(Errno::EINVAL));
        assert_eq!(get(PF_LIMIT_FRAGS), 1000);
        assert_eq!(set(PF_LIMIT_FRAGS, clusters), Ok(()));

        // Two anchors, `a` and `a/b`; the main ruleset is none.
        load("a/b", &["1"]);
        assert_eq!(set(PF_LIMIT_ANCHORS, 1), Err(Errno::EBUSY));
        assert_eq!(get(PF_LIMIT_ANCHORS), 1000);
        assert_eq!(set(PF_LIMIT_ANCHORS, 2), Ok(()));
        put(0, PF_TRANS_RULESET, "c", 0);
        assert_eq!(run(DIOCXBEGIN, &mut array(1)), Err(Errno::EINVAL));
        assert_eq!(set(PF_LIMIT_ANCHORS, 3), Ok(()));
        clear("c");
        clear("a/b");

        for index in [-1, PF_LIMIT_MAX as i32, i32::MIN] {
            for cmd in [DIOCGETLIMIT, DIOCSETLIMIT] {
                let mut pl = PfiocLimit { index, limit: 1 };
                assert_eq!(run(cmd, &mut pl), Err(Errno::EINVAL));
            }
        }
    }

    #[test]
    fn syn_cookies_have_their_marks() {
        let _fix = setup();
        let mut io = PfiocSynflwats {
            hiwat: 200,
            lowat: 100,
        };
        assert_eq!(run(DIOCSETSYNFLWATS, &mut io), Ok(()));
        (io.hiwat, io.lowat) = (1, 2);
        assert_eq!(run(DIOCSETSYNFLWATS, &mut io), Err(Errno::EINVAL));
        assert_eq!(run(DIOCGETSYNFLWATS, &mut io), Ok(()));
        assert_eq!((io.hiwat, io.lowat), (200, 100));
        assert_eq!(
            run(DIOCSETSYNCOOKIES, &mut (PF_SYNCOOKIES_MODE_MAX + 1)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            run(DIOCSETSYNCOOKIES, &mut PF_SYNCOOKIES_ADAPTIVE.clone()),
            Ok(())
        );
        assert_eq!(status().syncookies_mode, PF_SYNCOOKIES_ADAPTIVE);
        assert_eq!(
            run(DIOCSETSYNCOOKIES, &mut PF_SYNCOOKIES_NEVER.clone()),
            Ok(())
        );
    }

    /// What `pfattach` leaves: every pool with its limit, the settings the C starts with, and a
    /// purge ready to be started.
    #[test]
    fn the_device_attaches_with_the_defaults() {
        let _fix = setup();
        let limit = |i: usize| PF_POOL_LIMITS[i].limit.load(Ordering::Relaxed);
        assert_eq!(i64::from(limit(PF_LIMIT_FRAGS)), nmbclust() / 16);
        assert!(
            [PFR_KENTRY_HIWAT, PFR_KENTRY_HIWAT_SMALL].contains(&limit(PF_LIMIT_TABLE_ENTRIES))
        );
        assert_eq!(in_force(PFTM_INTERVAL), PFTM_INTERVAL_VAL as i32);
        assert_eq!(
            in_force(PFTM_TCP_ESTABLISHED),
            PFTM_TCP_ESTABLISHED_VAL as i32
        );
        let s = status();
        assert_eq!((s.running, s.reass), (0, PF_REASS_ENABLED));
        assert!(PF_PURGE_STATES_TASK.work().is_some());
        // Again: what is there stays.
        load("", &["r"]);
        pfattach::<G>(1);
        assert_eq!(labels(""), ["r"]);
        clear("");
    }

    /// `vmstat -m` lists the pools as they were made: pf's in the C's order (`pf_ioctl.c:203-239`,
    /// `pf_table.c:231-240`, `pf_osfp.c:303-306`, `pf_norm.c:155-162`). The interfaces' come
    /// before them all, since the first interface makes them; here the kifs' has a pool too, which
    /// the C `malloc`s.
    #[test]
    fn the_pools_are_made_in_the_order_of_the_c() {
        let _t = testpf::setup();
        let want = [
            "pfrule",
            "pfsrctr",
            "pfsnitem",
            "pfstate",
            "pfstkey",
            "pfstitem",
            "pfruleitem",
            "pfqueue",
            "pftag",
            "pfpktdelay",
            "pfanchor",
            "pfstlim",
            "pfsrclim",
            "pfsrc",
            "pfslink",
            "pfrktable",
            "pfrke_plain",
            "pfrke_route",
            "pfrke_cost",
            "pfrkcounters",
            "pfosfpen",
            "pfosfp",
            "pffrent",
            "pffrnode",
            "pffrag",
            "pfstscr",
        ];
        let made = crate::testutil::pools_made();
        let of = |names: &[&str]| -> Vec<&str> {
            made.iter().copied().filter(|n| names.contains(n)).collect()
        };
        assert_eq!(of(&want), want);
        // hfsc's two are between `pfslink` and `pfrktable` in the C. A test of hfsc's own that
        // ran before pf's first has made them already, so here their own order alone is certain.
        assert_eq!(of(&["hfscintsc", "hfscclass"]), ["hfscclass", "hfscintsc"]);
        assert_eq!(of(&["pfikif", "pfiaddrpl"]), ["pfiaddrpl", "pfikif"]);
    }

    #[test]
    fn kern_pfstatus_is_the_status() {
        let _fix = setup();
        const LEN: usize = size_of::<PfStatusWire>();
        let ask = |oldp, mut len: usize, newp| {
            let mut req = SysctlReq {
                oldp,
                oldlenp: &mut len,
                newp,
                newlen: 4,
            };
            pf_sysctl(&mut req).map(|()| len)
        };
        assert_eq!(ask(0, 0, 0), Ok(LEN));
        assert_eq!(ask(USER, LEN - 1, 0), Err(Errno::ENOMEM));
        assert_eq!(ask(USER, LEN, USER), Err(Errno::EPERM));
        assert_eq!(ask(USER, LEN + 9, 0), Ok(LEN));
        let bytes = user_bytes(USER, LEN).unwrap();
        assert_eq!(bytes, bytes_of(from_ref(&*status())));
    }

    /// Any bytes as an argument: an answer, never a panic, and nothing left behind.
    #[test]
    fn no_argument_is_too_wild() {
        let _fix = setup();
        let mut rng = Rng(0x5a3);
        let mut taken = BTreeMap::new();
        let cmds = PF_IOCTLS.map(|p| p.cmd);
        for step in 0..20_000 {
            let cmd = cmds[rng.below(cmds.len())];
            let mut data = data();
            let bytes = bytes_of_mut(from_mut(&mut *data));
            let dirty = if rng.below(4) == 0 {
                bytes.len()
            } else {
                rng.below(24)
            };
            for b in &mut bytes[..dirty] {
                *b = rng.next() as u8;
            }
            if TRANS.contains(&cmd) {
                let io: &mut PfiocTrans = arg(bytes).unwrap();
                io.array |= 1 << 63;
                if rng.below(2) == 0 {
                    io.esize = size_of::<PfiocTransE>() as i32;
                }
            } else if rng.below(2) == 0 {
                // A small number where the action, the index or the name is.
                bytes[..4].copy_from_slice(&(rng.below(9) as u32).to_ne_bytes());
            }
            let short = rng.below(50) == 0;
            let bytes = if short { &mut bytes[..1] } else { bytes };
            let r = pfioctl_locked(&mut PF_IOCTL.write(), UNIT, cmd, bytes, &WHO);
            if r.is_ok() {
                *taken.entry(cmd).or_insert(0) += 1;
            }
            if step % 64 == 0 {
                pf_close_trans(UNIT);
            }
        }
        assert!(taken.len() > 10, "{taken:x?}");
        pf_close_trans(UNIT);
        let _ = run(DIOCSTOP, &mut 0u32);
        clear("");
        testpf::end_flags(&[]);
    }
}
/* </TESTS> */
