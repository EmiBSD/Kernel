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
//! - Not here yet, `ENOSYS` with a line on the console: `DIOCSETLIMIT` of the delayed packets,
//!   whose pool N8.5g2's run 4 makes.
//! - `DIOCGETRULE` answers `EBUSY` when the walk's rule has left its ruleset, whatever the
//!   version says: the C reads the rule, and clears its counters, in memory a commit has freed
//!   (OPENBSD_BUGS 890).
//! - A `DIOCGETRULES` that finds the opener with 512 transactions keeps no reference to the
//!   anchor (OPENBSD_BUGS 891).
//! - A commit purges at once when the interval itself fell; the C asks it of a timeout whose new
//!   value is the interval's index (OPENBSD_BUGS 892).
//! - `kern.pfstatus` tests no name (OPENBSD_BUGS 831).
//! - Kept as the C: a transaction's ticket has 64 bits and the ioctls hold 32 of it, so after
//!   2^32 of them none is found; `DIOCXEND` is refused above `securelevel` 1 though
//!   `DIOCGETRULES` is not; `DIOCSTART` runs pf without the queues that could not be made;
//!   `DIOCGETRULESET` past the last anchor answers a caller that gave a name with that name;
//!   `DIOCXCOMMIT` reads its array twice, and a change in between leaves half of it committed;
//!   what a transaction loaded of limiters and queues outlives it (OPENBSD_BUGS 836).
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
use hal::mem::malloc::{M_WAITOK, MBox};
use hal::mem::pod::{view, view_mut};
use hal::mem::pool::PoolArc;
use hal::sync::netlock::{NETLOCK, NetHeld};
use hal::user::{UserPtr, bytes_of, zeroed};
use hal::vm::param::atop;
use libkern::string::strlcpy::strlcpy;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Dev, Pid, Uid, minor};
use sysdefs::file::fcntl::FWRITE;
use sysdefs::net::if_::IFNAMSIZ;
use sysdefs::net::pfvar::*;
use sysdefs::netinet::ip_icmp::ICMP_MAXTYPE;

use crate::assert::kpanic;
use crate::base::log::LOG_NOTICE;
use crate::base::prf::unported;
use crate::base::sysctl::{SECURELEVEL, SysctlReq, physmem, rdstruct};
use crate::base::task::{SYSTQMP, task_add};
use crate::dev::conf::{CharDevice, D_CLONE};
use crate::dev::rnd::arc4random;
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
#[cfg(feature = "pfsync")]
use crate::net::pf::ioctl_state::state_add;
use crate::net::pf::ioctl_state::{
    iface_clear_flags, iface_set_flags, ifaces_get, natlook, queue_add, queue_get, queue_stats,
    queues_get, src_nodes_clear, src_nodes_get, src_nodes_kill, state_get, states_clear,
    states_get, states_kill, table_ioctl,
};
use crate::net::pf::pf_if::{pfi_initialize, pfi_update_status, pfi_xcommit};
use crate::net::pf::pf_norm::{pf_frag_lock, pf_normalize_init};
use crate::net::pf::pf_osfp::{pf_osfp_add, pf_osfp_flush, pf_osfp_get, pf_osfp_initialize};
use crate::net::pf::pf_ruleset::{
    dpfprintf, is_main, pf_find_ruleset, pf_init_ruleset, pf_remove_if_empty_ruleset,
};
use crate::net::pf::pf_syncookies::{
    pf_syncookies_getwats, pf_syncookies_init, pf_syncookies_setmode, pf_syncookies_setwats,
};
use crate::net::pf::pf_table::pfr_initialize;
use crate::net::pf::pf_table_ioctl::{pfr_ina_begin, pfr_ina_commit, pfr_ina_rollback};
use crate::net::pf::pfvar::{
    M_PF, PF_ANCHORS, PF_POOL_LIMITS, PF_STATUS, PfAnchor, PfAnchorRef, PfName, PfRuleEntries,
    PfRulesetQ, cstr, made, pf_pool_limits_init, pf_pools_init,
};
use crate::net::pf::pfvar_priv::{PfWrite, pf_lock, pf_state_pools_init};
use crate::net::pf::purge::{PF_PURGE_STATES_TO, PF_PURGE_TASK, PF_PURGE_TO, pf_purge_init};
use crate::net::pf::rule::{
    PF_DEFAULT_TIMEOUT, pf_calc_skip_steps, pf_default_rule_init, pf_default_timeout_set,
    pf_rm_rule,
};
use crate::net::pf::tag::pf_tag_init;
use crate::proc::{ProcGlue, Thread};
use crate::time::tc::{gettime, getuptime};

/// Whether one of `pfioctl`'s two filters lets a command by.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PfPass {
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
pub struct PfPerm {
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
pub const PF_IOCTLS: [PfPerm; 69] = {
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
pub fn pf_ioctl_permitted(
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
}

/// Who runs an ioctl, for the rules it loads.
pub struct PfCaller {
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
        #[cfg(feature = "pfsync")]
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
/// translate, and a direction when it routes.
fn makes_sense(new: &PfRuleNew) -> Result<(), Errno> {
    let rule = new.wire();
    pf_rule_checkaf(rule)?;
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
    let rule = new.wire();
    if [&rule.src, &rule.dst]
        .iter()
        .any(|a| a.addr.type_ == PF_ADDR_NONE)
    {
        return Err(Errno::EINVAL);
    }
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
    fn begin(&mut self, w: &mut PfWrite) -> Result<(), Errno> {
        match self.e.type_ {
            PF_TRANS_TABLE => {
                if let (Some(ticket), _) = pfr_ina_begin(w, &self.table, 0)? {
                    self.e.ticket = ticket;
                }
            }
            PF_TRANS_RULESET => self.e.ticket = pf_begin_rules(w, &self.e.anchor)?,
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
        under_net(|w, _| elem.begin(w))?;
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

/// `DIOCCLRSTATUS`: the counters of the interface named back to 0, or pf's own.
fn status_clear(pi: &mut PfiocIface) -> Result<(), Errno> {
    let name = PfName::new(&pi.pfiio_name)?;
    under_net(|w, _| {
        if !name.is_empty() {
            pfi_update_status(w, name.array(), None);
            return;
        }
        let s = &PF_STATUS;
        pf_status_clear(w);
        s.counters.iter().chain(&s.scounters).for_each(|c| c.set(0));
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
    let Some(pp) = pool.pp.get() else {
        return Err(unported!("pf: the limit of a pool nobody made"));
    };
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

/// `pfattach`: pf's pools with their limits, its lists' first objects and its settings, once, at
/// boot, before `/dev/pf` can be opened. A pool that cannot be made is `panic(9)`: nothing here
/// would work.
pub fn pfattach<G: ProcGlue>(_num: i32) {
    let must = |what, r: Result<(), Errno>| {
        if let Err(e) = r {
            kpanic(format_args!("pfattach: {what}: error {e:?}"));
        }
    };
    must("pools", pf_pools_init());
    must("state pools", pf_state_pools_init());
    must("tag pool", pf_tag_init());
    must("hfsc", made(hfsc_initialize()));
    must("tables", pfr_initialize());
    pfi_initialize();
    must("fingerprints", pf_osfp_initialize());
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
    PF_IOCTL.write().trans_set.reset();
    pf_purge_init::<G>();
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use core::slice::{from_mut, from_ref};
    use std::boxed::Box;
    use std::collections::BTreeSet;
    use std::string::String;
    use std::vec::Vec;

    use hal::user::{bytes_of, bytes_of_mut, zeroed};
    use sysdefs::base::types::makedev;
    use sysdefs::file::fcntl::FREAD;

    use super::*;
    use crate::net::pf::pfvar_priv::testpf;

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
        // The commands of each run of labels with what the statements after them say.
        fn runs(text: &str) -> Vec<(BTreeSet<String>, String)> {
            let mut out: Vec<(BTreeSet<String>, String)> = Vec::new();
            for line in text.lines().map(str::trim) {
                if let Some(cmd) = line.strip_prefix("case DIOC") {
                    if out.last().is_none_or(|(_, code)| !code.is_empty()) {
                        out.push((BTreeSet::new(), String::new()));
                    }
                    let cmd = cmd.split(':').next().unwrap();
                    out.last_mut().unwrap().0.insert(cmd.into());
                } else if line.starts_with("default:") {
                    break;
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
}
/* </TESTS> */
