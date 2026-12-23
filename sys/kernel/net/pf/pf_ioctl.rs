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
//! checks what the caller gave, in the C's order, and takes the locks.
//!
//! Every ioctl holds [`PF_IOCTL`] for writing, so no two run together. Lock order: it, then the
//! net lock, then `PF_LOCK`.
//!
//! Upstream: sys/net/pf_ioctl.c @ 3ce1f3f79392
//! LZ: sys/net/pf_ioctl.rs@e8249449d905
//!
//! ## Deviations
//! - Not here yet, `ENOSYS` with a line on the console: the ioctls of states, `DIOCNATLOOK`,
//!   source nodes, limiters and their sources, queues, tables, fingerprints and interfaces
//!   (N8.5h's run 4).
//!
//! ## Redesign
//! - The two lists of commands `pfioctl` opens with are one table, a row per command.
//! - The argument is read and written in place, as its own type, in the copy `sys_ioctl` made
//!   of it. A short one is `EINVAL`: a command's number holds its size, so only a caller in the
//!   kernel can give one.

use core::marker::PhantomData;
use core::sync::atomic::Ordering;

use hal::mem::pod::{view, view_mut};
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Dev, Pid, Uid, minor};
use sysdefs::file::fcntl::FWRITE;
use sysdefs::net::pfvar::*;

use crate::base::prf::unported;
use crate::base::sysctl::SECURELEVEL;
use crate::dev::conf::{CharDevice, D_CLONE};
use crate::fs::spec::CLONE_SHIFT;
use crate::net::pf::ioctl_rule::{PF_IOCTL, PfIoctl, pf_close_trans};
use crate::proc::{ProcGlue, Thread};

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

/// `pfioctl` past its filters, with `pfioctl_rw` held (`ioc`): the ioctl `cmd` of the opener
/// `unit`.
fn pfioctl_locked(
    ioc: &mut PfIoctl,
    unit: u32,
    cmd: u64,
    data: &mut [u8],
    _who: &PfCaller,
) -> Result<(), Errno> {
    match cmd {
        DIOCXEND => pf_trans_end(ioc, unit, arg(data)?),

        // The rest of run 3.
        DIOCSTART | DIOCSTOP | DIOCADDRULE | DIOCGETRULES | DIOCGETRULE | DIOCCHANGERULE
        | DIOCGETRULESETS | DIOCGETRULESET | DIOCXBEGIN | DIOCXROLLBACK | DIOCXCOMMIT
        | DIOCGETSTATUS | DIOCSETSTATUSIF | DIOCCLRSTATUS | DIOCSETTIMEOUT | DIOCGETTIMEOUT
        | DIOCGETLIMIT | DIOCSETLIMIT | DIOCSETDEBUG | DIOCSETHOSTID | DIOCSETREASS
        | DIOCSETSYNFLWATS | DIOCGETSYNFLWATS | DIOCSETSYNCOOKIES => {
            Err(unported!("pfioctl's rules and settings"))
        }

        // Run 4.
        DIOCGETQUEUES | DIOCGETQUEUE | DIOCGETQSTATS | DIOCADDQUEUE => {
            Err(unported!("pfioctl's queues"))
        }
        DIOCADDSTATELIM | DIOCGETSTATELIM | DIOCGETNSTATELIM | DIOCADDSOURCELIM
        | DIOCGETSOURCELIM | DIOCGETNSOURCELIM | DIOCGETSOURCE | DIOCGETNSOURCE | DIOCCLRSOURCE => {
            Err(unported!("pfioctl's limiters"))
        }
        DIOCCLRSTATES | DIOCKILLSTATES | DIOCGETSTATE | DIOCGETSTATES | DIOCNATLOOK => {
            Err(unported!("pfioctl's states"))
        }
        #[cfg(feature = "pfsync")]
        DIOCADDSTATE => Err(unported!("DIOCADDSTATE")),
        DIOCRCLRTABLES | DIOCRADDTABLES | DIOCRDELTABLES | DIOCRGETTABLES | DIOCRGETTSTATS
        | DIOCRCLRTSTATS | DIOCRSETTFLAGS | DIOCRCLRADDRS | DIOCRADDADDRS | DIOCRDELADDRS
        | DIOCRSETADDRS | DIOCRGETADDRS | DIOCRGETASTATS | DIOCRCLRASTATS | DIOCRTSTADDRS
        | DIOCRINADEFINE => Err(unported!("pfioctl's tables")),
        DIOCOSFPFLUSH | DIOCOSFPADD | DIOCOSFPGET => Err(unported!("pfioctl's fingerprints")),
        DIOCGETSRCNODES | DIOCCLRSRCNODES | DIOCKILLSRCNODES => {
            Err(unported!("pfioctl's source nodes"))
        }
        DIOCIGETIFACES | DIOCSETIFFLAG | DIOCCLRIFFLAG => Err(unported!("pfioctl's interfaces")),

        _ => Err(Errno::ENODEV),
    }
}

/// `DIOCXEND`: ends the opener's transaction `ticket`, of which the ioctl holds 32 bits.
fn pf_trans_end(ioc: &mut PfIoctl, unit: u32, ticket: &mut u32) -> Result<(), Errno> {
    if ioc.rollback_trans(unit, u64::from(*ticket)) {
        Ok(())
    } else {
        Err(Errno::ENXIO)
    }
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
