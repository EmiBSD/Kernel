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
 * Copyright (c) 1996 Michael Shalayeff.  All rights reserved.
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! The `ddb` sysctl node: `ddb/db_usrreq.c`.
//!
//! Upstream: sys/ddb/db_usrreq.c @ 3ce1f3f79392
//! LZ: sys/ddb/db_usrreq.rs@e8249449d905
//!
//! `ddb.radix`, `ddb.max_width`, `ddb.tab_stop_width`, `ddb.max_line`, `ddb.log` and
//! `ddb.suspend` are bounded integers (`ddb_vars`); `ddb.panic` and `ddb.console` can only be
//! lowered once the securelevel is raised; writing `ddb.trigger` enters the debugger, when
//! `ddb.console` allows it and the caller is on the console (or the securelevel is below 1).
//!
//! ## Deviations
//! - `db_panic` is an `AtomicBool` (`crate::base::panic`; the arch `db_ktrap` reads it as
//!   one): `ddb.panic` is read and written through an `int` copy.
//! - `DDBPROF` is not configured: `ddb.profile` is not a name here, as in GENERIC
//!   (`DBCTL_PROFILE` falls to the bounded table and is `EOPNOTSUPP`), and `db_profile` does
//!   not exist.
//! - The trigger's console check takes the caller from `ddb_sysctl`'s `p` (C uses `curproc`,
//!   the same thread).
//!
//! ## Redesign
//! - The variables are the debugger's ([`Ddb`]); `db_log` and `db_suspend`, which the C defines
//!   here, are its fields too. The dispatcher (`crate::base::sysctl`) calls [`ddb_sysctl`] as
//!   the C's `switch` does: the node registers nothing.

use core::sync::atomic::{AtomicI32, Ordering};

use hal::sync::klock;
use sysdefs::base::errno::Errno;
use sysdefs::proc::proc_::PS_CONTROLT;
use sysdefs::proc::sysctl::SysctlBoundedArgs;

use super::machine::db_enter;
use super::output::{DB_MAX_TAB_STOP, DB_MIN_TAB_STOP};
use super::var::{
    DBCTL_CONSOLE, DBCTL_LOG, DBCTL_MAXLINE, DBCTL_MAXWIDTH, DBCTL_PANIC, DBCTL_RADIX,
    DBCTL_SUSPEND, DBCTL_TABSTOP, DBCTL_TRIGGER, Ddb,
};
use crate::base::panic::{DB_CONSOLE, DB_PANIC};
use crate::base::sysctl::{SECURELEVEL, SysctlReq, bounded_arr, int_bounded, int_lower, rdint};
use crate::dev::cons::cn_tab;
use crate::proc::{ProcGlue, Thread};
use crate::tty::session_tty;

/// `ddb.panic` and `ddb.console`: once the securelevel is raised the value can only be lowered,
/// before it is 0 or 1.
fn ddb_sysctl_secure_int(req: &mut SysctlReq<'_>, var: &AtomicI32) -> Result<(), Errno> {
    if SECURELEVEL.load(Ordering::Relaxed) > 0 {
        int_lower(req, var)
    } else {
        int_bounded(req, var, 0, 1)
    }
}

/// Whether `p`'s process has the console as its controlling terminal: `pr->ps_flags &
/// PS_CONTROLT && cn_tab && cn_tab->cn_dev == pr->ps_session->s_ttyp->t_dev`.
fn ddb_on_console<G: ProcGlue>(p: &Thread<G>) -> bool {
    let pr = p.process();
    if pr.ps_flags.load(Ordering::Relaxed) & PS_CONTROLT == 0 {
        return false;
    }
    let Some(cn) = cn_tab() else {
        return false;
    };
    let sess = pr.session_ref(&klock::reader());
    // With PS_CONTROLT the session has its terminal.
    let Some(tp) = sess.and_then(|s| session_tty(&s)) else {
        return false;
    };
    cn.cn_dev.get() == tp.t_dev.get()
}

/// `ddb_sysctl`: the `ddb` sysctl level, whose variables are `ddb`'s, for the thread `p`.
pub fn ddb_sysctl<G: ProcGlue>(
    ddb: &'static Ddb,
    p: &Thread<G>,
    name: &[i32],
    req: &mut SysctlReq<'_>,
) -> Result<(), Errno> {
    // All sysctl names at this level are terminal.
    let [mib] = name else {
        return Err(Errno::ENOTDIR);
    };

    match *mib {
        DBCTL_PANIC => {
            let v = AtomicI32::new(i32::from(DB_PANIC.load(Ordering::Relaxed)));
            let r = ddb_sysctl_secure_int(req, &v);
            DB_PANIC.store(v.load(Ordering::Relaxed) != 0, Ordering::Relaxed);
            r
        }
        DBCTL_CONSOLE => ddb_sysctl_secure_int(req, &DB_CONSOLE),
        DBCTL_TRIGGER => {
            if req.newp != 0 && DB_CONSOLE.load(Ordering::Relaxed) != 0 {
                if SECURELEVEL.load(Ordering::Relaxed) < 1 || ddb_on_console(p) {
                    db_enter();
                    req.newp = 0;
                } else {
                    return Err(Errno::ENODEV);
                }
            }
            rdint(req, 0)
        }
        // DBCTL_PROFILE: DDBPROF is not configured.
        _ => {
            let bounded = |mib, var, minimum, maximum| SysctlBoundedArgs {
                mib,
                var,
                minimum,
                maximum,
            };
            // ddb_vars[]
            let ddb_vars = [
                bounded(DBCTL_RADIX, &ddb.out.radix, 8, 16),
                bounded(DBCTL_MAXWIDTH, &ddb.out.max_width, 0, i32::MAX),
                bounded(
                    DBCTL_TABSTOP,
                    &ddb.out.tab_stop_width,
                    DB_MIN_TAB_STOP,
                    DB_MAX_TAB_STOP,
                ),
                bounded(DBCTL_MAXLINE, &ddb.out.max_line, 0, i32::MAX),
                bounded(DBCTL_LOG, &ddb.log, 0, 1),
                bounded(DBCTL_SUSPEND, &ddb.suspend, 0, 1),
            ];
            bounded_arr(&ddb_vars, name, req)
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use hal::user::UserPtr;

    use super::super::var::{DBCTL_PROFILE, ddb};
    use super::*;
    use crate::base::panic::tests::switches;
    use crate::ddb::var::tests::{TestGlue, thread};
    use crate::testutil;

    #[test]
    fn names_and_sizes() {
        let _switches = switches();
        let (_pr, p) = thread(2);
        let ask = |name: &[i32]| {
            let mut oldlen = 0;
            let r = ddb_sysctl::<TestGlue>(
                ddb(),
                &p,
                name,
                &mut SysctlReq {
                    oldp: 0,
                    oldlenp: &mut oldlen,
                    newp: 0,
                    newlen: 0,
                },
            );
            (r, oldlen)
        };
        assert_eq!(ask(&[DBCTL_RADIX, 1]), (Err(Errno::ENOTDIR), 0));
        for mib in [DBCTL_RADIX, DBCTL_TRIGGER, DBCTL_PANIC, DBCTL_CONSOLE] {
            assert_eq!(ask(&[mib]), (Ok(()), size_of::<i32>()), "ddb.{mib}");
        }
        // DDBPROF is not configured.
        assert_eq!(ask(&[DBCTL_PROFILE]).0, Err(Errno::EOPNOTSUPP));
    }

    /// A new value inside the bounds goes in and the old one comes back, through the user's
    /// addresses; one outside, or of another size, changes nothing.
    #[test]
    fn the_variables_are_bounded() {
        const OLD: usize = testutil::USER_BASE + 0x5000;
        const NEW: usize = OLD + 8;
        let _switches = switches();
        let _mem = testutil::pages_reset();
        let (ddb, (_pr, p)) = (ddb(), thread(2));
        let put = |v: i32| UserPtr::<i32>::new(NEW).copyout(&v).unwrap();
        let old = || UserPtr::<i32>::new(OLD).copyin().unwrap();
        let set = |mib: i32, newlen: usize| {
            let mut oldlen = 4;
            ddb_sysctl::<TestGlue>(
                ddb,
                &p,
                &[mib],
                &mut SysctlReq {
                    oldp: OLD,
                    oldlenp: &mut oldlen,
                    newp: NEW,
                    newlen,
                },
            )
        };
        let tabstop = || ddb.out.tab_stop_width.load(Ordering::Relaxed);

        let was = tabstop();
        put(16);
        assert_eq!(set(DBCTL_TABSTOP, 4), Ok(()));
        assert_eq!((old(), tabstop()), (was, 16));
        for bad in [0, 17, -1] {
            put(bad);
            assert_eq!(set(DBCTL_TABSTOP, 4), Err(Errno::EINVAL));
        }
        put(8);
        assert_eq!(set(DBCTL_TABSTOP, 8), Err(Errno::EINVAL));
        assert_eq!(tabstop(), 16);

        // `ddb.panic` is kept as a flag: what is refused leaves it, what goes in is read back.
        let was = DB_PANIC.load(Ordering::Relaxed);
        put(2);
        assert_eq!(set(DBCTL_PANIC, 4), Err(Errno::EINVAL));
        assert_eq!(DB_PANIC.load(Ordering::Relaxed), was);
        put(i32::from(was));
        assert_eq!(set(DBCTL_PANIC, 4), Ok(()));
        assert_eq!(
            (old(), DB_PANIC.load(Ordering::Relaxed)),
            (i32::from(was), was)
        );
        // The trigger takes no new value while the console may not enter ddb.
        assert_eq!(DB_CONSOLE.load(Ordering::Relaxed), 0);
        assert_eq!(set(DBCTL_TRIGGER, 4), Err(Errno::EPERM));
    }
}
/* </TESTS> */
