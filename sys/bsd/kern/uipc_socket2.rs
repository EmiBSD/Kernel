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
 * Copyright (c) 1982, 1986, 1988, 1990, 1993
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
 *	@(#)uipc_socket2.c	8.1 (Berkeley) 6/10/93
 */
/* </LICENSES> */

/* <CODE> */
//! Primitive routines for operating on sockets and socket buffers: `kern/uipc_socket2.c`, the
//! kernel's (`kernel::net::socket`, `kernel::net::sockbuf`). What stays here is LZ's C-style
//! lock of a socket (`solock`, `sounlock`, `soassertlocked`) for `bsd`'s pcb adapters, the
//! `kern.file` sysctl and their tests; the rest went with `bsd`'s protocols (N8.7).
//!
//! Upstream: sys/kern/uipc_socket2.c @ 3ce1f3f79392
//!
//! The socket locks are `bsd`'s C-style holdings: the net lock (`net_lock`) for the internet
//! domains, a detached holding of `so_lock` for the others.

use core::sync::atomic::Ordering;

pub use kernel::net::sockbuf::{SB_MAX_VAR, sbchecklowmem, sbcheckreserve};

use crate::sys::rwlock::{RW_READ, RW_WRITE};
use crate::sys::socket::{PF_INET, PF_INET6};
use crate::sys::socketvar::Socket;
use crate::sys::systm::{net_assert_locked, net_assert_locked_exclusive, net_lock, net_unlock};
use hal::prf::splassert_fail;
use kernel::base::panic::SPLASSERT_CTL;
use kernel::kassert;

/// Whether `so` belongs to an internet domain, which the net lock serialises.
fn is_inet(so: &Socket) -> bool {
    let family = so.dom_family();
    family == i32::from(PF_INET) || family == i32::from(PF_INET6)
}

/// `solock(so)`: the net lock for the internet domains, the socket's lock for the others.
pub fn solock(so: &Socket) {
    if is_inet(so) {
        net_lock();
    } else {
        so.so_lock_legacy().enter_write_detached();
    }
}

/// `sounlock(so)`: undoes `solock`.
pub fn sounlock(so: &Socket) {
    if is_inet(so) {
        net_unlock();
    } else {
        so.so_lock_legacy().exit_write_detached();
    }
}

/// `soassertlocked(so)`: the socket's locks are held to change its state.
pub fn soassertlocked(so: &Socket) {
    if is_inet(so) {
        if hal::sync::netlock::status() == RW_READ {
            net_assert_locked("soassertlocked");

            if SPLASSERT_CTL.load(Ordering::Relaxed) > 0
                && so.so_lock_legacy().lock().status() != RW_WRITE
            {
                splassert_fail(0, RW_WRITE, "soassertlocked");
            }
        } else {
            net_assert_locked_exclusive("soassertlocked");
        }
    } else {
        kassert!(so.so_lock_legacy().lock().status() == RW_WRITE);
    }
}

/* </CODE> */
