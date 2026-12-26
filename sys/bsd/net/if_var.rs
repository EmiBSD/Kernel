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
 * Copyright (c) 2012-2013 Henning Brauer <henning@openbsd.org>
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
 *	@(#)if.h	8.1 (Berkeley) 6/10/93
 */
/* </LICENSES> */

/* <CODE> */
//! `hal`'s token of the net lock ([`sa_token`]), which `main`'s `Inet` leg lends the proof of the
//! lock with. `<net/if_var.h>` is the kernel's (`kernel::net::if_var`); LZ's names of it, and
//! `ifnetlist` in LZ's shape, went at N9.4 with the last of `bsd`'s adapters.
//!
//! Upstream: sys/net/if_var.h @ 3ce1f3f79392

use hal::ds::link::SaToken;
use hal::sync::once::OnceStatic;

use kernel::assert::kpanic;

/// `hal`'s one `SaToken`, which lends `bsd`'s adapters the proof of the net lock they hold
/// C-style (`SaToken::lend_net`).
static SA_TOKEN: OnceStatic<&'static SaToken> = OnceStatic::new();

/// How long [`sa_token_take`] waits for a concurrent first taker's store before it calls the
/// token stolen.
const SA_TOKEN_TAKE_SPINS: u32 = 1 << 20;

/// Takes `hal`'s one `SaToken` for `bsd`. `hal_bridges_first` calls it in the boot, before
/// any code of the kernel or ABI crates runs; another call keeps what is held. `panic(9)` when
/// the token is gone and was not stored here: someone else took it.
pub fn sa_token_take() {
    if SA_TOKEN.get().is_some() {
        return;
    }
    if let Some(t) = SaToken::take() {
        let _ = SA_TOKEN.set(t);
        return;
    }
    // Taken already: by a first caller about to store it (two host test threads at once), or
    // by someone else.
    for _ in 0..SA_TOKEN_TAKE_SPINS {
        if SA_TOKEN.get().is_some() {
            return;
        }
        core::hint::spin_loop();
    }
    kpanic(format_args!(
        "SaToken: hal's token was taken outside bsd's boot"
    ));
}

/// The token [`sa_token_take`] stored at boot (the host tests, which have no boot, take it
/// here).
pub fn sa_token() -> &'static SaToken {
    if let Some(t) = SA_TOKEN.get() {
        return t;
    }
    sa_token_take();
    match SA_TOKEN.get() {
        Some(t) => t,
        None => kpanic(format_args!("SaToken: no token")),
    }
}

/* </CODE> */
