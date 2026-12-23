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
 *	@(#)COPYRIGHT	1.1 (NRL) 17 January 1995
 *
 * NRL grants permission for redistribution and use in source and binary
 * forms, with or without modification, of the software and documentation
 * created at NRL provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgements:
 *	This product includes software developed by the University of
 *	California, Berkeley and its contributors.
 *	This product includes software developed at the Information
 *	Technology Division, US Naval Research Laboratory.
 * 4. Neither the name of the NRL nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THE SOFTWARE PROVIDED BY NRL IS PROVIDED BY NRL AND CONTRIBUTORS ``AS
 * IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A
 * PARTICULAR PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL NRL OR
 * CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL,
 * EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO,
 * PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR
 * PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF
 * LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING
 * NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 *
 * The views and conclusions contained in the software and documentation
 * are those of the authors and should not be interpreted as representing
 * official policies, either expressed or implied, of the US Naval
 * Research Laboratory (NRL).
 */

/*
 * Copyright (c) 1995, 1996, 1997, 1998, 1999 Craig Metz. All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the author nor the names of any contributors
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
 */
/* </LICENSES> */

/* <CODE> */
//! `PF_KEY` message validation (`net/pfkeyv2_parsemessage.c`): the checks a message from a
//! process must pass (its lengths and types, which extensions each message type may and must
//! carry, the contents of each extension), and the table of its extensions they produce,
//! [`Headers`]; also the tables of the extensions a reply may and must carry.
//!
//! Upstream: sys/net/pfkeyv2_parsemessage.c @ 3ce1f3f79392
//! LZ: sys/net/pfkeyv2_parsemessage.rs@e8249449d905
//!
//! Written beside `bsd`'s running copy and not wired yet (N8.6a): nothing calls it until
//! N8.7's flip (`docs/SCAFFOLDING.md`); a differential test in `bsd`'s
//! `sys/bsd/net/pfkeyv2_parsemessage.rs` holds the two parsers to the same verdicts.
//!
//! ## Deviations
//! - One refusal is not the C's (the user's decision 60, `docs/OPENBSD_BUGS.md` row 490): a
//!   family-0 address, which only a `SADB_X_SATYPE_TCPSIGNATURE` message may carry, is refused
//!   with `EINVAL` when its `sa_len` is above `sizeof(union sockaddr_union)`, 28
//!   ([`Refusal::FamilyZeroSaLen`]). The C (`:592-595`) accepts any `sa_len` that fills the
//!   extension, and its importers then copy up to 255 bytes over the 28 of the TDB's union.
//!   `AF_INET` and `AF_INET6` addresses are held to their exact sizes by the C's own checks,
//!   so no address of an accepted message is longer than the union.
//! - `DPRINTF` (`option ENCDEBUG`, not in GENERIC) prints nothing here: every refusal is a
//!   [`Refusal`] naming the C's check, which [`pfkeyv2_parsemessage`] answers as the C's
//!   `EINVAL`; printing them under `net.inet.ip.encdebug` comes with the socket side (N8.6d).
//! - `NPF` (pf(4)) is configured: the `SADB_X_EXT_TAG` and `SADB_X_EXT_TAP` checks. `INET6`
//!   is configured: the `AF_INET6` checks of the address extensions.
//! - Kept as the C (`docs/OPENBSD_BUGS.md` rows 487 and 488): the proposal's loop checks its first `sadb_comb`
//!   as many times as there are combinations (the C never advances the pointer), so a bad
//!   second combination is accepted; fixing it would refuse messages the C accepts. The
//!   `SUPPORTED` extensions' `max_alg` keeps the C's expression, whose second test is the
//!   constant `SADB_EXT_SUPPORTED_ENCRYPT` (always true), so the compression list is checked
//!   against `SADB_EALG_MAX`; no message type accepts a `SUPPORTED` extension inward, so no
//!   message reaches it.
//! - Checks no message can reach, kept in the C's order: "extension header too short" (a
//!   message is a multiple of 8 bytes and so is every extension, so 1 to 3 bytes are never
//!   left), "message too long" (the loop consumes exactly the bytes left), the `SENSITIVITY`
//!   and `SUPPORTED` checks and the `default` of the switch (no message type allows those
//!   extensions, nor `SADB_X_EXT_MTU` and the four credential types; the allowed-extension
//!   check refuses them first), and the row `RESERVED` of the tables (type 0 is refused before
//!   it is read).
//!
//! ## Redesign
//! - The C's `void *headers[SADB_EXT_MAX + 1]` carries an unwritten contract: every non-NULL
//!   entry points at a whole, checked extension inside the message. LZ kept it as raw
//!   pointers read by `unsafe` accessors. Here the contract is a type: [`Headers`] borrows the
//!   message and holds an offset and a length per extension type, its fields private. Outside
//!   `kernel::net` only the parser and `ExtWriter::finish` (which records what it writes)
//!   make one; inside it `Headers::from_parts` is `pub(super)` (Rust cannot name the one
//!   sibling module that calls it), so that a slot is a checked extension is the two makers'
//!   contract, kept by review there. What makes the type sound is not the constructor's
//!   privacy but its getters: each reads its span through `get` and `pod::at`, bounded by the
//!   message, so a table made with any spans reads nothing outside the message and never
//!   panics. The getters read each extension through its slot (`SaSlot`, `AddrSlot`, ...), so a getter asked for a slot of
//!   another kind does not compile. A getter copies the fixed header out (`hal::mem::pod::at`,
//!   no alignment condition on a process's bytes) and lends the bytes after it (an address, a
//!   key, an identity, a tag name) with the message's lifetime; a key is never copied.
//! - The message is borrowed shared and the parser is a pure function of its bytes: the C's
//!   `curproc->p_p->ps_pid` is the `pid` argument.
//! - Each refusal is a [`Refusal`] variant, in the C's order (the first failing check
//!   decides), so the tests name the check a message fails; the public function answers the
//!   C's `EINVAL` for every one.
//! - The `BITMAP_*` macros are constants; `sadb_exts_allowed_in` and `sadb_exts_required_in`
//!   (writable in the C, never written) are tables as the `_out` ones. `PADUP` is [`padup`].
//! - LZ's private `get` (a bounds-checked unaligned read with `unsafe`) is
//!   `hal::mem::pod::at`.

use core::ops::Range;

use hal::mem::pod;
use sysdefs::base::errno::Errno;
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::Pid;
use sysdefs::net::pfkeyv2::{
    SADB_AALG_MAX, SADB_ADD, SADB_EALG_MAX, SADB_EXT_ADDRESS_DST, SADB_EXT_ADDRESS_PROXY,
    SADB_EXT_ADDRESS_SRC, SADB_EXT_IDENTITY_DST, SADB_EXT_IDENTITY_SRC, SADB_EXT_KEY_AUTH,
    SADB_EXT_KEY_ENCRYPT, SADB_EXT_LIFETIME_CURRENT, SADB_EXT_LIFETIME_HARD,
    SADB_EXT_LIFETIME_SOFT, SADB_EXT_MAX, SADB_EXT_PROPOSAL, SADB_EXT_SA, SADB_EXT_SENSITIVITY,
    SADB_EXT_SPIRANGE, SADB_EXT_SUPPORTED_AUTH, SADB_EXT_SUPPORTED_ENCRYPT, SADB_IDENTTYPE_MAX,
    SADB_MAX, SADB_SASTATE_DEAD, SADB_SASTATE_MATURE, SADB_SASTATE_MAX, SADB_UPDATE,
    SADB_X_CALG_MAX, SADB_X_EXT_COUNTER, SADB_X_EXT_DST_FLOW, SADB_X_EXT_DST_MASK, SADB_X_EXT_DST2,
    SADB_X_EXT_FLOW_TYPE, SADB_X_EXT_IFACE, SADB_X_EXT_LIFETIME_LASTUSE, SADB_X_EXT_MTU,
    SADB_X_EXT_POLICY, SADB_X_EXT_PROTOCOL, SADB_X_EXT_RDOMAIN, SADB_X_EXT_REPLAY, SADB_X_EXT_SA2,
    SADB_X_EXT_SATYPE2, SADB_X_EXT_SRC_FLOW, SADB_X_EXT_SRC_MASK, SADB_X_EXT_SUPPORTED_COMP,
    SADB_X_EXT_TAG, SADB_X_EXT_TAP, SADB_X_EXT_UDPENCAP, SADB_X_SATYPE_TCPSIGNATURE, SadbAddress,
    SadbAlg, SadbComb, SadbExt, SadbIdent, SadbKey, SadbLifetime, SadbMsg, SadbProp, SadbProtocol,
    SadbSa, SadbSens, SadbSpirange, SadbSupported, SadbXCounter, SadbXIface, SadbXPolicy,
    SadbXRdomain, SadbXReplay, SadbXTag, SadbXTap, SadbXUdpencap,
};
use sysdefs::net::pfvar::PF_TAG_NAME_SIZE;
use sysdefs::net::socket::{AF_INET, AF_INET6, Sockaddr};
use sysdefs::netinet::in_::SockaddrIn;
use sysdefs::netinet::ip_ipsp::SockaddrUnion;
use sysdefs::netinet6::in6::SockaddrIn6;

/// `PADUP(x)`: `x` rounded up to a multiple of 8 bytes, the unit of every `PF_KEY` length.
pub const fn padup(x: usize) -> usize {
    (x + size_of::<u64>() - 1) & !(size_of::<u64>() - 1)
}

/// The largest message, in bytes: `sadb_msg_len` counts 8-byte units in 16 bits.
pub const PFKEYV2_MSG_MAXBYTES: usize = u16::MAX as usize * size_of::<u64>();

/// The bit of extension type `t` in an allowed, required or seen bitmap.
const fn bit(t: u16) -> u64 {
    1 << t
}

/// `BITMAP_SA`.
const BITMAP_SA: u64 = bit(SADB_EXT_SA);
/// `BITMAP_LIFETIME_CURRENT`.
const BITMAP_LIFETIME_CURRENT: u64 = bit(SADB_EXT_LIFETIME_CURRENT);
/// `BITMAP_LIFETIME_HARD`.
const BITMAP_LIFETIME_HARD: u64 = bit(SADB_EXT_LIFETIME_HARD);
/// `BITMAP_LIFETIME_SOFT`.
const BITMAP_LIFETIME_SOFT: u64 = bit(SADB_EXT_LIFETIME_SOFT);
/// `BITMAP_ADDRESS_SRC`.
const BITMAP_ADDRESS_SRC: u64 = bit(SADB_EXT_ADDRESS_SRC);
/// `BITMAP_ADDRESS_DST`.
const BITMAP_ADDRESS_DST: u64 = bit(SADB_EXT_ADDRESS_DST);
/// `BITMAP_ADDRESS_PROXY`.
const BITMAP_ADDRESS_PROXY: u64 = bit(SADB_EXT_ADDRESS_PROXY);
/// `BITMAP_KEY_AUTH`.
const BITMAP_KEY_AUTH: u64 = bit(SADB_EXT_KEY_AUTH);
/// `BITMAP_KEY_ENCRYPT`.
const BITMAP_KEY_ENCRYPT: u64 = bit(SADB_EXT_KEY_ENCRYPT);
/// `BITMAP_IDENTITY_SRC`.
const BITMAP_IDENTITY_SRC: u64 = bit(SADB_EXT_IDENTITY_SRC);
/// `BITMAP_IDENTITY_DST`.
const BITMAP_IDENTITY_DST: u64 = bit(SADB_EXT_IDENTITY_DST);
/// `BITMAP_PROPOSAL`.
const BITMAP_PROPOSAL: u64 = bit(SADB_EXT_PROPOSAL);
/// `BITMAP_SUPPORTED_AUTH`.
const BITMAP_SUPPORTED_AUTH: u64 = bit(SADB_EXT_SUPPORTED_AUTH);
/// `BITMAP_SUPPORTED_ENCRYPT`.
const BITMAP_SUPPORTED_ENCRYPT: u64 = bit(SADB_EXT_SUPPORTED_ENCRYPT);
/// `BITMAP_SPIRANGE`.
const BITMAP_SPIRANGE: u64 = bit(SADB_EXT_SPIRANGE);
/// `BITMAP_LIFETIME`.
const BITMAP_LIFETIME: u64 = BITMAP_LIFETIME_CURRENT | BITMAP_LIFETIME_HARD | BITMAP_LIFETIME_SOFT;
/// `BITMAP_ADDRESS`.
const BITMAP_ADDRESS: u64 = BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST;
/// `BITMAP_KEY`.
const BITMAP_KEY: u64 = BITMAP_KEY_AUTH | BITMAP_KEY_ENCRYPT;
/// `BITMAP_IDENTITY`.
const BITMAP_IDENTITY: u64 = BITMAP_IDENTITY_SRC | BITMAP_IDENTITY_DST;
/// `BITMAP_MSG`: the message header, slot 0, always seen.
const BITMAP_MSG: u64 = 1;
/// `BITMAP_X_SRC_MASK`.
const BITMAP_X_SRC_MASK: u64 = bit(SADB_X_EXT_SRC_MASK);
/// `BITMAP_X_DST_MASK`.
const BITMAP_X_DST_MASK: u64 = bit(SADB_X_EXT_DST_MASK);
/// `BITMAP_X_PROTOCOL`.
const BITMAP_X_PROTOCOL: u64 = bit(SADB_X_EXT_PROTOCOL);
/// `BITMAP_X_SRC_FLOW`.
const BITMAP_X_SRC_FLOW: u64 = bit(SADB_X_EXT_SRC_FLOW);
/// `BITMAP_X_DST_FLOW`.
const BITMAP_X_DST_FLOW: u64 = bit(SADB_X_EXT_DST_FLOW);
/// `BITMAP_X_FLOW_TYPE`.
const BITMAP_X_FLOW_TYPE: u64 = bit(SADB_X_EXT_FLOW_TYPE);
/// `BITMAP_X_SA2`.
const BITMAP_X_SA2: u64 = bit(SADB_X_EXT_SA2);
/// `BITMAP_X_DST2`.
const BITMAP_X_DST2: u64 = bit(SADB_X_EXT_DST2);
/// `BITMAP_X_POLICY`.
const BITMAP_X_POLICY: u64 = bit(SADB_X_EXT_POLICY);
/// `BITMAP_X_FLOW`: the six extensions of a flow.
pub(super) const BITMAP_X_FLOW: u64 = BITMAP_X_SRC_MASK
    | BITMAP_X_DST_MASK
    | BITMAP_X_PROTOCOL
    | BITMAP_X_SRC_FLOW
    | BITMAP_X_DST_FLOW
    | BITMAP_X_FLOW_TYPE;
/// `BITMAP_X_SUPPORTED_COMP`.
const BITMAP_X_SUPPORTED_COMP: u64 = bit(SADB_X_EXT_SUPPORTED_COMP);
/// `BITMAP_X_UDPENCAP`.
const BITMAP_X_UDPENCAP: u64 = bit(SADB_X_EXT_UDPENCAP);
/// `BITMAP_X_LIFETIME_LASTUSE`.
const BITMAP_X_LIFETIME_LASTUSE: u64 = bit(SADB_X_EXT_LIFETIME_LASTUSE);
/// `BITMAP_X_TAG`.
const BITMAP_X_TAG: u64 = bit(SADB_X_EXT_TAG);
/// `BITMAP_X_TAP`.
const BITMAP_X_TAP: u64 = bit(SADB_X_EXT_TAP);
/// `BITMAP_X_SATYPE2`.
const BITMAP_X_SATYPE2: u64 = bit(SADB_X_EXT_SATYPE2);
/// `BITMAP_X_RDOMAIN`.
const BITMAP_X_RDOMAIN: u64 = bit(SADB_X_EXT_RDOMAIN);
/// `BITMAP_X_COUNTER`.
const BITMAP_X_COUNTER: u64 = bit(SADB_X_EXT_COUNTER);
/// `BITMAP_X_MTU`.
const BITMAP_X_MTU: u64 = bit(SADB_X_EXT_MTU);
/// `BITMAP_X_REPLAY`.
const BITMAP_X_REPLAY: u64 = bit(SADB_X_EXT_REPLAY);
/// `BITMAP_X_IFACE`.
const BITMAP_X_IFACE: u64 = bit(SADB_X_EXT_IFACE);

/// `sadb_exts_allowed_in`: the extensions a message from a process may carry, per message
/// type. The C's initializer stops before `SADB_X_SPDDUMP`, whose row is 0.
pub static SADB_EXTS_ALLOWED_IN: [u64; SADB_MAX + 1] = [
    // RESERVED
    !0,
    // GETSPI
    BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST | BITMAP_SPIRANGE,
    // UPDATE
    BITMAP_SA
        | BITMAP_LIFETIME
        | BITMAP_ADDRESS
        | BITMAP_ADDRESS_PROXY
        | BITMAP_KEY
        | BITMAP_IDENTITY
        | BITMAP_X_FLOW
        | BITMAP_X_UDPENCAP
        | BITMAP_X_TAG
        | BITMAP_X_TAP
        | BITMAP_X_RDOMAIN
        | BITMAP_X_COUNTER
        | BITMAP_X_REPLAY
        | BITMAP_X_IFACE,
    // ADD
    BITMAP_SA
        | BITMAP_LIFETIME
        | BITMAP_ADDRESS
        | BITMAP_KEY
        | BITMAP_IDENTITY
        | BITMAP_X_FLOW
        | BITMAP_X_UDPENCAP
        | BITMAP_X_LIFETIME_LASTUSE
        | BITMAP_X_TAG
        | BITMAP_X_TAP
        | BITMAP_X_RDOMAIN
        | BITMAP_X_COUNTER
        | BITMAP_X_REPLAY
        | BITMAP_X_IFACE,
    // DELETE
    BITMAP_SA | BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST | BITMAP_X_RDOMAIN,
    // GET
    BITMAP_SA | BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST | BITMAP_X_RDOMAIN,
    // ACQUIRE
    BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST | BITMAP_IDENTITY | BITMAP_PROPOSAL,
    // REGISTER
    0,
    // EXPIRE
    BITMAP_SA | BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST,
    // FLUSH
    0,
    // DUMP
    0,
    // X_PROMISC
    0,
    // X_ADDFLOW
    BITMAP_ADDRESS_SRC
        | BITMAP_ADDRESS_DST
        | BITMAP_IDENTITY_SRC
        | BITMAP_IDENTITY_DST
        | BITMAP_X_FLOW
        | BITMAP_X_RDOMAIN,
    // X_DELFLOW
    BITMAP_X_FLOW | BITMAP_X_RDOMAIN,
    // X_GRPSPIS
    BITMAP_SA
        | BITMAP_X_SA2
        | BITMAP_X_DST2
        | BITMAP_ADDRESS_DST
        | BITMAP_X_SATYPE2
        | BITMAP_X_RDOMAIN,
    // X_ASKPOLICY
    BITMAP_X_POLICY,
    // X_SPDDUMP
    0,
];

/// `sadb_exts_required_in`: the extensions a message from a process must carry.
pub static SADB_EXTS_REQUIRED_IN: [u64; SADB_MAX + 1] = [
    // RESERVED
    0,
    // GETSPI
    BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST | BITMAP_SPIRANGE,
    // UPDATE
    BITMAP_SA | BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST,
    // ADD
    BITMAP_SA | BITMAP_ADDRESS_DST,
    // DELETE
    BITMAP_SA | BITMAP_ADDRESS_DST,
    // GET
    BITMAP_SA | BITMAP_ADDRESS_DST,
    // ACQUIRE
    0,
    // REGISTER
    0,
    // EXPIRE
    BITMAP_SA | BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST,
    // FLUSH
    0,
    // DUMP
    0,
    // X_PROMISC
    0,
    // X_ADDFLOW
    BITMAP_X_SRC_MASK
        | BITMAP_X_DST_MASK
        | BITMAP_X_SRC_FLOW
        | BITMAP_X_DST_FLOW
        | BITMAP_X_FLOW_TYPE,
    // X_DELFLOW
    BITMAP_X_SRC_MASK
        | BITMAP_X_DST_MASK
        | BITMAP_X_SRC_FLOW
        | BITMAP_X_DST_FLOW
        | BITMAP_X_FLOW_TYPE,
    // X_GRPSPIS
    BITMAP_SA | BITMAP_X_SA2 | BITMAP_X_DST2 | BITMAP_ADDRESS_DST | BITMAP_X_SATYPE2,
    // X_ASKPOLICY
    BITMAP_X_POLICY,
    // X_SPDDUMP
    0,
];

/// `sadb_exts_allowed_out`: the extensions a reply of each message type may carry.
pub static SADB_EXTS_ALLOWED_OUT: [u64; SADB_MAX + 1] = [
    // RESERVED
    !0,
    // GETSPI
    BITMAP_SA | BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST,
    // UPDATE
    BITMAP_SA
        | BITMAP_LIFETIME
        | BITMAP_ADDRESS
        | BITMAP_ADDRESS_PROXY
        | BITMAP_IDENTITY
        | BITMAP_X_FLOW
        | BITMAP_X_UDPENCAP
        | BITMAP_X_TAG
        | BITMAP_X_TAP
        | BITMAP_X_RDOMAIN
        | BITMAP_X_IFACE,
    // ADD
    BITMAP_SA
        | BITMAP_LIFETIME
        | BITMAP_ADDRESS
        | BITMAP_IDENTITY
        | BITMAP_X_FLOW
        | BITMAP_X_UDPENCAP
        | BITMAP_X_TAG
        | BITMAP_X_TAP
        | BITMAP_X_RDOMAIN
        | BITMAP_X_IFACE,
    // DELETE
    BITMAP_SA | BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST | BITMAP_X_RDOMAIN,
    // GET
    BITMAP_SA
        | BITMAP_LIFETIME
        | BITMAP_ADDRESS
        | BITMAP_KEY
        | BITMAP_IDENTITY
        | BITMAP_X_UDPENCAP
        | BITMAP_X_LIFETIME_LASTUSE
        | BITMAP_X_SRC_MASK
        | BITMAP_X_DST_MASK
        | BITMAP_X_PROTOCOL
        | BITMAP_X_FLOW_TYPE
        | BITMAP_X_SRC_FLOW
        | BITMAP_X_DST_FLOW
        | BITMAP_X_TAG
        | BITMAP_X_TAP
        | BITMAP_X_COUNTER
        | BITMAP_X_RDOMAIN
        | BITMAP_X_MTU
        | BITMAP_X_REPLAY
        | BITMAP_X_IFACE,
    // ACQUIRE
    BITMAP_ADDRESS_SRC | BITMAP_ADDRESS_DST | BITMAP_IDENTITY | BITMAP_PROPOSAL,
    // REGISTER
    BITMAP_SUPPORTED_AUTH | BITMAP_SUPPORTED_ENCRYPT | BITMAP_X_SUPPORTED_COMP,
    // EXPIRE
    BITMAP_SA | BITMAP_LIFETIME | BITMAP_ADDRESS,
    // FLUSH
    0,
    // DUMP
    BITMAP_SA | BITMAP_LIFETIME | BITMAP_ADDRESS | BITMAP_IDENTITY,
    // X_PROMISC
    0,
    // X_ADDFLOW
    BITMAP_ADDRESS_SRC
        | BITMAP_ADDRESS_DST
        | BITMAP_X_SRC_MASK
        | BITMAP_X_DST_MASK
        | BITMAP_X_PROTOCOL
        | BITMAP_X_SRC_FLOW
        | BITMAP_X_DST_FLOW
        | BITMAP_X_FLOW_TYPE
        | BITMAP_IDENTITY_SRC
        | BITMAP_IDENTITY_DST
        | BITMAP_X_RDOMAIN,
    // X_DELFLOW
    BITMAP_X_SRC_MASK
        | BITMAP_X_DST_MASK
        | BITMAP_X_PROTOCOL
        | BITMAP_X_SRC_FLOW
        | BITMAP_X_DST_FLOW
        | BITMAP_X_FLOW_TYPE
        | BITMAP_X_RDOMAIN,
    // X_GRPSPIS
    BITMAP_SA
        | BITMAP_X_SA2
        | BITMAP_X_DST2
        | BITMAP_ADDRESS_DST
        | BITMAP_X_SATYPE2
        | BITMAP_X_RDOMAIN,
    // X_ASKPOLICY
    BITMAP_X_SRC_FLOW
        | BITMAP_X_DST_FLOW
        | BITMAP_X_SRC_MASK
        | BITMAP_X_DST_MASK
        | BITMAP_X_FLOW_TYPE
        | BITMAP_X_POLICY,
    // X_SPDDUMP
    0,
];

/// `sadb_exts_required_out`: the extensions a reply of each message type must carry.
pub static SADB_EXTS_REQUIRED_OUT: [u64; SADB_MAX + 1] = [
    // RESERVED
    0,
    // GETSPI
    BITMAP_SA | BITMAP_ADDRESS_DST,
    // UPDATE
    BITMAP_SA | BITMAP_ADDRESS_DST,
    // ADD
    BITMAP_SA | BITMAP_ADDRESS_DST,
    // DELETE
    BITMAP_SA | BITMAP_ADDRESS_DST,
    // GET
    BITMAP_SA | BITMAP_LIFETIME_CURRENT | BITMAP_ADDRESS_DST,
    // ACQUIRE
    0,
    // REGISTER
    BITMAP_SUPPORTED_AUTH | BITMAP_SUPPORTED_ENCRYPT | BITMAP_X_SUPPORTED_COMP,
    // EXPIRE
    BITMAP_SA | BITMAP_ADDRESS_DST,
    // FLUSH
    0,
    // DUMP
    0,
    // X_PROMISC
    0,
    // X_ADDFLOW
    BITMAP_X_SRC_MASK
        | BITMAP_X_DST_MASK
        | BITMAP_X_SRC_FLOW
        | BITMAP_X_DST_FLOW
        | BITMAP_X_FLOW_TYPE,
    // X_DELFLOW
    BITMAP_X_SRC_MASK
        | BITMAP_X_DST_MASK
        | BITMAP_X_SRC_FLOW
        | BITMAP_X_DST_FLOW
        | BITMAP_X_FLOW_TYPE,
    // X_GRPSPIS
    BITMAP_SA | BITMAP_X_SA2 | BITMAP_X_DST2 | BITMAP_ADDRESS_DST | BITMAP_X_SATYPE2,
    // X_REPPOLICY (the C's comment; X_ASKPOLICY's row)
    BITMAP_X_SRC_FLOW
        | BITMAP_X_DST_FLOW
        | BITMAP_X_SRC_MASK
        | BITMAP_X_DST_MASK
        | BITMAP_X_FLOW_TYPE,
    // X_SPDDUMP
    0,
];

/// Where one extension lies in its message: its offset and length in 8-byte units (the unit
/// of `sadb_msg_len` and `sadb_ext_len`, so both fit 16 bits in any message); length 0 is an
/// empty slot (every extension is at least 8 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct ExtSpan {
    off8: u16,
    len8: u16,
}

impl ExtSpan {
    /// No extension.
    pub(super) const NONE: ExtSpan = ExtSpan { off8: 0, len8: 0 };

    /// The extension of `len` bytes at byte `off`: both multiples of 8 and `off + len` at most
    /// [`PFKEYV2_MSG_MAXBYTES`] (the callers', who check both).
    pub(super) const fn new(off: usize, len: usize) -> ExtSpan {
        ExtSpan {
            off8: (off / size_of::<u64>()) as u16,
            len8: (len / size_of::<u64>()) as u16,
        }
    }

    /// Whether an extension is recorded.
    const fn is_some(self) -> bool {
        self.len8 != 0
    }

    /// Its bytes in the message.
    fn range(self) -> Range<usize> {
        let off = usize::from(self.off8) * size_of::<u64>();
        off..off + usize::from(self.len8) * size_of::<u64>()
    }
}

/// A message every extension of which passed [`pfkeyv2_parsemessage`]'s checks (or was
/// written by `ExtWriter`, which records what it writes): the C's `headers[]`, as the
/// message it borrows and where each extension lies in it. Slot 0 is the message header.
///
/// Invariant (the parser's and `ExtWriter::finish`'s): `msg` is at least a `struct
/// sadb_msg`; every recorded span lies inside `msg` at an 8-byte offset after the header, the
/// spans are disjoint, and `seen` has the bit of slot 0 and of each recorded slot.
///
/// No `PartialEq` and a `Debug` of the layout only: the message may hold keys, which nothing
/// here compares or prints.
#[derive(Clone, Copy)]
pub struct Headers<'m> {
    msg: &'m [u8],
    ext: [ExtSpan; SADB_EXT_MAX + 1],
    seen: u64,
}

impl core::fmt::Debug for Headers<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Headers")
            .field("len", &self.msg.len())
            .field("seen", &format_args!("{:#x}", self.seen))
            .finish_non_exhaustive()
    }
}

impl<'m> Headers<'m> {
    /// The table of `msg` from its parts, for `ExtWriter::finish`. `pub(super)`: any module of
    /// `kernel::net` may call it, and that each span is a whole, checked extension is the
    /// caller's to keep; memory safety does not rest on it, since every getter bounds its span
    /// by the message.
    pub(super) const fn from_parts(
        msg: &'m [u8],
        ext: [ExtSpan; SADB_EXT_MAX + 1],
        seen: u64,
    ) -> Headers<'m> {
        Headers { msg, ext, seen }
    }

    /// `headers[0]`: the message header, copied out.
    pub fn msg(&self) -> SadbMsg {
        pod::at(self.msg, 0).unwrap_or_default()
    }

    /// The whole message.
    pub fn bytes(&self) -> &'m [u8] {
        self.msg
    }

    /// The bitmap of the slots present (`seen`: bit 0 the header, bit `t` extension `t`).
    pub fn seen(&self) -> u64 {
        self.seen
    }

    /// Whether extension `t` is present (`headers[t] != NULL`).
    pub fn has(&self, t: u16) -> bool {
        self.ext
            .get(usize::from(t))
            .is_some_and(|s| t != 0 && s.is_some())
    }

    /// The whole extension `t`, header included (`headers[t]` and its `EXTLEN`): what a reply
    /// copies.
    pub fn raw(&self, t: u16) -> Option<&'m [u8]> {
        if !self.has(t) {
            return None;
        }
        let msg: &'m [u8] = self.msg;
        msg.get(self.ext.get(usize::from(t))?.range())
    }

    /// The extensions present, in ascending type: the order a reply carries them in
    /// (`pfkeyv2_sendmessage`'s `for (i = 1; i <= SADB_EXT_MAX; i++)`).
    pub fn iter(&self) -> impl Iterator<Item = (u16, &'m [u8])> + use<'m> {
        let h = *self;
        (1..=SADB_EXT_MAX as u16).filter_map(move |t| h.raw(t).map(|r| (t, r)))
    }

    /// The fixed header of extension `t`, copied out.
    fn fixed<T: AbiPod>(&self, t: u16) -> Option<T> {
        pod::at(self.raw(t)?, 0)
    }

    /// The fixed header of extension `t` and the bytes after it.
    fn split<T: AbiPod>(&self, t: u16) -> Option<(T, &'m [u8])> {
        let raw = self.raw(t)?;
        Some((pod::at(raw, 0)?, raw.get(size_of::<T>()..)?))
    }

    /// `SADB_EXT_SA` or `SADB_X_EXT_SA2`.
    pub fn sa(&self, which: SaSlot) -> Option<SadbSa> {
        self.fixed(which as u16)
    }

    /// A lifetime: current, hard, soft or last use.
    pub fn lifetime(&self, which: LifetimeSlot) -> Option<SadbLifetime> {
        self.fixed(which as u16)
    }

    /// An address extension: its header and the socket address after it.
    pub fn address(&self, which: AddrSlot) -> Option<AddressExt<'m>> {
        let (hdr, sa) = self.split::<SadbAddress>(which as u16)?;
        Some(AddressExt { hdr, sa })
    }

    /// A key extension: its header and the key bytes, lent.
    pub fn key(&self, which: KeySlot) -> Option<KeyExt<'m>> {
        let (hdr, bytes) = self.split::<SadbKey>(which as u16)?;
        Some(KeyExt { hdr, bytes })
    }

    /// An identity extension: its header and the identity after it.
    pub fn ident(&self, which: IdentSlot) -> Option<IdentExt<'m>> {
        let (hdr, payload) = self.split::<SadbIdent>(which as u16)?;
        Some(IdentExt { hdr, payload })
    }

    /// `SADB_EXT_SENSITIVITY`: its header and the bitmaps after it.
    pub fn sensitivity(&self) -> Option<(SadbSens, &'m [u8])> {
        self.split(SADB_EXT_SENSITIVITY)
    }

    /// `SADB_EXT_PROPOSAL`: its header and its combinations.
    pub fn proposal(&self) -> Option<ProposalExt<'m>> {
        let (hdr, combs) = self.split::<SadbProp>(SADB_EXT_PROPOSAL)?;
        Some(ProposalExt { hdr, combs })
    }

    /// A list of supported algorithms: its header and its algorithms.
    pub fn supported(&self, which: SupportedSlot) -> Option<SupportedExt<'m>> {
        let (hdr, algs) = self.split::<SadbSupported>(which as u16)?;
        Some(SupportedExt { hdr, algs })
    }

    /// `SADB_EXT_SPIRANGE`.
    pub fn spirange(&self) -> Option<SadbSpirange> {
        self.fixed(SADB_EXT_SPIRANGE)
    }

    /// `SADB_X_EXT_PROTOCOL`, `SADB_X_EXT_FLOW_TYPE` or `SADB_X_EXT_SATYPE2`.
    pub fn protocol(&self, which: ProtocolSlot) -> Option<SadbProtocol> {
        self.fixed(which as u16)
    }

    /// `SADB_X_EXT_POLICY`.
    pub fn policy(&self) -> Option<SadbXPolicy> {
        self.fixed(SADB_X_EXT_POLICY)
    }

    /// `SADB_X_EXT_UDPENCAP`.
    pub fn udpencap(&self) -> Option<SadbXUdpencap> {
        self.fixed(SADB_X_EXT_UDPENCAP)
    }

    /// `SADB_X_EXT_REPLAY`.
    pub fn replay(&self) -> Option<SadbXReplay> {
        self.fixed(SADB_X_EXT_REPLAY)
    }

    /// `SADB_X_EXT_RDOMAIN`.
    pub fn rdomain(&self) -> Option<SadbXRdomain> {
        self.fixed(SADB_X_EXT_RDOMAIN)
    }

    /// `SADB_X_EXT_TAG`: the bytes after its header, at most `PF_TAG_NAME_SIZE`. The name is
    /// what precedes the first NUL; the parser does not require one (nor does the C), so a
    /// name of `PF_TAG_NAME_SIZE` bytes without one is the whole of them.
    pub fn tag(&self) -> Option<&'m [u8]> {
        Some(self.split::<SadbXTag>(SADB_X_EXT_TAG)?.1)
    }

    /// `SADB_X_EXT_TAP`.
    pub fn tap(&self) -> Option<SadbXTap> {
        self.fixed(SADB_X_EXT_TAP)
    }

    /// `SADB_X_EXT_COUNTER`.
    pub fn counter(&self) -> Option<SadbXCounter> {
        self.fixed(SADB_X_EXT_COUNTER)
    }

    /// `SADB_X_EXT_IFACE`.
    pub fn iface(&self) -> Option<SadbXIface> {
        self.fixed(SADB_X_EXT_IFACE)
    }
}

/// The SA slots (`struct sadb_sa`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum SaSlot {
    /// `SADB_EXT_SA`.
    Sa = SADB_EXT_SA,
    /// `SADB_X_EXT_SA2`.
    Sa2 = SADB_X_EXT_SA2,
}

/// The lifetime slots (`struct sadb_lifetime`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum LifetimeSlot {
    /// `SADB_EXT_LIFETIME_CURRENT`.
    Current = SADB_EXT_LIFETIME_CURRENT,
    /// `SADB_EXT_LIFETIME_HARD`.
    Hard = SADB_EXT_LIFETIME_HARD,
    /// `SADB_EXT_LIFETIME_SOFT`.
    Soft = SADB_EXT_LIFETIME_SOFT,
    /// `SADB_X_EXT_LIFETIME_LASTUSE`.
    LastUse = SADB_X_EXT_LIFETIME_LASTUSE,
}

/// The address slots (`struct sadb_address` and a socket address).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum AddrSlot {
    /// `SADB_EXT_ADDRESS_SRC`.
    Src = SADB_EXT_ADDRESS_SRC,
    /// `SADB_EXT_ADDRESS_DST`.
    Dst = SADB_EXT_ADDRESS_DST,
    /// `SADB_EXT_ADDRESS_PROXY`.
    Proxy = SADB_EXT_ADDRESS_PROXY,
    /// `SADB_X_EXT_SRC_MASK`.
    SrcMask = SADB_X_EXT_SRC_MASK,
    /// `SADB_X_EXT_DST_MASK`.
    DstMask = SADB_X_EXT_DST_MASK,
    /// `SADB_X_EXT_SRC_FLOW`.
    SrcFlow = SADB_X_EXT_SRC_FLOW,
    /// `SADB_X_EXT_DST_FLOW`.
    DstFlow = SADB_X_EXT_DST_FLOW,
    /// `SADB_X_EXT_DST2`.
    Dst2 = SADB_X_EXT_DST2,
}

/// The key slots (`struct sadb_key` and the key).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum KeySlot {
    /// `SADB_EXT_KEY_AUTH`.
    Auth = SADB_EXT_KEY_AUTH,
    /// `SADB_EXT_KEY_ENCRYPT`.
    Encrypt = SADB_EXT_KEY_ENCRYPT,
}

/// The identity slots (`struct sadb_ident` and the identity).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum IdentSlot {
    /// `SADB_EXT_IDENTITY_SRC`.
    Src = SADB_EXT_IDENTITY_SRC,
    /// `SADB_EXT_IDENTITY_DST`.
    Dst = SADB_EXT_IDENTITY_DST,
}

/// The slots of a `struct sadb_protocol`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum ProtocolSlot {
    /// `SADB_X_EXT_PROTOCOL`.
    Protocol = SADB_X_EXT_PROTOCOL,
    /// `SADB_X_EXT_FLOW_TYPE`.
    FlowType = SADB_X_EXT_FLOW_TYPE,
    /// `SADB_X_EXT_SATYPE2`.
    Satype2 = SADB_X_EXT_SATYPE2,
}

/// The supported-algorithm slots (`struct sadb_supported` and its `struct sadb_alg`s).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u16)]
pub enum SupportedSlot {
    /// `SADB_EXT_SUPPORTED_AUTH`.
    Auth = SADB_EXT_SUPPORTED_AUTH,
    /// `SADB_EXT_SUPPORTED_ENCRYPT`.
    Encrypt = SADB_EXT_SUPPORTED_ENCRYPT,
    /// `SADB_X_EXT_SUPPORTED_COMP`.
    Comp = SADB_X_EXT_SUPPORTED_COMP,
}

/// An address extension: its header and the socket address that follows it (the C's
/// `(struct sockaddr *)(sadb_address + 1)`), padded to 8 bytes.
#[derive(Clone, Copy, Debug)]
pub struct AddressExt<'m> {
    hdr: SadbAddress,
    sa: &'m [u8],
}

impl<'m> AddressExt<'m> {
    /// The extension's header.
    pub fn header(&self) -> SadbAddress {
        self.hdr
    }

    /// The bytes after the header: the socket address and its padding (at least a `struct
    /// sockaddr` in a parsed message).
    pub fn sockaddr(&self) -> &'m [u8] {
        self.sa
    }

    /// The socket address's `sa_len`.
    pub fn sa_len(&self) -> u8 {
        self.sa.first().copied().unwrap_or(0)
    }

    /// The socket address's `sa_family`.
    pub fn sa_family(&self) -> u8 {
        self.sa.get(1).copied().unwrap_or(0)
    }
}

/// A key extension: its header and the key that follows it, lent from the message (never
/// copied here: the importer takes `sadb_key_bits / 8` of them, `import_key`).
#[derive(Clone, Copy)]
pub struct KeyExt<'m> {
    hdr: SadbKey,
    bytes: &'m [u8],
}

impl<'m> KeyExt<'m> {
    /// `sadb_key_bits`.
    pub fn bits(&self) -> u16 {
        self.hdr.sadb_key_bits
    }

    /// The bytes after the header: the key, padded to 8 bytes.
    pub fn bytes(&self) -> &'m [u8] {
        self.bytes
    }
}

/// An identity extension: its header and the identity that follows it.
#[derive(Clone, Copy, Debug)]
pub struct IdentExt<'m> {
    hdr: SadbIdent,
    payload: &'m [u8],
}

impl<'m> IdentExt<'m> {
    /// The extension's header.
    pub fn header(&self) -> SadbIdent {
        self.hdr
    }

    /// `sadb_ident_type`.
    pub fn ident_type(&self) -> u16 {
        self.hdr.sadb_ident_type
    }

    /// The bytes after the header (`EXTLEN - sizeof(struct sadb_ident)`, what
    /// `import_identity` copies): empty, or a string whose last byte is NUL and whose padded
    /// length is the extension's (the parser's checks).
    pub fn payload(&self) -> &'m [u8] {
        self.payload
    }
}

/// A proposal: its header and its combinations.
#[derive(Clone, Copy, Debug)]
pub struct ProposalExt<'m> {
    hdr: SadbProp,
    combs: &'m [u8],
}

impl<'m> ProposalExt<'m> {
    /// The extension's header.
    pub fn header(&self) -> SadbProp {
        self.hdr
    }

    /// The combinations, in order, each copied out.
    pub fn combs(&self) -> impl Iterator<Item = SadbComb> + use<'m> {
        let combs: &'m [u8] = self.combs;
        combs
            .chunks_exact(size_of::<SadbComb>())
            .filter_map(|c| pod::at(c, 0))
    }
}

/// A list of supported algorithms: its header and its algorithms.
#[derive(Clone, Copy, Debug)]
pub struct SupportedExt<'m> {
    hdr: SadbSupported,
    algs: &'m [u8],
}

impl<'m> SupportedExt<'m> {
    /// The extension's header.
    pub fn header(&self) -> SadbSupported {
        self.hdr
    }

    /// The algorithms, in order, each copied out.
    pub fn algs(&self) -> impl Iterator<Item = SadbAlg> + use<'m> {
        let algs: &'m [u8] = self.algs;
        algs.chunks_exact(size_of::<SadbAlg>())
            .filter_map(|a| pod::at(a, 0))
    }
}

/// Why a message was refused: one variant per check of `pfkeyv2_parsemessage`, in the C's
/// order, each naming the line of `net/pfkeyv2_parsemessage.c` that makes it (`DPRINTF`'s
/// message in the C); [`Refusal::FamilyZeroSaLen`] alone is not the C's. Every one is
/// `EINVAL`. `pub` because `testmsg::check_table`,
/// which `bsd`'s differential test shares, names it; its producer, `pfkeyv2_check`, is
/// `pub(crate)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// `:294` message too short (shorter than a `struct sadb_msg`).
    MsgTooShort,
    /// `:301` `sadb_msg_len * 8` is not the message's length.
    MsgLen,
    /// `:309` message header reserved field set.
    MsgReserved,
    /// `:314` message type above `SADB_MAX`.
    MsgTypeAboveMax,
    /// `:319` message type unset.
    MsgTypeUnset,
    /// `:324` the pid is not the sender's.
    MsgPid,
    /// `:329` errno set.
    MsgErrno,
    /// `:338` extension header too short (no message reaches it: see the deviations).
    ExtTooShort,
    /// `:344` extension exceeds the message.
    ExtExceedsMsg,
    /// `:349` extension type above `SADB_EXT_MAX`.
    ExtTypeAboveMax,
    /// `:355` extension type unset.
    ExtTypeUnset,
    /// `:360` extension not permitted on the message type.
    ExtNotPermitted,
    /// `:367` extension seen twice.
    ExtDuplicate,
    /// `:381` SA extension of the wrong length.
    SaLength,
    /// `:388` SA state above `SADB_SASTATE_MAX`.
    SaStateAboveMax,
    /// `:396` SA state `DEAD`.
    SaStateDead,
    /// `:403` SA encryption algorithm above `SADB_EALG_MAX`.
    SaEncrypt,
    /// `:411` SA authentication algorithm above `SADB_AALG_MAX`.
    SaAuth,
    /// `:419` SA replay window above 64.
    SaReplay,
    /// `:431` protocol, flow type or second SA type extension of the wrong length.
    ProtocolLength,
    /// `:439` policy extension of the wrong length.
    PolicyLength,
    /// `:448` lifetime extension of the wrong length.
    LifetimeLength,
    /// `:469` address extension shorter than its header and a `struct sockaddr`.
    AddressLength,
    /// `:477` address extension reserved field set.
    AddressReserved,
    /// `:483` a non-zero `sa_len` that does not fill the extension.
    AddressSaLen,
    /// `:494` `AF_INET` address extension of the wrong length.
    Inet4Length,
    /// `:502` `AF_INET` socket address of the wrong `sa_len`.
    Inet4SaLen,
    /// `:519` `AF_INET` port set outside a flow or mask.
    Inet4Port,
    /// `:533` `sin_zero` not zero.
    Inet4Zero,
    /// `:545` `AF_INET6` address extension of the wrong length.
    Inet6Length,
    /// `:553` `AF_INET6` socket address of the wrong `sa_len`.
    Inet6SaLen,
    /// `:561` `sin6_flowinfo` set.
    Inet6Flowinfo,
    /// `:579` `AF_INET6` port set outside a flow or mask.
    Inet6Port,
    /// `:591` unknown address family (family 0 is accepted for `SADB_X_SATYPE_TCPSIGNATURE`).
    AddressFamily,
    /// Not the C's (OPENBSD_BUGS row 490): a family-0 address whose `sa_len` is above
    /// `sizeof(union sockaddr_union)`, where the C's `:592` breaks out and accepts it.
    FamilyZeroSaLen,
    /// `:607` key extension shorter than its header.
    KeyLength,
    /// `:614` key length unset.
    KeyBitsUnset,
    /// `:621` key length does not match the extension.
    KeyBitsLength,
    /// `:628` key reserved field set.
    KeyReserved,
    /// `:641` identity extension shorter than its header.
    IdentLength,
    /// `:648` identity type above `SADB_IDENTTYPE_MAX`.
    IdentType,
    /// `:656` identity reserved field set.
    IdentReserved,
    /// `:668` identity not NUL-terminated.
    IdentNotNul,
    /// `:678` identity's string does not fill the extension.
    IdentStrlen,
    /// `:692` sensitivity extension shorter than its header (unreachable).
    SensLength,
    /// `:698` sensitivity payload of the wrong length (unreachable).
    SensPayload,
    /// `:712` proposal shorter than its header.
    PropLength,
    /// `:717` proposal reserved field set.
    PropReserved,
    /// `:723` proposal not a whole number of combinations.
    PropCombs,
    /// `:739` combination authentication algorithm above `SADB_AALG_MAX`.
    CombAuth,
    /// `:748` combination encryption algorithm above `SADB_EALG_MAX`.
    CombEncrypt,
    /// `:757` combination reserved field set.
    CombReserved,
    /// `:774` supported extension shorter than its header (unreachable).
    SupportedLength,
    /// `:780` supported reserved field set (unreachable).
    SupportedReserved,
    /// `:801` unknown algorithm in a supported list (unreachable).
    AlgId,
    /// `:810` algorithm reserved field set (unreachable).
    AlgReserved,
    /// `:829` SPI range extension of the wrong length.
    SpirangeLength,
    /// `:835` SPI range minimum above its maximum.
    SpirangeOrder,
    /// `:843` UDP encapsulation extension of the wrong length.
    UdpencapLength,
    /// `:849` routing domain extension of the wrong length.
    RdomainLength,
    /// `:855` replay extension of the wrong length.
    ReplayLength,
    /// `:861` counter extension of the wrong length.
    CounterLength,
    /// `:869` tag extension too small.
    TagShort,
    /// `:873` tag extension too long.
    TagLong,
    /// `:880` tap extension too small.
    TapShort,
    /// `:884` tap extension too long.
    TapLong,
    /// `:891` interface extension of the wrong length.
    IfaceLength,
    /// `:896` unknown extension type (unreachable).
    ExtUnknown,
    /// `:907` message too long (unreachable).
    MsgTooLong,
    /// `:917` a required extension missing.
    RequiredMissing,
    /// `:925` `SADB_UPDATE` of an SA that is not `MATURE`.
    UpdateNotMature,
    /// `:932` `SADB_ADD` of an SA that is not `MATURE`.
    AddNotMature,
}

/// `pfkeyv2_parsemessage(p, len, headers)`: the table of the extensions of message `p`, sent
/// by process `pid`, or the C's `EINVAL` when one of its checks fails.
pub fn pfkeyv2_parsemessage(p: &[u8], pid: Pid) -> Result<Headers<'_>, Errno> {
    pfkeyv2_check(p, pid).map_err(|_| Errno::EINVAL)
}

/// [`pfkeyv2_parsemessage`] with the check that refused the message named.
pub(crate) fn pfkeyv2_check(p: &[u8], pid: Pid) -> Result<Headers<'_>, Refusal> {
    let Some(msg) = pod::at::<SadbMsg>(p, 0) else {
        return Err(Refusal::MsgTooShort);
    };
    if usize::from(msg.sadb_msg_len) * size_of::<u64>() != p.len() {
        return Err(Refusal::MsgLen);
    }
    if msg.sadb_msg_reserved != 0 {
        return Err(Refusal::MsgReserved);
    }
    if usize::from(msg.sadb_msg_type) > SADB_MAX {
        return Err(Refusal::MsgTypeAboveMax);
    }
    if msg.sadb_msg_type == 0 {
        return Err(Refusal::MsgTypeUnset);
    }
    if msg.sadb_msg_pid != pid.cast_unsigned() {
        return Err(Refusal::MsgPid);
    }
    if msg.sadb_msg_errno != 0 {
        return Err(Refusal::MsgErrno);
    }

    let allow = SADB_EXTS_ALLOWED_IN[usize::from(msg.sadb_msg_type)];
    let mut ext = [ExtSpan::NONE; SADB_EXT_MAX + 1];
    ext[0] = ExtSpan::new(0, size_of::<SadbMsg>());
    let mut seen = BITMAP_MSG;
    let mut off = size_of::<SadbMsg>();

    // `p.len()` is `sadb_msg_len * 8`, at most `PFKEYV2_MSG_MAXBYTES`, so every offset and
    // length below fits a `ExtSpan`.
    while off < p.len() {
        let rest = &p[off..];
        let Some(e) = pod::at::<SadbExt>(rest, 0) else {
            return Err(Refusal::ExtTooShort);
        };
        let i = usize::from(e.sadb_ext_len) * size_of::<u64>();
        if rest.len() < i {
            return Err(Refusal::ExtExceedsMsg);
        }
        let t = e.sadb_ext_type;
        if usize::from(t) > SADB_EXT_MAX {
            return Err(Refusal::ExtTypeAboveMax);
        }
        if t == 0 {
            return Err(Refusal::ExtTypeUnset);
        }
        if allow & bit(t) == 0 {
            return Err(Refusal::ExtNotPermitted);
        }
        if ext[usize::from(t)].is_some() {
            return Err(Refusal::ExtDuplicate);
        }
        seen |= bit(t);

        parse_extension(&msg, t, &rest[..i])?;

        ext[usize::from(t)] = ExtSpan::new(off, i);
        off += i;
    }

    if off != p.len() {
        return Err(Refusal::MsgTooLong);
    }

    let required = SADB_EXTS_REQUIRED_IN[usize::from(msg.sadb_msg_type)];
    if seen & required != required {
        return Err(Refusal::RequiredMissing);
    }

    let h = Headers { msg: p, ext, seen };
    // `SADB_EXT_SA` is required for both, so it is there.
    let mature = || h.sa(SaSlot::Sa).map(|sa| sa.sadb_sa_state) == Some(SADB_SASTATE_MATURE);
    match msg.sadb_msg_type {
        SADB_UPDATE if !mature() => Err(Refusal::UpdateNotMature),
        SADB_ADD if !mature() => Err(Refusal::AddNotMature),
        _ => Ok(h),
    }
}

/// The checks of one extension of type `t`, `ext` its `sadb_ext_len * 8` bytes: the C's
/// `switch (sadb_ext->sadb_ext_type)`.
fn parse_extension(msg: &SadbMsg, t: u16, ext: &[u8]) -> Result<(), Refusal> {
    let i = ext.len();
    match t {
        SADB_EXT_SA | SADB_X_EXT_SA2 => {
            if i != size_of::<SadbSa>() {
                return Err(Refusal::SaLength);
            }
            let sa = pod::at::<SadbSa>(ext, 0).ok_or(Refusal::SaLength)?;
            if sa.sadb_sa_state > SADB_SASTATE_MAX {
                return Err(Refusal::SaStateAboveMax);
            }
            if sa.sadb_sa_state == SADB_SASTATE_DEAD {
                return Err(Refusal::SaStateDead);
            }
            if sa.sadb_sa_encrypt > SADB_EALG_MAX {
                return Err(Refusal::SaEncrypt);
            }
            if sa.sadb_sa_auth > SADB_AALG_MAX {
                return Err(Refusal::SaAuth);
            }
            if sa.sadb_sa_replay > 64 {
                return Err(Refusal::SaReplay);
            }
        }
        SADB_X_EXT_PROTOCOL | SADB_X_EXT_FLOW_TYPE | SADB_X_EXT_SATYPE2 => {
            exact::<SadbProtocol>(i, Refusal::ProtocolLength)?;
        }
        SADB_X_EXT_POLICY => exact::<SadbXPolicy>(i, Refusal::PolicyLength)?,
        SADB_EXT_LIFETIME_CURRENT
        | SADB_EXT_LIFETIME_HARD
        | SADB_EXT_LIFETIME_SOFT
        | SADB_X_EXT_LIFETIME_LASTUSE => exact::<SadbLifetime>(i, Refusal::LifetimeLength)?,
        SADB_EXT_ADDRESS_SRC
        | SADB_EXT_ADDRESS_DST
        | SADB_EXT_ADDRESS_PROXY
        | SADB_X_EXT_SRC_MASK
        | SADB_X_EXT_DST_MASK
        | SADB_X_EXT_SRC_FLOW
        | SADB_X_EXT_DST_FLOW
        | SADB_X_EXT_DST2 => parse_address(msg, t, ext)?,
        SADB_EXT_KEY_AUTH | SADB_EXT_KEY_ENCRYPT => {
            let key = pod::at::<SadbKey>(ext, 0).ok_or(Refusal::KeyLength)?;
            if key.sadb_key_bits == 0 {
                return Err(Refusal::KeyBitsUnset);
            }
            // `i - sizeof(struct sadb_key)`: `pod::at` above answered, so `i` is at least it.
            if usize::from(key.sadb_key_bits).div_ceil(64) * size_of::<u64>()
                != i - size_of::<SadbKey>()
            {
                return Err(Refusal::KeyBitsLength);
            }
            if key.sadb_key_reserved != 0 {
                return Err(Refusal::KeyReserved);
            }
        }
        SADB_EXT_IDENTITY_SRC | SADB_EXT_IDENTITY_DST => {
            let ident = pod::at::<SadbIdent>(ext, 0).ok_or(Refusal::IdentLength)?;
            if ident.sadb_ident_type > SADB_IDENTTYPE_MAX {
                return Err(Refusal::IdentType);
            }
            if ident.sadb_ident_reserved != 0 {
                return Err(Refusal::IdentReserved);
            }
            let s = &ext[size_of::<SadbIdent>()..];
            if let Some(&last) = s.last() {
                if last != 0 {
                    return Err(Refusal::IdentNotNul);
                }
                // The last byte is NUL, so the C's `strlen` stops inside the extension.
                let strlen = s.iter().position(|&b| b == 0).unwrap_or(s.len());
                if i != padup(strlen + 1) + size_of::<SadbIdent>() {
                    return Err(Refusal::IdentStrlen);
                }
            }
        }
        SADB_EXT_SENSITIVITY => {
            let sens = pod::at::<SadbSens>(ext, 0).ok_or(Refusal::SensLength)?;
            let payload = (usize::from(sens.sadb_sens_sens_len)
                + usize::from(sens.sadb_sens_integ_len))
                * size_of::<u64>();
            if i != payload + size_of::<SadbSens>() {
                return Err(Refusal::SensPayload);
            }
        }
        SADB_EXT_PROPOSAL => {
            let prop = pod::at::<SadbProp>(ext, 0).ok_or(Refusal::PropLength)?;
            if prop.sadb_prop_reserved != 0 {
                return Err(Refusal::PropReserved);
            }
            let combs = &ext[size_of::<SadbProp>()..];
            if !combs.len().is_multiple_of(size_of::<SadbComb>()) {
                return Err(Refusal::PropCombs);
            }
            // The C checks its first combination once per combination: the pointer is never
            // advanced (kept, see the deviations), so only the first is read.
            if let Some(comb) = pod::at::<SadbComb>(combs, 0) {
                if comb.sadb_comb_auth > SADB_AALG_MAX {
                    return Err(Refusal::CombAuth);
                }
                if comb.sadb_comb_encrypt > SADB_EALG_MAX {
                    return Err(Refusal::CombEncrypt);
                }
                if comb.sadb_comb_reserved != 0 {
                    return Err(Refusal::CombReserved);
                }
            }
        }
        SADB_EXT_SUPPORTED_AUTH | SADB_EXT_SUPPORTED_ENCRYPT | SADB_X_EXT_SUPPORTED_COMP => {
            let sup = pod::at::<SadbSupported>(ext, 0).ok_or(Refusal::SupportedLength)?;
            if sup.sadb_supported_reserved != 0 {
                return Err(Refusal::SupportedReserved);
            }
            // The C's `type == AUTH ? SADB_AALG_MAX : SADB_EXT_SUPPORTED_ENCRYPT ?
            // SADB_EALG_MAX : SADB_X_CALG_MAX`, whose second test is a non-zero constant
            // (kept, see the deviations).
            let max_alg = if t == SADB_EXT_SUPPORTED_AUTH {
                SADB_AALG_MAX
            } else if SADB_EXT_SUPPORTED_ENCRYPT != 0 {
                SADB_EALG_MAX
            } else {
                SADB_X_CALG_MAX
            };
            // `sadb_supported_len - 1` algorithms: the extension's 8-byte units after its
            // 8-byte header, each a `struct sadb_alg` of 8 bytes.
            for alg in ext[size_of::<SadbSupported>()..]
                .chunks_exact(size_of::<SadbAlg>())
                .filter_map(|a| pod::at::<SadbAlg>(a, 0))
            {
                if alg.sadb_alg_id > max_alg {
                    return Err(Refusal::AlgId);
                }
                if alg.sadb_alg_reserved != 0 {
                    return Err(Refusal::AlgReserved);
                }
            }
        }
        SADB_EXT_SPIRANGE => {
            exact::<SadbSpirange>(i, Refusal::SpirangeLength)?;
            let r = pod::at::<SadbSpirange>(ext, 0).ok_or(Refusal::SpirangeLength)?;
            if r.sadb_spirange_min > r.sadb_spirange_max {
                return Err(Refusal::SpirangeOrder);
            }
        }
        SADB_X_EXT_UDPENCAP => exact::<SadbXUdpencap>(i, Refusal::UdpencapLength)?,
        SADB_X_EXT_RDOMAIN => exact::<SadbXRdomain>(i, Refusal::RdomainLength)?,
        SADB_X_EXT_REPLAY => exact::<SadbXReplay>(i, Refusal::ReplayLength)?,
        SADB_X_EXT_COUNTER => exact::<SadbXCounter>(i, Refusal::CounterLength)?,
        SADB_X_EXT_TAG => {
            if i < size_of::<SadbXTag>() {
                return Err(Refusal::TagShort);
            }
            if i > size_of::<SadbXTag>() + PF_TAG_NAME_SIZE {
                return Err(Refusal::TagLong);
            }
        }
        SADB_X_EXT_TAP => {
            if i < size_of::<SadbXTap>() {
                return Err(Refusal::TapShort);
            }
            if i > size_of::<SadbXTap>() {
                return Err(Refusal::TapLong);
            }
        }
        SADB_X_EXT_IFACE => exact::<SadbXIface>(i, Refusal::IfaceLength)?,
        _ => return Err(Refusal::ExtUnknown),
    }
    Ok(())
}

/// The length check of a fixed-size extension: `i != sizeof(T)` refuses with `r`.
fn exact<T>(i: usize, r: Refusal) -> Result<(), Refusal> {
    if i == size_of::<T>() { Ok(()) } else { Err(r) }
}

/// The checks of an address extension (`ext`, of type `t`): the C's case for the eight
/// address types.
fn parse_address(msg: &SadbMsg, t: u16, ext: &[u8]) -> Result<(), Refusal> {
    let i = ext.len();
    let off = size_of::<SadbAddress>();
    if i < off + size_of::<Sockaddr>() {
        return Err(Refusal::AddressLength);
    }
    let (Some(addr), Some(sa)) = (
        pod::at::<SadbAddress>(ext, 0),
        pod::at::<Sockaddr>(ext, off),
    ) else {
        return Err(Refusal::AddressLength);
    };
    if addr.sadb_address_reserved != 0 {
        return Err(Refusal::AddressReserved);
    }
    if sa.sa_len != 0 && i != off + padup(usize::from(sa.sa_len)) {
        return Err(Refusal::AddressSaLen);
    }
    // Only the address types carry no port; flows and masks may.
    let portless = !matches!(
        t,
        SADB_X_EXT_SRC_MASK | SADB_X_EXT_DST_MASK | SADB_X_EXT_SRC_FLOW | SADB_X_EXT_DST_FLOW
    );
    match sa.sa_family {
        AF_INET => {
            if off + padup(size_of::<SockaddrIn>()) != i {
                return Err(Refusal::Inet4Length);
            }
            if usize::from(sa.sa_len) != size_of::<SockaddrIn>() {
                return Err(Refusal::Inet4SaLen);
            }
            let sin = pod::at::<SockaddrIn>(ext, off).ok_or(Refusal::Inet4Length)?;
            if portless && sin.sin_port != 0 {
                return Err(Refusal::Inet4Port);
            }
            if sin.sin_zero != [0; 8] {
                return Err(Refusal::Inet4Zero);
            }
        }
        AF_INET6 => {
            if i != off + padup(size_of::<SockaddrIn6>()) {
                return Err(Refusal::Inet6Length);
            }
            if usize::from(sa.sa_len) != size_of::<SockaddrIn6>() {
                return Err(Refusal::Inet6SaLen);
            }
            let sin6 = pod::at::<SockaddrIn6>(ext, off).ok_or(Refusal::Inet6Length)?;
            if sin6.sin6_flowinfo != 0 {
                return Err(Refusal::Inet6Flowinfo);
            }
            if portless && sin6.sin6_port != 0 {
                return Err(Refusal::Inet6Port);
            }
        }
        0 if msg.sadb_msg_satype == SADB_X_SATYPE_TCPSIGNATURE => {
            // The union every importer copies `sa_len` bytes into; the C has no bound here
            // (a deviation).
            if usize::from(sa.sa_len) > size_of::<SockaddrUnion>() {
                return Err(Refusal::FamilyZeroSaLen);
            }
        }
        _ => return Err(Refusal::AddressFamily),
    }
    Ok(())
}

/// Messages for the tests of `PF_KEY`'s message layer, shared with `bsd`'s differential test
/// (which reaches them through the `doubles` feature): a seeded generator (no crate, U17) of
/// valid messages of every type, of mutations of them and of random bytes.
#[cfg(any(test, feature = "doubles"))]
pub mod testmsg {
    use alloc::vec::Vec;

    use hal::user::bytes_of;
    use sysdefs::net::pfkeyv2::{
        PF_KEY_V2, SADB_ACQUIRE, SADB_DELETE, SADB_FLUSH, SADB_GETSPI, SADB_SASTATE_DYING,
        SADB_SASTATE_LARVAL, SADB_SATYPE_ESP, SADB_X_ADDFLOW, SADB_X_ASKPOLICY,
        SADB_X_SATYPE_TCPSIGNATURE,
    };

    use super::*;

    /// xorshift64*: the generators' deterministic source; the seed names a run.
    pub struct Rng(pub u64);

    impl Rng {
        /// The next 64 bits.
        pub fn next_u64(&mut self) -> u64 {
            if self.0 == 0 {
                self.0 = 0x9e37_79b9_7f4a_7c15;
            }
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        /// A number below `n` (0 for `n` 0).
        pub fn below(&mut self, n: u64) -> u64 {
            if n == 0 { 0 } else { self.next_u64() % n }
        }

        /// A byte.
        pub fn byte(&mut self) -> u8 {
            self.next_u64().to_le_bytes()[3]
        }

        /// True once in `n`.
        pub fn one_in(&mut self, n: u64) -> bool {
            self.below(n) == 0
        }

        /// `n` random bytes.
        pub fn bytes(&mut self, n: usize) -> Vec<u8> {
            (0..n).map(|_| self.byte()).collect()
        }
    }

    /// The bytes of a plain value.
    pub fn pod_bytes<T: AbiPod>(v: &T) -> Vec<u8> {
        bytes_of(core::slice::from_ref(v)).to_vec()
    }

    /// A message being built: its header, then extensions appended as given.
    pub struct Builder {
        bytes: Vec<u8>,
    }

    impl Builder {
        /// A message of type `ty` and SA type `satype` from process `pid`.
        pub fn new(ty: u8, satype: u8, pid: Pid) -> Builder {
            let m = SadbMsg {
                sadb_msg_version: PF_KEY_V2,
                sadb_msg_type: ty,
                sadb_msg_satype: satype,
                sadb_msg_seq: 7,
                sadb_msg_pid: pid.cast_unsigned(),
                ..SadbMsg::default()
            };
            Builder {
                bytes: pod_bytes(&m),
            }
        }

        /// The header, changed by `f` (its length is set by [`Builder::build`]).
        pub fn msg(mut self, f: impl FnOnce(&mut SadbMsg)) -> Builder {
            let mut m: SadbMsg = pod::at(&self.bytes, 0).unwrap_or_default();
            f(&mut m);
            self.bytes[..size_of::<SadbMsg>()].copy_from_slice(&pod_bytes(&m));
            self
        }

        /// Extension `t`: `hdr` (whose length and type fields are overwritten) and `tail`,
        /// padded with zeros to 8 bytes, its length the padded size.
        pub fn ext<T: AbiPod>(self, t: u16, hdr: &T, tail: &[u8]) -> Builder {
            let mut body = pod_bytes(hdr);
            body.extend_from_slice(tail);
            body.resize(padup(body.len()), 0);
            let len = (body.len() / size_of::<u64>()) as u16;
            self.ext_as(t, len, &body)
        }

        /// Extension `t` as `body` (at least 4 bytes), with `len` as its `sadb_ext_len`,
        /// whatever its real length.
        pub fn ext_as(mut self, t: u16, len: u16, body: &[u8]) -> Builder {
            let start = self.bytes.len();
            self.bytes.extend_from_slice(body);
            self.bytes[start..start + 2].copy_from_slice(&len.to_ne_bytes());
            self.bytes[start + 2..start + 4].copy_from_slice(&t.to_ne_bytes());
            self
        }

        /// Raw bytes appended.
        pub fn raw(mut self, b: &[u8]) -> Builder {
            self.bytes.extend_from_slice(b);
            self
        }

        /// The message, its `sadb_msg_len` set to its length.
        pub fn build(self) -> Vec<u8> {
            let len = (self.bytes.len() / size_of::<u64>()) as u16;
            self.build_len(len)
        }

        /// The message with `len` as its `sadb_msg_len`, whatever its real length.
        pub fn build_len(mut self, len: u16) -> Vec<u8> {
            self.bytes[4..6].copy_from_slice(&len.to_ne_bytes());
            self.bytes
        }
    }

    /// A valid SA extension's header for a message of type `ty`.
    pub fn sa(r: &mut Rng, ty: u8) -> SadbSa {
        SadbSa {
            sadb_sa_spi: r.next_u64() as u32,
            sadb_sa_replay: r.below(65) as u8,
            sadb_sa_state: if ty == SADB_UPDATE || ty == SADB_ADD {
                SADB_SASTATE_MATURE
            } else {
                r.below(u64::from(SADB_SASTATE_DEAD)) as u8
            },
            sadb_sa_auth: r.below(u64::from(SADB_AALG_MAX) + 1) as u8,
            sadb_sa_encrypt: r.below(u64::from(SADB_EALG_MAX) + 1) as u8,
            sadb_sa_flags: r.next_u64() as u32,
            ..SadbSa::default()
        }
    }

    /// A valid `sockaddr_in` for address extension `t` (a port only on flows and masks).
    pub fn sin(r: &mut Rng, t: u16) -> SockaddrIn {
        let mut sin = SockaddrIn {
            sin_len: size_of::<SockaddrIn>() as u8,
            sin_family: AF_INET,
            ..SockaddrIn::default()
        };
        sin.sin_addr.s_addr = r.next_u64() as u32;
        if is_flow(t) {
            sin.sin_port = r.next_u64() as u16;
        }
        sin
    }

    /// A valid `sockaddr_in6` for address extension `t`.
    pub fn sin6(r: &mut Rng, t: u16) -> SockaddrIn6 {
        let mut sin6 = SockaddrIn6 {
            sin6_len: size_of::<SockaddrIn6>() as u8,
            sin6_family: AF_INET6,
            sin6_scope_id: if r.one_in(2) { 0 } else { r.next_u64() as u32 },
            ..SockaddrIn6::default()
        };
        for b in sin6.sin6_addr.s6_addr.iter_mut() {
            *b = r.byte();
        }
        if is_flow(t) {
            sin6.sin6_port = r.next_u64() as u16;
        }
        sin6
    }

    /// Whether address type `t` may carry a port.
    fn is_flow(t: u16) -> bool {
        matches!(
            t,
            SADB_X_EXT_SRC_MASK | SADB_X_EXT_DST_MASK | SADB_X_EXT_SRC_FLOW | SADB_X_EXT_DST_FLOW
        )
    }

    /// A valid extension of type `t` for a message of type `ty` and SA type `satype`.
    pub fn valid_ext(r: &mut Rng, b: Builder, t: u16, ty: u8, satype: u8) -> Builder {
        match t {
            SADB_EXT_SA | SADB_X_EXT_SA2 => b.ext(t, &sa(r, ty), &[]),
            SADB_EXT_LIFETIME_CURRENT
            | SADB_EXT_LIFETIME_HARD
            | SADB_EXT_LIFETIME_SOFT
            | SADB_X_EXT_LIFETIME_LASTUSE => {
                let l = SadbLifetime {
                    sadb_lifetime_allocations: r.next_u64() as u32,
                    sadb_lifetime_bytes: r.next_u64(),
                    sadb_lifetime_addtime: r.next_u64(),
                    sadb_lifetime_usetime: r.next_u64(),
                    ..SadbLifetime::default()
                };
                b.ext(t, &l, &[])
            }
            SADB_EXT_ADDRESS_SRC
            | SADB_EXT_ADDRESS_DST
            | SADB_EXT_ADDRESS_PROXY
            | SADB_X_EXT_SRC_MASK
            | SADB_X_EXT_DST_MASK
            | SADB_X_EXT_SRC_FLOW
            | SADB_X_EXT_DST_FLOW
            | SADB_X_EXT_DST2 => {
                let hdr = SadbAddress::default();
                if satype == SADB_X_SATYPE_TCPSIGNATURE && r.one_in(4) {
                    // Family 0, accepted for TCP signatures at an `sa_len` that fills the
                    // extension (0, or 9 and up) and fits the union.
                    let sa_len = if r.one_in(3) {
                        0
                    } else {
                        9 + r.below(FAMILY_ZERO_MAX as u64 - 8) as u8
                    };
                    family_zero(r, b, t, sa_len)
                } else if r.one_in(2) {
                    b.ext(t, &hdr, &pod_bytes(&sin(r, t)))
                } else {
                    b.ext(t, &hdr, &pod_bytes(&sin6(r, t)))
                }
            }
            SADB_EXT_KEY_AUTH | SADB_EXT_KEY_ENCRYPT => {
                let bits = 1 + r.below(2048) as u16;
                let key = SadbKey {
                    sadb_key_bits: bits,
                    ..SadbKey::default()
                };
                let tail = r.bytes(usize::from(bits).div_ceil(64) * size_of::<u64>());
                b.ext(t, &key, &tail)
            }
            SADB_EXT_IDENTITY_SRC | SADB_EXT_IDENTITY_DST => {
                let id = SadbIdent {
                    sadb_ident_type: r.below(u64::from(SADB_IDENTTYPE_MAX) + 1) as u16,
                    sadb_ident_id: r.next_u64(),
                    ..SadbIdent::default()
                };
                let tail: Vec<u8> = if r.one_in(3) {
                    Vec::new()
                } else {
                    let n = 1 + r.below(40) as usize;
                    let mut s: Vec<u8> = (0..n).map(|_| 1 + r.below(255) as u8).collect();
                    s.push(0);
                    s
                };
                b.ext(t, &id, &tail)
            }
            SADB_EXT_PROPOSAL => {
                let prop = SadbProp {
                    sadb_prop_num: r.byte(),
                    sadb_prop_replay: r.byte(),
                    ..SadbProp::default()
                };
                let n = r.below(4) as usize;
                let mut tail = r.bytes(n * size_of::<SadbComb>());
                if n > 0 {
                    // The first combination is checked (the only one the C reads).
                    let first = SadbComb {
                        sadb_comb_auth: r.below(u64::from(SADB_AALG_MAX) + 1) as u8,
                        sadb_comb_encrypt: r.below(u64::from(SADB_EALG_MAX) + 1) as u8,
                        sadb_comb_flags: r.next_u64() as u16,
                        sadb_comb_soft_bytes: r.next_u64(),
                        ..SadbComb::default()
                    };
                    tail[..size_of::<SadbComb>()].copy_from_slice(&pod_bytes(&first));
                }
                b.ext(t, &prop, &tail)
            }
            SADB_EXT_SPIRANGE => {
                let (x, y) = (r.next_u64() as u32, r.next_u64() as u32);
                let s = SadbSpirange {
                    sadb_spirange_min: x.min(y),
                    sadb_spirange_max: x.max(y),
                    sadb_spirange_reserved: r.next_u64() as u32,
                    ..SadbSpirange::default()
                };
                b.ext(t, &s, &[])
            }
            SADB_X_EXT_PROTOCOL | SADB_X_EXT_FLOW_TYPE | SADB_X_EXT_SATYPE2 => {
                let p = SadbProtocol {
                    sadb_protocol_proto: r.byte(),
                    sadb_protocol_direction: r.byte(),
                    sadb_protocol_flags: r.byte(),
                    sadb_protocol_reserved2: r.byte(),
                    ..SadbProtocol::default()
                };
                b.ext(t, &p, &[])
            }
            SADB_X_EXT_POLICY => {
                let p = SadbXPolicy {
                    sadb_x_policy_seq: r.next_u64() as u32,
                    ..SadbXPolicy::default()
                };
                b.ext(t, &p, &[])
            }
            SADB_X_EXT_UDPENCAP => {
                let u = SadbXUdpencap {
                    sadb_x_udpencap_port: r.next_u64() as u16,
                    ..SadbXUdpencap::default()
                };
                b.ext(t, &u, &[])
            }
            SADB_X_EXT_RDOMAIN => {
                let d = SadbXRdomain {
                    sadb_x_rdomain_dom1: r.next_u64() as u16,
                    sadb_x_rdomain_dom2: r.next_u64() as u16,
                    ..SadbXRdomain::default()
                };
                b.ext(t, &d, &[])
            }
            SADB_X_EXT_REPLAY => {
                let x = SadbXReplay {
                    sadb_x_replay_count: r.next_u64(),
                    ..SadbXReplay::default()
                };
                b.ext(t, &x, &[])
            }
            SADB_X_EXT_COUNTER => {
                let c = SadbXCounter {
                    sadb_x_counter_ipackets: r.next_u64(),
                    sadb_x_counter_obytes: r.next_u64(),
                    ..SadbXCounter::default()
                };
                b.ext(t, &c, &[])
            }
            SADB_X_EXT_TAG => {
                let n = 8 * r.below(PF_TAG_NAME_SIZE as u64 / 8 + 1) as usize;
                let tag = SadbXTag {
                    sadb_x_tag_taglen: n as u32,
                    ..SadbXTag::default()
                };
                b.ext(t, &tag, &r.bytes(n))
            }
            SADB_X_EXT_TAP => {
                let tap = SadbXTap {
                    sadb_x_tap_unit: r.next_u64() as u32,
                    ..SadbXTap::default()
                };
                b.ext(t, &tap, &[])
            }
            SADB_X_EXT_IFACE => {
                let i = SadbXIface {
                    sadb_x_iface_unit: r.next_u64() as u32,
                    sadb_x_iface_direction: r.byte(),
                    ..SadbXIface::default()
                };
                b.ext(t, &i, &[])
            }
            // Types no message accepts inward: a bare header, which the tests use to reach
            // the allowed-extension check.
            _ => b.ext(t, &SadbExt::default(), &[]),
        }
    }

    /// The largest `sa_len` of a family-0 address the parser accepts, `sizeof(union
    /// sockaddr_union)` (OPENBSD_BUGS row 490).
    pub const FAMILY_ZERO_MAX: usize = 28;

    /// The eight address extension types.
    pub const ADDRESS_TYPES: [u16; 8] = [
        SADB_EXT_ADDRESS_SRC,
        SADB_EXT_ADDRESS_DST,
        SADB_EXT_ADDRESS_PROXY,
        SADB_X_EXT_SRC_MASK,
        SADB_X_EXT_DST_MASK,
        SADB_X_EXT_SRC_FLOW,
        SADB_X_EXT_DST_FLOW,
        SADB_X_EXT_DST2,
    ];

    /// Address extension `t` of family 0 and `sa_len`, its other bytes random; for an `sa_len`
    /// of 0, 16 to 32 bytes of socket address.
    pub fn family_zero(r: &mut Rng, b: Builder, t: u16, sa_len: u8) -> Builder {
        let n = if sa_len == 0 {
            16 + 8 * r.below(3) as usize
        } else {
            padup(usize::from(sa_len))
        };
        let mut tail = r.bytes(n);
        tail[0] = sa_len;
        tail[1] = 0;
        b.ext(t, &SadbAddress::default(), &tail)
    }

    /// A random set of extension types for a message of type `ty`, in a random order: the
    /// required ones and about half of the others it allows.
    fn random_types(r: &mut Rng, ty: u8) -> Vec<u16> {
        let allowed = SADB_EXTS_ALLOWED_IN[usize::from(ty)];
        let required = SADB_EXTS_REQUIRED_IN[usize::from(ty)];
        let mut types: Vec<u16> = (1..=SADB_EXT_MAX as u16)
            .filter(|&t| required & bit(t) != 0 || (allowed & bit(t) != 0 && r.one_in(2)))
            .collect();
        for i in (1..types.len()).rev() {
            types.swap(i, r.below(i as u64 + 1) as usize);
        }
        types
    }

    /// A TCP signature's message, valid but for one address of family 0 whose `sa_len` (29 to
    /// 255) is above the union's size: refused with [`Refusal::FamilyZeroSaLen`].
    pub fn overlong(r: &mut Rng, pid: Pid) -> Vec<u8> {
        loop {
            let ty = 1 + r.below(SADB_MAX as u64) as u8;
            let types = random_types(r, ty);
            let addrs: Vec<u16> = types
                .iter()
                .copied()
                .filter(|t| ADDRESS_TYPES.contains(t))
                .collect();
            let Some(&long) = addrs.get(r.below(addrs.len() as u64) as usize) else {
                continue;
            };
            let satype = SADB_X_SATYPE_TCPSIGNATURE;
            let mut b = Builder::new(ty, satype, pid);
            for t in types {
                b = if t == long {
                    let over = r.below(u64::from(u8::MAX) - FAMILY_ZERO_MAX as u64) as u8;
                    family_zero(r, b, t, FAMILY_ZERO_MAX as u8 + 1 + over)
                } else {
                    valid_ext(r, b, t, ty, satype)
                };
            }
            return b.build();
        }
    }

    /// One case of [`family_zero_table`].
    pub struct FamilyZero {
        /// The message's type.
        pub ty: u8,
        /// The address extension that holds the family-0 address.
        pub slot: u16,
        /// The address's `sa_len`.
        pub sa_len: u8,
        /// The message, from [`TABLE_PID`].
        pub msg: Vec<u8>,
        /// Whether the parser accepts it: an `sa_len` of at most [`FAMILY_ZERO_MAX`].
        pub accepted: bool,
    }

    /// Family-0 addresses at both sides of the union's size, in every address extension of
    /// every message type that allows it: a TCP signature's message with its required
    /// extensions, each other address `AF_INET` or `AF_INET6`.
    pub fn family_zero_table() -> Vec<FamilyZero> {
        let mut r = Rng(490);
        let mut v = Vec::new();
        for ty in 1..=SADB_MAX as u8 {
            let allowed = SADB_EXTS_ALLOWED_IN[usize::from(ty)];
            let required = SADB_EXTS_REQUIRED_IN[usize::from(ty)];
            for slot in ADDRESS_TYPES {
                if allowed & bit(slot) == 0 {
                    continue;
                }
                for (sa_len, accepted) in [
                    (0, true),
                    (16, true),
                    (28, true),
                    (29, false),
                    (56, false),
                    (200, false),
                    (u8::MAX, false),
                ] {
                    let mut b = Builder::new(ty, SADB_X_SATYPE_TCPSIGNATURE, TABLE_PID);
                    for t in 1..=SADB_EXT_MAX as u16 {
                        if t == slot {
                            b = family_zero(&mut r, b, t, sa_len);
                        } else if required & bit(t) != 0 {
                            // Another SA type's: no second address of family 0.
                            b = valid_ext(&mut r, b, t, ty, SADB_SATYPE_ESP);
                        }
                    }
                    v.push(FamilyZero {
                        ty,
                        slot,
                        sa_len,
                        msg: b.build(),
                        accepted,
                    });
                }
            }
        }
        v
    }

    /// A valid message of a random type from process `pid`: its required extensions and a
    /// random part of the allowed ones, in a random order.
    pub fn valid(r: &mut Rng, pid: Pid) -> Vec<u8> {
        let ty = 1 + r.below(SADB_MAX as u64) as u8;
        let satype = if r.one_in(3) {
            SADB_X_SATYPE_TCPSIGNATURE
        } else {
            r.below(10) as u8
        };
        let types = random_types(r, ty);
        let mut b = Builder::new(ty, satype, pid);
        for t in types {
            b = valid_ext(r, b, t, ty, satype);
        }
        b.build()
    }

    /// The offsets and lengths of the extensions of `m` as its lengths say, while they fit.
    fn extents(m: &[u8]) -> Vec<(usize, usize)> {
        let mut v = Vec::new();
        let mut off = size_of::<SadbMsg>();
        while let Some(e) = pod::at::<SadbExt>(m, off) {
            let len = usize::from(e.sadb_ext_len) * size_of::<u64>();
            if len == 0 || off + len > m.len() {
                break;
            }
            v.push((off, len));
            off += len;
        }
        v
    }

    /// Sets `sadb_msg_len` of `m` to its length.
    fn fix_len(m: &mut [u8]) {
        if m.len() >= size_of::<SadbMsg>() {
            let len = (m.len() / size_of::<u64>()) as u16;
            m[4..6].copy_from_slice(&len.to_ne_bytes());
        }
    }

    /// One random change of `m`: a byte, an extension's length or type, a cut, an addition
    /// or a duplicate, most keeping the message's length field right.
    pub fn mutate(r: &mut Rng, m: &mut Vec<u8>) {
        let exts = extents(m);
        let pick = |r: &mut Rng| exts.get(r.below(exts.len() as u64) as usize).copied();
        match r.below(8) {
            0 | 1 if !m.is_empty() => {
                let i = r.below(m.len() as u64) as usize;
                m[i] = match r.below(4) {
                    0 => 0,
                    1 => 0xff,
                    2 => m[i].wrapping_add(1),
                    _ => r.byte(),
                };
            }
            2 => {
                if let Some((off, _)) = pick(r) {
                    let len = r.below(12) as u16;
                    m[off..off + 2].copy_from_slice(&len.to_ne_bytes());
                }
            }
            3 => {
                if let Some((off, _)) = pick(r) {
                    let t = r.below(SADB_EXT_MAX as u64 + 3) as u16;
                    m[off + 2..off + 4].copy_from_slice(&t.to_ne_bytes());
                }
            }
            4 => {
                let keep = 8 * r.below(m.len() as u64 / 8 + 1) as usize;
                m.truncate(keep);
                if !r.one_in(4) {
                    fix_len(m);
                }
            }
            5 => {
                let n = 8 * (1 + r.below(8) as usize);
                let extra = r.bytes(n);
                m.extend_from_slice(&extra);
                if !r.one_in(4) {
                    fix_len(m);
                }
            }
            6 => {
                if let Some((off, len)) = pick(r) {
                    let copy = m[off..off + len].to_vec();
                    m.extend_from_slice(&copy);
                    fix_len(m);
                }
            }
            _ => {
                // A field of the address or the SA a valid message carries.
                if let Some((off, len)) = pick(r) {
                    let i = off + 4 + r.below(len as u64 - 4) as usize;
                    m[i] ^= 1 << r.below(8);
                }
            }
        }
    }

    /// Random bytes of length 0 to 4,096 (`PFKEY_MSG_MAXSZ`); half of them under a header
    /// whose length, type, pid and errno pass, so the extension checks see them.
    pub fn random(r: &mut Rng, pid: Pid) -> Vec<u8> {
        if r.one_in(2) {
            let n = r.below(4097) as usize;
            return r.bytes(n);
        }
        let n = 8 * (2 + r.below(511) as usize);
        let ty = 1 + r.below(SADB_MAX as u64) as u8;
        Builder::new(ty, r.below(10) as u8, pid)
            .raw(&r.bytes(n - size_of::<SadbMsg>()))
            .build()
    }

    /// The generators' mix: a quarter random, three eighths valid, an eighth with an overlong
    /// address of family 0, a quarter mutated.
    pub fn message(r: &mut Rng, pid: Pid) -> Vec<u8> {
        match r.below(8) {
            0 | 1 => random(r, pid),
            2..=4 => valid(r, pid),
            5 => overlong(r, pid),
            _ => {
                let mut m = valid(r, pid);
                for _ in 0..1 + r.below(3) {
                    mutate(r, &mut m);
                }
                m
            }
        }
    }

    /// The sender's pid of the check table's messages; [`repid`] moves them to another.
    pub const TABLE_PID: Pid = 4242;

    /// `m`'s `sadb_msg_pid` moved from [`TABLE_PID`] to `pid`, an offset kept (the table's
    /// wrong-pid message stays one off), for a parser that reads another sender's pid.
    pub fn repid(m: &mut [u8], pid: Pid) {
        if let Some(mut msg) = pod::at::<SadbMsg>(m, 0) {
            msg.sadb_msg_pid = msg
                .sadb_msg_pid
                .wrapping_sub(TABLE_PID.cast_unsigned())
                .wrapping_add(pid.cast_unsigned());
            let _ = pod::put(m, 0, &msg);
        }
    }

    /// A `sockaddr_in` of no port, as the address extensions want it.
    pub fn v4() -> Vec<u8> {
        pod_bytes(&sin(&mut Rng(1), SADB_EXT_ADDRESS_SRC))
    }

    /// A `sockaddr_in6` of no port.
    pub fn v6() -> Vec<u8> {
        pod_bytes(&sin6(&mut Rng(2), SADB_EXT_ADDRESS_SRC))
    }

    /// A valid SA of state `state`.
    pub fn sa_state(state: u8) -> SadbSa {
        SadbSa {
            sadb_sa_spi: 0x1000,
            sadb_sa_state: state,
            sadb_sa_auth: SADB_AALG_MAX,
            sadb_sa_encrypt: SADB_EALG_MAX,
            sadb_sa_replay: 64,
            ..SadbSa::default()
        }
    }

    /// A `SADB_DELETE` message's start: an SA, then whatever the case adds, then the
    /// destination it requires.
    pub fn delete(f: impl FnOnce(Builder) -> Builder) -> Vec<u8> {
        let b = Builder::new(SADB_DELETE, SADB_SATYPE_ESP, TABLE_PID);
        f(b).ext(SADB_EXT_ADDRESS_DST, &SadbAddress::default(), &v4())
            .build()
    }

    /// A `SADB_UPDATE` message with an SA of `state`, both addresses, and what `f` adds.
    pub fn update(state: u8, f: impl FnOnce(Builder) -> Builder) -> Vec<u8> {
        let b = Builder::new(SADB_UPDATE, SADB_SATYPE_ESP, TABLE_PID)
            .ext(SADB_EXT_SA, &sa_state(state), &[])
            .ext(SADB_EXT_ADDRESS_SRC, &SadbAddress::default(), &v4())
            .ext(SADB_EXT_ADDRESS_DST, &SadbAddress::default(), &v4());
        f(b).build()
    }

    /// A `SADB_X_ADDFLOW` message with the four flow addresses (`AF_INET`) and what `f`
    /// adds; the flow type comes from `f` (it is required).
    pub fn addflow(f: impl FnOnce(Builder) -> Builder) -> Vec<u8> {
        let a = SadbAddress::default();
        let b = Builder::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, TABLE_PID)
            .ext(SADB_X_EXT_SRC_FLOW, &a, &v4())
            .ext(SADB_X_EXT_DST_FLOW, &a, &v4())
            .ext(SADB_X_EXT_SRC_MASK, &a, &v4())
            .ext(SADB_X_EXT_DST_MASK, &a, &v4());
        f(b).build()
    }

    /// A `SADB_ACQUIRE` message (nothing required) carrying what `f` adds.
    pub fn acquire(f: impl FnOnce(Builder) -> Builder) -> Vec<u8> {
        f(Builder::new(SADB_ACQUIRE, SADB_SATYPE_ESP, TABLE_PID)).build()
    }

    /// An address extension of `sa_len` and `family` over `n` bytes of socket address.
    pub fn addr(b: Builder, t: u16, sa_len: u8, family: u8, n: usize) -> Builder {
        let mut tail = alloc::vec![0u8; n];
        tail[0] = sa_len;
        tail[1] = family;
        b.ext(t, &SadbAddress::default(), &tail)
    }

    /// A key extension of `bits` over `n` bytes of key.
    pub fn key(b: Builder, bits: u16, reserved: u16, n: usize) -> Builder {
        let k = SadbKey {
            sadb_key_bits: bits,
            sadb_key_reserved: reserved,
            ..SadbKey::default()
        };
        b.ext(SADB_EXT_KEY_AUTH, &k, &alloc::vec![0x5a; n])
    }

    /// An identity extension of `ty`, `reserved` and `payload`.
    pub fn ident(b: Builder, ty: u16, reserved: u16, payload: &[u8]) -> Builder {
        let id = SadbIdent {
            sadb_ident_type: ty,
            sadb_ident_reserved: reserved,
            ..SadbIdent::default()
        };
        b.ext(SADB_EXT_IDENTITY_SRC, &id, payload)
    }

    /// A proposal of `reserved` over `combs`.
    pub fn prop(b: Builder, reserved: u16, combs: &[SadbComb]) -> Builder {
        let p = SadbProp {
            sadb_prop_reserved: reserved,
            ..SadbProp::default()
        };
        let tail: Vec<u8> = combs.iter().flat_map(pod_bytes).collect();
        b.ext(SADB_EXT_PROPOSAL, &p, &tail)
    }

    /// A combination with the given algorithms and reserved field.
    pub fn comb(auth: u8, encrypt: u8, reserved: u32) -> SadbComb {
        SadbComb {
            sadb_comb_auth: auth,
            sadb_comb_encrypt: encrypt,
            sadb_comb_reserved: reserved,
            ..SadbComb::default()
        }
    }

    /// `n` bytes (at least 4) of an extension body, for [`Builder::ext_as`], which writes its
    /// length and type.
    pub fn body(n: usize) -> Vec<u8> {
        alloc::vec![0u8; n.max(4)]
    }

    /// The check table: one message (from [`TABLE_PID`]) per check of `pfkeyv2_parsemessage.c`, each failing that
    /// check and no earlier one (the line in the C is the `Refusal`'s doc), and one for the
    /// check that is not the C's (OPENBSD_BUGS row 490). U11: the C's
    /// `regress/` vectors are not in the reference tree, so these are derived from its checks.
    pub fn check_table() -> Vec<(&'static str, Vec<u8>, Refusal)> {
        let a = SadbAddress::default();
        let hdr = |ty: u8| Builder::new(ty, SADB_SATYPE_ESP, TABLE_PID);
        let sin_with = |f: &dyn Fn(&mut SockaddrIn)| {
            let mut s = sin(&mut Rng(3), SADB_EXT_ADDRESS_SRC);
            f(&mut s);
            pod_bytes(&s)
        };
        let sin6_with = |f: &dyn Fn(&mut SockaddrIn6)| {
            let mut s = sin6(&mut Rng(4), SADB_EXT_ADDRESS_SRC);
            f(&mut s);
            pod_bytes(&s)
        };
        let delete_sa = |f: &dyn Fn(&mut SadbSa)| {
            let mut s = sa_state(SADB_SASTATE_MATURE);
            f(&mut s);
            delete(|b| b.ext(SADB_EXT_SA, &s, &[]))
        };
        let mut short = hdr(SADB_FLUSH).build();
        short.truncate(15);
        alloc::vec![
            (
                "message shorter than sadb_msg (:294)",
                short,
                Refusal::MsgTooShort
            ),
            (
                "sadb_msg_len against the length (:301)",
                hdr(SADB_FLUSH).build_len(3),
                Refusal::MsgLen
            ),
            (
                "reserved field (:309)",
                hdr(SADB_FLUSH).msg(|m| m.sadb_msg_reserved = 1).build(),
                Refusal::MsgReserved,
            ),
            (
                "type above SADB_MAX (:314)",
                hdr(SADB_MAX as u8 + 1).build(),
                Refusal::MsgTypeAboveMax,
            ),
            ("type unset (:319)", hdr(0).build(), Refusal::MsgTypeUnset),
            (
                "pid not the sender's (:324)",
                Builder::new(SADB_FLUSH, 0, TABLE_PID + 1).build(),
                Refusal::MsgPid,
            ),
            (
                "errno set (:329)",
                hdr(SADB_FLUSH).msg(|m| m.sadb_msg_errno = 1).build(),
                Refusal::MsgErrno,
            ),
            (
                "extension longer than what is left (:344)",
                hdr(SADB_GETSPI)
                    .ext_as(SADB_EXT_ADDRESS_SRC, 2, &body(8))
                    .build(),
                Refusal::ExtExceedsMsg,
            ),
            (
                "extension type above SADB_EXT_MAX (:349)",
                hdr(SADB_GETSPI)
                    .ext_as(SADB_EXT_MAX as u16 + 1, 1, &body(8))
                    .build(),
                Refusal::ExtTypeAboveMax,
            ),
            (
                "extension type unset (:355)",
                hdr(SADB_GETSPI).ext_as(0, 1, &body(8)).build(),
                Refusal::ExtTypeUnset,
            ),
            (
                "extension not permitted on the message type (:360)",
                hdr(SADB_GETSPI).ext(SADB_EXT_SA, &sa_state(1), &[]).build(),
                Refusal::ExtNotPermitted,
            ),
            (
                "extension of length 0, not permitted (:360 before the case)",
                hdr(SADB_GETSPI).ext_as(SADB_EXT_SA, 0, &body(8)).build(),
                Refusal::ExtNotPermitted,
            ),
            (
                "extension seen twice (:367)",
                hdr(SADB_GETSPI)
                    .ext(SADB_EXT_ADDRESS_SRC, &a, &v4())
                    .ext(SADB_EXT_ADDRESS_SRC, &a, &v4())
                    .build(),
                Refusal::ExtDuplicate,
            ),
            (
                "SA of the wrong length (:381)",
                delete(|b| b.ext(SADB_EXT_SA, &sa_state(1), &[0; 8])),
                Refusal::SaLength,
            ),
            (
                "SA of length 0 (:381)",
                delete(|b| b.ext_as(SADB_EXT_SA, 0, &body(8))),
                Refusal::SaLength,
            ),
            (
                "SA state above max (:388)",
                delete_sa(&|s| s.sadb_sa_state = SADB_SASTATE_MAX + 1),
                Refusal::SaStateAboveMax,
            ),
            (
                "SA state DEAD (:396)",
                delete_sa(&|s| s.sadb_sa_state = SADB_SASTATE_DEAD),
                Refusal::SaStateDead,
            ),
            (
                "SA encryption above max (:403)",
                delete_sa(&|s| s.sadb_sa_encrypt = SADB_EALG_MAX + 1),
                Refusal::SaEncrypt,
            ),
            (
                "SA authentication above max (:411)",
                delete_sa(&|s| s.sadb_sa_auth = SADB_AALG_MAX + 1),
                Refusal::SaAuth,
            ),
            (
                "SA replay window above 64 (:419)",
                delete_sa(&|s| s.sadb_sa_replay = 65),
                Refusal::SaReplay,
            ),
            (
                "flow type of the wrong length (:431)",
                addflow(|b| b.ext(SADB_X_EXT_FLOW_TYPE, &SadbProtocol::default(), &[0; 8])),
                Refusal::ProtocolLength,
            ),
            (
                "policy of the wrong length (:439)",
                hdr(SADB_X_ASKPOLICY)
                    .ext(SADB_X_EXT_POLICY, &SadbXPolicy::default(), &[0; 8])
                    .build(),
                Refusal::PolicyLength,
            ),
            (
                "lifetime of the wrong length (:448)",
                update(1, |b| b.ext(
                    SADB_EXT_LIFETIME_HARD,
                    &SadbLifetime::default(),
                    &[0; 8]
                )),
                Refusal::LifetimeLength,
            ),
            (
                "address shorter than sadb_address + sockaddr (:469)",
                delete(|b| b.ext(SADB_EXT_ADDRESS_SRC, &a, &[16, AF_INET, 0, 0, 0, 0, 0, 0])),
                Refusal::AddressLength,
            ),
            (
                "address reserved field (:477)",
                delete(|b| {
                    let r = SadbAddress {
                        sadb_address_reserved: 1,
                        ..SadbAddress::default()
                    };
                    b.ext(SADB_EXT_ADDRESS_SRC, &r, &v4())
                }),
                Refusal::AddressReserved,
            ),
            (
                "sa_len that does not fill the extension (:483)",
                delete(|b| addr(b, SADB_EXT_ADDRESS_SRC, 20, AF_INET, 16)),
                Refusal::AddressSaLen,
            ),
            (
                "AF_INET extension of the wrong length (:494)",
                delete(|b| addr(b, SADB_EXT_ADDRESS_SRC, 24, AF_INET, 24)),
                Refusal::Inet4Length,
            ),
            (
                "AF_INET sa_len not sizeof(sockaddr_in) (:502)",
                delete(|b| addr(b, SADB_EXT_ADDRESS_SRC, 12, AF_INET, 16)),
                Refusal::Inet4SaLen,
            ),
            (
                "AF_INET sa_len 0 (:502)",
                delete(|b| addr(b, SADB_EXT_ADDRESS_SRC, 0, AF_INET, 16)),
                Refusal::Inet4SaLen,
            ),
            (
                "AF_INET port on an address (:519)",
                delete(|b| b.ext(SADB_EXT_ADDRESS_SRC, &a, &sin_with(&|s| s.sin_port = 1))),
                Refusal::Inet4Port,
            ),
            (
                "sin_zero not zero (:533)",
                delete(|b| b.ext(SADB_EXT_ADDRESS_SRC, &a, &sin_with(&|s| s.sin_zero[7] = 1))),
                Refusal::Inet4Zero,
            ),
            (
                "AF_INET6 extension of the wrong length (:545)",
                delete(|b| addr(b, SADB_EXT_ADDRESS_SRC, 0, AF_INET6, 16)),
                Refusal::Inet6Length,
            ),
            (
                "AF_INET6 sa_len not sizeof(sockaddr_in6) (:553)",
                delete(|b| addr(b, SADB_EXT_ADDRESS_SRC, 25, AF_INET6, 32)),
                Refusal::Inet6SaLen,
            ),
            (
                "sin6_flowinfo set (:561)",
                delete(|b| {
                    b.ext(
                        SADB_EXT_ADDRESS_SRC,
                        &a,
                        &sin6_with(&|s| s.sin6_flowinfo = 1),
                    )
                }),
                Refusal::Inet6Flowinfo,
            ),
            (
                "AF_INET6 port on an address (:579)",
                delete(|b| b.ext(SADB_EXT_ADDRESS_SRC, &a, &sin6_with(&|s| s.sin6_port = 1))),
                Refusal::Inet6Port,
            ),
            (
                "unknown family (:591)",
                delete(|b| addr(b, SADB_EXT_ADDRESS_SRC, 16, 1, 16)),
                Refusal::AddressFamily,
            ),
            (
                "family 0 outside TCP signatures (:591)",
                delete(|b| addr(b, SADB_EXT_ADDRESS_SRC, 16, 0, 16)),
                Refusal::AddressFamily,
            ),
            (
                "family 0 longer than the union (OPENBSD_BUGS row 490)",
                addr(
                    Builder::new(SADB_DELETE, SADB_X_SATYPE_TCPSIGNATURE, TABLE_PID),
                    SADB_EXT_ADDRESS_SRC,
                    29,
                    0,
                    32,
                )
                .build(),
                Refusal::FamilyZeroSaLen,
            ),
            (
                "key shorter than sadb_key (:607)",
                update(1, |b| b.ext_as(SADB_EXT_KEY_AUTH, 0, &body(8))),
                Refusal::KeyLength,
            ),
            (
                "key bits unset (:614)",
                update(1, |b| key(b, 0, 0, 8)),
                Refusal::KeyBitsUnset
            ),
            (
                "key bits against the length (:621)",
                update(1, |b| key(b, 65, 0, 8)),
                Refusal::KeyBitsLength,
            ),
            (
                "key reserved field (:628)",
                update(1, |b| key(b, 64, 1, 8)),
                Refusal::KeyReserved
            ),
            (
                "identity shorter than sadb_ident (:641)",
                update(1, |b| b.ext_as(SADB_EXT_IDENTITY_SRC, 1, &body(8))),
                Refusal::IdentLength,
            ),
            (
                "identity type above max (:648)",
                update(1, |b| ident(b, SADB_IDENTTYPE_MAX + 1, 0, &[])),
                Refusal::IdentType,
            ),
            (
                "identity reserved field (:656)",
                update(1, |b| ident(b, 1, 1, &[])),
                Refusal::IdentReserved,
            ),
            (
                "identity not NUL-terminated (:668)",
                update(1, |b| ident(b, 2, 0, b"abcdefgh")),
                Refusal::IdentNotNul,
            ),
            (
                "identity string shorter than the extension (:678)",
                update(1, |b| ident(b, 2, 0, b"ab\0\0\0\0\0\0\0\0\0\0\0\0\0\0")),
                Refusal::IdentStrlen,
            ),
            (
                "proposal shorter than sadb_prop (:712)",
                acquire(|b| b.ext_as(SADB_EXT_PROPOSAL, 0, &body(8))),
                Refusal::PropLength,
            ),
            (
                "proposal reserved field (:717)",
                acquire(|b| prop(b, 1, &[])),
                Refusal::PropReserved
            ),
            (
                "proposal not whole combinations (:723)",
                acquire(|b| {
                    let p = SadbProp::default();
                    b.ext(SADB_EXT_PROPOSAL, &p, &[0; 8])
                }),
                Refusal::PropCombs,
            ),
            (
                "combination authentication above max (:739)",
                acquire(|b| prop(b, 0, &[comb(SADB_AALG_MAX + 1, 0, 0)])),
                Refusal::CombAuth,
            ),
            (
                "combination encryption above max (:748)",
                acquire(|b| prop(b, 0, &[comb(0, SADB_EALG_MAX + 1, 0)])),
                Refusal::CombEncrypt,
            ),
            (
                "combination reserved field (:757)",
                acquire(|b| prop(b, 0, &[comb(0, 0, 1)])),
                Refusal::CombReserved,
            ),
            (
                "SPI range of the wrong length (:829)",
                hdr(SADB_GETSPI)
                    .ext(SADB_EXT_SPIRANGE, &SadbSpirange::default(), &[0; 8])
                    .build(),
                Refusal::SpirangeLength,
            ),
            (
                "SPI range min above max (:835)",
                hdr(SADB_GETSPI)
                    .ext(
                        SADB_EXT_SPIRANGE,
                        &SadbSpirange {
                            sadb_spirange_min: 5,
                            sadb_spirange_max: 4,
                            ..SadbSpirange::default()
                        },
                        &[],
                    )
                    .build(),
                Refusal::SpirangeOrder,
            ),
            (
                "UDP encapsulation of the wrong length (:843)",
                update(1, |b| b.ext(
                    SADB_X_EXT_UDPENCAP,
                    &SadbXUdpencap::default(),
                    &[0; 8]
                )),
                Refusal::UdpencapLength,
            ),
            (
                "routing domain of the wrong length (:849)",
                delete(|b| b.ext(SADB_X_EXT_RDOMAIN, &SadbXRdomain::default(), &[0; 8])),
                Refusal::RdomainLength,
            ),
            (
                "replay of the wrong length (:855)",
                update(1, |b| b.ext_as(SADB_X_EXT_REPLAY, 1, &body(8))),
                Refusal::ReplayLength,
            ),
            (
                "counter of the wrong length (:861)",
                update(1, |b| b.ext_as(SADB_X_EXT_COUNTER, 8, &body(64))),
                Refusal::CounterLength,
            ),
            (
                "tag smaller than sadb_x_tag (:869)",
                update(1, |b| b.ext_as(SADB_X_EXT_TAG, 0, &body(8))),
                Refusal::TagShort,
            ),
            (
                "tag longer than PF_TAG_NAME_SIZE (:873)",
                update(1, |b| {
                    b.ext(
                        SADB_X_EXT_TAG,
                        &SadbXTag::default(),
                        &[b'a'; PF_TAG_NAME_SIZE + 1],
                    )
                }),
                Refusal::TagLong,
            ),
            (
                "tap smaller than sadb_x_tap (:880)",
                update(1, |b| b.ext_as(SADB_X_EXT_TAP, 0, &body(8))),
                Refusal::TapShort,
            ),
            (
                "tap longer than sadb_x_tap (:884)",
                update(1, |b| b.ext(SADB_X_EXT_TAP, &SadbXTap::default(), &[0; 8])),
                Refusal::TapLong,
            ),
            (
                "interface of the wrong length (:891)",
                update(1, |b| b.ext_as(SADB_X_EXT_IFACE, 1, &body(8))),
                Refusal::IfaceLength,
            ),
            (
                "required extension missing (:917)",
                hdr(SADB_DELETE).ext(SADB_EXT_SA, &sa_state(1), &[]).build(),
                Refusal::RequiredMissing,
            ),
            (
                "UPDATE of a LARVAL SA (:925)",
                update(SADB_SASTATE_LARVAL, |b| b),
                Refusal::UpdateNotMature,
            ),
            (
                "ADD of a DYING SA (:932)",
                Builder::new(SADB_ADD, SADB_SATYPE_ESP, TABLE_PID)
                    .ext(SADB_EXT_SA, &sa_state(SADB_SASTATE_DYING), &[])
                    .ext(SADB_EXT_ADDRESS_DST, &a, &v6())
                    .build(),
                Refusal::AddNotMature,
            ),
        ]
    }

    /// Where each extension of `h` lies: `(type, offset, length)` in ascending type, what the
    /// differential test compares with `bsd`'s `headers[]`.
    pub fn layout(h: &Headers<'_>) -> Vec<(u16, usize, usize)> {
        (0..=SADB_EXT_MAX as u16)
            .filter_map(|t| {
                let s = h.ext[usize::from(t)];
                (t == 0 || s.is_some()).then(|| {
                    let r = s.range();
                    (t, r.start, r.len())
                })
            })
            .collect()
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    use alloc::vec::Vec;

    use sysdefs::net::pfkeyv2::{
        SADB_DELETE, SADB_FLUSH, SADB_GETSPI, SADB_SASTATE_LARVAL, SADB_SATYPE_ESP, SADB_X_ADDFLOW,
        SADB_X_EXT_LOCAL_AUTH, SADB_X_EXT_LOCAL_CREDENTIALS, SADB_X_EXT_REMOTE_AUTH,
        SADB_X_EXT_REMOTE_CREDENTIALS, SADB_X_GRPSPIS, SADB_X_SPDDUMP,
    };

    use super::testmsg::*;
    use super::*;

    const PID: Pid = TABLE_PID;

    /// Every check of the C refuses exactly the message built to fail it, with `EINVAL`.
    #[test]
    fn check_table_refuses_each_message_at_its_check() {
        for (name, m, want) in check_table() {
            assert_eq!(pfkeyv2_check(&m, PID).err(), Some(want), "{name}");
            assert_eq!(
                pfkeyv2_parsemessage(&m, PID).err(),
                Some(Errno::EINVAL),
                "{name}"
            );
        }
    }

    /// The check table's base messages, unmutated, pass: each case differs from an accepted
    /// message in the one field it names.
    #[test]
    fn check_table_bases_are_accepted() {
        let a = SadbAddress::default();
        let ok = [
            delete(|b| b.ext(SADB_EXT_SA, &sa_state(1), &[])),
            update(1, |b| b),
            update(1, |b| key(b, 64, 0, 8)),
            update(1, |b| key(b, 1, 0, 8)),
            update(1, |b| ident(b, 2, 0, b"ab\0\0\0\0\0\0")),
            update(1, |b| ident(b, SADB_IDENTTYPE_MAX, 0, &[])),
            update(1, |b| {
                b.ext(
                    SADB_X_EXT_TAG,
                    &SadbXTag::default(),
                    &[b'a'; PF_TAG_NAME_SIZE],
                )
            }),
            update(1, |b| b.ext(SADB_X_EXT_TAP, &SadbXTap::default(), &[])),
            acquire(|b| prop(b, 0, &[comb(SADB_AALG_MAX, SADB_EALG_MAX, 0)])),
            addflow(|b| b.ext(SADB_X_EXT_FLOW_TYPE, &SadbProtocol::default(), &[])),
            hdr_ok(SADB_X_SPDDUMP),
            hdr_ok(SADB_FLUSH),
            // Ports are allowed on flows and masks.
            addflow(|b| {
                b.ext(SADB_X_EXT_FLOW_TYPE, &SadbProtocol::default(), &[])
                    .ext(SADB_X_EXT_PROTOCOL, &SadbProtocol::default(), &[])
            }),
            delete(|b| {
                b.ext(SADB_EXT_SA, &sa_state(1), &[])
                    .ext(SADB_EXT_ADDRESS_SRC, &a, &v6())
            }),
        ];
        for (i, m) in ok.iter().enumerate() {
            assert!(
                pfkeyv2_check(m, PID).is_ok(),
                "case {i}: {:?}",
                pfkeyv2_check(m, PID)
            );
        }
        let mut r = Rng(9);
        let flow = |t: u16, r: &mut Rng| pod_bytes(&sin(r, t));
        let m = Builder::new(SADB_X_ADDFLOW, SADB_SATYPE_ESP, PID)
            .ext(SADB_X_EXT_SRC_FLOW, &a, &flow(SADB_X_EXT_SRC_FLOW, &mut r))
            .ext(SADB_X_EXT_DST_FLOW, &a, &flow(SADB_X_EXT_DST_FLOW, &mut r))
            .ext(SADB_X_EXT_SRC_MASK, &a, &flow(SADB_X_EXT_SRC_MASK, &mut r))
            .ext(SADB_X_EXT_DST_MASK, &a, &flow(SADB_X_EXT_DST_MASK, &mut r))
            .ext(SADB_X_EXT_FLOW_TYPE, &SadbProtocol::default(), &[])
            .build();
        assert!(pfkeyv2_check(&m, PID).is_ok());
    }

    /// A message of type `ty` with no extension.
    fn hdr_ok(ty: u8) -> Vec<u8> {
        Builder::new(ty, 0, PID).build()
    }

    /// The first failing check decides: two faults, the C's earlier check answers.
    #[test]
    fn the_first_failing_check_decides() {
        let m = Builder::new(0, 0, PID)
            .msg(|m| m.sadb_msg_reserved = 1)
            .build();
        assert_eq!(pfkeyv2_check(&m, PID).err(), Some(Refusal::MsgReserved));
        let m = Builder::new(SADB_MAX as u8 + 1, 0, PID + 1).build();
        assert_eq!(pfkeyv2_check(&m, PID).err(), Some(Refusal::MsgTypeAboveMax));
        // A duplicate is refused before the second copy's contents are read.
        let bad = SadbSa {
            sadb_sa_state: SADB_SASTATE_DEAD,
            ..sa_state(1)
        };
        let m = delete(|b| {
            b.ext(SADB_EXT_SA, &sa_state(1), &[])
                .ext(SADB_EXT_SA, &bad, &[])
        });
        assert_eq!(pfkeyv2_check(&m, PID).err(), Some(Refusal::ExtDuplicate));
        // Contents before the required set: a bad SA in a message missing its destination.
        let m = Builder::new(SADB_DELETE, SADB_SATYPE_ESP, PID)
            .ext(SADB_EXT_SA, &bad, &[])
            .build();
        assert_eq!(pfkeyv2_check(&m, PID).err(), Some(Refusal::SaStateDead));
        // The required set before the SA state of UPDATE.
        let m = Builder::new(SADB_UPDATE, SADB_SATYPE_ESP, PID)
            .ext(SADB_EXT_SA, &sa_state(SADB_SASTATE_LARVAL), &[])
            .build();
        assert_eq!(pfkeyv2_check(&m, PID).err(), Some(Refusal::RequiredMissing));
    }

    /// Family 0 is accepted for TCP signatures alone (the C's `default:` case), at an `sa_len`
    /// that fills the extension and fits the union (the bound is not the C's: OPENBSD_BUGS
    /// row 490).
    #[test]
    fn family_zero_only_for_tcp_signatures() {
        let del = |satype: u8, sa_len: u8, n: usize| {
            let b = Builder::new(SADB_DELETE, satype, PID).ext(SADB_EXT_SA, &sa_state(1), &[]);
            let m = addr(b, SADB_EXT_ADDRESS_DST, sa_len, 0, n).build();
            pfkeyv2_check(&m, PID).err()
        };
        let tcpsig = |sa_len, n| del(SADB_X_SATYPE_TCPSIGNATURE, sa_len, n);
        assert_eq!(tcpsig(0, 16), None);
        assert_eq!(tcpsig(0, 40), None);
        // The `sa_len` that does not fill its extension is the C's earlier check.
        assert_eq!(tcpsig(200, 16), Some(Refusal::AddressSaLen));
        assert_eq!(tcpsig(200, padup(200)), Some(Refusal::FamilyZeroSaLen));
        // 28 and 29 fill the same 32 bytes: the `sa_len` decides, not the extension's length.
        assert_eq!(tcpsig(28, 32), None);
        assert_eq!(tcpsig(29, 32), Some(Refusal::FamilyZeroSaLen));
        // Another SA type is the C's refusal at any length.
        for (sa_len, n) in [(0, 16), (16, 16), (28, 32), (29, 32), (200, 200)] {
            assert_eq!(
                del(SADB_SATYPE_ESP, sa_len, n),
                Some(Refusal::AddressFamily),
                "{sa_len}"
            );
        }
    }

    /// The limit in every address extension of every message type that allows one, `SADB_GETSPI`'s
    /// two among them: a family-0 address of up to the union's 28 bytes is accepted, a longer
    /// one refused with `EINVAL`.
    #[test]
    fn family_zero_is_bounded_by_the_union_in_every_slot() {
        assert_eq!(FAMILY_ZERO_MAX, size_of::<SockaddrUnion>());
        let table = family_zero_table();
        for c in &table {
            let want = (!c.accepted).then_some(Refusal::FamilyZeroSaLen);
            let name = (c.ty, c.slot, c.sa_len);
            assert_eq!(pfkeyv2_check(&c.msg, PID).err(), want, "{name:?}");
            assert_eq!(
                pfkeyv2_parsemessage(&c.msg, PID).err(),
                want.map(|_| Errno::EINVAL),
                "{name:?}"
            );
        }
        let covers = |ty: u8, slot: u16| table.iter().any(|c| c.ty == ty && c.slot == slot);
        assert!(covers(SADB_GETSPI, SADB_EXT_ADDRESS_SRC));
        assert!(covers(SADB_GETSPI, SADB_EXT_ADDRESS_DST));
        for slot in ADDRESS_TYPES {
            assert!(table.iter().any(|c| c.slot == slot), "slot {slot}");
        }
        // `ADDRESS_TYPES` is every type whose check is an address's: a family-0 one of 29 bytes
        // is refused by no other type's check as an address.
        let m = SadbMsg {
            sadb_msg_satype: SADB_X_SATYPE_TCPSIGNATURE,
            ..SadbMsg::default()
        };
        let mut ext = [0u8; 40];
        ext[8] = 29;
        for t in 0..=SADB_EXT_MAX as u16 {
            assert_eq!(
                parse_extension(&m, t, &ext) == Err(Refusal::FamilyZeroSaLen),
                ADDRESS_TYPES.contains(&t),
                "type {t}"
            );
        }
    }

    /// Kept as the C: only the proposal's first combination is checked (`docs/OPENBSD_BUGS.md`).
    #[test]
    fn proposal_checks_only_its_first_combination() {
        let m = acquire(|b| prop(b, 0, &[comb(0, 0, 0), comb(SADB_AALG_MAX + 1, 99, 7)]));
        assert!(pfkeyv2_check(&m, PID).is_ok());
        let m = acquire(|b| prop(b, 0, &[comb(SADB_AALG_MAX + 1, 0, 0), comb(0, 0, 0)]));
        assert_eq!(pfkeyv2_check(&m, PID).err(), Some(Refusal::CombAuth));
    }

    /// The getters of a parsed message: every slot answers its own extension, with the bytes
    /// after its header lent from the message.
    #[test]
    fn getters_read_their_slots() {
        let a = SadbAddress::default();
        let src = v4();
        let dst = v6();
        let m = Builder::new(SADB_UPDATE, SADB_SATYPE_ESP, PID)
            .ext(SADB_EXT_SA, &sa_state(1), &[])
            .ext(SADB_EXT_ADDRESS_SRC, &a, &src)
            .ext(SADB_EXT_ADDRESS_DST, &a, &dst)
            .ext(
                SADB_EXT_KEY_ENCRYPT,
                &SadbKey {
                    sadb_key_bits: 128,
                    ..SadbKey::default()
                },
                &[7; 16],
            )
            .ext(
                SADB_EXT_IDENTITY_DST,
                &SadbIdent {
                    sadb_ident_type: 2,
                    ..SadbIdent::default()
                },
                b"host.example\0",
            )
            .ext(SADB_X_EXT_TAG, &SadbXTag::default(), b"tagname\0")
            .ext(
                SADB_X_EXT_RDOMAIN,
                &SadbXRdomain {
                    sadb_x_rdomain_dom2: 3,
                    ..SadbXRdomain::default()
                },
                &[],
            )
            .build();
        let h = pfkeyv2_parsemessage(&m, PID).unwrap();
        assert_eq!(h.msg().sadb_msg_type, SADB_UPDATE);
        assert_eq!(h.sa(SaSlot::Sa).unwrap().sadb_sa_spi, 0x1000);
        assert!(h.sa(SaSlot::Sa2).is_none());
        let s = h.address(AddrSlot::Src).unwrap();
        assert_eq!((s.sa_len(), s.sa_family()), (16, AF_INET));
        assert_eq!(s.sockaddr(), &src[..]);
        let d = h.address(AddrSlot::Dst).unwrap();
        assert_eq!(&d.sockaddr()[..28], &dst[..]);
        assert_eq!(d.sockaddr().len(), 32);
        let k = h.key(KeySlot::Encrypt).unwrap();
        assert_eq!(k.bits(), 128);
        assert_eq!(k.bytes(), &[7; 16]);
        // The key is lent: its bytes are the message's own (16 + 16 + 24 + 40, then its
        // 8-byte header).
        assert!(core::ptr::eq(k.bytes().as_ptr(), &m[104]));
        assert!(h.key(KeySlot::Auth).is_none());
        let id = h.ident(IdentSlot::Dst).unwrap();
        assert_eq!(id.ident_type(), 2);
        assert_eq!(id.payload(), b"host.example\0\0\0\0");
        assert_eq!(h.tag().unwrap(), b"tagname\0");
        assert_eq!(h.rdomain().unwrap().sadb_x_rdomain_dom2, 3);
        let types: Vec<u16> = h.iter().map(|(t, _)| t).collect();
        assert_eq!(
            types,
            [
                SADB_EXT_SA,
                SADB_EXT_ADDRESS_SRC,
                SADB_EXT_ADDRESS_DST,
                SADB_EXT_KEY_ENCRYPT,
                SADB_EXT_IDENTITY_DST,
                SADB_X_EXT_TAG,
                SADB_X_EXT_RDOMAIN,
            ]
        );
        assert_eq!(h.raw(SADB_EXT_SA).unwrap().len(), size_of::<SadbSa>());
        assert!(h.raw(0).is_none() && !h.has(0) && h.seen() & 1 == 1);
    }

    /// The tables are the C's, row for row (`pfkeyv2_parsemessage.c:140-283`; the row of
    /// `SADB_X_SPDDUMP` past the C's initializers is 0).
    #[test]
    fn tables_rows() {
        assert_eq!(SADB_EXTS_ALLOWED_IN[0], u64::MAX);
        assert_eq!(SADB_EXTS_ALLOWED_OUT[0], u64::MAX);
        assert_eq!(SADB_EXTS_ALLOWED_IN[usize::from(SADB_X_SPDDUMP)], 0);
        assert_eq!(SADB_EXTS_REQUIRED_OUT[usize::from(SADB_X_SPDDUMP)], 0);
        assert_eq!(
            SADB_EXTS_REQUIRED_IN[usize::from(SADB_X_GRPSPIS)],
            bit(SADB_EXT_SA)
                | bit(SADB_X_EXT_SA2)
                | bit(SADB_X_EXT_DST2)
                | bit(SADB_EXT_ADDRESS_DST)
                | bit(SADB_X_EXT_SATYPE2)
        );
        // Every required extension is allowed, in and out (the RESERVED rows aside).
        for ty in 1..=SADB_MAX {
            assert_eq!(
                SADB_EXTS_REQUIRED_IN[ty] & !SADB_EXTS_ALLOWED_IN[ty],
                0,
                "in {ty}"
            );
            assert_eq!(
                SADB_EXTS_REQUIRED_OUT[ty] & !SADB_EXTS_ALLOWED_OUT[ty],
                0,
                "out {ty}"
            );
        }
        // No message type accepts the extensions whose checks are unreachable.
        let never = bit(SADB_EXT_SENSITIVITY)
            | bit(SADB_EXT_SUPPORTED_AUTH)
            | bit(SADB_EXT_SUPPORTED_ENCRYPT)
            | bit(SADB_X_EXT_SUPPORTED_COMP)
            | bit(SADB_X_EXT_MTU)
            | bit(SADB_X_EXT_LOCAL_CREDENTIALS)
            | bit(SADB_X_EXT_REMOTE_CREDENTIALS)
            | bit(SADB_X_EXT_LOCAL_AUTH)
            | bit(SADB_X_EXT_REMOTE_AUTH);
        for ty in 1..=SADB_MAX {
            assert_eq!(SADB_EXTS_ALLOWED_IN[ty] & never, 0, "{ty}");
        }
        assert_eq!(padup(0), 0);
        assert_eq!(padup(1), 8);
        assert_eq!(padup(16), 16);
        assert_eq!(padup(28), 32);
    }

    /// The unreachable checks are kept and still answer what the C does, called directly.
    #[test]
    fn unreachable_checks_are_kept() {
        let m = SadbMsg::default();
        let ext = |hdr: &[u8], tail: &[u8]| {
            let mut v = hdr.to_vec();
            v.extend_from_slice(tail);
            v
        };
        let sens = pod_bytes(&SadbSens {
            sadb_sens_sens_len: 1,
            ..SadbSens::default()
        });
        assert_eq!(
            parse_extension(&m, SADB_EXT_SENSITIVITY, &sens[..8]),
            Err(Refusal::SensLength)
        );
        assert_eq!(
            parse_extension(&m, SADB_EXT_SENSITIVITY, &sens),
            Err(Refusal::SensPayload)
        );
        assert_eq!(
            parse_extension(&m, SADB_EXT_SENSITIVITY, &ext(&sens, &[0; 8])),
            Ok(())
        );
        let sup = pod_bytes(&SadbSupported::default());
        let alg = |id: u8, reserved: u16| {
            pod_bytes(&SadbAlg {
                sadb_alg_id: id,
                sadb_alg_reserved: reserved,
                ..SadbAlg::default()
            })
        };
        assert_eq!(
            parse_extension(&m, SADB_EXT_SUPPORTED_AUTH, &sup[..4]),
            Err(Refusal::SupportedLength)
        );
        let reserved = pod_bytes(&SadbSupported {
            sadb_supported_reserved: 1,
            ..SadbSupported::default()
        });
        assert_eq!(
            parse_extension(&m, SADB_EXT_SUPPORTED_AUTH, &reserved),
            Err(Refusal::SupportedReserved)
        );
        assert_eq!(
            parse_extension(
                &m,
                SADB_EXT_SUPPORTED_AUTH,
                &ext(&sup, &alg(SADB_AALG_MAX + 1, 0))
            ),
            Err(Refusal::AlgId)
        );
        assert_eq!(
            parse_extension(&m, SADB_EXT_SUPPORTED_AUTH, &ext(&sup, &alg(0, 1))),
            Err(Refusal::AlgReserved)
        );
        // The C's `max_alg` checks the compression list against SADB_EALG_MAX.
        assert_eq!(
            parse_extension(
                &m,
                SADB_X_EXT_SUPPORTED_COMP,
                &ext(&sup, &alg(SADB_EALG_MAX, 0))
            ),
            Ok(())
        );
        assert_eq!(
            parse_extension(
                &m,
                SADB_X_EXT_SUPPORTED_COMP,
                &ext(&sup, &alg(SADB_X_CALG_MAX + 1, 0))
            ),
            Ok(())
        );
        assert_eq!(
            parse_extension(&m, SADB_X_EXT_MTU, &[0; 8]),
            Err(Refusal::ExtUnknown)
        );
    }

    /// The seeds of the property runs: printed with the failure.
    const SEEDS: [u64; 4] = [1, 0x5eed, 0xdead_beef, 20_261_221];

    /// P2 on an accepted message: every span lies in the message at an 8-byte offset after
    /// the header, the spans are disjoint and cover exactly the bytes after it, each type
    /// once; `seen` lies within the allowed bitmap and holds the required one.
    fn p2(m: &[u8], h: &Headers<'_>) {
        let ty = usize::from(h.msg().sadb_msg_type);
        let mut spans: Vec<(usize, usize)> = h
            .iter()
            .map(|(_, r)| {
                let off = r.as_ptr().addr() - m.as_ptr().addr();
                (off, r.len())
            })
            .collect();
        spans.sort_unstable();
        let mut at = size_of::<SadbMsg>();
        for (off, len) in spans {
            assert_eq!(off, at);
            assert!(off % 8 == 0 && len % 8 == 0 && len > 0);
            at += len;
        }
        assert_eq!(at, m.len());
        let seen = h.seen();
        assert_eq!(seen & !(SADB_EXTS_ALLOWED_IN[ty] | 1), 0);
        assert_eq!(seen & SADB_EXTS_REQUIRED_IN[ty], SADB_EXTS_REQUIRED_IN[ty]);
        assert_eq!(seen.count_ones() as usize, h.iter().count() + 1);
    }

    /// P3 on an accepted message: every getter of a seen type answers, its tail inside the
    /// extension.
    fn p3(h: &Headers<'_>) {
        for (t, raw) in h.iter() {
            let tail_ok = |tail: &[u8]| {
                assert!(tail.len() < raw.len());
                let end = tail.as_ptr().addr() + tail.len();
                assert_eq!(end, raw.as_ptr().addr() + raw.len());
            };
            let some = match t {
                SADB_EXT_SA => h.sa(SaSlot::Sa).is_some(),
                SADB_X_EXT_SA2 => h.sa(SaSlot::Sa2).is_some(),
                SADB_EXT_LIFETIME_CURRENT => h.lifetime(LifetimeSlot::Current).is_some(),
                SADB_EXT_LIFETIME_HARD => h.lifetime(LifetimeSlot::Hard).is_some(),
                SADB_EXT_LIFETIME_SOFT => h.lifetime(LifetimeSlot::Soft).is_some(),
                SADB_X_EXT_LIFETIME_LASTUSE => h.lifetime(LifetimeSlot::LastUse).is_some(),
                SADB_EXT_ADDRESS_SRC
                | SADB_EXT_ADDRESS_DST
                | SADB_EXT_ADDRESS_PROXY
                | SADB_X_EXT_SRC_MASK
                | SADB_X_EXT_DST_MASK
                | SADB_X_EXT_SRC_FLOW
                | SADB_X_EXT_DST_FLOW
                | SADB_X_EXT_DST2 => {
                    let slot = [
                        AddrSlot::Src,
                        AddrSlot::Dst,
                        AddrSlot::Proxy,
                        AddrSlot::SrcMask,
                        AddrSlot::DstMask,
                        AddrSlot::SrcFlow,
                        AddrSlot::DstFlow,
                        AddrSlot::Dst2,
                    ]
                    .into_iter()
                    .find(|s| *s as u16 == t);
                    let a = slot.and_then(|s| h.address(s));
                    a.inspect(|a| {
                        tail_ok(a.sockaddr());
                        assert!(a.sockaddr().len() >= size_of::<Sockaddr>());
                    })
                    .is_some()
                }
                SADB_EXT_KEY_AUTH | SADB_EXT_KEY_ENCRYPT => {
                    let slot = if t == SADB_EXT_KEY_AUTH {
                        KeySlot::Auth
                    } else {
                        KeySlot::Encrypt
                    };
                    h.key(slot)
                        .inspect(|k| {
                            tail_ok(k.bytes());
                            assert!(k.bytes().len() * 8 >= usize::from(k.bits()));
                        })
                        .is_some()
                }
                SADB_EXT_IDENTITY_SRC | SADB_EXT_IDENTITY_DST => {
                    let slot = if t == SADB_EXT_IDENTITY_SRC {
                        IdentSlot::Src
                    } else {
                        IdentSlot::Dst
                    };
                    h.ident(slot)
                        .inspect(|i| {
                            assert!(i.payload().last().is_none_or(|&b| b == 0));
                        })
                        .is_some()
                }
                SADB_EXT_PROPOSAL => h
                    .proposal()
                    .is_some_and(|p| p.combs().count() * size_of::<SadbComb>() + 8 == raw.len()),
                SADB_EXT_SPIRANGE => h.spirange().is_some(),
                SADB_X_EXT_PROTOCOL => h.protocol(ProtocolSlot::Protocol).is_some(),
                SADB_X_EXT_FLOW_TYPE => h.protocol(ProtocolSlot::FlowType).is_some(),
                SADB_X_EXT_SATYPE2 => h.protocol(ProtocolSlot::Satype2).is_some(),
                SADB_X_EXT_POLICY => h.policy().is_some(),
                SADB_X_EXT_UDPENCAP => h.udpencap().is_some(),
                SADB_X_EXT_REPLAY => h.replay().is_some(),
                SADB_X_EXT_RDOMAIN => h.rdomain().is_some(),
                SADB_X_EXT_TAG => h.tag().is_some_and(|n| n.len() <= PF_TAG_NAME_SIZE),
                SADB_X_EXT_TAP => h.tap().is_some(),
                SADB_X_EXT_COUNTER => h.counter().is_some(),
                SADB_X_EXT_IFACE => h.iface().is_some(),
                _ => false,
            };
            assert!(some, "type {t}");
        }
    }

    /// The refusals no message can reach (the deviations): seeing one is a wrong claim.
    fn unreachable(r: Refusal) -> bool {
        matches!(
            r,
            Refusal::ExtTooShort
                | Refusal::MsgTooLong
                | Refusal::ExtUnknown
                | Refusal::SensLength
                | Refusal::SensPayload
                | Refusal::SupportedLength
                | Refusal::SupportedReserved
                | Refusal::AlgId
                | Refusal::AlgReserved
        )
    }

    /// P1-P3 over the generators' messages: any bytes up to `PFKEY_MSG_MAXSZ` are parsed
    /// without a panic to `Ok` or `EINVAL`; on `Ok` the layout (P2) and the getters (P3)
    /// hold; no unreachable check answers.
    #[test]
    fn properties_p1_p2_p3() {
        let mut oks = 0;
        let mut refusals = 0;
        for seed in SEEDS {
            let mut r = Rng(seed);
            for n in 0..5_000 {
                let m = message(&mut r, PID);
                match pfkeyv2_check(&m, PID) {
                    Ok(h) => {
                        oks += 1;
                        p2(&m, &h);
                        p3(&h);
                    }
                    Err(e) => {
                        refusals += 1;
                        assert!(!unreachable(e), "seed {seed} message {n}: {e:?}");
                        assert_eq!(pfkeyv2_parsemessage(&m, PID).err(), Some(Errno::EINVAL));
                    }
                }
            }
        }
        // Both verdicts are exercised in volume.
        assert!(
            oks > 5_000 && refusals > 5_000,
            "{oks} accepted, {refusals} refused"
        );
    }

    /// Every message the generator marks overlong is refused for that address, and an accepted
    /// message holds no address longer than the union.
    #[test]
    fn overlong_addresses_never_pass() {
        for seed in SEEDS {
            let mut r = Rng(seed);
            for n in 0..2_000 {
                let m = overlong(&mut r, PID);
                assert_eq!(
                    pfkeyv2_check(&m, PID).err(),
                    Some(Refusal::FamilyZeroSaLen),
                    "seed {seed} message {n}"
                );
                let m = message(&mut r, PID);
                let Ok(h) = pfkeyv2_check(&m, PID) else {
                    continue;
                };
                for (t, raw) in h.iter() {
                    assert!(
                        !ADDRESS_TYPES.contains(&t) || usize::from(raw[8]) <= FAMILY_ZERO_MAX,
                        "seed {seed} message {n} type {t}"
                    );
                }
            }
        }
    }

    /// Every valid message the generator makes is accepted (the generator's own check).
    #[test]
    fn generated_valid_messages_pass() {
        for seed in SEEDS {
            let mut r = Rng(seed);
            for n in 0..2_000 {
                let m = valid(&mut r, PID);
                let h = pfkeyv2_check(&m, PID);
                assert!(h.is_ok(), "seed {seed} message {n}: {:?}", h.err());
                assert_eq!(layout(&h.unwrap())[0], (0, 0, 16));
            }
        }
    }
}
/* </TESTS> */
