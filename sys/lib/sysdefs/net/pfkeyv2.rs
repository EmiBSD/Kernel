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
 *	@(#)COPYRIGHT	1.1 (NRL) January 1998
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
//! `<net/pfkeyv2.h>`: `PF_KEY` version 2 (RFC 2367 with OpenBSD's extensions), the message and
//! extension structures and the constants `ipsecctl(8)` and `isakmpd(8)` exchange with the
//! kernel's `pfkeydomain` sockets. A message is a [`SadbMsg`] followed by extensions, each a
//! multiple of 8 bytes whose first two fields are its length (in 8-byte units) and type.
//!
//! Upstream: sys/net/pfkeyv2.h @ 3ce1f3f79392
//! Upstream: sys/net/pfkeyv2.c @ 3ce1f3f79392
//! LZ: sys/net/pfkeyv2.rs@e8249449d905
//!
//! ## Deviations
//! - The structures are `#[repr(C)]` with the C's layout; a message buffer holds them at any
//!   alignment, so the PF_KEY code reads and writes them with unaligned copies.
//!
//! ## Redesign
//! - N8.0d: the header's message and extension structures (the 23 `struct sadb_*`) and its
//!   constants (`PF_KEY_V2`, `PFKEYV2_REVISION`, `_OPENBSD_IPSEC_API_VERSION`, the message
//!   types and `SADB_MAX`, the extension, SA type, SA state, algorithm, flag, identity type
//!   and flow type numbers) moved here from `bsd`'s `sys/bsd/net/pfkeyv2.rs`, gone
//!   since N8.7. Nothing was renamed and no size, offset or value changed. `SADB_X_GETSPROTO`
//!   (a mapping, not data) and the `_KERNEL` constants (`PFKEYV2_LIFETIME_*`,
//!   `PFKEYV2_IDENTITY_*`, the key, socket flag and send message numbers, which userland never
//!   sees) are the kernel's `pfkeyv2.rs`'s.
//! - Every structure is `abi_pod!` (LZ had no `AbiPod` impl for them; the message code copies
//!   them with `unsafe` unaligned reads and writes): the compile-time proof that the fields
//!   tile each one, and compile-time checks of every size, alignment and field offset, the
//!   literals the C header gives on LP64.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {
    after "sys/types.h";
    struct sadb_msg = SadbMsg;
    struct sadb_ext = SadbExt;
    struct sadb_sa = SadbSa;
    struct sadb_lifetime = SadbLifetime;
    struct sadb_address = SadbAddress;
    struct sadb_key = SadbKey;
    struct sadb_ident = SadbIdent;
    struct sadb_sens = SadbSens;
    struct sadb_prop = SadbProp;
    struct sadb_comb = SadbComb;
    struct sadb_supported = SadbSupported;
    struct sadb_alg = SadbAlg;
    struct sadb_spirange = SadbSpirange;
    struct sadb_protocol = SadbProtocol;
    struct sadb_x_policy = SadbXPolicy;
    struct sadb_x_udpencap = SadbXUdpencap;
    struct sadb_x_tag = SadbXTag;
    struct sadb_x_replay = SadbXReplay;
    struct sadb_x_rdomain = SadbXRdomain;
    struct sadb_x_tap = SadbXTap;
    struct sadb_x_counter = SadbXCounter;
    struct sadb_x_mtu = SadbXMtu;
    struct sadb_x_iface = SadbXIface;
}

/// `PF_KEY_V2`.
pub const PF_KEY_V2: u8 = 2;
/// `PFKEYV2_REVISION`.
pub const PFKEYV2_REVISION: i64 = 199806;

/// `_OPENBSD_IPSEC_API_VERSION`: this should be updated whenever the API is altered.
pub const _OPENBSD_IPSEC_API_VERSION: i32 = 2;

/// `SADB_RESERVED`.
pub const SADB_RESERVED: u8 = 0;
/// `SADB_GETSPI`.
pub const SADB_GETSPI: u8 = 1;
/// `SADB_UPDATE`.
pub const SADB_UPDATE: u8 = 2;
/// `SADB_ADD`.
pub const SADB_ADD: u8 = 3;
/// `SADB_DELETE`.
pub const SADB_DELETE: u8 = 4;
/// `SADB_GET`.
pub const SADB_GET: u8 = 5;
/// `SADB_ACQUIRE`.
pub const SADB_ACQUIRE: u8 = 6;
/// `SADB_REGISTER`.
pub const SADB_REGISTER: u8 = 7;
/// `SADB_EXPIRE`.
pub const SADB_EXPIRE: u8 = 8;
/// `SADB_FLUSH`.
pub const SADB_FLUSH: u8 = 9;
/// `SADB_DUMP`.
pub const SADB_DUMP: u8 = 10;
/// `SADB_X_PROMISC`.
pub const SADB_X_PROMISC: u8 = 11;
/// `SADB_X_ADDFLOW`.
pub const SADB_X_ADDFLOW: u8 = 12;
/// `SADB_X_DELFLOW`.
pub const SADB_X_DELFLOW: u8 = 13;
/// `SADB_X_GRPSPIS`.
pub const SADB_X_GRPSPIS: u8 = 14;
/// `SADB_X_ASKPOLICY`.
pub const SADB_X_ASKPOLICY: u8 = 15;
/// `SADB_X_SPDDUMP`.
pub const SADB_X_SPDDUMP: u8 = 16;
/// `SADB_MAX`.
pub const SADB_MAX: usize = 16;

/// `struct sadb_msg`: the message header.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbMsg {
    /// `sadb_msg_version`.
    pub sadb_msg_version: u8,
    /// `sadb_msg_type`.
    pub sadb_msg_type: u8,
    /// `sadb_msg_errno`.
    pub sadb_msg_errno: u8,
    /// `sadb_msg_satype`.
    pub sadb_msg_satype: u8,
    /// `sadb_msg_len`: in 64-bit words.
    pub sadb_msg_len: u16,
    /// `sadb_msg_reserved`.
    pub sadb_msg_reserved: u16,
    /// `sadb_msg_seq`.
    pub sadb_msg_seq: u32,
    /// `sadb_msg_pid`.
    pub sadb_msg_pid: u32,
}

crate::abi_pod!(SadbMsg {
    sadb_msg_version: u8,
    sadb_msg_type: u8,
    sadb_msg_errno: u8,
    sadb_msg_satype: u8,
    sadb_msg_len: u16,
    sadb_msg_reserved: u16,
    sadb_msg_seq: u32,
    sadb_msg_pid: u32,
});

/// `struct sadb_ext`: the header of every extension.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbExt {
    /// `sadb_ext_len`: in 64-bit words.
    pub sadb_ext_len: u16,
    /// `sadb_ext_type`.
    pub sadb_ext_type: u16,
}

crate::abi_pod!(SadbExt {
    sadb_ext_len: u16,
    sadb_ext_type: u16,
});

/// `struct sadb_sa`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbSa {
    /// `sadb_sa_len`.
    pub sadb_sa_len: u16,
    /// `sadb_sa_exttype`.
    pub sadb_sa_exttype: u16,
    /// `sadb_sa_spi`: network order.
    pub sadb_sa_spi: u32,
    /// `sadb_sa_replay`.
    pub sadb_sa_replay: u8,
    /// `sadb_sa_state`.
    pub sadb_sa_state: u8,
    /// `sadb_sa_auth`.
    pub sadb_sa_auth: u8,
    /// `sadb_sa_encrypt`.
    pub sadb_sa_encrypt: u8,
    /// `sadb_sa_flags`.
    pub sadb_sa_flags: u32,
}

crate::abi_pod!(SadbSa {
    sadb_sa_len: u16,
    sadb_sa_exttype: u16,
    sadb_sa_spi: u32,
    sadb_sa_replay: u8,
    sadb_sa_state: u8,
    sadb_sa_auth: u8,
    sadb_sa_encrypt: u8,
    sadb_sa_flags: u32,
});

/// `struct sadb_lifetime`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbLifetime {
    /// `sadb_lifetime_len`.
    pub sadb_lifetime_len: u16,
    /// `sadb_lifetime_exttype`.
    pub sadb_lifetime_exttype: u16,
    /// `sadb_lifetime_allocations`.
    pub sadb_lifetime_allocations: u32,
    /// `sadb_lifetime_bytes`.
    pub sadb_lifetime_bytes: u64,
    /// `sadb_lifetime_addtime`.
    pub sadb_lifetime_addtime: u64,
    /// `sadb_lifetime_usetime`.
    pub sadb_lifetime_usetime: u64,
}

crate::abi_pod!(SadbLifetime {
    sadb_lifetime_len: u16,
    sadb_lifetime_exttype: u16,
    sadb_lifetime_allocations: u32,
    sadb_lifetime_bytes: u64,
    sadb_lifetime_addtime: u64,
    sadb_lifetime_usetime: u64,
});

/// `struct sadb_address`: a socket address follows it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbAddress {
    /// `sadb_address_len`.
    pub sadb_address_len: u16,
    /// `sadb_address_exttype`.
    pub sadb_address_exttype: u16,
    /// `sadb_address_reserved`.
    pub sadb_address_reserved: u32,
}

crate::abi_pod!(SadbAddress {
    sadb_address_len: u16,
    sadb_address_exttype: u16,
    sadb_address_reserved: u32,
});

/// `struct sadb_key`: `sadb_key_bits` of key follow it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbKey {
    /// `sadb_key_len`.
    pub sadb_key_len: u16,
    /// `sadb_key_exttype`.
    pub sadb_key_exttype: u16,
    /// `sadb_key_bits`.
    pub sadb_key_bits: u16,
    /// `sadb_key_reserved`.
    pub sadb_key_reserved: u16,
}

crate::abi_pod!(SadbKey {
    sadb_key_len: u16,
    sadb_key_exttype: u16,
    sadb_key_bits: u16,
    sadb_key_reserved: u16,
});

/// `struct sadb_ident`: a NUL-terminated identity may follow it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbIdent {
    /// `sadb_ident_len`.
    pub sadb_ident_len: u16,
    /// `sadb_ident_exttype`.
    pub sadb_ident_exttype: u16,
    /// `sadb_ident_type`.
    pub sadb_ident_type: u16,
    /// `sadb_ident_reserved`.
    pub sadb_ident_reserved: u16,
    /// `sadb_ident_id`.
    pub sadb_ident_id: u64,
}

crate::abi_pod!(SadbIdent {
    sadb_ident_len: u16,
    sadb_ident_exttype: u16,
    sadb_ident_type: u16,
    sadb_ident_reserved: u16,
    sadb_ident_id: u64,
});

/// `struct sadb_sens`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbSens {
    /// `sadb_sens_len`.
    pub sadb_sens_len: u16,
    /// `sadb_sens_exttype`.
    pub sadb_sens_exttype: u16,
    /// `sadb_sens_dpd`.
    pub sadb_sens_dpd: u32,
    /// `sadb_sens_sens_level`.
    pub sadb_sens_sens_level: u8,
    /// `sadb_sens_sens_len`.
    pub sadb_sens_sens_len: u8,
    /// `sadb_sens_integ_level`.
    pub sadb_sens_integ_level: u8,
    /// `sadb_sens_integ_len`.
    pub sadb_sens_integ_len: u8,
    /// `sadb_sens_reserved`.
    pub sadb_sens_reserved: u32,
}

crate::abi_pod!(SadbSens {
    sadb_sens_len: u16,
    sadb_sens_exttype: u16,
    sadb_sens_dpd: u32,
    sadb_sens_sens_level: u8,
    sadb_sens_sens_len: u8,
    sadb_sens_integ_level: u8,
    sadb_sens_integ_len: u8,
    sadb_sens_reserved: u32,
});

/// `struct sadb_prop`: `sadb_comb`s follow it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbProp {
    /// `sadb_prop_len`.
    pub sadb_prop_len: u16,
    /// `sadb_prop_exttype`.
    pub sadb_prop_exttype: u16,
    /// `sadb_prop_num`.
    pub sadb_prop_num: u8,
    /// `sadb_prop_replay`.
    pub sadb_prop_replay: u8,
    /// `sadb_prop_reserved`.
    pub sadb_prop_reserved: u16,
}

crate::abi_pod!(SadbProp {
    sadb_prop_len: u16,
    sadb_prop_exttype: u16,
    sadb_prop_num: u8,
    sadb_prop_replay: u8,
    sadb_prop_reserved: u16,
});

/// `struct sadb_comb`: one proposal.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbComb {
    /// `sadb_comb_auth`.
    pub sadb_comb_auth: u8,
    /// `sadb_comb_encrypt`.
    pub sadb_comb_encrypt: u8,
    /// `sadb_comb_flags`.
    pub sadb_comb_flags: u16,
    /// `sadb_comb_auth_minbits`.
    pub sadb_comb_auth_minbits: u16,
    /// `sadb_comb_auth_maxbits`.
    pub sadb_comb_auth_maxbits: u16,
    /// `sadb_comb_encrypt_minbits`.
    pub sadb_comb_encrypt_minbits: u16,
    /// `sadb_comb_encrypt_maxbits`.
    pub sadb_comb_encrypt_maxbits: u16,
    /// `sadb_comb_reserved`.
    pub sadb_comb_reserved: u32,
    /// `sadb_comb_soft_allocations`.
    pub sadb_comb_soft_allocations: u32,
    /// `sadb_comb_hard_allocations`.
    pub sadb_comb_hard_allocations: u32,
    /// `sadb_comb_soft_bytes`.
    pub sadb_comb_soft_bytes: u64,
    /// `sadb_comb_hard_bytes`.
    pub sadb_comb_hard_bytes: u64,
    /// `sadb_comb_soft_addtime`.
    pub sadb_comb_soft_addtime: u64,
    /// `sadb_comb_hard_addtime`.
    pub sadb_comb_hard_addtime: u64,
    /// `sadb_comb_soft_usetime`.
    pub sadb_comb_soft_usetime: u64,
    /// `sadb_comb_hard_usetime`.
    pub sadb_comb_hard_usetime: u64,
}

crate::abi_pod!(SadbComb {
    sadb_comb_auth: u8,
    sadb_comb_encrypt: u8,
    sadb_comb_flags: u16,
    sadb_comb_auth_minbits: u16,
    sadb_comb_auth_maxbits: u16,
    sadb_comb_encrypt_minbits: u16,
    sadb_comb_encrypt_maxbits: u16,
    sadb_comb_reserved: u32,
    sadb_comb_soft_allocations: u32,
    sadb_comb_hard_allocations: u32,
    sadb_comb_soft_bytes: u64,
    sadb_comb_hard_bytes: u64,
    sadb_comb_soft_addtime: u64,
    sadb_comb_hard_addtime: u64,
    sadb_comb_soft_usetime: u64,
    sadb_comb_hard_usetime: u64,
});

/// `struct sadb_supported`: `sadb_alg`s follow it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbSupported {
    /// `sadb_supported_len`.
    pub sadb_supported_len: u16,
    /// `sadb_supported_exttype`.
    pub sadb_supported_exttype: u16,
    /// `sadb_supported_reserved`.
    pub sadb_supported_reserved: u32,
}

crate::abi_pod!(SadbSupported {
    sadb_supported_len: u16,
    sadb_supported_exttype: u16,
    sadb_supported_reserved: u32,
});

/// `struct sadb_alg`: one supported algorithm.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbAlg {
    /// `sadb_alg_id`.
    pub sadb_alg_id: u8,
    /// `sadb_alg_ivlen`.
    pub sadb_alg_ivlen: u8,
    /// `sadb_alg_minbits`.
    pub sadb_alg_minbits: u16,
    /// `sadb_alg_maxbits`.
    pub sadb_alg_maxbits: u16,
    /// `sadb_alg_reserved`.
    pub sadb_alg_reserved: u16,
}

crate::abi_pod!(SadbAlg {
    sadb_alg_id: u8,
    sadb_alg_ivlen: u8,
    sadb_alg_minbits: u16,
    sadb_alg_maxbits: u16,
    sadb_alg_reserved: u16,
});

/// `struct sadb_spirange`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbSpirange {
    /// `sadb_spirange_len`.
    pub sadb_spirange_len: u16,
    /// `sadb_spirange_exttype`.
    pub sadb_spirange_exttype: u16,
    /// `sadb_spirange_min`.
    pub sadb_spirange_min: u32,
    /// `sadb_spirange_max`.
    pub sadb_spirange_max: u32,
    /// `sadb_spirange_reserved`.
    pub sadb_spirange_reserved: u32,
}

crate::abi_pod!(SadbSpirange {
    sadb_spirange_len: u16,
    sadb_spirange_exttype: u16,
    sadb_spirange_min: u32,
    sadb_spirange_max: u32,
    sadb_spirange_reserved: u32,
});

/// `struct sadb_protocol`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbProtocol {
    /// `sadb_protocol_len`.
    pub sadb_protocol_len: u16,
    /// `sadb_protocol_exttype`.
    pub sadb_protocol_exttype: u16,
    /// `sadb_protocol_proto`.
    pub sadb_protocol_proto: u8,
    /// `sadb_protocol_direction`.
    pub sadb_protocol_direction: u8,
    /// `sadb_protocol_flags`.
    pub sadb_protocol_flags: u8,
    /// `sadb_protocol_reserved2`.
    pub sadb_protocol_reserved2: u8,
}

crate::abi_pod!(SadbProtocol {
    sadb_protocol_len: u16,
    sadb_protocol_exttype: u16,
    sadb_protocol_proto: u8,
    sadb_protocol_direction: u8,
    sadb_protocol_flags: u8,
    sadb_protocol_reserved2: u8,
});

/// `struct sadb_x_policy`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbXPolicy {
    /// `sadb_x_policy_len`.
    pub sadb_x_policy_len: u16,
    /// `sadb_x_policy_exttype`.
    pub sadb_x_policy_exttype: u16,
    /// `sadb_x_policy_seq`.
    pub sadb_x_policy_seq: u32,
}

crate::abi_pod!(SadbXPolicy {
    sadb_x_policy_len: u16,
    sadb_x_policy_exttype: u16,
    sadb_x_policy_seq: u32,
});

/// `struct sadb_x_udpencap`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbXUdpencap {
    /// `sadb_x_udpencap_len`.
    pub sadb_x_udpencap_len: u16,
    /// `sadb_x_udpencap_exttype`.
    pub sadb_x_udpencap_exttype: u16,
    /// `sadb_x_udpencap_port`.
    pub sadb_x_udpencap_port: u16,
    /// `sadb_x_udpencap_reserved`.
    pub sadb_x_udpencap_reserved: u16,
}

crate::abi_pod!(SadbXUdpencap {
    sadb_x_udpencap_len: u16,
    sadb_x_udpencap_exttype: u16,
    sadb_x_udpencap_port: u16,
    sadb_x_udpencap_reserved: u16,
});

/// `struct sadb_x_tag`: the tag name follows it.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbXTag {
    /// `sadb_x_tag_len`.
    pub sadb_x_tag_len: u16,
    /// `sadb_x_tag_exttype`.
    pub sadb_x_tag_exttype: u16,
    /// `sadb_x_tag_taglen`.
    pub sadb_x_tag_taglen: u32,
}

crate::abi_pod!(SadbXTag {
    sadb_x_tag_len: u16,
    sadb_x_tag_exttype: u16,
    sadb_x_tag_taglen: u32,
});

/// `struct sadb_x_replay`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbXReplay {
    /// `sadb_x_replay_len`.
    pub sadb_x_replay_len: u16,
    /// `sadb_x_replay_exttype`.
    pub sadb_x_replay_exttype: u16,
    /// `sadb_x_replay_reserved`.
    pub sadb_x_replay_reserved: u32,
    /// `sadb_x_replay_count`.
    pub sadb_x_replay_count: u64,
}

crate::abi_pod!(SadbXReplay {
    sadb_x_replay_len: u16,
    sadb_x_replay_exttype: u16,
    sadb_x_replay_reserved: u32,
    sadb_x_replay_count: u64,
});

/// `struct sadb_x_rdomain`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbXRdomain {
    /// `sadb_x_rdomain_len`.
    pub sadb_x_rdomain_len: u16,
    /// `sadb_x_rdomain_exttype`.
    pub sadb_x_rdomain_exttype: u16,
    /// `sadb_x_rdomain_dom1`.
    pub sadb_x_rdomain_dom1: u16,
    /// `sadb_x_rdomain_dom2`.
    pub sadb_x_rdomain_dom2: u16,
}

crate::abi_pod!(SadbXRdomain {
    sadb_x_rdomain_len: u16,
    sadb_x_rdomain_exttype: u16,
    sadb_x_rdomain_dom1: u16,
    sadb_x_rdomain_dom2: u16,
});

/// `struct sadb_x_tap`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbXTap {
    /// `sadb_x_tap_len`.
    pub sadb_x_tap_len: u16,
    /// `sadb_x_tap_exttype`.
    pub sadb_x_tap_exttype: u16,
    /// `sadb_x_tap_unit`.
    pub sadb_x_tap_unit: u32,
}

crate::abi_pod!(SadbXTap {
    sadb_x_tap_len: u16,
    sadb_x_tap_exttype: u16,
    sadb_x_tap_unit: u32,
});

/// `struct sadb_x_counter`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbXCounter {
    /// `sadb_x_counter_len`.
    pub sadb_x_counter_len: u16,
    /// `sadb_x_counter_exttype`.
    pub sadb_x_counter_exttype: u16,
    /// `sadb_x_counter_pad`.
    pub sadb_x_counter_pad: u32,
    /// Input IPsec packets.
    pub sadb_x_counter_ipackets: u64,
    /// Output IPsec packets.
    pub sadb_x_counter_opackets: u64,
    /// Input bytes.
    pub sadb_x_counter_ibytes: u64,
    /// Output bytes.
    pub sadb_x_counter_obytes: u64,
    /// Dropped on input.
    pub sadb_x_counter_idrops: u64,
    /// Dropped on output.
    pub sadb_x_counter_odrops: u64,
    /// Input bytes, decompressed.
    pub sadb_x_counter_idecompbytes: u64,
    /// Output bytes, uncompressed.
    pub sadb_x_counter_ouncompbytes: u64,
}

crate::abi_pod!(SadbXCounter {
    sadb_x_counter_len: u16,
    sadb_x_counter_exttype: u16,
    sadb_x_counter_pad: u32,
    sadb_x_counter_ipackets: u64,
    sadb_x_counter_opackets: u64,
    sadb_x_counter_ibytes: u64,
    sadb_x_counter_obytes: u64,
    sadb_x_counter_idrops: u64,
    sadb_x_counter_odrops: u64,
    sadb_x_counter_idecompbytes: u64,
    sadb_x_counter_ouncompbytes: u64,
});

/// `struct sadb_x_mtu`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbXMtu {
    /// `sadb_x_mtu_len`.
    pub sadb_x_mtu_len: u16,
    /// `sadb_x_mtu_exttype`.
    pub sadb_x_mtu_exttype: u16,
    /// `sadb_x_mtu_mtu`.
    pub sadb_x_mtu_mtu: u32,
}

crate::abi_pod!(SadbXMtu {
    sadb_x_mtu_len: u16,
    sadb_x_mtu_exttype: u16,
    sadb_x_mtu_mtu: u32,
});

/// `struct sadb_x_iface`.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SadbXIface {
    /// `sadb_x_iface_len`.
    pub sadb_x_iface_len: u16,
    /// `sadb_x_iface_exttype`.
    pub sadb_x_iface_exttype: u16,
    /// `sadb_x_iface_unit`.
    pub sadb_x_iface_unit: u32,
    /// `sadb_x_iface_direction`.
    pub sadb_x_iface_direction: u8,
    /// `sadb_x_iface_reserved`.
    pub sadb_x_iface_reserved: [u8; 7],
}

crate::abi_pod!(SadbXIface {
    sadb_x_iface_len: u16,
    sadb_x_iface_exttype: u16,
    sadb_x_iface_unit: u32,
    sadb_x_iface_direction: u8,
    sadb_x_iface_reserved: [u8; 7],
});

/// `SADB_EXT_RESERVED`.
pub const SADB_EXT_RESERVED: u16 = 0;
/// `SADB_EXT_SA`.
pub const SADB_EXT_SA: u16 = 1;
/// `SADB_EXT_LIFETIME_CURRENT`.
pub const SADB_EXT_LIFETIME_CURRENT: u16 = 2;
/// `SADB_EXT_LIFETIME_HARD`.
pub const SADB_EXT_LIFETIME_HARD: u16 = 3;
/// `SADB_EXT_LIFETIME_SOFT`.
pub const SADB_EXT_LIFETIME_SOFT: u16 = 4;
/// `SADB_EXT_ADDRESS_SRC`.
pub const SADB_EXT_ADDRESS_SRC: u16 = 5;
/// `SADB_EXT_ADDRESS_DST`.
pub const SADB_EXT_ADDRESS_DST: u16 = 6;
/// `SADB_EXT_ADDRESS_PROXY`.
pub const SADB_EXT_ADDRESS_PROXY: u16 = 7;
/// `SADB_EXT_KEY_AUTH`.
pub const SADB_EXT_KEY_AUTH: u16 = 8;
/// `SADB_EXT_KEY_ENCRYPT`.
pub const SADB_EXT_KEY_ENCRYPT: u16 = 9;
/// `SADB_EXT_IDENTITY_SRC`.
pub const SADB_EXT_IDENTITY_SRC: u16 = 10;
/// `SADB_EXT_IDENTITY_DST`.
pub const SADB_EXT_IDENTITY_DST: u16 = 11;
/// `SADB_EXT_SENSITIVITY`.
pub const SADB_EXT_SENSITIVITY: u16 = 12;
/// `SADB_EXT_PROPOSAL`.
pub const SADB_EXT_PROPOSAL: u16 = 13;
/// `SADB_EXT_SUPPORTED_AUTH`.
pub const SADB_EXT_SUPPORTED_AUTH: u16 = 14;
/// `SADB_EXT_SUPPORTED_ENCRYPT`.
pub const SADB_EXT_SUPPORTED_ENCRYPT: u16 = 15;
/// `SADB_EXT_SPIRANGE`.
pub const SADB_EXT_SPIRANGE: u16 = 16;
/// `SADB_X_EXT_SRC_MASK`.
pub const SADB_X_EXT_SRC_MASK: u16 = 17;
/// `SADB_X_EXT_DST_MASK`.
pub const SADB_X_EXT_DST_MASK: u16 = 18;
/// `SADB_X_EXT_PROTOCOL`.
pub const SADB_X_EXT_PROTOCOL: u16 = 19;
/// `SADB_X_EXT_FLOW_TYPE`.
pub const SADB_X_EXT_FLOW_TYPE: u16 = 20;
/// `SADB_X_EXT_SRC_FLOW`.
pub const SADB_X_EXT_SRC_FLOW: u16 = 21;
/// `SADB_X_EXT_DST_FLOW`.
pub const SADB_X_EXT_DST_FLOW: u16 = 22;
/// `SADB_X_EXT_SA2`.
pub const SADB_X_EXT_SA2: u16 = 23;
/// `SADB_X_EXT_DST2`.
pub const SADB_X_EXT_DST2: u16 = 24;
/// `SADB_X_EXT_POLICY`.
pub const SADB_X_EXT_POLICY: u16 = 25;
/// `SADB_X_EXT_LOCAL_CREDENTIALS`.
pub const SADB_X_EXT_LOCAL_CREDENTIALS: u16 = 26;
/// `SADB_X_EXT_REMOTE_CREDENTIALS`.
pub const SADB_X_EXT_REMOTE_CREDENTIALS: u16 = 27;
/// `SADB_X_EXT_LOCAL_AUTH`.
pub const SADB_X_EXT_LOCAL_AUTH: u16 = 28;
/// `SADB_X_EXT_REMOTE_AUTH`.
pub const SADB_X_EXT_REMOTE_AUTH: u16 = 29;
/// `SADB_X_EXT_SUPPORTED_COMP`.
pub const SADB_X_EXT_SUPPORTED_COMP: u16 = 30;
/// `SADB_X_EXT_UDPENCAP`.
pub const SADB_X_EXT_UDPENCAP: u16 = 31;
/// `SADB_X_EXT_LIFETIME_LASTUSE`.
pub const SADB_X_EXT_LIFETIME_LASTUSE: u16 = 32;
/// `SADB_X_EXT_TAG`.
pub const SADB_X_EXT_TAG: u16 = 33;
/// `SADB_X_EXT_TAP`.
pub const SADB_X_EXT_TAP: u16 = 34;
/// `SADB_X_EXT_SATYPE2`.
pub const SADB_X_EXT_SATYPE2: u16 = 35;
/// `SADB_X_EXT_COUNTER`.
pub const SADB_X_EXT_COUNTER: u16 = 36;
/// `SADB_X_EXT_RDOMAIN`.
pub const SADB_X_EXT_RDOMAIN: u16 = 37;
/// `SADB_X_EXT_MTU`.
pub const SADB_X_EXT_MTU: u16 = 38;
/// `SADB_X_EXT_REPLAY`.
pub const SADB_X_EXT_REPLAY: u16 = 39;
/// `SADB_X_EXT_IFACE`.
pub const SADB_X_EXT_IFACE: u16 = 40;
/// `SADB_EXT_MAX`.
pub const SADB_EXT_MAX: usize = 40;

// Fix pfkeyv2.c struct pfkeyv2_socket if SATYPE_MAX > 31

/// `SADB_SATYPE_UNSPEC`.
pub const SADB_SATYPE_UNSPEC: u8 = 0;
/// `SADB_SATYPE_AH`.
pub const SADB_SATYPE_AH: u8 = 1;
/// `SADB_SATYPE_ESP`.
pub const SADB_SATYPE_ESP: u8 = 2;
/// `SADB_SATYPE_RSVP`.
pub const SADB_SATYPE_RSVP: u8 = 3;
/// `SADB_SATYPE_OSPFV2`.
pub const SADB_SATYPE_OSPFV2: u8 = 4;
/// `SADB_SATYPE_RIPV2`.
pub const SADB_SATYPE_RIPV2: u8 = 5;
/// `SADB_SATYPE_MIP`.
pub const SADB_SATYPE_MIP: u8 = 6;
/// `SADB_X_SATYPE_IPIP`.
pub const SADB_X_SATYPE_IPIP: u8 = 7;
/// `SADB_X_SATYPE_TCPSIGNATURE`.
pub const SADB_X_SATYPE_TCPSIGNATURE: u8 = 8;
/// `SADB_X_SATYPE_IPCOMP`.
pub const SADB_X_SATYPE_IPCOMP: u8 = 9;
/// `SADB_SATYPE_MAX`.
pub const SADB_SATYPE_MAX: u8 = 9;

/// `SADB_SASTATE_LARVAL`.
pub const SADB_SASTATE_LARVAL: u8 = 0;
/// `SADB_SASTATE_MATURE`.
pub const SADB_SASTATE_MATURE: u8 = 1;
/// `SADB_SASTATE_DYING`.
pub const SADB_SASTATE_DYING: u8 = 2;
/// `SADB_SASTATE_DEAD`.
pub const SADB_SASTATE_DEAD: u8 = 3;
/// `SADB_SASTATE_MAX`.
pub const SADB_SASTATE_MAX: u8 = 3;

/// `SADB_AALG_NONE`.
pub const SADB_AALG_NONE: u8 = 0;
/// `SADB_AALG_MD5HMAC`.
pub const SADB_AALG_MD5HMAC: u8 = 2;
/// `SADB_AALG_SHA1HMAC`.
pub const SADB_AALG_SHA1HMAC: u8 = 3;
/// `SADB_X_AALG_SHA2_256`.
pub const SADB_X_AALG_SHA2_256: u8 = 5;
/// `SADB_X_AALG_SHA2_384`.
pub const SADB_X_AALG_SHA2_384: u8 = 6;
/// `SADB_X_AALG_SHA2_512`.
pub const SADB_X_AALG_SHA2_512: u8 = 7;
/// `SADB_X_AALG_RIPEMD160HMAC`.
pub const SADB_X_AALG_RIPEMD160HMAC: u8 = 8;
/// `SADB_X_AALG_AES128GMAC`.
pub const SADB_X_AALG_AES128GMAC: u8 = 9;
/// `SADB_X_AALG_AES192GMAC`.
pub const SADB_X_AALG_AES192GMAC: u8 = 10;
/// `SADB_X_AALG_AES256GMAC`.
pub const SADB_X_AALG_AES256GMAC: u8 = 11;
/// `SADB_X_AALG_CHACHA20POLY1305`.
pub const SADB_X_AALG_CHACHA20POLY1305: u8 = 12;
/// `SADB_AALG_MAX`.
pub const SADB_AALG_MAX: u8 = 12;

/// `SADB_EALG_NONE`.
pub const SADB_EALG_NONE: u8 = 0;
/// `SADB_EALG_3DESCBC`.
pub const SADB_EALG_3DESCBC: u8 = 3;
/// `SADB_X_EALG_CAST`.
pub const SADB_X_EALG_CAST: u8 = 6;
/// `SADB_X_EALG_BLF`.
pub const SADB_X_EALG_BLF: u8 = 7;
/// `SADB_EALG_NULL`.
pub const SADB_EALG_NULL: u8 = 11;
/// `SADB_X_EALG_AES`.
pub const SADB_X_EALG_AES: u8 = 12;
/// `SADB_X_EALG_AESCTR`.
pub const SADB_X_EALG_AESCTR: u8 = 13;
/// `SADB_X_EALG_AESGCM8`.
pub const SADB_X_EALG_AESGCM8: u8 = 18;
/// `SADB_X_EALG_AESGCM12`.
pub const SADB_X_EALG_AESGCM12: u8 = 19;
/// `SADB_X_EALG_AESGCM16`.
pub const SADB_X_EALG_AESGCM16: u8 = 20;
/// `SADB_X_EALG_AESGMAC`.
pub const SADB_X_EALG_AESGMAC: u8 = 21;
/// `SADB_X_EALG_CHACHA20POLY1305`.
pub const SADB_X_EALG_CHACHA20POLY1305: u8 = 22;
/// `SADB_EALG_MAX`.
pub const SADB_EALG_MAX: u8 = 22;

/// `SADB_X_CALG_NONE`.
pub const SADB_X_CALG_NONE: u8 = 0;
/// `SADB_X_CALG_OUI`.
pub const SADB_X_CALG_OUI: u8 = 1;
/// `SADB_X_CALG_DEFLATE`.
pub const SADB_X_CALG_DEFLATE: u8 = 2;
/// `SADB_X_CALG_MAX`.
pub const SADB_X_CALG_MAX: u8 = 2;

/// `SADB_SAFLAGS_PFS`: perfect forward secrecy.
pub const SADB_SAFLAGS_PFS: u32 = 0x001;
/// `SADB_X_SAFLAGS_TUNNEL`: force tunneling.
pub const SADB_X_SAFLAGS_TUNNEL: u32 = 0x004;
/// `SADB_X_SAFLAGS_CHAINDEL`: delete whole SA chain.
pub const SADB_X_SAFLAGS_CHAINDEL: u32 = 0x008;
/// `SADB_X_SAFLAGS_UDPENCAP`: ESP in UDP.
pub const SADB_X_SAFLAGS_UDPENCAP: u32 = 0x200;
/// `SADB_X_SAFLAGS_ESN`: Extended Sequence Number.
pub const SADB_X_SAFLAGS_ESN: u32 = 0x400;

/// `SADB_X_POLICYFLAGS_POLICY`: this is a static policy.
pub const SADB_X_POLICYFLAGS_POLICY: u8 = 0x0001;

/// `SADB_IDENTTYPE_RESERVED`.
pub const SADB_IDENTTYPE_RESERVED: u16 = 0;
/// `SADB_IDENTTYPE_PREFIX`.
pub const SADB_IDENTTYPE_PREFIX: u16 = 1;
/// `SADB_IDENTTYPE_FQDN`.
pub const SADB_IDENTTYPE_FQDN: u16 = 2;
/// `SADB_IDENTTYPE_USERFQDN`.
pub const SADB_IDENTTYPE_USERFQDN: u16 = 3;
/// `SADB_IDENTTYPE_ASN1_DN`.
pub const SADB_IDENTTYPE_ASN1_DN: u16 = 4;
/// `SADB_IDENTTYPE_MAX`.
pub const SADB_IDENTTYPE_MAX: u16 = 4;

/// `SADB_KEY_FLAGS_MAX`.
pub const SADB_KEY_FLAGS_MAX: u32 = 0;

/// `SADB_X_FLOW_TYPE_USE`.
pub const SADB_X_FLOW_TYPE_USE: u8 = 1;
/// `SADB_X_FLOW_TYPE_ACQUIRE`.
pub const SADB_X_FLOW_TYPE_ACQUIRE: u8 = 2;
/// `SADB_X_FLOW_TYPE_REQUIRE`.
pub const SADB_X_FLOW_TYPE_REQUIRE: u8 = 3;
/// `SADB_X_FLOW_TYPE_BYPASS`.
pub const SADB_X_FLOW_TYPE_BYPASS: u8 = 4;
/// `SADB_X_FLOW_TYPE_DENY`.
pub const SADB_X_FLOW_TYPE_DENY: u8 = 5;
/// `SADB_X_FLOW_TYPE_DONTACQ`.
pub const SADB_X_FLOW_TYPE_DONTACQ: u8 = 6;

// The layouts of `<net/pfkeyv2.h>` on LP64 (amd64 and arm64 alike).
const _: () = {
    use core::mem::{align_of, offset_of, size_of};

    assert!(size_of::<SadbMsg>() == 16 && align_of::<SadbMsg>() == 4);
    assert!(offset_of!(SadbMsg, sadb_msg_version) == 0);
    assert!(offset_of!(SadbMsg, sadb_msg_type) == 1);
    assert!(offset_of!(SadbMsg, sadb_msg_errno) == 2);
    assert!(offset_of!(SadbMsg, sadb_msg_satype) == 3);
    assert!(offset_of!(SadbMsg, sadb_msg_len) == 4);
    assert!(offset_of!(SadbMsg, sadb_msg_reserved) == 6);
    assert!(offset_of!(SadbMsg, sadb_msg_seq) == 8);
    assert!(offset_of!(SadbMsg, sadb_msg_pid) == 12);

    assert!(size_of::<SadbExt>() == 4 && align_of::<SadbExt>() == 2);
    assert!(offset_of!(SadbExt, sadb_ext_len) == 0);
    assert!(offset_of!(SadbExt, sadb_ext_type) == 2);

    assert!(size_of::<SadbSa>() == 16 && align_of::<SadbSa>() == 4);
    assert!(offset_of!(SadbSa, sadb_sa_len) == 0);
    assert!(offset_of!(SadbSa, sadb_sa_exttype) == 2);
    assert!(offset_of!(SadbSa, sadb_sa_spi) == 4);
    assert!(offset_of!(SadbSa, sadb_sa_replay) == 8);
    assert!(offset_of!(SadbSa, sadb_sa_state) == 9);
    assert!(offset_of!(SadbSa, sadb_sa_auth) == 10);
    assert!(offset_of!(SadbSa, sadb_sa_encrypt) == 11);
    assert!(offset_of!(SadbSa, sadb_sa_flags) == 12);

    assert!(size_of::<SadbLifetime>() == 32 && align_of::<SadbLifetime>() == 8);
    assert!(offset_of!(SadbLifetime, sadb_lifetime_len) == 0);
    assert!(offset_of!(SadbLifetime, sadb_lifetime_exttype) == 2);
    assert!(offset_of!(SadbLifetime, sadb_lifetime_allocations) == 4);
    assert!(offset_of!(SadbLifetime, sadb_lifetime_bytes) == 8);
    assert!(offset_of!(SadbLifetime, sadb_lifetime_addtime) == 16);
    assert!(offset_of!(SadbLifetime, sadb_lifetime_usetime) == 24);

    assert!(size_of::<SadbAddress>() == 8 && align_of::<SadbAddress>() == 4);
    assert!(offset_of!(SadbAddress, sadb_address_len) == 0);
    assert!(offset_of!(SadbAddress, sadb_address_exttype) == 2);
    assert!(offset_of!(SadbAddress, sadb_address_reserved) == 4);

    assert!(size_of::<SadbKey>() == 8 && align_of::<SadbKey>() == 2);
    assert!(offset_of!(SadbKey, sadb_key_len) == 0);
    assert!(offset_of!(SadbKey, sadb_key_exttype) == 2);
    assert!(offset_of!(SadbKey, sadb_key_bits) == 4);
    assert!(offset_of!(SadbKey, sadb_key_reserved) == 6);

    assert!(size_of::<SadbIdent>() == 16 && align_of::<SadbIdent>() == 8);
    assert!(offset_of!(SadbIdent, sadb_ident_len) == 0);
    assert!(offset_of!(SadbIdent, sadb_ident_exttype) == 2);
    assert!(offset_of!(SadbIdent, sadb_ident_type) == 4);
    assert!(offset_of!(SadbIdent, sadb_ident_reserved) == 6);
    assert!(offset_of!(SadbIdent, sadb_ident_id) == 8);

    assert!(size_of::<SadbSens>() == 16 && align_of::<SadbSens>() == 4);
    assert!(offset_of!(SadbSens, sadb_sens_len) == 0);
    assert!(offset_of!(SadbSens, sadb_sens_exttype) == 2);
    assert!(offset_of!(SadbSens, sadb_sens_dpd) == 4);
    assert!(offset_of!(SadbSens, sadb_sens_sens_level) == 8);
    assert!(offset_of!(SadbSens, sadb_sens_sens_len) == 9);
    assert!(offset_of!(SadbSens, sadb_sens_integ_level) == 10);
    assert!(offset_of!(SadbSens, sadb_sens_integ_len) == 11);
    assert!(offset_of!(SadbSens, sadb_sens_reserved) == 12);

    assert!(size_of::<SadbProp>() == 8 && align_of::<SadbProp>() == 2);
    assert!(offset_of!(SadbProp, sadb_prop_len) == 0);
    assert!(offset_of!(SadbProp, sadb_prop_exttype) == 2);
    assert!(offset_of!(SadbProp, sadb_prop_num) == 4);
    assert!(offset_of!(SadbProp, sadb_prop_replay) == 5);
    assert!(offset_of!(SadbProp, sadb_prop_reserved) == 6);

    assert!(size_of::<SadbComb>() == 72 && align_of::<SadbComb>() == 8);
    assert!(offset_of!(SadbComb, sadb_comb_auth) == 0);
    assert!(offset_of!(SadbComb, sadb_comb_encrypt) == 1);
    assert!(offset_of!(SadbComb, sadb_comb_flags) == 2);
    assert!(offset_of!(SadbComb, sadb_comb_auth_minbits) == 4);
    assert!(offset_of!(SadbComb, sadb_comb_auth_maxbits) == 6);
    assert!(offset_of!(SadbComb, sadb_comb_encrypt_minbits) == 8);
    assert!(offset_of!(SadbComb, sadb_comb_encrypt_maxbits) == 10);
    assert!(offset_of!(SadbComb, sadb_comb_reserved) == 12);
    assert!(offset_of!(SadbComb, sadb_comb_soft_allocations) == 16);
    assert!(offset_of!(SadbComb, sadb_comb_hard_allocations) == 20);
    assert!(offset_of!(SadbComb, sadb_comb_soft_bytes) == 24);
    assert!(offset_of!(SadbComb, sadb_comb_hard_bytes) == 32);
    assert!(offset_of!(SadbComb, sadb_comb_soft_addtime) == 40);
    assert!(offset_of!(SadbComb, sadb_comb_hard_addtime) == 48);
    assert!(offset_of!(SadbComb, sadb_comb_soft_usetime) == 56);
    assert!(offset_of!(SadbComb, sadb_comb_hard_usetime) == 64);

    assert!(size_of::<SadbSupported>() == 8 && align_of::<SadbSupported>() == 4);
    assert!(offset_of!(SadbSupported, sadb_supported_len) == 0);
    assert!(offset_of!(SadbSupported, sadb_supported_exttype) == 2);
    assert!(offset_of!(SadbSupported, sadb_supported_reserved) == 4);

    assert!(size_of::<SadbAlg>() == 8 && align_of::<SadbAlg>() == 2);
    assert!(offset_of!(SadbAlg, sadb_alg_id) == 0);
    assert!(offset_of!(SadbAlg, sadb_alg_ivlen) == 1);
    assert!(offset_of!(SadbAlg, sadb_alg_minbits) == 2);
    assert!(offset_of!(SadbAlg, sadb_alg_maxbits) == 4);
    assert!(offset_of!(SadbAlg, sadb_alg_reserved) == 6);

    assert!(size_of::<SadbSpirange>() == 16 && align_of::<SadbSpirange>() == 4);
    assert!(offset_of!(SadbSpirange, sadb_spirange_len) == 0);
    assert!(offset_of!(SadbSpirange, sadb_spirange_exttype) == 2);
    assert!(offset_of!(SadbSpirange, sadb_spirange_min) == 4);
    assert!(offset_of!(SadbSpirange, sadb_spirange_max) == 8);
    assert!(offset_of!(SadbSpirange, sadb_spirange_reserved) == 12);

    assert!(size_of::<SadbProtocol>() == 8 && align_of::<SadbProtocol>() == 2);
    assert!(offset_of!(SadbProtocol, sadb_protocol_len) == 0);
    assert!(offset_of!(SadbProtocol, sadb_protocol_exttype) == 2);
    assert!(offset_of!(SadbProtocol, sadb_protocol_proto) == 4);
    assert!(offset_of!(SadbProtocol, sadb_protocol_direction) == 5);
    assert!(offset_of!(SadbProtocol, sadb_protocol_flags) == 6);
    assert!(offset_of!(SadbProtocol, sadb_protocol_reserved2) == 7);

    assert!(size_of::<SadbXPolicy>() == 8 && align_of::<SadbXPolicy>() == 4);
    assert!(offset_of!(SadbXPolicy, sadb_x_policy_len) == 0);
    assert!(offset_of!(SadbXPolicy, sadb_x_policy_exttype) == 2);
    assert!(offset_of!(SadbXPolicy, sadb_x_policy_seq) == 4);

    assert!(size_of::<SadbXUdpencap>() == 8 && align_of::<SadbXUdpencap>() == 2);
    assert!(offset_of!(SadbXUdpencap, sadb_x_udpencap_len) == 0);
    assert!(offset_of!(SadbXUdpencap, sadb_x_udpencap_exttype) == 2);
    assert!(offset_of!(SadbXUdpencap, sadb_x_udpencap_port) == 4);
    assert!(offset_of!(SadbXUdpencap, sadb_x_udpencap_reserved) == 6);

    assert!(size_of::<SadbXTag>() == 8 && align_of::<SadbXTag>() == 4);
    assert!(offset_of!(SadbXTag, sadb_x_tag_len) == 0);
    assert!(offset_of!(SadbXTag, sadb_x_tag_exttype) == 2);
    assert!(offset_of!(SadbXTag, sadb_x_tag_taglen) == 4);

    assert!(size_of::<SadbXReplay>() == 16 && align_of::<SadbXReplay>() == 8);
    assert!(offset_of!(SadbXReplay, sadb_x_replay_len) == 0);
    assert!(offset_of!(SadbXReplay, sadb_x_replay_exttype) == 2);
    assert!(offset_of!(SadbXReplay, sadb_x_replay_reserved) == 4);
    assert!(offset_of!(SadbXReplay, sadb_x_replay_count) == 8);

    assert!(size_of::<SadbXRdomain>() == 8 && align_of::<SadbXRdomain>() == 2);
    assert!(offset_of!(SadbXRdomain, sadb_x_rdomain_len) == 0);
    assert!(offset_of!(SadbXRdomain, sadb_x_rdomain_exttype) == 2);
    assert!(offset_of!(SadbXRdomain, sadb_x_rdomain_dom1) == 4);
    assert!(offset_of!(SadbXRdomain, sadb_x_rdomain_dom2) == 6);

    assert!(size_of::<SadbXTap>() == 8 && align_of::<SadbXTap>() == 4);
    assert!(offset_of!(SadbXTap, sadb_x_tap_len) == 0);
    assert!(offset_of!(SadbXTap, sadb_x_tap_exttype) == 2);
    assert!(offset_of!(SadbXTap, sadb_x_tap_unit) == 4);

    assert!(size_of::<SadbXCounter>() == 72 && align_of::<SadbXCounter>() == 8);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_len) == 0);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_exttype) == 2);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_pad) == 4);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_ipackets) == 8);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_opackets) == 16);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_ibytes) == 24);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_obytes) == 32);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_idrops) == 40);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_odrops) == 48);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_idecompbytes) == 56);
    assert!(offset_of!(SadbXCounter, sadb_x_counter_ouncompbytes) == 64);

    assert!(size_of::<SadbXMtu>() == 8 && align_of::<SadbXMtu>() == 4);
    assert!(offset_of!(SadbXMtu, sadb_x_mtu_len) == 0);
    assert!(offset_of!(SadbXMtu, sadb_x_mtu_exttype) == 2);
    assert!(offset_of!(SadbXMtu, sadb_x_mtu_mtu) == 4);

    assert!(size_of::<SadbXIface>() == 16 && align_of::<SadbXIface>() == 4);
    assert!(offset_of!(SadbXIface, sadb_x_iface_len) == 0);
    assert!(offset_of!(SadbXIface, sadb_x_iface_exttype) == 2);
    assert!(offset_of!(SadbXIface, sadb_x_iface_unit) == 4);
    assert!(offset_of!(SadbXIface, sadb_x_iface_direction) == 8);
    assert!(offset_of!(SadbXIface, sadb_x_iface_reserved) == 9);
};
/* </CODE> */
