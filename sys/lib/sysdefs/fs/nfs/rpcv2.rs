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
 * Copyright (c) 1989, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * Rick Macklem at The University of Guelph.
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
 *	@(#)rpcv2.h	8.2 (Berkeley) 3/30/95
 */
/* </LICENSES> */

/* <CODE> */
//! `<nfs/rpcv2.h>`: definitions for Sun RPC version 2, from "RPC: Remote Procedure Call
//! Protocol Specification" (RFC 1057): the message, authentication and reply constants and the
//! MOUNT program's numbers. An installed header (`/usr/include/nfs/rpcv2.h`), so its image is
//! `hal`'s (N6.7a0, D-10), beside the other headers userland reads.
//!
//! Upstream: sys/nfs/rpcv2.h @ 3ce1f3f79392
//! LZ: sys/nfs/rpcv2.rs@3c62ede68802
//!
//! ## Deviations
//! - None: constants only. They are `u32` (the XDR words they become through
//!   `txdr_unsigned`), the sizes `usize`.
//!
//! ## Redesign
//! - LZ's `bsd` module `sys/nfs/rpcv2.rs` -> `sysdefs::fs::nfs::rpcv2`, unchanged constants, so
//!   that the kernel's nfs client (`kernel::fs::nfs`) and `bsd`'s server name one copy; `bsd`'s
//!   `nfs::rpcv2` re-exports this module.
//! - N9.0.7: `c_abi!` binds every public item to its C name, and `crate::check` holds its value
//!   or layout to the header's in every build.

crate::c_abi! {}

/// `RPC_VER2`: version number.
pub const RPC_VER2: u32 = 2;

/// `RPCAUTH_NULL`: authentication flavours.
pub const RPCAUTH_NULL: u32 = 0;
/// `RPCAUTH_UNIX`.
pub const RPCAUTH_UNIX: u32 = 1;
/// `RPCAUTH_SHORT`.
pub const RPCAUTH_SHORT: u32 = 2;
/// `RPCAUTH_KERB4`.
pub const RPCAUTH_KERB4: u32 = 4;
/// `RPCAUTH_MAXSIZ`.
pub const RPCAUTH_MAXSIZ: usize = 400;
/// `RPCVERF_MAXSIZ`: for Kerb, can actually be 400.
pub const RPCVERF_MAXSIZ: usize = 12;
/// `RPCAUTH_UNIXGIDS`.
pub const RPCAUTH_UNIXGIDS: usize = 16;

/// `RPCAKN_FULLNAME`: constants associated with authentication flavours.
pub const RPCAKN_FULLNAME: u32 = 0;
/// `RPCAKN_NICKNAME`.
pub const RPCAKN_NICKNAME: u32 = 1;

/// `RPC_CALL`: RPC constants.
pub const RPC_CALL: u32 = 0;
/// `RPC_REPLY`.
pub const RPC_REPLY: u32 = 1;
/// `RPC_MSGACCEPTED`.
pub const RPC_MSGACCEPTED: u32 = 0;
/// `RPC_MSGDENIED`.
pub const RPC_MSGDENIED: u32 = 1;
/// `RPC_PROGUNAVAIL`.
pub const RPC_PROGUNAVAIL: u32 = 1;
/// `RPC_PROGMISMATCH`.
pub const RPC_PROGMISMATCH: u32 = 2;
/// `RPC_PROCUNAVAIL`.
pub const RPC_PROCUNAVAIL: u32 = 3;
/// `RPC_GARBAGE`: I like this one.
pub const RPC_GARBAGE: u32 = 4;
/// `RPC_MISMATCH`.
pub const RPC_MISMATCH: u32 = 0;
/// `RPC_AUTHERR`.
pub const RPC_AUTHERR: u32 = 1;

/// `AUTH_BADCRED`: authentication failures.
pub const AUTH_BADCRED: u32 = 1;
/// `AUTH_REJECTCRED`.
pub const AUTH_REJECTCRED: u32 = 2;
/// `AUTH_BADVERF`.
pub const AUTH_BADVERF: u32 = 3;
/// `AUTH_REJECTVERF`.
pub const AUTH_REJECTVERF: u32 = 4;
/// `AUTH_TOOWEAK`: give em wheaties.
pub const AUTH_TOOWEAK: u32 = 5;

/// `RPC_SIZ`: sizes of RPC header parts.
pub const RPC_SIZ: usize = 24;
/// `RPC_REPLYSIZ`.
pub const RPC_REPLYSIZ: usize = 28;

/// `RPCPROG_MNT`: RPC program definitions.
pub const RPCPROG_MNT: u32 = 100005;
/// `RPCMNT_VER1`.
pub const RPCMNT_VER1: u32 = 1;
/// `RPCMNT_VER3`.
pub const RPCMNT_VER3: u32 = 3;
/// `RPCMNT_MOUNT`.
pub const RPCMNT_MOUNT: u32 = 1;
/// `RPCMNT_DUMP`.
pub const RPCMNT_DUMP: u32 = 2;
/// `RPCMNT_UMOUNT`.
pub const RPCMNT_UMOUNT: u32 = 3;
/// `RPCMNT_UMNTALL`.
pub const RPCMNT_UMNTALL: u32 = 4;
/// `RPCMNT_EXPORT`.
pub const RPCMNT_EXPORT: u32 = 5;
/// `RPCMNT_NAMELEN`.
pub const RPCMNT_NAMELEN: usize = 255;
/// `RPCMNT_PATHLEN`.
pub const RPCMNT_PATHLEN: usize = 1024;
/// `RPCPROG_NFS`.
pub const RPCPROG_NFS: u32 = 100003;
/* </CODE> */
