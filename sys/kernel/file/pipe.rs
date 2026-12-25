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
 * Copyright (c) 1996 John S. Dyson
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice immediately at the beginning of the file, without modification,
 *    this list of conditions, and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Absolutely no warranty of function or purpose is made by the author
 *    John S. Dyson.
 * 4. Modifications may be freely made to this file if the above conditions
 *    are met.
 */

/*
 * Copyright (c) 1996 John S. Dyson
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice immediately at the beginning of the file, without modification,
 *    this list of conditions, and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Absolutely no warranty of function or purpose is made by the author
 *    John S. Dyson.
 * 4. This work was done expressly for inclusion into FreeBSD.  Other use
 *    is allowed if this notation is included.
 * 5. Modifications may be freely made to this file if the above conditions
 *    are met.
 */
/* </LICENSES> */

/* <CODE> */
//! pipe(2): a pair of circular buffers in pageable kernel memory, one per direction, that
//! share one lock. The high-performance replacement for the socket-based pipes scheme
//! originally used in FreeBSD/4.4Lite; it does not support all features of sockets, but does
//! do everything that pipes normally do.
//!
//! Upstream: sys/kern/sys_pipe.c @ 3ce1f3f79392
//! Upstream: sys/sys/pipe.h @ 3ce1f3f79392
//! LZ: sys/kern/sys_pipe.rs@3c62ede68802
//! LZ: sys/sys/pipe.rs@3c62ede68802
//!
//! `pipe(2)`/`pipe2(2)` take a [`PipePair`] from the pool `pipepl`: two pipes, `pp_rpipe`
//! ([`Dir::Rd`], read through `fds[0]`) and `pp_wpipe` ([`Dir::Wr`], read through
//! `fds[1]`), each with a `PIPE_SIZE`-byte buffer of pageable memory ([`KmBuf`]). Both
//! descriptors read and write (the C opens both `FREAD | FWRITE`): a file reads its own pipe's
//! buffer and writes into its peer's. One rwlock per pair guards the state of both pipes;
//! `PIPE_LOCK` (`pipe_iolock`) gives one reader or writer at a time a buffer, so the copy to
//! or from userland runs with the rwlock released. A write of at most `PIPE_BUF` bytes is
//! atomic; a write larger than `PIPE_SIZE` into an empty buffer grows it to `BIG_PIPE_SIZE`
//! (at most `LIMITBIGPIPES` such pipes). A write whose reader is gone fails with `EPIPE`, on
//! which `dofilewritev` posts `SIGPIPE`. Every sleep is on the pipe's own address, as the C's
//! `cpipe`: the I/O lock (`pipeiolk`), the reader (`piperd`), the writer (`pipewr`), all
//! `PRIBIO | PCATCH`, and `pipe_destroy`'s rundown (`pipecl`, `PRIBIO`).
//!
//! A pipe's file has [`PIPEOPS`], whose [`PipeFileOps`] finds the pipe by `FileGlue::pipe_of`
//! and moves the bytes through a [`UioMove`]: the uio with the file's `FNONBLOCK` beside it.
//! `dopipe` is this module's over the kernel's descriptor table
//! (`kernel::file::descrip`, N5.0). A pipe's `SIGIO` registration is [`crate::sig::sigio`]'s (N4.5b),
//! its clock `kernel::time::tc`'s `getnanotime` and its three filters this module's (N5.0).
//!
//! ## Deviations
//! - A pair is allocated with `PR_WAITOK`, and `hal`'s pool answers `None` only where
//!   `pool_get(9)` fails (while `cold`, `hal::mem::poolcore`'s deviation): `pipe(2)` then
//!   answers `ENOMEM`, as for a buffer that cannot be allocated. LZ's note that `PR_WAITOK`
//!   could not sleep yet is stale (the pool sleeps after boot) and is dropped.
//! - The `rw_assert_wrlock`s of the filters and of the pipe's helpers are the guards' types,
//!   but for [`PipePair::filter`], which the filters call back with the lock held by their
//!   caller: there it is a `KASSERT` on `rw_status` under `diagnostic`, as the C's.
//! - `pipe_rundown` returns `bool` (the C's "non-zero if a rundown is ongoing").
//! - `KTRACE` is not configured (`ktrfds`), as in LZ.
//! - A pipe's klist (`kernel::file::event`'s, N4.4) is locked by its own `IPL_HIGH` mutex
//!   (`KlistKind::Own`), taken inside the pair's write lock, where the C locks it with
//!   `pipe_lock` itself (`klist_init_rwlock`): the pair's `Rwlocked` write guard is no
//!   `hal` witness. The pair's lock is still held around every klist call, as the C's.
//! - The `#ifndef PIPE_SIZE`/`BIG_PIPE_SIZE` overrides are not configurable; both are `usize`.
//!
//! ## Redesign
//! - LZ's pair is a raw pool item reached by raw pointers (`f_data`, `pipe_peer`,
//!   `pipe_pair`, `pipe_lock`), freed by the second `unsafe fn pipe_destroy`; here it is a
//!   `hal::mem::pool::PoolArc<PipePair<G>>` of a `TypedPool`, and each pipe is owned by one
//!   [`PipeEnd`] (not `Clone`), which [`Pipes::create`] returns, one per descriptor. Dropping
//!   an end is `pipe_close`'s `pipe_destroy`, so it runs exactly once per pipe, and the pair
//!   goes back to the pool when the last handle goes (`pipe_pair_destroy` is
//!   `PipePair`'s `Drop`). A use after free or a second destroy cannot be written.
//! - The `[p]` state the C guards with `pipe_lock` lives inside the lock
//!   (`Rwlocked<PairState>`): the buffer's `in`/`out` and memory, `pipe_busy`, the times.
//!   Four words stay outside it, atomics stored only under the write guard (the setters take
//!   the guard as their witness): `pipe_state` (decisions 11 and 12: `kinfo_file` reads the
//!   word whole, without the lock, as the C does), `pipe_peer != NULL` (`peer_alive`), and
//!   the buffer's `cnt` and `size`, because the filters run under the lock but are called
//!   back by kqueue through the glue (`knote_locked`, `knote_process`), where no guard can
//!   be passed: what they read must be readable without one.
//! - The buffer is a [`KmBuf`] moved out of the lock while `uiomove` runs and put back before
//!   anything else (decision 11), so the three `unsafe` slices of LZ are safe slices; only
//!   the holder of `PIPE_LOCK` takes it.
//! - The kernel names nothing of `bsd`: the pair is generic over the process glue, `G:
//!   ProcGlue`, which the kernel instantiates once (`Pipes<Kern>`); the klist is the
//!   kernel's (`Klist<G>`, by value in each pipe, since N4.4) and so is the sigio
//!   registration (`SigioRef`, one word in each pipe, since N4.5b). N5.0: the `PipeGlue`
//!   bridge (its clock and the three filterops) is gone: the clock is `kernel::time::tc`'s
//!   `getnanotime`, and `struct filterops`' three tables are the [`Filter`] impls
//!   [`PipeRead`], [`PipeWrite`] and [`PipeExcept`] (decision 46), erased once as
//!   `PipePair::PIPE_RFILTOPS`, `PIPE_WFILTOPS`, `PIPE_EFILTOPS` (`Filterops::of`), whose
//!   functions find the pair through the knote's file and `FileGlue::pipe_of`. The ioctl
//!   commands and the kqueue filters arrive as [`PipeIoctl`] and [`PipeFilter`], which
//!   [`PipeFileOps`] reads from the numbers; `kern_sysctl`'s fill is a [`PipeKinfo`].
//! - A knote's `kn_hook` is the [`Dir`] of the pipe whose klist holds it, not a pointer.
//! - `fp_pipe`, `kn_pipe`, `Pipe::lock`, `pipe_peer`'s raw link and the `int` ioctl argument
//!   helpers have no counterpart: the glue reaches the pair through its file's typed slot,
//!   the lock is the pair's, the peer is `Dir::other`.
//! - N5.0: `dopipe` runs here over `kernel::file::descrip` (`fdplock`, `falloc`, `fdinsert`, the
//!   `copyout` through `UserPtr`, `fdrelease` of both on a fault, `fdremove`/`closef` and the
//!   ends dropped on a failed `falloc`, the C's `free3`/`free2`), each file set up with the
//!   glue's `pipeops` and object (`FileGlue::pipe_file`, which takes the end); the
//!   `PipeFiles` bridge `bsd` implemented is gone, and so are `pipe_stat`'s copied uid and
//!   gid (the file's own `f_cred` is read).
//! - N9.7: `struct fileops`' table of a pipe came here from `bsd`'s glue ([`PipeFileOps`]).
//!   Each operation borrows the file's pipe for its length, since the caller holds the file,
//!   where the glue counted the pair once more. [`PipePair::read`] and [`PipePair::write`] are
//!   generic over the uio, so that nothing between `read(2)`'s one indirect call (`fo_read`)
//!   and the copy is another, as in the C.
//! - N9.9: the one [`Pipes`] of the kernel is here ([`PIPES`], [`pipe_init`]); `pipe(2)` and
//!   `pipe2(2)` enter through `kernel::api::file::pipe2`, and `bsd`'s `pipe_glue.rs`, which held
//!   the instance and the two rows of `sysent[]`, is gone.

use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use hal::cpu::intr::IPL_MPFLOOR;
use hal::mem::kmbuf::{KmBuf, PageMemory};
use hal::mem::pool::{PR_WAITOK, PoolArc, TypedPool};
use hal::sync::rwlock::{RW_WRITE, Rwlocked, WriteGuard};
use hal::sync::sleep::{PCATCH, wakeup};
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::file::fcntl::{FREAD, FWRITE};
use sysdefs::file::filio::{FIOASYNC, FIOGETOWN, FIONREAD, FIOSETOWN};
use sysdefs::file::stat::{S_IFIFO, Stat};
use sysdefs::net::sockio::{SIOCGPGRP, SIOCSPGRP};
use sysdefs::sig::signal::SIGIO;

use crate::file::uio::Uio;
pub use crate::file::uio::UioMove;

use crate::assert::{kassert, kpanic};
use crate::file::descrip::{
    UF_EXCLOSE, UF_FORKCLOSE, closef, falloc, fdinsert, fdplock, fdrelease, fdremove,
};
use crate::file::event::{
    __EV_HUP, __EV_POLL, __EV_SELECT, EV_EOF, EVFILT_EXCEPT, EVFILT_READ, EVFILT_WRITE,
    FILTEROP_ISFD, FILTEROP_MPSAFE, Filter, Filterops, Kevent, Klist, Knote, knote_modify,
    knote_process,
};
use crate::file::{DTYPE_PIPE, File, FileGlue, FileOps, int_arg, set_int_arg};
use crate::kern::Kern;
use crate::proc::{ProcGlue, Thread};
use crate::sig::sigio::{SigioRef, pgsigio, sigio_free, sigio_getown, sigio_setown};
/// `struct timespec` as the pipe keeps its times: the kernel's one (`kernel::time::clock`, N4.8a).
pub use crate::time::clock::Timespec;
use sysdefs::dev::termios::{TIOCGPGRP, TIOCSPGRP};

/// `PIPE_SIZE`: pipe buffer size, keep moderate in value, pipes take kva space.
pub const PIPE_SIZE: usize = 16384;

/// `BIG_PIPE_SIZE`: the size a pipe grows to for a large write.
pub const BIG_PIPE_SIZE: usize = 64 * 1024;

/// `PIPE_ASYNC`: async I/O.
pub const PIPE_ASYNC: u32 = 0x004;
/// `PIPE_WANTR`: reader wants some characters.
pub const PIPE_WANTR: u32 = 0x008;
/// `PIPE_WANTW`: writer wants space to put characters.
pub const PIPE_WANTW: u32 = 0x010;
/// `PIPE_WANTD`: pipe is wanted to be run-down.
pub const PIPE_WANTD: u32 = 0x020;
/// `PIPE_EOF`: pipe is in EOF condition.
pub const PIPE_EOF: u32 = 0x080;
/// `PIPE_LOCK`: thread has exclusive I/O access.
pub const PIPE_LOCK: u32 = 0x100;
/// `PIPE_LWANT`: thread wants exclusive I/O access.
pub const PIPE_LWANT: u32 = 0x200;

/// `MINPIPESIZE`: below this many buffered bytes a reader wakes a blocked writer (write
/// blocking hysteresis).
const MINPIPESIZE: usize = PIPE_SIZE / 3;

/// `LIMITBIGPIPES`: limit the number of "big" pipes.
const LIMITBIGPIPES: u32 = 32;

/// `PIPE_BUF` of `<sys/syslimits.h>`: max bytes for atomic pipe writes.
pub const PIPE_BUF: usize = 512;

/// `PRIBIO` of `<sys/param.h>`: the priority of the pipe's sleeps.
const PRIBIO: i32 = 16;

/// `O_CLOEXEC` of `<sys/fcntl.h>`: `pipe2(2)` sets `FD_CLOEXEC` on both descriptors.
pub const O_CLOEXEC: i32 = 0x10000;
/// `O_CLOFORK` of `<sys/fcntl.h>`: `pipe2(2)` sets `FD_CLOFORK` on both descriptors.
pub const O_CLOFORK: i32 = 0x40000;
/// `FNONBLOCK` (`O_NONBLOCK`) of `<sys/fcntl.h>`: both files are non-blocking.
pub const FNONBLOCK: i32 = 0x0004;

/// The C's `#ifdef DIAGNOSTIC` `if (e) panic(msg)`: under feature `diagnostic`, `panic(9)`
/// with `msg` when `e` holds; otherwise `e` is type-checked and never evaluated.
macro_rules! diagnostic_panic {
    ($e:expr, $msg:literal) => {
        #[cfg(feature = "diagnostic")]
        {
            if $e {
                kpanic(format_args!($msg));
            }
        }
        #[cfg(not(feature = "diagnostic"))]
        {
            let _ = || -> bool { $e };
        }
    };
}

/// One of the pair's two pipes: which buffer a descriptor reads (it writes its peer's).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dir {
    /// `pp_rpipe`, the pipe `fds[0]` reads.
    Rd = 0,
    /// `pp_wpipe`, the pipe `fds[1]` reads.
    Wr = 1,
}

impl Dir {
    /// The other pipe of the pair (the C's `pipe_peer` before it is cleared).
    #[must_use]
    pub const fn other(self) -> Dir {
        match self {
            Dir::Rd => Dir::Wr,
            Dir::Wr => Dir::Rd,
        }
    }

    /// The index of this pipe in the pair (also the knote's `kn_hook`).
    pub const fn index(self) -> usize {
        self as usize
    }

    /// The pipe of index `i`, if `i` names one.
    pub const fn from_index(i: usize) -> Option<Dir> {
        match i {
            0 => Some(Dir::Rd),
            1 => Some(Dir::Wr),
            _ => None,
        }
    }
}

/// `struct pipebuf` without `cnt` and `size` (atomics of [`Pipe`]): the in and out pointers
/// and the buffer's memory, which the holder of `PIPE_LOCK` takes out of the lock while it
/// copies.
struct Pipebuf {
    /// `in`: in pointer.
    r#in: u32,
    /// `out`: out pointer.
    out: u32,
    /// `buffer`: the pages, `None` once freed, or while the I/O lock's holder copies.
    mem: Option<KmBuf>,
}

/// The `[p]` members of `struct pipe` that live inside the pair's lock.
struct PipeState {
    /// `pipe_buffer`: data storage.
    buffer: Pipebuf,
    /// `pipe_busy`: # readers/writers.
    busy: i32,
    /// `pipe_atime`: time of last access.
    atime: Timespec,
    /// `pipe_mtime`: time of last modify.
    mtime: Timespec,
    /// `pipe_ctime` (`[I]` once created): time of status change.
    ctime: Timespec,
}

impl PipeState {
    const fn new() -> Self {
        Self {
            buffer: Pipebuf {
                r#in: 0,
                out: 0,
                mem: None,
            },
            busy: 0,
            atime: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            mtime: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
            ctime: Timespec {
                tv_sec: 0,
                tv_nsec: 0,
            },
        }
    }
}

/// What `pp_lock` guards: both pipes' state, indexed by [`Dir`].
struct PairState {
    ends: [PipeState; 2],
}

/// The write guard of a pair: the witness the atomics' setters take.
type Guard<'a> = WriteGuard<'a, PairState>;

/// `struct pipe` outside the lock: the words readable without it, its klist and its sigio
/// registration.
struct Pipe<G: ProcGlue> {
    /// `[p]` `pipe_state` (`PIPE_*`): stored only under the pair's write guard; read under
    /// it, and without it only by `kern_sysctl` ([`PipePair::kinfo`]), the C's racy read.
    state: AtomicU32,
    /// `[p]` `pipe_peer != NULL`: cleared by the peer's `pipe_destroy`, under the guard.
    peer_alive: AtomicBool,
    /// `[p]` `pipe_buffer.cnt`: the bytes in the buffer, stored only under the guard.
    cnt: AtomicU32,
    /// `[p]` `pipe_buffer.size`: the buffer's size, stored only under the guard.
    size: AtomicU32,
    /// `[p]` `pipe_klist`: the knotes on this pipe, an `Own` klist (see the deviations).
    klist: Klist<G>,
    /// `[S]` `pipe_sigio`: the `SIGIO` registration (`kernel::sig::sigio`, `sigio_lock`).
    sigio: SigioRef,
}

impl<G: ProcGlue> Pipe<G> {
    fn new() -> Self {
        Self {
            state: AtomicU32::new(0),
            peer_alive: AtomicBool::new(true),
            cnt: AtomicU32::new(0),
            size: AtomicU32::new(0),
            klist: Klist::new(),
            sigio: SigioRef::new(),
        }
    }

    /// `cpipe->pipe_state & bits`, as a test.
    fn has(&self, bits: u32) -> bool {
        self.state.load(Ordering::Relaxed) & bits != 0
    }

    /// `cpipe->pipe_state |= bits`, under the guard.
    fn set(&self, _w: &mut Guard<'_>, bits: u32) {
        self.state.fetch_or(bits, Ordering::Relaxed);
    }

    /// `cpipe->pipe_state &= ~bits`, under the guard.
    fn clear(&self, _w: &mut Guard<'_>, bits: u32) {
        self.state.fetch_and(!bits, Ordering::Relaxed);
    }

    fn peer_alive(&self) -> bool {
        self.peer_alive.load(Ordering::Relaxed)
    }

    fn set_peer_alive(&self, _w: &mut Guard<'_>, alive: bool) {
        self.peer_alive.store(alive, Ordering::Relaxed);
    }

    fn cnt(&self) -> usize {
        self.cnt.load(Ordering::Relaxed) as usize
    }

    fn set_cnt(&self, _w: &mut Guard<'_>, cnt: usize) {
        self.cnt.store(cnt as u32, Ordering::Relaxed);
    }

    fn size(&self) -> usize {
        self.size.load(Ordering::Relaxed) as usize
    }

    fn set_size(&self, _w: &mut Guard<'_>, size: usize) {
        self.size.store(size as u32, Ordering::Relaxed);
    }
}

/// `struct pipe_pair`: both pipes and the lock they share, a pool item of [`Pipes`].
pub struct PipePair<G: ProcGlue> {
    /// The pipes' globals (the pool, `nbigpipe`, `amountpipekva`).
    pipes: &'static Pipes<G>,
    /// `pp_lock`: one lock is used per pipe pair in order to obtain exclusive access to the
    /// pipe pair.
    lock: Rwlocked<PairState>,
    /// `pp_rpipe` and `pp_wpipe`, indexed by [`Dir`].
    ends: [Pipe<G>; 2],
}

/// One pipe of a pair, owned by the file that reads it: dropping it is `pipe_close`'s
/// `pipe_destroy` of that pipe, and the pair goes back to the pool with its last handle.
pub struct PipeEnd<G: ProcGlue> {
    pair: PoolArc<PipePair<G>>,
    dir: Dir,
}

impl<G: ProcGlue> PipeEnd<G> {
    /// The pair this end belongs to (cloned by whoever needs it beyond a borrow).
    pub fn pair(&self) -> &PoolArc<PipePair<G>> {
        &self.pair
    }

    /// Which pipe of the pair this end is.
    pub fn dir(&self) -> Dir {
        self.dir
    }

    /// `pipe_close`: destroys this pipe (what the drop does; this names it).
    pub fn close(self) {
        drop(self);
    }
}

/// `fo_ioctl`'s commands as the pipe knows them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PipeIoctl {
    /// `FIOASYNC` with its `int` argument, non-zero to set.
    Async(bool),
    /// `FIONREAD`.
    Nread,
    /// `FIOSETOWN`, `SIOCSPGRP`, `TIOCSPGRP`: the command (which `sigio_setown` reads) and
    /// its `int` argument.
    SetOwn {
        /// The command.
        cmd: u64,
        /// Its argument.
        arg: i32,
    },
    /// `FIOGETOWN`, `SIOCGPGRP`, `TIOCGPGRP`.
    GetOwn {
        /// The command.
        cmd: u64,
    },
    /// Anything else (`ENOTTY`).
    Other,
}

/// The kqueue filters a pipe supports.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PipeFilter {
    /// `EVFILT_READ` (`pipe_rfiltops`).
    Read,
    /// `EVFILT_WRITE` (`pipe_wfiltops`).
    Write,
    /// `EVFILT_EXCEPT` (`pipe_efiltops`), poll's hang-up only.
    Except,
}

/// What a filter decided: what the glue writes into the knote.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct FilterAnswer {
    /// The event is active.
    pub active: bool,
    /// The new `kn_data`, when the filter sets it.
    pub data: Option<i64>,
    /// Set `EV_EOF` in `kn_flags`.
    pub eof: bool,
    /// Set `__EV_HUP` in `kn_flags`.
    pub hup: bool,
}

/// The fields `pipe_stat` fills from the pipe; [`PipeFileOps`] adds `S_IFIFO` and the file's
/// credentials.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct PipeStat {
    /// `st_blksize`: the buffer's size.
    pub blksize: i32,
    /// `st_size`: the bytes buffered.
    pub size: i64,
    /// `st_blocks`.
    pub blocks: i64,
    /// `st_atim`.
    pub atime: Timespec,
    /// `st_mtim`.
    pub mtime: Timespec,
    /// `st_ctim`.
    pub ctime: Timespec,
}

/// What `kern_sysctl`'s `fill_file` reports of a pipe (`kinfo_file`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PipeKinfo {
    /// `f_data`: this pipe's address.
    pub addr: usize,
    /// `pipe_peer`: the peer's address, 0 once the peer is destroyed.
    pub peer: usize,
    /// `pipe_state`, the word whole.
    pub state: u32,
}

/// `pipe_rfiltops`'s filter: `EVFILT_READ` on a pipe.
pub struct PipeRead;

/// `pipe_wfiltops`'s filter: `EVFILT_WRITE` on a pipe.
pub struct PipeWrite;

/// `pipe_efiltops`'s filter: `EVFILT_EXCEPT` on a pipe, poll's hang-up only.
pub struct PipeExcept;

/// The pipes' globals: the pool of pairs, `nbigpipe` and `amountpipekva`, and the kernel map's
/// pages the buffers come from. The kernel's is [`PIPES`].
pub struct Pipes<G: ProcGlue> {
    /// `pipe_pair_pool`.
    pool: TypedPool<PipePair<G>>,
    /// The buffers' pages (`km_alloc(&kv_any, &kp_pageable, &kd_waitok)`: the kernel's
    /// `vm::km::page_memory()`, or a test's).
    mem: &'static dyn PageMemory,
    /// `nbigpipe`: the number of pipes whose buffer is `BIG_PIPE_SIZE`.
    nbigpipe: AtomicU32,
    /// `amountpipekva`: the kernel memory held by pipe buffers.
    amountpipekva: AtomicU32,
}

/// The kernel's pipes: `pipe_pair_pool`, `nbigpipe` and `amountpipekva`, the buffers from
/// `km_alloc(&kv_any, &kp_pageable, &kd_waitok)`.
pub static PIPES: Pipes<Kern> = Pipes::new(crate::vm::km::page_memory());

/// `pipe_init`: the pool of pipe pairs (`pipepl`, `IPL_MPFLOOR`, `PR_WAITOK`).
pub fn pipe_init() {
    if let Err(error) = PIPES.init(IPL_MPFLOOR) {
        kpanic(format_args!("pipe_init: {error:?}"));
    }
}

impl<G: ProcGlue> Pipes<G> {
    /// The globals before `pipe_init`, the buffers from `mem`.
    pub const fn new(mem: &'static dyn PageMemory) -> Self {
        Self {
            pool: TypedPool::new(),
            mem,
            nbigpipe: AtomicU32::new(0),
            amountpipekva: AtomicU32::new(0),
        }
    }

    /// `nbigpipe`.
    pub fn nbigpipe(&self) -> u32 {
        self.nbigpipe.load(Ordering::Relaxed)
    }

    /// `amountpipekva`.
    pub fn amountpipekva(&self) -> u32 {
        self.amountpipekva.load(Ordering::Relaxed)
    }

    /// `pr_nout` of `pipepl`: the pairs out of the pool.
    pub fn nout(&self) -> u64 {
        self.pool.nout()
    }
}

impl<G: ProcGlue> Pipes<G> {
    /// The pipe system call for the `DTYPE_PIPE` type of pipes, for the thread `p`.
    pub fn sys_pipe(&'static self, p: &Thread<G>, fdp: UserPtr<i32>) -> Result<(), Errno> {
        self.dopipe(p, fdp, 0)
    }

    /// `pipe2(2)`: `pipe(2)` with `O_CLOEXEC`, `O_CLOFORK` and `O_NONBLOCK`; any other flag
    /// is `EINVAL`.
    pub fn sys_pipe2(
        &'static self,
        p: &Thread<G>,
        fdp: UserPtr<i32>,
        flags: i32,
    ) -> Result<(), Errno> {
        if flags & !(O_CLOEXEC | O_CLOFORK | FNONBLOCK) != 0 {
            return Err(Errno::EINVAL);
        }
        self.dopipe(p, fdp, flags)
    }

    /// `dopipe(p, ufds, flags)`: a new pair, its two files at the lowest free descriptors of
    /// `p` (`rpipe` at `fds[0]`, `wpipe` at `fds[1]`), both `FREAD | FWRITE` (and
    /// `FNONBLOCK`) with the glue's `pipeops` and object, and the two descriptors copied out to
    /// the two `int`s at `ufds` (the C's `copyout(fds, ufds, sizeof(fds))`, the same 8 bytes).
    /// On a failed `falloc` the C's `free3`/`free2` (the descriptor and the file given back,
    /// then the ends dropped, `wpipe` first: `pipe_destroy`); on a fault of the copy both
    /// descriptors are released (`fdrelease`, which closes the files).
    fn dopipe(&'static self, p: &Thread<G>, ufds: UserPtr<i32>, flags: i32) -> Result<(), Errno> {
        let fdp = p.fd();

        let fdflags = (if flags & O_CLOEXEC != 0 {
            UF_EXCLOSE
        } else {
            0
        }) | (if flags & O_CLOFORK != 0 {
            UF_FORKCLOSE
        } else {
            0
        });
        // FREAD | FWRITE | (flags & FNONBLOCK)
        let fflag = (FREAD | FWRITE | (flags & FNONBLOCK)) as u32;

        let (rpipe, wpipe) = self.create()?;

        let mut g = fdplock(fdp);

        let (rf, fd0) = match falloc(p, &mut g) {
            Ok(r) => r,
            Err(error) => {
                // free2:
                drop(g);
                drop(wpipe);
                drop(rpipe);
                return Err(error);
            }
        };
        rf.f_flag.store(fflag, Ordering::SeqCst);
        let (ops, data) = <G::FileGlue as FileGlue>::pipe_file(rpipe);
        rf.install(DTYPE_PIPE, ops, data);

        let (wf, fd1) = match falloc(p, &mut g) {
            Ok(r) => r,
            Err(error) => {
                // free3: the descriptor (no slot holds the file yet) and the file, whose
                // last reference closes it, which destroys rpipe.
                let _ = fdremove(&mut g, fd0);
                let _ = closef(rf, Some(p));
                // free2:
                drop(g);
                drop(wpipe);
                return Err(error);
            }
        };
        wf.f_flag.store(fflag, Ordering::SeqCst);
        let (ops, data) = <G::FileGlue as FileGlue>::pipe_file(wpipe);
        wf.install(DTYPE_PIPE, ops, data);

        fdinsert(&mut g, fd0, fdflags, &rf);
        fdinsert(&mut g, fd1, fdflags, &wf);

        let fds = [fd0, fd1];
        let error = ufds.copyout_slice(&fds);
        if error.is_ok() {
            drop(g); // fdpunlock
        // KTRACE (ktrfds): not configured.
        } else {
            // fdrelease() unlocks fdp.
            let _ = fdrelease(p, g, fd0);
            let g = fdplock(fdp);
            let _ = fdrelease(p, g, fd1);
        }

        let _ = rf.frele(Some(p));
        let _ = wf.frele(Some(p));
        error
    }

    /// The pool of pipe pairs, `pipepl`, at `ipl` (`IPL_MPFLOOR`), `PR_WAITOK` ([`pipe_init`]).
    pub fn init(&'static self, ipl: i32) -> Result<(), Errno> {
        self.pool.init(ipl, PR_WAITOK, "pipepl")
    }

    /// `pipe_pair_create()`: a new pair with both buffers, as its two ends (`pp_rpipe`,
    /// `pp_wpipe`); `ENOMEM` when the pool, the glue or a buffer cannot be had.
    pub fn create(&'static self) -> Result<(PipeEnd<G>, PipeEnd<G>), Errno> {
        let pair = self
            .pool
            .get_shared(PR_WAITOK, || PipePair::new(self))
            .ok_or(Errno::ENOMEM)?;
        // klist_init_rwlock(&pipe_klist, &pipe_lock): placed, before any use.
        for end in &pair.ends {
            end.klist.init_own();
        }
        let wpipe = PipeEnd {
            pair: pair.clone(),
            dir: Dir::Wr,
        };
        let rpipe = PipeEnd { pair, dir: Dir::Rd };
        let made = {
            let pp = &rpipe.pair;
            let mut g = pp.lock.write();
            pp.pipe_create(&mut g, Dir::Wr)
                .and_then(|()| pp.pipe_create(&mut g, Dir::Rd))
        };
        match made {
            Ok(()) => Ok((rpipe, wpipe)),
            Err(error) => {
                // err: both pipes destroyed, wpipe first; the last handle frees the pair.
                drop(wpipe);
                drop(rpipe);
                Err(error)
            }
        }
    }
}

impl<G: ProcGlue> PipePair<G> {
    /// `pipe_rfiltops`: `EVFILT_READ` on a pipe, [`PipeRead`] erased.
    pub const PIPE_RFILTOPS: Filterops<G> = Filterops::of::<PipeRead>();
    /// `pipe_wfiltops`: `EVFILT_WRITE` on a pipe, [`PipeWrite`] erased.
    pub const PIPE_WFILTOPS: Filterops<G> = Filterops::of::<PipeWrite>();
    /// `pipe_efiltops`: `EVFILT_EXCEPT` on a pipe (poll's hang-up only), [`PipeExcept`]
    /// erased.
    pub const PIPE_EFILTOPS: Filterops<G> = Filterops::of::<PipeExcept>();

    /// The filterops of `filter` (`kn_fop`'s link, the constants' promoted addresses).
    pub fn filterops(filter: PipeFilter) -> &'static Filterops<G> {
        match filter {
            PipeFilter::Read => &Self::PIPE_RFILTOPS,
            PipeFilter::Write => &Self::PIPE_WFILTOPS,
            PipeFilter::Except => &Self::PIPE_EFILTOPS,
        }
    }

    /// A pair as `pipe_pair_create` links it, before `pipe_create`: each pipe the other's
    /// peer, the lock `pipelk`, the klists and the sigio registrations set up (`sigio_init`).
    fn new(pipes: &'static Pipes<G>) -> Self {
        Self {
            pipes,
            lock: Rwlocked::new(
                "pipelk",
                PairState {
                    ends: [PipeState::new(), PipeState::new()],
                },
            ),
            ends: [Pipe::new(), Pipe::new()],
        }
    }

    fn end(&self, dir: Dir) -> &Pipe<G> {
        &self.ends[dir.index()]
    }

    /// `klist_empty(&pipe_klist)` of pipe `dir`, for tests only.
    #[cfg(any(test, feature = "doubles"))]
    pub fn klist_empty(&self, dir: Dir) -> bool {
        self.end(dir).klist.is_empty()
    }

    /// Allocate kva for pipe circular buffer, the space is pageable. This routine will
    /// 'realloc' the size of a pipe safely, if it fails it will retain the old buffer. If it
    /// fails it will return `ENOMEM`.
    fn buffer_realloc(&self, g: &mut Guard<'_>, dir: Dir, size: usize) -> Result<(), Errno> {
        let cpipe = self.end(dir);
        let d = dir.index();

        // buffer uninitialized or pipe locked
        kassert!(g.ends[d].buffer.mem.is_none() || cpipe.has(PIPE_LOCK));
        // buffer should be empty
        kassert!(cpipe.cnt() == 0);

        let mem = KmBuf::alloc_pageable(self.pipes.mem, size).ok_or(Errno::ENOMEM)?;

        // free old resources if we are resizing
        self.buffer_free(g, dir);

        g.ends[d].buffer = Pipebuf {
            r#in: 0,
            out: 0,
            mem: Some(mem),
        };
        cpipe.set_size(g, size);

        self.pipes
            .amountpipekva
            .fetch_add(size as u32, Ordering::SeqCst);
        Ok(())
    }

    /// Initialize and allocate VM and memory for pipe (`sigio_init` is the pair's
    /// `Pipe::new`).
    fn pipe_create(&self, g: &mut Guard<'_>, dir: Dir) -> Result<(), Errno> {
        self.buffer_realloc(g, dir, PIPE_SIZE)?;

        let now = crate::time::tc::getnanotime();
        let st = &mut g.ends[dir.index()];
        st.ctime = now;
        st.atime = now;
        st.mtime = now;
        Ok(())
    }

    /// `pipe_peer(cpipe)`: the other pipe, or `None` once it is gone or at EOF. Read under
    /// the lock (any mode): the words it reads are stored only under the write guard.
    fn peer_of(&self, dir: Dir) -> Option<Dir> {
        if !self.end(dir).peer_alive() {
            return None;
        }
        let peer = dir.other();
        if self.end(peer).has(PIPE_EOF) {
            return None;
        }
        Some(peer)
    }

    /// Lock a pipe for exclusive I/O access.
    fn iolock(&self, g: &mut Guard<'_>, dir: Dir) -> Result<(), Errno> {
        let cpipe = self.end(dir);

        while cpipe.has(PIPE_LOCK) {
            cpipe.set(g, PIPE_LWANT);
            g.sleep(ptr::from_ref(cpipe), PRIBIO | PCATCH, "pipeiolk")?;
        }
        cpipe.set(g, PIPE_LOCK);
        Ok(())
    }

    /// Unlock a pipe I/O lock.
    fn iounlock(&self, g: &mut Guard<'_>, dir: Dir) {
        let cpipe = self.end(dir);
        kassert!(cpipe.has(PIPE_LOCK));

        cpipe.clear(g, PIPE_LOCK);
        if cpipe.has(PIPE_LWANT) {
            cpipe.clear(g, PIPE_LWANT);
            wakeup(ptr::from_ref(cpipe));
        }
    }

    /// Unlock the pipe I/O lock and go to sleep. Returns `Ok` on success and the I/O lock is
    /// relocked. Otherwise if a signal was caught, the error is returned and the I/O lock is
    /// not locked.
    ///
    /// Any caller must obtain a reference to the pipe by incrementing `pipe_busy` before
    /// calling this function in order ensure that the same pipe is not destroyed while
    /// sleeping.
    fn iosleep(&self, g: &mut Guard<'_>, dir: Dir, wmesg: &'static str) -> Result<(), Errno> {
        self.iounlock(g, dir);
        g.sleep(ptr::from_ref(self.end(dir)), PRIBIO | PCATCH, wmesg)?;
        self.iolock(g, dir)
    }

    /// `pipe_wakeup(cpipe)`: tells the pipe's waiters (knotes, and `SIGIO` for `FIOASYNC`)
    /// that its state changed.
    fn pipe_wakeup(&self, _g: &mut Guard<'_>, dir: Dir) {
        let cpipe = self.end(dir);

        cpipe.klist.knote(0);

        if cpipe.has(PIPE_ASYNC) {
            pgsigio::<G>(&cpipe.sigio, SIGIO, false);
        }
    }

    /// The buffer of pipe `d`, taken out of the lock by the holder of its `PIPE_LOCK`.
    fn take_mem(g: &mut Guard<'_>, d: usize) -> KmBuf {
        match g.ends[d].buffer.mem.take() {
            Some(mem) => mem,
            // Only the I/O lock's holder takes it, and it puts it back before it lets go: a
            // broken I/O lock protocol is panic(9), never a no-op.
            None => kpanic(format_args!("pipe: no buffer under the I/O lock")),
        }
    }

    /// `fo_read` of a pipe: copies out what pipe `dir` buffers, waiting for data unless the
    /// file is non-blocking ([`UioMove::nonblock`], read at every check); 0 bytes at EOF.
    pub fn read<U: UioMove + ?Sized>(&self, dir: Dir, uio: &mut U) -> Result<(), Errno> {
        let rpipe = self.end(dir);
        let d = dir.index();
        let mut nread: usize = 0;

        let mut g = self.lock.write();
        g.ends[d].busy += 1;
        if let Err(error) = self.iolock(&mut g, dir) {
            g.ends[d].busy -= 1;
            self.rundown(&mut g, dir);
            return Err(error);
        }

        let mut error = Ok(());
        // `false` when a sleep failed and the I/O lock is not held (the C's
        // `goto unlocked_error`).
        let iolocked = 'io: {
            while uio.resid() > 0 {
                let cnt = rpipe.cnt();
                if cnt > 0 {
                    // Normal pipe buffer receive.
                    let out = g.ends[d].buffer.out as usize;
                    let size = (rpipe.size() - out).min(cnt).min(uio.resid());
                    let mut mem = Self::take_mem(&mut g, d);
                    let result = g.unlocked(|| uio.uiomove(&mut mem[out..out + size]));
                    g.ends[d].buffer.mem = Some(mem);
                    if let Err(e) = result {
                        error = Err(e);
                        break;
                    }
                    let mut out = out + size;
                    if out >= rpipe.size() {
                        out = 0;
                    }
                    g.ends[d].buffer.out = out as u32;

                    let cnt = rpipe.cnt() - size;
                    rpipe.set_cnt(&mut g, cnt);
                    // If there is no more to read in the pipe, reset its pointers to the
                    // beginning. This improves cache hit stats.
                    if cnt == 0 {
                        g.ends[d].buffer.r#in = 0;
                        g.ends[d].buffer.out = 0;
                    }
                    nread += size;
                } else {
                    // detect EOF condition
                    // read returns 0 on EOF, no need to set error
                    if rpipe.has(PIPE_EOF) {
                        break;
                    }

                    // If the "write-side" has been blocked, wake it up.
                    if rpipe.has(PIPE_WANTW) {
                        rpipe.clear(&mut g, PIPE_WANTW);
                        wakeup(ptr::from_ref(rpipe));
                    }

                    // Break if some data was read.
                    if nread > 0 {
                        break;
                    }

                    // Handle non-blocking mode operation.
                    if uio.nonblock() {
                        error = Err(Errno::EAGAIN);
                        break;
                    }

                    // Wait for more data.
                    rpipe.set(&mut g, PIPE_WANTR);
                    if let Err(e) = self.iosleep(&mut g, dir, "piperd") {
                        error = Err(e);
                        break 'io false;
                    }
                }
            }
            true
        };
        if iolocked {
            self.iounlock(&mut g, dir);

            if error.is_ok() {
                g.ends[d].atime = crate::time::tc::getnanotime();
            }
        }
        // unlocked_error:
        g.ends[d].busy -= 1;

        if !self.rundown(&mut g, dir) && rpipe.cnt() < MINPIPESIZE {
            // Handle write blocking hysteresis.
            if rpipe.has(PIPE_WANTW) {
                rpipe.clear(&mut g, PIPE_WANTW);
                wakeup(ptr::from_ref(rpipe));
            }
        }

        if rpipe.size() - rpipe.cnt() >= PIPE_BUF {
            self.pipe_wakeup(&mut g, dir);
        }

        drop(g);
        error
    }

    /// `fo_write` of a pipe: copies into the buffer of `dir`'s peer, waiting for space
    /// unless the file is non-blocking ([`UioMove::nonblock`], read at every check); `EPIPE`
    /// once the reader is gone. Writes of at most `PIPE_BUF` bytes are atomic.
    pub fn write<U: UioMove + ?Sized>(&self, dir: Dir, uio: &mut U) -> Result<(), Errno> {
        let mut g = self.lock.write();

        // Detect loss of pipe read side, issue SIGPIPE if lost.
        let Some(wdir) = self.peer_of(dir) else {
            return Err(Errno::EPIPE);
        };
        let wpipe = self.end(wdir);
        let w = wdir.index();

        g.ends[w].busy += 1;
        if let Err(error) = self.iolock(&mut g, wdir) {
            g.ends[w].busy -= 1;
            self.rundown(&mut g, wdir);
            return Err(error);
        }

        // If it is advantageous to resize the pipe buffer, do so.
        if uio.resid() > PIPE_SIZE && wpipe.size() <= PIPE_SIZE && wpipe.cnt() == 0 {
            let npipe = self.pipes.nbigpipe.fetch_add(1, Ordering::SeqCst) + 1;
            if npipe > LIMITBIGPIPES || self.buffer_realloc(&mut g, wdir, BIG_PIPE_SIZE).is_err() {
                self.pipes.nbigpipe.fetch_sub(1, Ordering::SeqCst);
            }
        }

        let orig_resid = uio.resid();

        let mut error = Ok(());
        // `false` when a sleep failed and the I/O lock is not held (the C's
        // `goto unlocked_error`).
        let iolocked = 'io: {
            while uio.resid() > 0 {
                if wpipe.has(PIPE_EOF) {
                    error = Err(Errno::EPIPE);
                    break;
                }

                let mut space = wpipe.size() - wpipe.cnt();

                // Writes of size <= PIPE_BUF must be atomic.
                if space < uio.resid() && orig_resid <= PIPE_BUF {
                    space = 0;
                }

                if space > 0 {
                    // Transfer size is minimum of uio transfer and free space in pipe
                    // buffer.
                    let size = space.min(uio.resid());
                    // First segment to transfer is minimum of transfer size and contiguous
                    // space in pipe buffer. If first segment to transfer is less than the
                    // transfer size, we've got a wraparound in the buffer.
                    let bufsize = wpipe.size();
                    let r#in = g.ends[w].buffer.r#in as usize;
                    let segsize = (bufsize - r#in).min(size);

                    // Transfer first segment
                    let mut mem = Self::take_mem(&mut g, w);
                    let mut result = g.unlocked(|| uio.uiomove(&mut mem[r#in..r#in + segsize]));

                    if result.is_ok() && segsize < size {
                        // Transfer remaining part now, to support atomic writes. Wraparound
                        // happened.
                        diagnostic_panic!(
                            g.ends[w].buffer.r#in as usize + segsize != wpipe.size(),
                            "Expected pipe buffer wraparound disappeared"
                        );

                        result = g.unlocked(|| uio.uiomove(&mut mem[..size - segsize]));
                    }
                    g.ends[w].buffer.mem = Some(mem);
                    if result.is_ok() {
                        let mut r#in = g.ends[w].buffer.r#in as usize + size;
                        if r#in >= wpipe.size() {
                            diagnostic_panic!(
                                r#in != size - segsize + wpipe.size(),
                                "Expected wraparound bad"
                            );
                            r#in = size - segsize;
                        }
                        g.ends[w].buffer.r#in = r#in as u32;

                        let cnt = wpipe.cnt() + size;
                        wpipe.set_cnt(&mut g, cnt);
                        diagnostic_panic!(wpipe.cnt() > wpipe.size(), "Pipe buffer overflow");
                    }
                    if let Err(e) = result {
                        error = Err(e);
                        break;
                    }
                } else {
                    // If the "read-side" has been blocked, wake it up.
                    if wpipe.has(PIPE_WANTR) {
                        wpipe.clear(&mut g, PIPE_WANTR);
                        wakeup(ptr::from_ref(wpipe));
                    }

                    // Don't block on non-blocking I/O.
                    if uio.nonblock() {
                        error = Err(Errno::EAGAIN);
                        break;
                    }

                    // We have no more space and have something to offer, wake up
                    // select/poll.
                    self.pipe_wakeup(&mut g, wdir);

                    wpipe.set(&mut g, PIPE_WANTW);
                    if let Err(e) = self.iosleep(&mut g, wdir, "pipewr") {
                        error = Err(e);
                        break 'io false;
                    }

                    // If read side wants to go away, we just issue a signal to ourselves.
                    if wpipe.has(PIPE_EOF) {
                        error = Err(Errno::EPIPE);
                        break;
                    }
                }
            }
            true
        };
        if iolocked {
            self.iounlock(&mut g, wdir);
        }

        // unlocked_error:
        g.ends[w].busy -= 1;

        if !self.rundown(&mut g, wdir) && wpipe.cnt() > 0 {
            // If we have put any characters in the buffer, we wake up the reader.
            if wpipe.has(PIPE_WANTR) {
                wpipe.clear(&mut g, PIPE_WANTR);
                wakeup(ptr::from_ref(wpipe));
            }
        }

        // Don't return EPIPE if I/O was successful.
        if wpipe.cnt() == 0 && uio.resid() == 0 && error == Err(Errno::EPIPE) {
            error = Ok(());
        }

        if error.is_ok() {
            g.ends[w].mtime = crate::time::tc::getnanotime();
        }
        // We have something to offer, wake up select/poll.
        if wpipe.cnt() != 0 {
            self.pipe_wakeup(&mut g, wdir);
        }

        drop(g);
        error
    }

    /// We implement a very minimal set of ioctls for compatibility with sockets: the `int`
    /// answer of `FIONREAD` and the get-owner commands, `None` for the others.
    pub fn ioctl(&self, dir: Dir, cmd: PipeIoctl) -> Result<Option<i32>, Errno> {
        let mpipe = self.end(dir);

        match cmd {
            PipeIoctl::Async(on) => {
                let mut g = self.lock.write();
                if on {
                    mpipe.set(&mut g, PIPE_ASYNC);
                } else {
                    mpipe.clear(&mut g, PIPE_ASYNC);
                }
                Ok(None)
            }
            PipeIoctl::Nread => {
                let _g = self.lock.read();
                Ok(Some(mpipe.cnt() as i32))
            }
            PipeIoctl::SetOwn { cmd, arg } => {
                sigio_setown::<G>(&mpipe.sigio, cmd, arg).map(|()| None)
            }
            PipeIoctl::GetOwn { cmd } => Ok(Some(sigio_getown(&mpipe.sigio, cmd))),
            PipeIoctl::Other => Err(Errno::ENOTTY),
        }
    }

    /// `fo_stat` of a pipe: what is buffered, the buffer's size and the times, under the
    /// lock shared. Left as 0: `st_dev`, `st_ino`, `st_nlink`, `st_rdev`,
    /// `st_flags`, `st_gen`; (`st_dev`, `st_ino`) should be unique, as the C says.
    pub fn stat(&self, dir: Dir) -> PipeStat {
        let pipe = self.end(dir);
        let g = self.lock.read();
        let st = &g.ends[dir.index()];
        let blksize = pipe.size() as i32;
        let size = pipe.cnt() as i64;
        PipeStat {
            blksize,
            size,
            blocks: (size + i64::from(blksize) - 1)
                .checked_div(i64::from(blksize))
                .unwrap_or(0),
            atime: st.atime,
            mtime: st.mtime,
            ctime: st.ctime,
        }
    }

    /// Shutdown the pipe, and free resources: [`PipeEnd`]'s drop, once per pipe.
    fn destroy(&self, dir: Dir) {
        let cpipe = self.end(dir);
        let d = dir.index();

        let mut g = self.lock.write();

        self.pipe_wakeup(&mut g, dir);
        sigio_free(&cpipe.sigio);

        // If the other side is blocked, wake it up saying that we want to close it down.
        cpipe.set(&mut g, PIPE_EOF);
        while g.ends[d].busy != 0 {
            wakeup(ptr::from_ref(cpipe));
            cpipe.set(&mut g, PIPE_WANTD);
            let _ = g.sleep(ptr::from_ref(cpipe), PRIBIO, "pipecl");
        }

        // Disconnect from peer.
        if cpipe.peer_alive() {
            let pdir = dir.other();
            let ppipe = self.end(pdir);
            self.pipe_wakeup(&mut g, pdir);

            ppipe.set(&mut g, PIPE_EOF);
            wakeup(ptr::from_ref(ppipe));
            ppipe.set_peer_alive(&mut g, false);
        }

        self.buffer_free(&mut g, dir);
        // The pair goes back to the pool with its last handle (`pipe_pair_destroy`).
    }

    /// Free kva for pipe circular buffer.
    fn buffer_free(&self, g: &mut Guard<'_>, dir: Dir) {
        let Some(mem) = g.ends[dir.index()].buffer.mem.take() else {
            return;
        };

        let size = self.end(dir).size();

        drop(mem);

        self.pipes
            .amountpipekva
            .fetch_sub(size as u32, Ordering::SeqCst);
        if size > PIPE_SIZE {
            self.pipes.nbigpipe.fetch_sub(1, Ordering::SeqCst);
        }
    }

    /// Returns `true` if a rundown is currently ongoing.
    fn rundown(&self, g: &mut Guard<'_>, dir: Dir) -> bool {
        let cpipe = self.end(dir);

        if g.ends[dir.index()].busy > 0 || !cpipe.has(PIPE_WANTD) {
            return false;
        }

        // Only wakeup pipe_destroy() once the pipe is no longer busy.
        cpipe.clear(g, PIPE_WANTD | PIPE_WANTR | PIPE_WANTW);
        wakeup(ptr::from_ref(cpipe));
        true
    }

    /// `fo_kqfilter` of a pipe: attaches a knote on the file's pipe `dir`; `filter` is
    /// `None` for one a pipe does not support (`EINVAL`), `select` and `poll` are the
    /// knote's `__EV_SELECT` and `__EV_POLL`.
    pub fn kqfilter(
        &self,
        dir: Dir,
        filter: Option<PipeFilter>,
        select: bool,
        poll: bool,
        kn: &Knote<G>,
    ) -> Result<(), Errno> {
        let _g = self.lock.write();
        let wdir = self.peer_of(dir);

        let attach = |which: PipeFilter, hook: Dir| -> Result<(), Errno> {
            kn.kn_fop.set(Some(Self::filterops(which)));
            kn.kn_hook.set(ptr::without_provenance_mut(hook.index()));
            self.end(hook).klist.insert(kn);
            Ok(())
        };
        match filter {
            Some(PipeFilter::Read) => attach(PipeFilter::Read, dir),
            // The other end of the pipe has been closed. Since the filter now always
            // indicates a pending event, attach the knote to the current side to proceed
            // with the registration.
            Some(PipeFilter::Write) => attach(PipeFilter::Write, wdir.unwrap_or(dir)),
            // Prevent triggering exceptfds.
            Some(PipeFilter::Except) if select => Err(Errno::EPERM),
            // Disallow usage through kevent(2).
            Some(PipeFilter::Except) if !poll => Err(Errno::EINVAL),
            Some(PipeFilter::Except) => attach(PipeFilter::Except, dir),
            None => Err(Errno::EINVAL),
        }
    }

    /// `filt_pipedetach(kn)`: unhooks the knote from the klist of pipe `hook` (its
    /// `kn_hook`), under the pair's lock.
    pub fn detach(&self, hook: Dir, kn: &Knote<G>) {
        let _g = self.lock.write();
        self.end(hook).klist.remove(kn);
    }

    /// `filt_piperead`, `filt_pipewrite`, `filt_pipeexcept` for a knote on the file of pipe
    /// `dir` (`poll`: its `__EV_POLL`). The caller holds the pair's write lock: the filter
    /// is called back by kqueue from the pipe's klist or under [`PipePair::with_lock`].
    pub fn filter(&self, dir: Dir, which: PipeFilter, poll: bool) -> FilterAnswer {
        kassert!(self.lock.status() == RW_WRITE);

        let rpipe = self.end(dir);
        let wdir = self.peer_of(dir);
        let gone = rpipe.has(PIPE_EOF) || wdir.is_none();

        match which {
            PipeFilter::Read => {
                let data = rpipe.cnt() as i64;
                if gone {
                    return FilterAnswer {
                        active: true,
                        data: Some(data),
                        eof: true,
                        hup: poll,
                    };
                }
                FilterAnswer {
                    active: data > 0,
                    data: Some(data),
                    ..FilterAnswer::default()
                }
            }
            PipeFilter::Write => match wdir {
                None => FilterAnswer {
                    active: true,
                    data: Some(0),
                    eof: true,
                    hup: poll,
                },
                Some(w) => {
                    let wpipe = self.end(w);
                    let data = (wpipe.size() - wpipe.cnt()) as i64;
                    FilterAnswer {
                        active: data >= PIPE_BUF as i64,
                        data: Some(data),
                        ..FilterAnswer::default()
                    }
                }
            },
            PipeFilter::Except => {
                let hangup = poll && gone;
                FilterAnswer {
                    active: hangup,
                    hup: hangup,
                    ..FilterAnswer::default()
                }
            }
        }
    }

    /// `filt_pipemodify`, `filt_pipeprocess`: `f` (`knote_modify`, `knote_process`) under the
    /// pair's write lock.
    pub fn with_lock<R>(&self, f: impl FnOnce() -> R) -> R {
        let _g = self.lock.write();
        f()
    }

    /// `kern_sysctl`'s `fill_file` of a pipe file: the pipe's address, its peer's (0 once the
    /// peer is destroyed) and `pipe_state`, read without the lock, as the C reads them.
    pub fn kinfo(&self, dir: Dir) -> PipeKinfo {
        let pipe = self.end(dir);
        let peer = if pipe.peer_alive() {
            ptr::from_ref(self.end(dir.other())).addr()
        } else {
            0
        };
        PipeKinfo {
            addr: ptr::from_ref(pipe).addr(),
            peer,
            state: pipe.state.load(Ordering::Relaxed),
        }
    }
}

/// The pair and the pipe of a knote's pipe file (`kn->kn_fp->f_data`): the pair counted
/// again (the knote's file is a temporary handle); `panic(9)` for a file that is not a pipe's,
/// which the pipe's own `kqfilter` never hooks.
fn pair_of<G: ProcGlue>(kn: &Knote<G>) -> (PoolArc<PipePair<G>>, Dir) {
    let fp = kn.fp();
    match fp.data().and_then(<G::FileGlue as FileGlue>::pipe_of) {
        Some(end) => (end.pair().clone(), end.dir()),
        None => kpanic(format_args!("file {:#x}: not an open pipe", fp.addr())),
    }
}

/// `filt_pipedetach(kn)`: unhooks the knote from the klist of the pipe its `kn_hook` names.
pub fn filt_pipedetach<G: ProcGlue>(kn: &Knote<G>) {
    let (pair, _) = pair_of(kn);
    let Some(hook) = Dir::from_index(kn.kn_hook.get().addr()) else {
        kpanic(format_args!("knote {kn:p}: no pipe"));
    };
    pair.detach(hook, kn);
}

/// One filter's answer written into the knote: `kn_data`, `EV_EOF`, `__EV_HUP`.
fn filt_pipe<G: ProcGlue>(kn: &Knote<G>, which: PipeFilter) -> bool {
    let (pair, dir) = pair_of(kn);
    let answer = pair.filter(dir, which, kn.has_flags(__EV_POLL));
    if let Some(data) = answer.data {
        kn.kn_data().set(data);
    }
    if answer.eof {
        kn.set_flags(EV_EOF);
    }
    if answer.hup {
        kn.set_flags(__EV_HUP);
    }
    answer.active
}

/// `filt_piperead(kn, hint)`.
pub fn filt_piperead<G: ProcGlue>(kn: &Knote<G>, _hint: i64) -> bool {
    filt_pipe(kn, PipeFilter::Read)
}

/// `filt_pipewrite(kn, hint)`.
pub fn filt_pipewrite<G: ProcGlue>(kn: &Knote<G>, _hint: i64) -> bool {
    filt_pipe(kn, PipeFilter::Write)
}

/// `filt_pipeexcept(kn, hint)`.
pub fn filt_pipeexcept<G: ProcGlue>(kn: &Knote<G>, _hint: i64) -> bool {
    filt_pipe(kn, PipeFilter::Except)
}

/// `filt_pipemodify(kev, kn)`: `knote_modify` under the pipe's lock.
pub fn filt_pipemodify<G: ProcGlue>(kev: &mut Kevent, kn: &Knote<G>) -> bool {
    let (pair, _) = pair_of(kn);
    pair.with_lock(|| knote_modify(kev, kn))
}

/// `filt_pipeprocess(kn, kev)`: `knote_process` under the pipe's lock.
pub fn filt_pipeprocess<G: ProcGlue>(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool {
    let (pair, _) = pair_of(kn);
    pair.with_lock(|| knote_process(kn, kev))
}

impl<G: ProcGlue> Filter<G> for PipeRead {
    const FLAGS: i32 = FILTEROP_ISFD | FILTEROP_MPSAFE;

    fn detach(kn: &Knote<G>) {
        filt_pipedetach(kn);
    }

    fn event(kn: &Knote<G>, hint: i64) -> bool {
        filt_piperead(kn, hint)
    }

    fn modify(kev: &mut Kevent, kn: &Knote<G>) -> bool {
        filt_pipemodify(kev, kn)
    }

    fn process(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool {
        filt_pipeprocess(kn, kev)
    }
}

impl<G: ProcGlue> Filter<G> for PipeWrite {
    const FLAGS: i32 = FILTEROP_ISFD | FILTEROP_MPSAFE;

    fn detach(kn: &Knote<G>) {
        filt_pipedetach(kn);
    }

    fn event(kn: &Knote<G>, hint: i64) -> bool {
        filt_pipewrite(kn, hint)
    }

    fn modify(kev: &mut Kevent, kn: &Knote<G>) -> bool {
        filt_pipemodify(kev, kn)
    }

    fn process(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool {
        filt_pipeprocess(kn, kev)
    }
}

impl<G: ProcGlue> Filter<G> for PipeExcept {
    const FLAGS: i32 = FILTEROP_ISFD | FILTEROP_MPSAFE;

    fn detach(kn: &Knote<G>) {
        filt_pipedetach(kn);
    }

    fn event(kn: &Knote<G>, hint: i64) -> bool {
        filt_pipeexcept(kn, hint)
    }

    fn modify(kev: &mut Kevent, kn: &Knote<G>) -> bool {
        filt_pipemodify(kev, kn)
    }

    fn process(kn: &Knote<G>, kev: Option<&mut Kevent>) -> bool {
        filt_pipeprocess(kn, kev)
    }
}

/// The operations of a pipe's file ([`PIPEOPS`]).
pub struct PipeFileOps {
    /// Never read: it gives the table a size, so an address of its own (`kinfo_file.f_ops`).
    _id: u8,
}

/// `pipeops`: the interfaces to the outside world.
pub static PIPEOPS: PipeFileOps = PipeFileOps { _id: 3 };

/// The uio of a `read(2)` or `write(2)` of a pipe and its file, whose `FNONBLOCK` the pipe reads
/// at every check.
struct PipeUio<'a, 'b, F: FileGlue> {
    uio: &'a mut Uio<'b, F::Proc>,
    fp: &'a File<F>,
}

impl<F: FileGlue> UioMove for PipeUio<'_, '_, F> {
    fn resid(&self) -> usize {
        self.uio.resid()
    }

    fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
        self.uio.uiomove(buf)
    }

    fn nonblock(&self) -> bool {
        self.fp.flag() & FNONBLOCK != 0
    }

    fn is_write(&self) -> bool {
        self.uio.is_write()
    }

    fn set_resid(&mut self, resid: usize) {
        self.uio.set_resid(resid);
    }
}

/// The pipe of a pipe's file (`fp->f_data`): `panic(9)` for another file, which `pipeops` is
/// never installed with.
fn pipe_of<F: FileGlue>(fp: &File<F>) -> &PipeEnd<F::Proc> {
    match fp.data().and_then(F::pipe_of) {
        Some(end) => end,
        None => kpanic(format_args!("file {:#x}: not a pipe", fp.addr())),
    }
}

impl<F: FileGlue> FileOps<F> for PipeFileOps {
    /// `pipe_read`.
    fn read(&self, fp: &File<F>, uio: &mut Uio<'_, F::Proc>, _fflags: i32) -> Result<(), Errno> {
        let end = pipe_of(fp);
        end.pair.read(end.dir, &mut PipeUio { uio, fp })
    }

    /// `pipe_write`.
    fn write(&self, fp: &File<F>, uio: &mut Uio<'_, F::Proc>, _fflags: i32) -> Result<(), Errno> {
        let end = pipe_of(fp);
        end.pair.write(end.dir, &mut PipeUio { uio, fp })
    }

    /// `pipe_ioctl`.
    fn ioctl(
        &self,
        fp: &File<F>,
        cmd: u64,
        data: &mut [u8],
        _p: &Thread<F::Proc>,
    ) -> Result<(), Errno> {
        let end = pipe_of(fp);
        let what = match cmd {
            FIOASYNC => PipeIoctl::Async(int_arg(data) != 0),
            FIONREAD => PipeIoctl::Nread,
            FIOSETOWN | SIOCSPGRP | TIOCSPGRP => PipeIoctl::SetOwn {
                cmd,
                arg: int_arg(data),
            },
            FIOGETOWN | SIOCGPGRP | TIOCGPGRP => PipeIoctl::GetOwn { cmd },
            _ => PipeIoctl::Other,
        };
        if let Some(v) = end.pair.ioctl(end.dir, what)? {
            set_int_arg(data, v);
        }
        Ok(())
    }

    /// `pipe_kqfilter`.
    fn kqfilter(&self, fp: &File<F>, kn: &Knote<F::Proc>) -> Result<(), Errno> {
        let end = pipe_of(fp);
        let filter = match kn.kn_filter().get() {
            EVFILT_READ => Some(PipeFilter::Read),
            EVFILT_WRITE => Some(PipeFilter::Write),
            EVFILT_EXCEPT => Some(PipeFilter::Except),
            _ => None,
        };
        end.pair.kqfilter(
            end.dir,
            filter,
            kn.has_flags(__EV_SELECT),
            kn.has_flags(__EV_POLL),
            kn,
        )
    }

    /// `pipe_stat`: a FIFO whose size is what is buffered, the file's opener its owner.
    fn stat(&self, fp: &File<F>, ub: &mut Stat, _p: &Thread<F::Proc>) -> Result<(), Errno> {
        let end = pipe_of(fp);
        let cred = fp.cred();
        let st = end.pair.stat(end.dir);

        *ub = Stat::default();
        ub.st_mode = S_IFIFO;
        ub.st_blksize = st.blksize;
        ub.st_size = st.size;
        ub.st_blocks = st.blocks;
        ub.st_atim = st.atime;
        ub.st_mtim = st.mtime;
        ub.st_ctim = st.ctime;
        ub.st_uid = cred.cr_uid.get();
        ub.st_gid = cred.cr_gid.get();
        Ok(())
    }

    /// `pipe_close`: the file's last reference is gone. The pipe is the file's object, whose
    /// drop is `pipe_destroy`, after `numfiles` falls: nothing to do here.
    fn close(&self, _fp: &File<F>, _p: Option<&Thread<F::Proc>>) -> Result<(), Errno> {
        Ok(())
    }
}

impl<G: ProcGlue> Drop for PipeEnd<G> {
    fn drop(&mut self) {
        self.pair.destroy(self.dir);
    }
}

impl<G: ProcGlue> Drop for PipePair<G> {
    /// `pipe_pair_destroy(pp)`: both klists must be empty; the item goes back to the pool
    /// after this (`PoolArc`'s last drop).
    fn drop(&mut self) {
        for end in &self.ends {
            end.klist.free();
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests for pipes over `hal`'s runtime and this crate's doubles of its bridges
    // (`crate::testutil`): every pair comes from `Pipes::create` over `kernel::file::event`'s test
    // glue (`Kg`), its buffers are `PIPE_SIZE` bytes of the page double, its clock is
    // `kernel::time::tc`'s; the knotes are `kernel::file::event`'s, on a test kqueue, hooked through real
    // pipe files of a test thread (`TestFileData::pipe`), and the sigio registrations
    // `kernel::sig::sigio`'s, of a test process. A test that counts the pool's items or the big
    // pipes uses a `Pipes` of its own, since the tests run in parallel.

    use std::sync::Arc;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::Duration;
    use std::vec::Vec;
    use std::{assert, assert_eq, vec};

    use super::*;
    use crate::file::FileRef;
    use crate::file::descrip::fd_getfile;
    use crate::file::event::tests::Kf;
    use crate::file::event::tests::Kg;
    use crate::file::event::{EV_ADD, EV_DELETE, EV_ONESHOT, ev_set};
    use crate::file::select::{
        FdMask, POLLHUP, POLLIN, POLLNVAL, POLLOUT, Pollfd, sys_poll, sys_pselect,
    };
    use crate::file::uio::Iovec;
    use crate::testutil;

    /// A process `pid` of `Kg` with its actions, `SIGIO` caught, and one thread on its list,
    /// the test thread's `curproc`: an owner `sigio_setown` accepts and `pgsigio` signals.
    fn sigio_owner(pid: i32) -> &'static crate::proc::Process<Kg> {
        let t = crate::file::event::tests::setup(pid);
        let pr = t.process();
        crate::sig::test_sigacts(pr);
        {
            let mut g = pr.ps_mtx.lock();
            pr.ps_threads.insert_tail(
                &mut g,
                hal::ds::pin::pin_static::<crate::proc::Thread<Kg>>(t),
            );
        }
        pr.ps_threadcnt.set(1);
        Kg::set_curproc(Some(t));
        let mut sa = sysdefs::sig::signal::Sigaction {
            sa_handler: 0x4000,
            ..Default::default()
        };
        crate::sig::setsigvec(t, SIGIO, &mut sa);
        pr
    }

    /// The pipes most tests share.
    static PIPES: Pipes<Kg> = Pipes::new(testutil::page_memory());

    /// Registers the doubles and makes `pipes`'s pool (once).
    fn setup(pipes: &'static Pipes<Kg>) -> &'static Pipes<Kg> {
        testutil::install();
        match pipes.init(9) {
            Ok(()) | Err(Errno::EBUSY) => pipes,
            Err(e) => panic!("pipe_init: {e:?}"),
        }
    }

    /// A new pair of the shared pipes: (`fds[0]`'s end, `fds[1]`'s end, the pair).
    fn pair() -> (PipeEnd<Kg>, PipeEnd<Kg>, PoolArc<PipePair<Kg>>) {
        let (r, w) = setup(&PIPES).create().unwrap();
        let pp = r.pair().clone();
        (r, w, pp)
    }

    /// A user buffer: the source of a write or the destination of a read; it faults (`EFAULT`)
    /// once `fault_at` bytes have moved; `nonblock` is its file's `FNONBLOCK`, which another
    /// thread may set while the I/O sleeps.
    struct Buf {
        data: Vec<u8>,
        pos: usize,
        source: bool,
        fault_at: usize,
        nonblock: Arc<AtomicBool>,
    }

    impl UioMove for Buf {
        fn resid(&self) -> usize {
            self.data.len() - self.pos
        }

        fn uiomove(&mut self, buf: &mut [u8]) -> Result<(), Errno> {
            let n = buf.len().min(self.resid());
            if self.pos + n > self.fault_at {
                return Err(Errno::EFAULT);
            }
            let user = &mut self.data[self.pos..self.pos + n];
            if self.source {
                buf[..n].copy_from_slice(user);
            } else {
                user.copy_from_slice(&buf[..n]);
            }
            self.pos += n;
            Ok(())
        }

        fn nonblock(&self) -> bool {
            self.nonblock.load(Ordering::SeqCst)
        }

        fn is_write(&self) -> bool {
            self.source
        }

        fn set_resid(&mut self, resid: usize) {
            self.pos = self.data.len().saturating_sub(resid);
        }
    }

    /// `write(2)` of `bytes` on the file of pipe `dir`: the result and how much went in.
    fn write(pp: &PipePair<Kg>, dir: Dir, bytes: &[u8], nb: bool) -> (Result<(), Errno>, usize) {
        let mut uio = Buf {
            data: bytes.to_vec(),
            pos: 0,
            source: true,
            fault_at: usize::MAX,
            nonblock: Arc::new(AtomicBool::new(nb)),
        };
        let error = pp.write(dir, &mut uio);
        (error, uio.pos)
    }

    /// `read(2)` of at most `n` bytes on the file of pipe `dir`.
    fn read(pp: &PipePair<Kg>, dir: Dir, n: usize, nb: bool) -> (Result<(), Errno>, Vec<u8>) {
        let mut uio = Buf {
            data: vec![0; n],
            pos: 0,
            source: false,
            fault_at: usize::MAX,
            nonblock: Arc::new(AtomicBool::new(nb)),
        };
        let error = pp.read(dir, &mut uio);
        uio.data.truncate(uio.pos);
        (error, uio.data)
    }

    /// `n` bytes counting from `start`.
    fn pattern(start: usize, n: usize) -> Vec<u8> {
        (start..start + n).map(|i| (i % 251) as u8).collect()
    }

    /// The buffer pointers of pipe `dir`: (`cnt`, `in`, `out`).
    fn pointers(pp: &PipePair<Kg>, dir: Dir) -> (usize, u32, u32) {
        let g = pp.lock.read();
        let b = &g.ends[dir.index()].buffer;
        (pp.end(dir).cnt(), b.r#in, b.out)
    }

    #[test]
    fn create_links_two_pipes_and_the_last_close_frees_the_pair_once() {
        static P: Pipes<Kg> = Pipes::new(testutil::page_memory());
        let pipes = setup(&P);
        let pages = testutil::pages_out();
        for reader_first in [true, false] {
            let (r, w) = pipes.create().unwrap();
            assert_eq!((r.dir(), w.dir()), (Dir::Rd, Dir::Wr));
            assert!(PoolArc::ptr_eq(r.pair(), w.pair()));
            assert_eq!(pipes.nout(), 1);
            assert_eq!(pipes.amountpipekva(), 2 * PIPE_SIZE as u32);
            assert_eq!(testutil::pages_out(), pages + 2 * PIPE_SIZE as i64);
            let pp = r.pair().clone();
            for d in [Dir::Rd, Dir::Wr] {
                assert_eq!(pp.end(d).size(), PIPE_SIZE);
                assert!(pp.end(d).peer_alive());
                assert_eq!(pp.end(d).state.load(Ordering::Relaxed), 0);
            }
            assert_eq!(pp.stat(Dir::Rd).ctime, pp.stat(Dir::Rd).mtime);
            drop(pp);
            if reader_first {
                r.close();
                assert_eq!(pipes.nout(), 1, "the writer's file still holds the pair");
                w.close();
            } else {
                w.close();
                assert_eq!(pipes.nout(), 1);
                r.close();
            }
            assert_eq!(pipes.nout(), 0, "the pair went back to the pool once");
            assert_eq!(pipes.amountpipekva(), 0);
            assert_eq!(testutil::pages_out(), pages);
        }
    }

    #[test]
    fn create_fails_with_enomem_before_pipe_init() {
        static P: Pipes<Kg> = Pipes::new(testutil::page_memory());
        testutil::install();
        assert_eq!(P.create().err(), Some(Errno::ENOMEM));
        assert_eq!(P.nout(), 0);
    }

    /// LZ's `pair_create_fails_without_pageable_memory`: the first buffer (`pp_wpipe`'s) or
    /// the second (`pp_rpipe`'s) cannot be had; both pipes are destroyed, the first buffer
    /// freed, the pair back in the pool, `ENOMEM`.
    #[test]
    fn create_fails_with_enomem_when_a_buffer_cannot_be_had() {
        static P: Pipes<Kg> = Pipes::new(testutil::page_memory());
        let pipes = setup(&P);
        let pages = testutil::pages_out();
        for skip in [0, 1] {
            testutil::fail_pages(skip, 1);
            assert_eq!(pipes.create().err(), Some(Errno::ENOMEM));
            assert_eq!(pipes.nout(), 0, "the pair went back to the pool");
            assert_eq!(pipes.amountpipekva(), 0, "the first buffer was freed");
            assert_eq!(testutil::pages_out(), pages);
        }
        testutil::fail_pages(0, 0);
        let (r, w) = pipes.create().unwrap();
        assert_eq!(pipes.nout(), 1);
        r.close();
        w.close();
        assert_eq!(pipes.nout(), 0);
    }

    /// A big write whose grow to `BIG_PIPE_SIZE` fails keeps the small buffer and gives its
    /// `nbigpipe` slot back, as the C does; the write goes on in the small buffer.
    #[test]
    fn a_failed_grow_keeps_the_small_buffer() {
        static P: Pipes<Kg> = Pipes::new(testutil::page_memory());
        let (r, w) = setup(&P).create().unwrap();
        let pp = r.pair().clone();

        testutil::fail_pages(0, 1);
        let big = pattern(0, PIPE_SIZE + 1);
        assert_eq!(
            write(&pp, Dir::Wr, &big, true),
            (Err(Errno::EAGAIN), PIPE_SIZE)
        );
        assert_eq!(pp.end(Dir::Rd).size(), PIPE_SIZE);
        assert_eq!(P.nbigpipe(), 0);
        assert_eq!(P.amountpipekva(), 2 * PIPE_SIZE as u32);
        assert_eq!(read(&pp, Dir::Rd, PIPE_SIZE, false).1, big[..PIPE_SIZE]);

        drop(pp);
        r.close();
        w.close();
        assert_eq!(P.amountpipekva(), 0);
    }

    /// The C reads `f_flag` at every check: a writer asleep on a full pipe whose file is made
    /// non-blocking (`fcntl(F_SETFL, O_NONBLOCK)` from another thread) returns `EAGAIN` with
    /// what it copied once woken (a short write), instead of sleeping again.
    #[test]
    fn a_writer_made_non_blocking_while_asleep_returns_a_short_write() {
        let (r, w, pp) = pair();

        assert_eq!(
            write(&pp, Dir::Wr, &pattern(0, PIPE_SIZE), false).1,
            PIPE_SIZE
        );
        let nonblock = Arc::new(AtomicBool::new(false));
        let writer = {
            let pp = pp.clone();
            let nonblock = nonblock.clone();
            thread::spawn(move || {
                let mut uio = Buf {
                    data: pattern(PIPE_SIZE, 20_000),
                    pos: 0,
                    source: true,
                    fault_at: usize::MAX,
                    nonblock,
                };
                let error = pp.write(Dir::Wr, &mut uio);
                (error, uio.pos)
            })
        };
        // Bounded: a writer that never sleeps is a failed test, not a hung test run.
        let mut polls = 0;
        while !pp.end(Dir::Rd).has(PIPE_WANTW) {
            polls += 1;
            assert!(
                polls < 10_000,
                "the writer did not sleep on the full pipe within 10 s"
            );
            thread::sleep(Duration::from_millis(1));
        }
        nonblock.store(true, Ordering::SeqCst);
        // Below MINPIPESIZE the reader wakes the writer (the hysteresis).
        assert_eq!(read(&pp, Dir::Rd, 12_000, false).1, pattern(0, 12_000));
        assert_eq!(writer.join().unwrap(), (Err(Errno::EAGAIN), 12_000));
        assert_eq!(pp.end(Dir::Rd).cnt(), PIPE_SIZE);

        drop(pp);
        r.close();
        w.close();
    }

    #[test]
    fn write_then_read_in_pieces() {
        let (r, w, pp) = pair();

        assert_eq!(write(&pp, Dir::Wr, b"hello", false), (Ok(()), 5));
        assert_eq!(pp.end(Dir::Rd).cnt(), 5);
        assert_eq!(read(&pp, Dir::Rd, 3, false), (Ok(()), b"hel".to_vec()));
        // Some data was read: the read returns what there was instead of waiting for more.
        assert_eq!(read(&pp, Dir::Rd, 10, false), (Ok(()), b"lo".to_vec()));
        // An empty buffer resets its pointers.
        assert_eq!(pointers(&pp, Dir::Rd), (0, 0, 0));

        assert_eq!(
            read(&pp, Dir::Rd, 1, true),
            (Err(Errno::EAGAIN), Vec::new())
        );
        assert!(!pp.end(Dir::Rd).has(PIPE_LOCK));
        assert_eq!(pp.lock.read().ends[0].busy, 0);

        // The other direction is independent.
        assert_eq!(write(&pp, Dir::Rd, b"back", false), (Ok(()), 4));
        assert_eq!(read(&pp, Dir::Wr, 8, false), (Ok(()), b"back".to_vec()));

        drop(pp);
        w.close();
        r.close();
    }

    #[test]
    fn write_wraps_around_the_buffer() {
        let (r, w, pp) = pair();

        let first = pattern(0, 10_000);
        assert_eq!(write(&pp, Dir::Wr, &first, false), (Ok(()), 10_000));
        assert_eq!(read(&pp, Dir::Rd, 4_000, false).1, first[..4_000]);
        assert_eq!(pointers(&pp, Dir::Rd), (6_000, 10_000, 4_000));
        // 6,384 bytes fit before the end, 1,616 go to the start.
        let second = pattern(10_000, 8_000);
        assert_eq!(write(&pp, Dir::Wr, &second, false), (Ok(()), 8_000));
        assert_eq!(pointers(&pp, Dir::Rd), (14_000, 1_616, 4_000));
        // The read stops at the end of the buffer, then continues at its start.
        let (error, got) = read(&pp, Dir::Rd, 14_000, false);
        assert_eq!(error, Ok(()));
        assert_eq!(got, pattern(4_000, 14_000));
        assert_eq!(pointers(&pp, Dir::Rd), (0, 0, 0));

        drop(pp);
        r.close();
        w.close();
    }

    #[test]
    fn small_writes_are_atomic_even_across_the_wraparound() {
        let (r, w, pp) = pair();

        // Six bytes of room: eight bytes (at most PIPE_BUF) do not fit, nothing is written.
        assert_eq!(
            write(&pp, Dir::Wr, &pattern(0, PIPE_SIZE - 6), true).1,
            PIPE_SIZE - 6
        );
        assert_eq!(
            write(&pp, Dir::Wr, b"abcdefgh", true),
            (Err(Errno::EAGAIN), 0)
        );
        assert_eq!(pp.end(Dir::Rd).cnt(), PIPE_SIZE - 6);
        // A write larger than PIPE_BUF is not atomic: it fills the room, then would block.
        assert_eq!(
            write(&pp, Dir::Wr, &[b'x'; PIPE_BUF + 88], true),
            (Err(Errno::EAGAIN), 6)
        );
        assert_eq!(pp.end(Dir::Rd).cnt(), PIPE_SIZE);
        assert_eq!(pp.lock.read().ends[0].busy, 0);
        assert_eq!(read(&pp, Dir::Rd, PIPE_SIZE, false).1.len(), PIPE_SIZE);

        // 100 bytes left at the end of the buffer, then a PIPE_BUF write: one write, two
        // segments, the bytes in order.
        assert_eq!(write(&pp, Dir::Wr, &pattern(0, 16_000), false).1, 16_000);
        assert_eq!(read(&pp, Dir::Rd, 15_900, false).1.len(), 15_900);
        assert_eq!(
            write(&pp, Dir::Wr, &pattern(16_000, PIPE_BUF), true),
            (Ok(()), PIPE_BUF)
        );
        assert_eq!(pointers(&pp, Dir::Rd), (100 + PIPE_BUF, 128, 15_900));
        assert_eq!(
            read(&pp, Dir::Rd, 1_000, false).1,
            pattern(15_900, 100 + PIPE_BUF)
        );

        drop(pp);
        r.close();
        w.close();
    }

    #[test]
    fn eof_after_the_writer_closes() {
        let owner = sigio_owner(9202);
        let (r, w, pp) = pair();

        // The writer's registration goes with it (`pipe_destroy`'s `sigio_free`).
        let set = PipeIoctl::SetOwn {
            cmd: 0,
            arg: owner.ps_pid,
        };
        assert_eq!(pp.ioctl(Dir::Wr, set), Ok(None));
        assert_ne!(pp.end(Dir::Wr).sigio.sigio_addr(), 0);
        assert_eq!(write(&pp, Dir::Wr, b"bye", false), (Ok(()), 3));
        w.close();
        assert!(pp.end(Dir::Rd).has(PIPE_EOF));
        assert!(!pp.end(Dir::Rd).peer_alive());
        assert_eq!(pp.end(Dir::Wr).sigio.sigio_addr(), 0);

        // What was written is still read, then EOF: 0 bytes, no error, no waiting.
        assert_eq!(read(&pp, Dir::Rd, 8, false), (Ok(()), b"bye".to_vec()));
        assert_eq!(read(&pp, Dir::Rd, 8, false), (Ok(()), Vec::new()));
        // Nobody reads what rf would write.
        assert_eq!(write(&pp, Dir::Rd, b"x", false), (Err(Errno::EPIPE), 0));

        drop(pp);
        r.close();
    }

    #[test]
    fn epipe_after_the_reader_closes() {
        let (r, w, pp) = pair();

        r.close();
        assert!(pp.end(Dir::Wr).has(PIPE_EOF));
        assert_eq!(write(&pp, Dir::Wr, b"lost", false), (Err(Errno::EPIPE), 0));
        // The reverse direction sees EOF.
        assert_eq!(read(&pp, Dir::Wr, 4, false), (Ok(()), Vec::new()));

        drop(pp);
        w.close();
    }

    #[test]
    fn ioctl_and_stat() {
        let owner = sigio_owner(9201);
        let (r, w, pp) = pair();

        assert_eq!(write(&pp, Dir::Wr, b"abc", false), (Ok(()), 3));
        assert_eq!(pp.ioctl(Dir::Rd, PipeIoctl::Nread), Ok(Some(3)));

        let set = PipeIoctl::SetOwn {
            cmd: 1,
            arg: owner.ps_pid,
        };
        assert_eq!(pp.ioctl(Dir::Rd, set), Ok(None));
        assert_eq!(
            pp.ioctl(Dir::Rd, PipeIoctl::GetOwn { cmd: 2 }),
            Ok(Some(owner.ps_pid))
        );
        assert_eq!(pp.ioctl(Dir::Rd, PipeIoctl::Async(true)), Ok(None));
        assert!(pp.end(Dir::Rd).has(PIPE_ASYNC));
        // An async pipe's reader gets SIGIO when data arrives: its owner has it pending.
        assert_eq!(write(&pp, Dir::Wr, b"d", false), (Ok(()), 1));
        assert_eq!(
            owner.ps_siglist.load(Ordering::Relaxed),
            sysdefs::sig::signal::sigmask(SIGIO)
        );
        assert_eq!(pp.ioctl(Dir::Rd, PipeIoctl::Async(false)), Ok(None));
        assert!(!pp.end(Dir::Rd).has(PIPE_ASYNC));
        // A group that does not exist is refused.
        let set = PipeIoctl::SetOwn { cmd: 1, arg: -42 };
        assert_eq!(pp.ioctl(Dir::Rd, set), Err(Errno::ESRCH));
        // sys_ioctl handles FIONBIO itself; the pipe does not.
        assert_eq!(pp.ioctl(Dir::Rd, PipeIoctl::Other), Err(Errno::ENOTTY));

        let st = pp.stat(Dir::Rd);
        assert_eq!((st.size, st.blksize, st.blocks), (4, PIPE_SIZE as i32, 1));
        assert!(st.mtime.tv_sec >= st.ctime.tv_sec);
        let empty = pp.stat(Dir::Wr);
        assert_eq!((empty.size, empty.blocks), (0, 0));

        drop(pp);
        r.close();
        w.close();
    }

    #[test]
    fn rundown_and_filters() {
        let (r, w, pp) = pair();

        assert_eq!(write(&pp, Dir::Wr, b"abc", false), (Ok(()), 3));

        pp.with_lock(|| {
            // Readable with 3 bytes; the write side has room for PIPE_BUF bytes.
            let rd = pp.filter(Dir::Rd, PipeFilter::Read, false);
            assert_eq!((rd.active, rd.data, rd.eof), (true, Some(3), false));
            let wr = pp.filter(Dir::Wr, PipeFilter::Write, false);
            assert_eq!((wr.active, wr.data), (true, Some(PIPE_SIZE as i64 - 3)));
            let ex = pp.filter(Dir::Rd, PipeFilter::Except, true);
            assert_eq!((ex.active, ex.hup), (false, false));
            // The empty direction is not readable.
            assert!(!pp.filter(Dir::Wr, PipeFilter::Read, false).active);
        });

        {
            let mut g = pp.lock.write();
            let wp = pp.end(Dir::Wr);
            g.ends[1].busy = 1;
            wp.set(&mut g, PIPE_WANTD | PIPE_WANTR);
            assert!(!pp.rundown(&mut g, Dir::Wr));
            g.ends[1].busy = 0;
            assert!(pp.rundown(&mut g, Dir::Wr));
            assert!(!wp.has(PIPE_WANTD | PIPE_WANTR));
        }

        r.close();
        pp.with_lock(|| {
            // The reader is gone: writable "forever", with EOF and, for poll, a hang-up.
            let wr = pp.filter(Dir::Wr, PipeFilter::Write, true);
            assert_eq!(
                wr,
                FilterAnswer {
                    active: true,
                    data: Some(0),
                    eof: true,
                    hup: true
                }
            );
            let ex = pp.filter(Dir::Wr, PipeFilter::Except, true);
            assert!(ex.active && ex.hup);
            assert!(!pp.filter(Dir::Wr, PipeFilter::Except, false).active);
            let rd = pp.filter(Dir::Wr, PipeFilter::Read, false);
            assert_eq!((rd.active, rd.eof, rd.hup), (true, true, false));
        });

        drop(pp);
        w.close();
    }

    /// `pipe(2)` of the shared pipes on `p`'s table (the test glue's `pipe_file`, whose
    /// operations are [`PIPEOPS`]): the descriptors and the pair.
    fn pipe_files(p: crate::file::event::tests::T) -> ([i32; 2], PoolArc<PipePair<Kg>>) {
        let ufds = UserPtr::new(testutil::USER_BASE + 72);
        setup(&PIPES).sys_pipe(p, ufds).unwrap();
        let mut fds = [0i32; 2];
        ufds.copyin_slice(&mut fds).unwrap();
        let fp = crate::file::descrip::fd_getfile(p.fd(), fds[0]).unwrap();
        let pp = fp
            .data()
            .and_then(|d| d.pipe.as_ref())
            .unwrap()
            .pair()
            .clone();
        fp.frele(Some(p)).unwrap();
        (fds, pp)
    }

    /// `pipe_kqfilter` hooks each filter where the C does, and the kernel's filters (the
    /// erased `PipeRead`, `PipeWrite`, `PipeExcept`) find the pair through the knote's file
    /// (`FileGlue::pipe_of`): `EVFILT_READ` on `fds[0]`'s own pipe, `EVFILT_WRITE` on the pipe
    /// `fds[1]` writes into (its peer), or on its own once the reader is gone; a write wakes
    /// the reader's knotes (`pipe_wakeup`), each filter running with the pair's lock held.
    #[test]
    fn kqfilter_hooks_each_filter_where_the_c_does() {
        let p = crate::file::event::tests::setup(70);
        let (_kfd, kq) = crate::file::event::tests::new_kqueue(p);
        let ([rfd, wfd], pp) = pipe_files(p);
        let mut out = [crate::file::event::Kevent::default(); 4];
        let reg = |fd: i32, filter: i16, flags: u16| {
            crate::file::event::tests::reg(p, &kq, ev_set(fd as usize, filter, flags, 0, 0, 0))
        };

        // EVFILT_READ on rf: rf's own pipe. EVFILT_WRITE on wf: the pipe wf writes into.
        assert_eq!(reg(rfd, EVFILT_READ, EV_ADD), Ok(()));
        assert_eq!(reg(wfd, EVFILT_WRITE, EV_ADD), Ok(()));
        assert!(!pp.end(Dir::Rd).klist.is_empty() && pp.end(Dir::Wr).klist.is_empty());
        // Empty: only the writer is active, with the room it has.
        assert_eq!(
            crate::file::event::tests::scan(p, &kq, &mut out),
            (1, Ok(()))
        );
        assert_eq!(
            (out[0].ident, out[0].filter, out[0].data),
            (wfd as usize, EVFILT_WRITE, PIPE_SIZE as i64)
        );

        // A write wakes the reader's knote: readable with the byte, the writer's room less.
        assert_eq!(write(&pp, Dir::Wr, b"x", false), (Ok(()), 1));
        let (n, r) = crate::file::event::tests::scan(p, &kq, &mut out);
        assert_eq!((n, r), (2, Ok(())));
        let seen = |fd: i32, filter: i16| {
            out[..n]
                .iter()
                .find(|e| e.ident == fd as usize && e.filter == filter)
                .map(|e| e.data)
        };
        assert_eq!(seen(rfd, EVFILT_READ), Some(1));
        assert_eq!(seen(wfd, EVFILT_WRITE), Some(PIPE_SIZE as i64 - 1));

        // EVFILT_EXCEPT: poll's only (kevent(2) gets EINVAL; select's EPERM, below).
        assert_eq!(reg(rfd, EVFILT_EXCEPT, EV_ADD), Err(Errno::EINVAL));
        let held = crate::file::event::test_knote(&kq, 999);
        let kn = held.kn();
        let except = Some(PipeFilter::Except);
        assert_eq!(
            pp.kqfilter(Dir::Rd, except, true, true, kn),
            Err(Errno::EPERM)
        );
        assert_eq!(
            pp.kqfilter(Dir::Rd, except, false, false, kn),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            pp.kqfilter(Dir::Rd, None, false, false, kn),
            Err(Errno::EINVAL)
        );
        crate::file::event::test_knote_drop(&kq, held);

        // EV_DELETE detaches through the filter (filt_pipedetach, under the pair's lock).
        assert_eq!(reg(rfd, EVFILT_READ, EV_DELETE), Ok(()));
        assert_eq!(reg(wfd, EVFILT_WRITE, EV_DELETE), Ok(()));
        assert!(pp.end(Dir::Rd).klist.is_empty());

        // The reader gone, EVFILT_WRITE hooks on wf's own pipe, active with EOF.
        crate::file::event::tests::close_fd(p, rfd);
        assert_eq!(reg(wfd, EVFILT_WRITE, EV_ADD), Ok(()));
        assert!(!pp.end(Dir::Wr).klist.is_empty());
        assert_eq!(
            crate::file::event::tests::scan(p, &kq, &mut out),
            (1, Ok(()))
        );
        assert_eq!((out[0].ident, out[0].data), (wfd as usize, 0));
        assert_ne!(out[0].flags & crate::file::event::EV_EOF, 0, "EV_EOF");
        assert_eq!(reg(wfd, EVFILT_WRITE, EV_DELETE), Ok(()));
        assert!(pp.end(Dir::Wr).klist.is_empty());

        drop(pp);
        crate::file::event::tests::close_fd(p, wfd);
    }

    /// A uio of the thread `p` over the kernel bytes `buf`, through the operations of `fp`: how
    /// many moved.
    fn file_write(
        fp: &FileRef<Kf>,
        p: crate::file::event::tests::T,
        buf: &[u8],
    ) -> (Result<(), Errno>, usize) {
        let mut iov = [Iovec::default()];
        let mut uio = Uio::kernel_write(&mut iov, buf, Some(p));
        let error = fp.ops().write(fp, &mut uio, 0);
        (error, buf.len() - uio.uio_resid)
    }

    /// As [`file_write`], a read of at most `n` bytes.
    fn file_read(
        fp: &FileRef<Kf>,
        p: crate::file::event::tests::T,
        n: usize,
    ) -> (Result<(), Errno>, Vec<u8>) {
        let mut buf = vec![0u8; n];
        let mut iov = [Iovec::default()];
        let mut uio = Uio::kernel_read(&mut iov, &mut buf, Some(p));
        let error = fp.ops().read(fp, &mut uio, 0);
        let got = n - uio.uio_resid;
        buf.truncate(got);
        (error, buf)
    }

    /// `pipeops`: `read(2)`, `write(2)`, `ioctl(2)` and `fstat(2)` of the files that `pipe(2)`
    /// makes, by the numbers that userland sends; a read of a file made non-blocking.
    #[test]
    fn the_file_s_operations_move_bytes_and_answer_ioctl_and_stat() {
        let p = crate::file::event::tests::setup(71);
        testutil::set_copy_kernel(true);
        let (fds, pp) = pipe_files(p);
        let [rf, wf] = fds.map(|fd| fd_getfile(p.fd(), fd).unwrap());
        assert!(rf.has_ops::<PipeFileOps>() && wf.has_ops::<PipeFileOps>());
        assert_eq!(rf.flag() & (FREAD | FWRITE), FREAD | FWRITE);

        assert_eq!(file_write(&wf, p, b"abc"), (Ok(()), 3));
        let ioctl = |com: u64, arg: i32| {
            let mut data = arg.to_ne_bytes();
            let error = rf.ops().ioctl(&rf, com, &mut data, p);
            error.map(|()| i32::from_ne_bytes(data))
        };
        assert_eq!(ioctl(FIONREAD, 9), Ok(3));
        assert_eq!(ioctl(FIOASYNC, 1), Ok(1));
        assert!(pp.end(Dir::Rd).has(PIPE_ASYNC) && !pp.end(Dir::Wr).has(PIPE_ASYNC));
        assert_eq!(ioctl(FIOASYNC, 0), Ok(0));
        assert!(!pp.end(Dir::Rd).has(PIPE_ASYNC));
        // The owner, by each of its names: a process that is not there; none.
        for set in [FIOSETOWN, SIOCSPGRP, TIOCSPGRP] {
            assert_eq!(ioctl(set, 99_999), Err(Errno::ESRCH), "{set:#x}");
            assert_eq!(ioctl(set, 0), Ok(0), "{set:#x}");
        }
        for get in [FIOGETOWN, SIOCGPGRP, TIOCGPGRP] {
            assert_eq!(ioctl(get, 7), Ok(0), "{get:#x}");
        }
        // sys_ioctl handles FIONBIO itself; the pipe does not.
        assert_eq!(ioctl(sysdefs::file::filio::FIONBIO, 1), Err(Errno::ENOTTY));

        let mut st = Stat {
            st_nlink: 9,
            ..Stat::default()
        };
        assert_eq!(rf.ops().stat(&rf, &mut st, p), Ok(()));
        assert_eq!((st.st_mode, st.st_nlink), (S_IFIFO, 0));
        assert_eq!(
            (st.st_size, st.st_blksize, st.st_blocks),
            (3, PIPE_SIZE as i32, 1)
        );
        let cred = rf.cred();
        assert_eq!(
            (st.st_uid, st.st_gid),
            (cred.cr_uid.get(), cred.cr_gid.get())
        );
        assert_eq!(rf.ops().seek(&rf, &mut 0, 0, p), Err(Errno::ESPIPE));

        assert_eq!(file_read(&rf, p, 8), (Ok(()), b"abc".to_vec()));
        rf.f_flag.fetch_or(FNONBLOCK as u32, Ordering::Relaxed);
        assert_eq!(file_read(&rf, p, 8), (Err(Errno::EAGAIN), Vec::new()));

        testutil::set_copy_kernel(false);
        drop((pp, rf, wf));
        for fd in fds {
            crate::file::event::tests::close_fd(p, fd);
        }
    }

    /// What a kqueue, `poll(2)` and `select(2)` tell of a pipe's files: data, room, and the end
    /// of file once the writer is closed.
    #[test]
    fn kevent_poll_and_select_see_a_pipe_s_data_and_its_end() {
        /// This test's own user memory: two pollfds, two sets and a time.
        const AT: usize = testutil::USER_BASE + 0x2_c020;

        let p = crate::file::event::tests::setup(72);
        let (_kfd, kq) = crate::file::event::tests::new_kqueue(p);
        let ([rfd, wfd], pp) = pipe_files(p);
        let mut out = [Kevent::default(); 4];
        let poll = |fds: [(i32, i16); 2]| {
            let upl = UserPtr::<Pollfd>::new(AT);
            let set = fds.map(|(fd, events)| Pollfd {
                fd,
                events,
                revents: 0,
            });
            upl.copyout_slice(&set).unwrap();
            let n = sys_poll(p, upl, 2, 0).unwrap();
            let mut back = [Pollfd::default(); 2];
            upl.copyin_slice(&mut back).unwrap();
            (n, back.map(|f| f.revents))
        };
        let select = |r: u32, w: u32| {
            let [ur, uw] = [AT + 0x20, AT + 0x28].map(UserPtr::<FdMask>::new);
            let time = UserPtr::<[i64; 2]>::new(AT + 0x30);
            ur.copyout(&r).unwrap();
            uw.copyout(&w).unwrap();
            time.copyout(&[0, 0]).unwrap();
            let nd = rfd.max(wfd) + 1;
            sys_pselect(p, nd, [ur, uw, UserPtr::new(0)], time, None)
                .map(|n| (n, ur.copyin().unwrap(), uw.copyin().unwrap()))
        };

        // Empty: only the end that writes is ready.
        assert_eq!(poll([(rfd, POLLIN), (wfd, POLLOUT)]), (1, [0, POLLOUT]));
        assert_eq!(select(1 << rfd, 1 << wfd), Ok((1, 0, 1 << wfd)));

        let reg = |fd: i32, filter: i16, flags: u16| {
            crate::file::event::tests::reg(p, &kq, ev_set(fd as usize, filter, flags, 0, 0, 7))
        };
        // The reader's knote is on the pipe's list, with nothing to tell yet.
        assert_eq!(reg(rfd, EVFILT_READ, EV_ADD), Ok(()));
        assert!(!pp.klist_empty(Dir::Rd), "hooked on the read side");
        assert_eq!(
            crate::file::event::tests::scan(p, &kq, &mut out),
            (0, Ok(()))
        );
        assert_eq!(write(&pp, Dir::Wr, b"ping", false), (Ok(()), 4));
        assert_eq!(kq.count(), 1);
        assert_eq!(reg(wfd, EVFILT_WRITE, EV_ADD | EV_ONESHOT), Ok(()));
        assert_eq!(
            poll([(rfd, POLLIN), (wfd, POLLOUT)]),
            (2, [POLLIN, POLLOUT])
        );
        assert_eq!(select(1 << rfd, 1 << wfd), Ok((2, 1 << rfd, 1 << wfd)));
        let (n, _) = crate::file::event::tests::scan(p, &kq, &mut out);
        assert_eq!(n, 2);
        let room = out[..2].iter().find(|k| k.ident == wfd as usize).unwrap();
        assert_eq!(
            (room.filter, room.data),
            (EVFILT_WRITE, PIPE_SIZE as i64 - 4)
        );
        // The writer's knote went with its one event.
        let (n, _) = crate::file::event::tests::scan(p, &kq, &mut out);
        assert_eq!((n, out[0].ident, out[0].data), (1, rfd as usize, 4));
        assert_eq!(out[0].filter, EVFILT_READ);
        assert_eq!((out[0].udata, out[0].flags & EV_EOF), (7, 0));

        // Drained: the knote stays and has nothing to tell, until the next write.
        assert_eq!(read(&pp, Dir::Rd, 8, false), (Ok(()), b"ping".to_vec()));
        assert_eq!(
            crate::file::event::tests::scan(p, &kq, &mut out),
            (0, Ok(()))
        );
        assert_eq!(write(&pp, Dir::Wr, b"pong", false), (Ok(()), 4));

        // The writer closes: end of file, after what is left.
        crate::file::event::tests::close_fd(p, wfd);
        let (n, _) = crate::file::event::tests::scan(p, &kq, &mut out);
        assert_eq!((n, out[0].flags & EV_EOF), (1, EV_EOF));
        assert_eq!(
            poll([(rfd, POLLIN), (wfd, POLLIN)]),
            (2, [POLLIN | POLLHUP, POLLNVAL])
        );
        assert_eq!(select(1 << rfd, 0), Ok((1, 1 << rfd, 0)));
        assert_eq!(select(1 << wfd, 0), Err(Errno::EBADF));

        drop(pp);
        crate::file::event::tests::close_fd(p, rfd);
        assert_eq!(kq.nknotes(), 0);
        crate::file::event::kqpoll_exit(p);
    }

    /// A knote's hook is the index of the pipe whose list it is on.
    #[test]
    fn a_pipe_is_found_by_its_index() {
        for d in [Dir::Rd, Dir::Wr] {
            assert_eq!(Dir::from_index(d.index()), Some(d));
        }
        assert_eq!(Dir::from_index(2), None);
    }

    /// The erased tables are the filters' own: `FILTEROP_ISFD | FILTEROP_MPSAFE` and every
    /// entry the impl's (`f_attach` the trait's default: the C's NULL, never called for a
    /// knote `pipe_kqfilter` hooked).
    #[test]
    fn the_pipe_filterops_are_the_filters_erased() {
        for f in [PipeFilter::Read, PipeFilter::Write, PipeFilter::Except] {
            let t = PipePair::<Kg>::filterops(f);
            assert_eq!(t.f_flags, FILTEROP_ISFD | FILTEROP_MPSAFE);
            assert!(t.f_detach.is_some() && t.f_event.is_some());
            assert!(t.f_modify.is_some() && t.f_process.is_some());
        }
    }

    #[test]
    fn kinfo_shows_one_address_for_both_ends() {
        let (r, w, pp) = pair();

        let rk = pp.kinfo(Dir::Rd);
        let wk = pp.kinfo(Dir::Wr);
        assert_ne!(rk.addr, 0);
        assert_eq!((rk.peer, wk.peer), (wk.addr, rk.addr));
        // fstat(1) prints MAXIMUM(f_data, pipe_peer): the same for both ends.
        assert_eq!(rk.addr.max(rk.peer), wk.addr.max(wk.peer));

        assert_eq!(pp.ioctl(Dir::Rd, PipeIoctl::Async(true)), Ok(None));
        assert_eq!(pp.kinfo(Dir::Rd).state, PIPE_ASYNC);

        w.close();
        let rk = pp.kinfo(Dir::Rd);
        assert_eq!(rk.peer, 0, "pipe_peer is 0 once the peer is destroyed");
        assert_eq!(rk.state, PIPE_ASYNC | PIPE_EOF, "the word whole");

        drop(pp);
        r.close();
    }

    #[test]
    fn a_big_write_grows_an_empty_buffer() {
        static P: Pipes<Kg> = Pipes::new(testutil::page_memory());
        let (r, w) = setup(&P).create().unwrap();
        let pp = r.pair().clone();

        let big = pattern(0, PIPE_SIZE + 1);
        assert_eq!(write(&pp, Dir::Wr, &big, true), (Ok(()), PIPE_SIZE + 1));
        assert_eq!(pp.end(Dir::Rd).size(), BIG_PIPE_SIZE);
        assert_eq!(P.nbigpipe(), 1);
        assert_eq!(P.amountpipekva(), (BIG_PIPE_SIZE + PIPE_SIZE) as u32);
        assert_eq!(read(&pp, Dir::Rd, BIG_PIPE_SIZE, false).1, big);

        drop(pp);
        r.close();
        assert_eq!(P.nbigpipe(), 0, "freeing a big buffer gives its slot back");
        w.close();
        assert_eq!(P.amountpipekva(), 0);
    }

    #[test]
    fn a_fault_stops_the_copy_and_keeps_what_moved() {
        let (r, w, pp) = pair();

        // The source faults after 3 bytes: the segment is not counted.
        let mut uio = Buf {
            data: b"abcdef".to_vec(),
            pos: 0,
            source: true,
            fault_at: 3,
            nonblock: Arc::new(AtomicBool::new(false)),
        };
        assert_eq!(pp.write(Dir::Wr, &mut uio), Err(Errno::EFAULT));
        assert_eq!(pp.end(Dir::Rd).cnt(), 0);
        assert!(!pp.end(Dir::Rd).has(PIPE_LOCK));

        assert_eq!(write(&pp, Dir::Wr, b"abcdef", false), (Ok(()), 6));
        let mut uio = Buf {
            data: vec![0; 6],
            pos: 0,
            source: false,
            fault_at: 2,
            nonblock: Arc::new(AtomicBool::new(false)),
        };
        assert_eq!(pp.read(Dir::Rd, &mut uio), Err(Errno::EFAULT));
        assert_eq!(pp.end(Dir::Rd).cnt(), 6, "nothing consumed");
        assert_eq!(
            pp.lock.read().ends[0].buffer.mem.as_ref().map(|m| m.len()),
            Some(PIPE_SIZE)
        );

        drop(pp);
        r.close();
        w.close();
    }

    #[test]
    fn a_blocked_reader_is_woken_by_a_write_and_by_the_writers_close() {
        let (r, w, pp) = pair();

        let reader = {
            let pp = pp.clone();
            thread::spawn(move || read(&pp, Dir::Rd, 16, false))
        };
        // Wait until the reader sleeps for data (PIPE_WANTR), then write.
        while !pp.end(Dir::Rd).has(PIPE_WANTR) {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(write(&pp, Dir::Wr, b"wake", false), (Ok(()), 4));
        assert_eq!(reader.join().unwrap(), (Ok(()), b"wake".to_vec()));

        let reader = {
            let pp = pp.clone();
            thread::spawn(move || read(&pp, Dir::Rd, 16, false))
        };
        while !pp.end(Dir::Rd).has(PIPE_WANTR) {
            thread::sleep(Duration::from_millis(1));
        }
        w.close();
        assert_eq!(reader.join().unwrap(), (Ok(()), Vec::new()), "EOF");

        drop(pp);
        r.close();
    }

    #[test]
    fn a_blocked_writer_is_woken_by_a_read() {
        let (r, w, pp) = pair();

        assert_eq!(
            write(&pp, Dir::Wr, &pattern(0, PIPE_SIZE), false).1,
            PIPE_SIZE
        );
        let writer = {
            let pp = pp.clone();
            thread::spawn(move || write(&pp, Dir::Wr, &pattern(PIPE_SIZE, 100), false))
        };
        while !pp.end(Dir::Rd).has(PIPE_WANTW) {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(
            read(&pp, Dir::Rd, PIPE_SIZE, false).1,
            pattern(0, PIPE_SIZE)
        );
        assert_eq!(writer.join().unwrap(), (Ok(()), 100));
        assert_eq!(read(&pp, Dir::Rd, 200, false).1, pattern(PIPE_SIZE, 100));

        drop(pp);
        r.close();
        w.close();
    }

    /// `pipe2(2)` end to end on a thread's own table: the flags checked first, a pair whose
    /// files are the two lowest free descriptors (`fds[0]` reads `pp_rpipe`, `fds[1]`
    /// `pp_wpipe`), both `FREAD | FWRITE` (and `FNONBLOCK`), `pipe_file`'s object holding the
    /// end, `UF_EXCLOSE`/`UF_FORKCLOSE` on both, the two numbers copied out; a fault on the
    /// copy releases both descriptors and the pair goes back to its pool with its files.
    #[test]
    fn pipe2_checks_its_flags_and_copies_out_both_descriptors() {
        static P: Pipes<Kg> = Pipes::new(testutil::page_memory());
        let pipes = setup(&P);
        let p = crate::file::event::tests::setup(71);
        let fdp = UserPtr::new(testutil::USER_BASE + 64);

        assert_eq!(
            pipes.sys_pipe2(p, fdp, 0x8000_0000_u32 as i32),
            Err(Errno::EINVAL)
        );
        assert_eq!(pipes.sys_pipe2(p, fdp, O_CLOEXEC | 0x1), Err(Errno::EINVAL));
        assert_eq!(pipes.nout(), 0, "no pair for bad flags");

        assert_eq!(pipes.sys_pipe2(p, fdp, O_CLOEXEC | FNONBLOCK), Ok(()));
        let mut fds = [0i32; 2];
        fdp.copyin_slice(&mut fds).unwrap();
        assert_eq!(fds, [0, 1], "the lowest free descriptors");
        for (fd, dir) in [(fds[0], Dir::Rd), (fds[1], Dir::Wr)] {
            let (fp, fl) = crate::file::descrip::fd_getfile_flags(p.fd(), fd).unwrap();
            assert_eq!(fp.f_type(), crate::file::DTYPE_PIPE);
            assert_eq!(fp.flag(), FREAD | FWRITE | FNONBLOCK);
            assert_eq!(
                fl & crate::file::descrip::UF_EXCLOSE,
                crate::file::descrip::UF_EXCLOSE
            );
            let end = fp.data().and_then(|d| d.pipe.as_ref()).unwrap();
            assert_eq!(end.dir(), dir);
            fp.frele(Some(p)).unwrap();
        }
        assert_eq!(pipes.nout(), 1);

        assert_eq!(pipes.sys_pipe(p, fdp), Ok(()));
        fdp.copyin_slice(&mut fds).unwrap();
        assert_eq!(fds, [2, 3]);
        let (fp, fl) = crate::file::descrip::fd_getfile_flags(p.fd(), 2).unwrap();
        assert_eq!(
            (fp.flag(), fl & crate::file::descrip::UF_EXCLOSE),
            (FREAD | FWRITE, 0)
        );
        fp.frele(Some(p)).unwrap();
        assert_eq!(pipes.nout(), 2);

        // O_CLOFORK: UF_FORKCLOSE (and not UF_EXCLOSE) on both descriptors.
        assert_eq!(pipes.sys_pipe2(p, fdp, O_CLOFORK), Ok(()));
        fdp.copyin_slice(&mut fds).unwrap();
        assert_eq!(fds, [4, 5]);
        for fd in fds {
            let (fp, fl) = crate::file::descrip::fd_getfile_flags(p.fd(), fd).unwrap();
            let both = crate::file::descrip::UF_EXCLOSE | crate::file::descrip::UF_FORKCLOSE;
            assert_eq!(
                fl & both,
                crate::file::descrip::UF_FORKCLOSE,
                "descriptor {fd}"
            );
            assert_eq!(fp.flag(), FREAD | FWRITE);
            fp.frele(Some(p)).unwrap();
        }
        assert_eq!(pipes.nout(), 3);

        // A fault on the copy: both descriptors released, the pair back with its files.
        let bad = UserPtr::new(testutil::USER_BASE + testutil::USER_LEN - 4);
        assert_eq!(pipes.sys_pipe2(p, bad, O_CLOFORK), Err(Errno::EFAULT));
        assert!(crate::file::descrip::fd_getfile(p.fd(), 6).is_none());
        assert!(crate::file::descrip::fd_getfile(p.fd(), 7).is_none());
        assert_eq!(pipes.nout(), 3);

        for fd in 0..6 {
            crate::file::event::tests::close_fd(p, fd);
        }
        assert_eq!(pipes.nout(), 0, "the last close frees each pair");
    }

    #[test]
    fn dir_names_the_peer() {
        assert_eq!(Dir::Rd.other(), Dir::Wr);
        assert_eq!(Dir::Wr.other(), Dir::Rd);
        for d in [Dir::Rd, Dir::Wr] {
            assert_eq!(Dir::from_index(d.index()), Some(d));
        }
        assert_eq!(Dir::from_index(2), None);
    }

    /// The `#define NAME value` lines of a header under `$OPENBSD_SRC`, the values as numbers
    /// (decimal, hexadecimal, a product in parentheses, or another name of the same file).
    fn defines(path: &str) -> std::collections::BTreeMap<std::string::String, i64> {
        use std::string::{String, ToString};
        let root = std::env::var("OPENBSD_SRC").expect("OPENBSD_SRC (just test-ref)");
        let text = std::fs::read_to_string(std::format!("{root}/{path}")).unwrap();
        let mut raw: Vec<(String, String)> = Vec::new();
        for line in text.lines() {
            let Some(rest) = line.trim_start().strip_prefix("#define") else {
                continue;
            };
            let mut words = rest.split_whitespace();
            let (Some(name), Some(value)) = (words.next(), words.next()) else {
                continue;
            };
            raw.push((name.to_string(), value.to_string()));
        }
        let number = |v: &str| -> Option<i64> {
            let v = v.trim_matches(|c| c == '(' || c == ')');
            let mut product = 1i64;
            for f in v.split('*') {
                let f = f.trim();
                product *= match f.strip_prefix("0x") {
                    Some(h) => i64::from_str_radix(h, 16).ok()?,
                    None => f.parse().ok()?,
                };
            }
            Some(product)
        };
        let mut out = std::collections::BTreeMap::new();
        for (name, value) in &raw {
            if let Some(n) = number(value) {
                out.insert(name.clone(), n);
            }
        }
        for (name, value) in &raw {
            if let Some(&n) = out.get(value) {
                out.entry(name.clone()).or_insert(n);
            }
        }
        out
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn constants_match_the_c_headers() {
        let pipe = defines("sys/sys/pipe.h");
        for (name, ours) in [
            ("PIPE_SIZE", PIPE_SIZE as i64),
            ("BIG_PIPE_SIZE", BIG_PIPE_SIZE as i64),
            ("PIPE_ASYNC", i64::from(PIPE_ASYNC)),
            ("PIPE_WANTR", i64::from(PIPE_WANTR)),
            ("PIPE_WANTW", i64::from(PIPE_WANTW)),
            ("PIPE_WANTD", i64::from(PIPE_WANTD)),
            ("PIPE_EOF", i64::from(PIPE_EOF)),
            ("PIPE_LOCK", i64::from(PIPE_LOCK)),
            ("PIPE_LWANT", i64::from(PIPE_LWANT)),
        ] {
            assert_eq!(pipe.get(name), Some(&ours), "{name}");
        }
        // Every PIPE_* of the header is here.
        assert_eq!(pipe.keys().filter(|k| k.starts_with("PIPE_")).count(), 8);
        assert_eq!(
            defines("sys/sys/syslimits.h").get("PIPE_BUF"),
            Some(&(PIPE_BUF as i64))
        );
        assert_eq!(
            defines("sys/sys/param.h").get("PRIBIO"),
            Some(&i64::from(PRIBIO))
        );
        let fcntl = defines("sys/sys/fcntl.h");
        assert_eq!(fcntl.get("O_CLOEXEC"), Some(&i64::from(O_CLOEXEC)));
        assert_eq!(fcntl.get("O_CLOFORK"), Some(&i64::from(O_CLOFORK)));
        assert_eq!(fcntl.get("FNONBLOCK"), Some(&i64::from(FNONBLOCK)));
    }
}
/* </TESTS> */
