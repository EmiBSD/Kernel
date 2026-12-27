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
 * Copyright (c) 2015 Nicholas Marriott <nicm@openbsd.org>
 * Copyright (c) 2015 Theo de Raadt <deraadt@openbsd.org>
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
/* </LICENSES> */

/* <CODE> */
//! `pledge(2)`: `kern/kern_pledge.c`.
//!
//! Upstream: sys/kern/kern_pledge.c @ 3ce1f3f79392
//! LZ: sys/kern/kern_pledge.rs@e8249449d905
//!
//! A process that called `pledge(2)` has `PS_PLEDGE` set and its promises in `ps_pledge`,
//! which every system call copies into the thread's own `p_pledge`. The system call prologue
//! asks [`pledge_syscall`] whether a promise covers the call; what a covered call then does
//! (looks a path up, reads a sysctl, issues an ioctl, passes a file) is asked of the narrower
//! checks here. A violation ends in [`pledge_fail`]: a line on the controlling terminal,
//! `APLEDGE` in the accounting flags and a `SIGABRT` that cannot be caught, or only `ENOSYS`
//! under the "error" promise.
//!
//! ## Deviations
//! - A bug of the C is fixed (`OPENBSD_BUGS` 1000, the user's decision 71): a thread
//!   asleep in a system call while a sibling makes the process's first `pledge(2)` has no copy
//!   of the promises, and the C reads that as no promise at all: a narrow check that it meets
//!   later in the call kills a process that keeps them. Here such a thread is held to the
//!   promises of the process.
//! - `KTRACE` is not ported: nothing is traced of the promises nor of a violation.
//! - The devices this kernel does not configure have no class in [`pledge_ioctl`], as the C
//!   built with a count of zero: `NVIDEO`, `NDRM`, `NVMM` and `NPSP`. The promises exist.
//! - `AF_FRAME` (`net/frame.h`) is not ported: `pledge_sockopt`'s "mcast" class for its
//!   sockets is left out, and no socket of that family can be made.
//! - `SMALL_KERNEL` is not configured: the paths of `__pledge_open(2)` and the `sysctl(2)`
//!   names are checked.
//! - `swapctl(2)` is not ported: [`pledge_swapctl`] has no caller yet.
//!
//! ## Redesign
//! - One copy of the checks, over any glue, in safe code. Each one begins at `pledged`: the
//!   promises of a pledged thread, or nothing to check.
//! - The C's `d_open == xxopen` and `d_ioctl == diskmapioctl` tests ask the type of the
//!   device's row (`fs::spec::cdev_is`), and `d_type == D_DISK` its kind; the test that the
//!   vnode is a character device stays beside each. "bpf" also asks the type of the file's
//!   operations (`is_vnops`; the C's `fo_ioctl == vn_ioctl`).
//! - [`pledge_ioctl`] is one dispatch over the request and [`pledge_sysctl`] one over the
//!   name, each class with the promises that open it, where the C has a sequence of tests by
//!   promise: the classes share no request and no name (`each_request_is_in_one_class`,
//!   `sysctl_is_the_c_s_sequence`), so the first match is the only one.
//! - `pledgepaths[]`'s item is `PledgePath`, the five kinds of file the C tells apart and the
//!   two it marks, so the C's "pledgepaths table is broken" panic has no case left.
//! - `parsepledges` again follows the C: a blank before the first promise is an empty name,
//!   `EINVAL` (LZ skipped it). Its buffer is a typed `malloc(9)` block, freed by its drop.
//! - `sys_pledge` decides and stores under one hold of `ps_mtx` (`restrict`), and answers
//!   there whether the unveils are to go.
//! - A thread's copy of the promises is a [`PledgeWord`], none or some: the C's 0 is both the
//!   thread that has none yet and the one that may do nothing (`pledge("")`). "None" is a
//!   value of the same word that no promises have and that would promise nothing (`NO_COPY`),
//!   so a thread's pool item, whose size `vmstat -m` shows, is no larger for it.
//! - A violation needs the thread pinned, for the signal: [`pledge_fail`] pins through the
//!   glue and [`pledge_fail_pinned`] is for a caller that holds the pin. A glue that cannot
//!   pin its threads panics: the kill is never skipped.
//! - The machine's `sysctl(2)` names are data (`sysdefs::proc::machdep`): the C's `#ifdef`s.

use core::pin::Pin;
use core::sync::atomic::Ordering;

use hal::mem::malloc::{M_WAITOK, MArray};
use hal::sync::klock::{kernel_lock, kernel_unlock};
use hal::user::UserPtr;
use sysdefs::base::errno::Errno;
use sysdefs::base::param::MAXPATHLEN;
use sysdefs::base::types::{Gid, Pid, Uid, major};
use sysdefs::dev::audioio::{
    AUDIO_GETDEV, AUDIO_GETPAR, AUDIO_GETPOS, AUDIO_MIXER_DEVINFO, AUDIO_MIXER_READ,
    AUDIO_MIXER_WRITE, AUDIO_SETPAR, AUDIO_START, AUDIO_STOP,
};
use sysdefs::dev::biovar::{BIOCDISK, BIOCINQ, BIOCINSTALLBOOT, BIOCVOL};
use sysdefs::dev::dkio::{DIOCGDINFO, DIOCGPDINFO, DIOCMAP, DIOCRLDINFO, DIOCWDINFO};
use sysdefs::dev::mtio::{MTIOCGET, MTIOCTOP};
use sysdefs::dev::termios::{
    TIOCCBRK, TIOCCDTR, TIOCEXCL, TIOCEXT, TIOCFLUSH, TIOCGETA, TIOCGPGRP, TIOCGWINSZ, TIOCSBRK,
    TIOCSCTTY, TIOCSDTR, TIOCSETA, TIOCSETAF, TIOCSETAW, TIOCSPGRP, TIOCSTART, TIOCSTAT,
    TIOCSWINSZ, TIOCUCNTL,
};
use sysdefs::dev::tty::PTMGET;
use sysdefs::file::fcntl::F_SETOWN;
use sysdefs::file::filio::{FIOCLEX, FIONBIO, FIONCLEX, FIONREAD};
use sysdefs::fs::mount::{VFS_BCACHESTAT, VFS_GENERIC};
use sysdefs::fs::namei::UNVEIL_PLEDGEOPEN;
use sysdefs::net::bpf::BIOCGSTATS;
use sysdefs::net::pfvar::{
    DIOCADDRULE, DIOCGETSTATUS, DIOCKILLSRCNODES, DIOCNATLOOK, DIOCRADDTABLES, DIOCRCLRADDRS,
    DIOCRCLRTABLES, DIOCRCLRTSTATS, DIOCRGETTSTATS, DIOCRSETADDRS, DIOCXBEGIN, DIOCXCOMMIT,
};
use sysdefs::net::route::RTF_LLINFO;
use sysdefs::net::socket::{
    AF_INET, AF_INET6, AF_UNIX, NET_RT_DUMP, NET_RT_FLAGS, NET_RT_IFLIST, NET_RT_IFNAMES,
    NET_RT_SOURCE, NET_RT_TABLE, PF_ROUTE, SO_ERROR, SO_RCVBUF, SO_RTABLE, SO_TIMESTAMP,
    SOL_SOCKET,
};
use sysdefs::net::sockio::{
    SIOCAIFADDR, SIOCATMARK, SIOCDIFADDR, SIOCGIFADDR, SIOCGIFDATA, SIOCGIFDESCR, SIOCGIFFLAGS,
    SIOCGIFGMEMB, SIOCGIFGROUP, SIOCGIFMEDIA, SIOCGIFMETRIC, SIOCGIFRDOMAIN, SIOCGIFXFLAGS,
    SIOCSIFMTU,
};
use sysdefs::netinet::in_::{
    IP_ADD_MEMBERSHIP, IP_DROP_MEMBERSHIP, IP_IPDEFTTL, IP_MINTTL, IP_MULTICAST_IF,
    IP_MULTICAST_LOOP, IP_MULTICAST_TTL, IP_OPTIONS, IP_PORTRANGE, IP_RECVDSTADDR, IP_RECVDSTPORT,
    IP_TOS, IP_TTL, IPPROTO_IP, IPPROTO_IPV6, IPPROTO_TCP,
};
use sysdefs::netinet::tcp::{
    TCP_INFO, TCP_MAXSEG, TCP_MD5SIG, TCP_NODELAY, TCP_NOPUSH, TCP_SACK_ENABLE,
};
use sysdefs::netinet6::in6::{
    IPV6_DONTFRAG, IPV6_JOIN_GROUP, IPV6_LEAVE_GROUP, IPV6_MINHOPCOUNT, IPV6_MULTICAST_HOPS,
    IPV6_MULTICAST_IF, IPV6_MULTICAST_LOOP, IPV6_PORTRANGE, IPV6_RECVDSTPORT, IPV6_RECVHOPLIMIT,
    IPV6_RECVPKTINFO, IPV6_RECVTCLASS, IPV6_TCLASS, IPV6_UNICAST_HOPS, IPV6_USE_MIN_MTU,
    IPV6_V6ONLY,
};
use sysdefs::netinet6::in6_var::{
    SIOCAIFADDR_IN6, SIOCDIFADDR_IN6, SIOCGIFAFLAG_IN6, SIOCGIFALIFETIME_IN6, SIOCGIFDSTADDR_IN6,
    SIOCGIFINFO_IN6, SIOCGIFNETMASK_IN6, SIOCGNBRINFO_IN6,
};
use sysdefs::proc::acct::APLEDGE;
use sysdefs::proc::machdep::MachdepNames;
#[allow(
    clippy::wildcard_imports,
    reason = "pledge.h's promises, named as the C names them"
)]
use sysdefs::proc::pledge::*;
use sysdefs::proc::proc_::{PS_COREDUMP, PS_EXECPLEDGE, PS_PLEDGE};
#[allow(
    clippy::wildcard_imports,
    reason = "syscall.h's numbers, named as the C names them"
)]
use sysdefs::proc::syscall::*;
use sysdefs::proc::sysctl::{
    CTL_HW, CTL_KERN, CTL_MACHDEP, CTL_NET, CTL_VFS, CTL_VM, HW_MACHINE, HW_NCPU, HW_NCPUONLINE,
    HW_PAGESIZE, HW_PHYSMEM64, HW_SENSORS, HW_USERMEM64, KERN_ARGMAX, KERN_AUTOCONF_SERIAL,
    KERN_BOOTTIME, KERN_CCPU, KERN_CLOCKRATE, KERN_CONSDEV, KERN_CPTIME, KERN_CPTIME2,
    KERN_CPUSTATS, KERN_DOMAINNAME, KERN_FSCALE, KERN_HOSTNAME, KERN_MAXPARTITIONS, KERN_NGROUPS,
    KERN_OSRELEASE, KERN_OSTYPE, KERN_OSVERSION, KERN_POSIX1, KERN_PROC, KERN_PROC_ARGS,
    KERN_PROC_ARGV, KERN_PROC_CWD, KERN_PROC_ENV, KERN_RAWPARTITION, KERN_SOMAXCONN, KERN_SYSVSHM,
    KERN_VERSION,
};
use sysdefs::vm::mman::PROT_EXEC;
use sysdefs::vm::swap::{SWAP_NSWAP, SWAP_STATS};
use sysdefs::vm::uvmexp::{VM_LOADAVG, VM_MALLOC_CONF, VM_MAXSLP, VM_PSSTRINGS, VM_UVMEXP};

use super::cred::groupmember;
use super::exec::M_TEMP;
use super::{ProcGlue, Process, SINGLE_DEEP, SINGLE_UNWIND, Thread, U64Word};
use crate::assert::kpanic;
use crate::base::prf::Str;
use crate::dev::audio::AudioDev;
use crate::dev::conf::{CharDevice, DevKind};
use crate::dev::diskmap::DiskmapDev;
use crate::file::{
    DTYPE_DMABUF, DTYPE_PIPE, DTYPE_SOCKET, DTYPE_SYNC, DTYPE_VNODE, File, FileGlue,
};
use crate::fs::namei::{BPU_LOCALTIME, BPU_ZONEINFO, BYPASSUNVEIL, Nameidata};
use crate::fs::spec::{cdev_is, try_devsw};
use crate::fs::unveil::unveil_destroy;
use crate::fs::vnode::Vtype::{VBAD, VBLK, VCHR, VDIR};
use crate::fs::vnode::{VISTTY, Vnode};
use crate::fs::vnops::VnodeFileOps;
use crate::net::bpf::BpfDev;
use crate::net::pf::pf_ioctl::PfDev;
use crate::net::proto::Protocol;
use crate::net::sockbuf::SS_DNS;
use crate::sig::{PsGuard, sigabort, single_thread_clear, single_thread_set};
use crate::tty::pty::{PtcDev, PtmDev};
use crate::vm::types::VmProt;

/// `AF_INET` as the checks take a family (an `int`).
const INET: i32 = AF_INET as i32;
/// `AF_INET6`, and `PF_INET6` as a `sysctl(2)` name.
const INET6: i32 = AF_INET6 as i32;
/// `AF_UNIX`.
const UNIX: i32 = AF_UNIX as i32;
/// `PF_ROUTE` as a `sysctl(2)` name.
const ROUTE: i32 = PF_ROUTE as i32;
/// `RTF_LLINFO` as a `sysctl(2)` name.
const LLINFO: i32 = RTF_LLINFO as i32;

/// The names of `<machine/cpu.h>` that `pledge_sysctl` knows, this machine's.
#[cfg(target_arch = "x86_64")]
const MACHDEP: MachdepNames = sysdefs::proc::machdep::amd64::NAMES;
#[cfg(target_arch = "aarch64")]
const MACHDEP: MachdepNames = sysdefs::proc::machdep::arm64::NAMES;

/// `pledgereq[]`: each promise's name and flags, sorted by name ([`pledgereq_flags`] searches
/// it by bisection).
const PLEDGEREQ: &[(&[u8], u64)] = &[
    (b"audio", PLEDGE_AUDIO),
    (b"bpf", PLEDGE_BPF),
    (b"chown", PLEDGE_CHOWN | PLEDGE_CHOWNUID),
    (b"cpath", PLEDGE_CPATH),
    (b"disklabel", PLEDGE_DISKLABEL),
    (b"dns", PLEDGE_DNS),
    (b"dpath", PLEDGE_DPATH),
    (b"drm", PLEDGE_DRM),
    (b"error", PLEDGE_ERROR),
    (b"exec", PLEDGE_EXEC),
    (b"fattr", PLEDGE_FATTR | PLEDGE_CHOWN),
    (b"flock", PLEDGE_FLOCK),
    (b"getpw", PLEDGE_GETPW),
    (b"id", PLEDGE_ID),
    (b"inet", PLEDGE_INET),
    (b"mcast", PLEDGE_MCAST),
    (b"pf", PLEDGE_PF),
    (b"proc", PLEDGE_PROC),
    (b"prot_exec", PLEDGE_PROTEXEC),
    (b"ps", PLEDGE_PS),
    (b"recvfd", PLEDGE_RECVFD),
    (b"route", PLEDGE_ROUTE),
    (b"rpath", PLEDGE_RPATH),
    (b"sendfd", PLEDGE_SENDFD),
    (b"settime", PLEDGE_SETTIME),
    (b"stdio", PLEDGE_STDIO),
    (b"tape", PLEDGE_TAPE),
    (b"tty", PLEDGE_TTY),
    (b"unix", PLEDGE_UNIX),
    (b"unveil", PLEDGE_UNVEIL),
    (b"video", PLEDGE_VIDEO),
    (b"vminfo", PLEDGE_VMINFO),
    (b"vmm", PLEDGE_VMM),
    (b"wpath", PLEDGE_WPATH),
    (b"wroute", PLEDGE_WROUTE),
];

/// `pledgepaths[]`: the paths `__pledge_open(2)` opens, sorted by name ([`checkpledgepaths`]
/// searches it by bisection).
const PLEDGEPATHS: &[(&[u8], PledgePath)] = &[
    (b"/dev/null", PledgePath::Null),
    (b"/dev/tty", PledgePath::Tty),
    (b"/etc/group", PledgePath::Getpw),
    (b"/etc/hosts", PledgePath::Dns),
    (b"/etc/localtime", PledgePath::Localtime),
    (b"/etc/netid", PledgePath::Getpw),
    (b"/etc/protocols", PledgePath::Dns),
    (b"/etc/pwd.db", PledgePath::Getpw),
    (b"/etc/resolv.conf", PledgePath::Dns),
    (b"/etc/services", PledgePath::Dns),
    (b"/etc/spwd.db", PledgePath::Spwd),
];

/// Where `tzset(3)`'s files are ([`checkzoneinfopath`]).
const ZONEINFO: &[u8] = b"/usr/share/zoneinfo/";

/// The promises without which no path can be looked up: `pledge(2)` drops the unveils of a
/// process that keeps none of them.
const PLEDGE_PATHS: u64 = PLEDGE_RPATH
    | PLEDGE_WPATH
    | PLEDGE_CPATH
    | PLEDGE_DPATH
    | PLEDGE_EXEC
    | PLEDGE_UNIX
    | PLEDGE_UNVEIL;

/// What [`PLEDGE_SYSCALLS`] is made of: the promises, any one of which covers each of the
/// calls. The least risky and most needed ones come first, as in the C.
const SYSCALL_CLASSES: &[(u64, &[i32])] = &[
    // The least a process needs: to end, to bind its functions, to report its own death
    // (`sendsyslog` and `thrkill` are the stack protector's, `utrace` is ld.so's for
    // ltrace(1)).
    (
        PLEDGE_ALWAYS,
        &[
            SYS_exit,
            SYS_kbind,
            SYS___get_tcb,
            SYS___set_tcb,
            SYS_pledge,
            SYS_sendsyslog,
            SYS_thrkill,
            SYS_utrace,
            SYS_pinsyscalls,
        ],
    ),
    // To read about oneself is safe.
    (
        PLEDGE_STDIO,
        &[
            SYS_getuid,
            SYS_geteuid,
            SYS_getresuid,
            SYS_getgid,
            SYS_getegid,
            SYS_getresgid,
            SYS_getgroups,
            SYS_getlogin_r,
            SYS_getpgrp,
            SYS_getpgid,
            SYS_getppid,
            SYS_getsid,
            SYS_getthrid,
            SYS_getrlimit,
            SYS_getrtable,
            SYS_gettimeofday,
            SYS_getdtablecount,
            SYS_getrusage,
            SYS_issetugid,
            SYS_clock_getres,
            SYS_clock_gettime,
            SYS_getpid,
        ],
    ),
    // `sysctl` reads a few names only, more with "route", "inet", "dns", "ps" or "vminfo"
    // (`pledge_sysctl`); `profil` is for programs compiled with -pg.
    (PLEDGE_STDIO, &[SYS_sysctl, SYS_profil]),
    // malloc(3) and its family.
    (
        PLEDGE_STDIO,
        &[
            SYS_getentropy,
            SYS_madvise,
            SYS_minherit,
            SYS_mmap,
            SYS_mprotect,
            SYS_mimmutable,
            SYS_mquery,
            SYS_munmap,
            SYS_msync,
            SYS_break,
            SYS_umask,
        ],
    ),
    // Reads and writes. A send that names an address needs a network promise
    // (`pledge_sendit`), a message that passes files "sendfd" or "recvfd".
    (
        PLEDGE_STDIO,
        &[
            SYS_read,
            SYS_readv,
            SYS_pread,
            SYS_preadv,
            SYS_write,
            SYS_writev,
            SYS_pwrite,
            SYS_pwritev,
            SYS_recvmsg,
            SYS_recvmmsg,
            SYS_recvfrom,
            SYS_ftruncate,
            SYS_lseek,
            SYS_fpathconf,
            SYS_sendto,
            SYS_sendmsg,
            SYS_sendmmsg,
        ],
    ),
    // Signals and timers.
    (
        PLEDGE_STDIO,
        &[
            SYS_nanosleep,
            SYS_sigaltstack,
            SYS_sigprocmask,
            SYS_sigsuspend,
            SYS_sigaction,
            SYS_sigreturn,
            SYS_sigpending,
            SYS_getitimer,
            SYS_setitimer,
        ],
    ),
    // Programs driven by events.
    (
        PLEDGE_STDIO,
        &[
            SYS_poll,
            SYS_ppoll,
            SYS_kevent,
            SYS_kqueue,
            SYS_kqueue1,
            SYS_select,
            SYS_pselect,
        ],
    ),
    // The descriptors a process has. Few options of a socket are allowed (`pledge_sockopt`),
    // and `F_SETOWN` needs "proc" (`pledge_fcntl`).
    (
        PLEDGE_STDIO,
        &[
            SYS_fstat,
            SYS_fsync,
            SYS_setsockopt,
            SYS_getsockopt,
            SYS_fcntl,
            SYS_close,
            SYS_dup,
            SYS_dup2,
            SYS_dup3,
            SYS_closefrom,
            SYS_shutdown,
            SYS_fchdir,
            SYS_pipe,
            SYS_pipe2,
            SYS_socketpair,
        ],
    ),
    // `kill` reaches another process with "proc" only (`pledge_kill`), and `ioctl` goes past
    // `FIONREAD` and `FIONBIO` by the other promises (`pledge_ioctl`).
    (PLEDGE_STDIO, &[SYS_wait4, SYS_waitid, SYS_kill, SYS_ioctl]),
    // The calls that take a path meet the rest of their checks in `pledge_namei`.
    (PLEDGE_RPATH | PLEDGE_WPATH, &[SYS_open, SYS_openat]),
    (PLEDGE_STDIO, &[SYS___pledge_open]),
    (
        PLEDGE_RPATH,
        &[
            SYS_stat,
            SYS_access,
            SYS_readlink,
            SYS___realpath,
            SYS_chdir,
            SYS_fstatat,
            SYS_faccessat,
            SYS_readlinkat,
            SYS_lstat,
        ],
    ),
    // To set the adjustment needs "settime" (`pledge_adjtime`).
    (PLEDGE_STDIO, &[SYS_adjtime]),
    (PLEDGE_SETTIME, &[SYS_adjfreq, SYS_settimeofday]),
    // What a program with threads needs.
    (
        PLEDGE_STDIO,
        &[
            SYS___tfork,
            SYS_sched_yield,
            SYS_futex,
            SYS___thrsleep,
            SYS___thrwakeup,
            SYS___threxit,
            SYS___thrsigdivert,
            SYS_getthrname,
            SYS_setthrname,
        ],
    ),
    // Processes and identities.
    (PLEDGE_PROC, &[SYS_fork, SYS_vfork, SYS_setpgid, SYS_setsid]),
    (
        PLEDGE_PROC | PLEDGE_ID,
        &[SYS_setrlimit, SYS_getpriority, SYS_setpriority],
    ),
    (
        PLEDGE_ID,
        &[
            SYS_setuid,
            SYS_seteuid,
            SYS_setreuid,
            SYS_setresuid,
            SYS_setgid,
            SYS_setegid,
            SYS_setregid,
            SYS_setresgid,
            SYS_setgroups,
            SYS_setlogin,
            SYS_setrtable,
        ],
    ),
    (PLEDGE_UNVEIL, &[SYS_unveil]),
    (PLEDGE_EXEC, &[SYS_execve]),
    // Files made, moved and removed.
    (PLEDGE_WPATH, &[SYS_truncate]),
    (PLEDGE_RPATH | PLEDGE_CPATH, &[SYS_rename]),
    (
        PLEDGE_CPATH,
        &[
            SYS_rmdir,
            SYS_renameat,
            SYS_link,
            SYS_linkat,
            SYS_symlink,
            SYS_symlinkat,
            SYS_unlink,
            SYS_unlinkat,
            SYS_mkdir,
            SYS_mkdirat,
        ],
    ),
    (
        PLEDGE_DPATH,
        &[SYS_mkfifo, SYS_mkfifoat, SYS_mknod, SYS_mknodat],
    ),
    // Its lookup asks for "rpath" too.
    (PLEDGE_TTY, &[SYS_revoke]),
    // These tell paths, so they are reads of them.
    (
        PLEDGE_RPATH,
        &[
            SYS___getcwd,
            SYS_getdents,
            SYS_getfsstat,
            SYS_statfs,
            SYS_fstatfs,
            SYS_pathconf,
            SYS_pathconfat,
        ],
    ),
    // Attributes.
    (
        PLEDGE_FATTR,
        &[
            SYS_utimes,
            SYS_futimes,
            SYS_utimensat,
            SYS_futimens,
            SYS_chmod,
            SYS_fchmod,
            SYS_fchmodat,
            SYS_chflags,
            SYS_chflagsat,
            SYS_fchflags,
        ],
    ),
    (
        PLEDGE_CHOWN,
        &[SYS_chown, SYS_fchownat, SYS_lchown, SYS_fchown],
    ),
    // Sockets.
    (
        PLEDGE_INET | PLEDGE_UNIX | PLEDGE_DNS,
        &[SYS_socket, SYS_connect, SYS_bind],
    ),
    (PLEDGE_STDIO, &[SYS_getsockname, SYS_getpeername]),
    (
        PLEDGE_INET | PLEDGE_UNIX,
        &[SYS_listen, SYS_accept4, SYS_accept],
    ),
    (PLEDGE_FLOCK, &[SYS_flock]),
    (PLEDGE_GETPW, &[SYS_ypconnect]),
    (PLEDGE_VMINFO, &[SYS_swapctl]),
    // For its request to write the instruction cache back, and no other.
    (PLEDGE_PROTEXEC, &[SYS_sysarch]),
];

/// `PLEDGEPATH_*`: what a path of `__pledge_open(2)` is, so what opens it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PledgePath {
    /// `/dev/null`: daemon(3) and other such functions, with "stdio".
    Null,
    /// `/dev/tty`: readpassphrase(3) and getpass(3), with "tty".
    Tty,
    /// `/etc/spwd.db`: the encrypted passwords, never opened: "getpw" is refused without a
    /// kill.
    Spwd,
    /// The files of getpwent(3) and getgrent(3), with "getpw".
    Getpw,
    /// The files of the resolver, with "dns".
    Dns,
    /// `/etc/localtime`: tzset(3), which often runs late in a program.
    Localtime,
    /// A file under `/usr/share/zoneinfo/` ([`checkzoneinfopath`]).
    Zoneinfo,
}

/// `pledge_syscalls[]`: the promises that cover each system call, by number; 0 for a call that
/// no promise covers, `PLEDGE_ALWAYS` for one that every pledged process may make.
static PLEDGE_SYSCALLS: [u64; SYS_MAXSYSCALL] = {
    let mut table = [0u64; SYS_MAXSYSCALL];
    let mut i = 0;
    while i < SYSCALL_CLASSES.len() {
        let (promises, calls) = SYSCALL_CLASSES[i];
        let mut j = 0;
        while j < calls.len() {
            let code = calls[j] as usize;
            assert!(table[code] == 0, "a system call in two classes");
            table[code] = promises;
            j += 1;
        }
        i += 1;
    }
    table
};

/// `p_pledge`: a thread's own copy of its process's promises, taken at every system call that
/// they cover. `None` until the first one since the process pledged, which a copy of no promise
/// at all is not. Only the thread itself writes and reads it (\[o\]), and its parent before it
/// runs.
///
/// One word, as the C's `p_pledge`. The value that says "no copy" never leaves it: [`Self::get`]
/// is its only reader, and [`Self::set`] cannot store it as promises.
pub struct PledgeWord(U64Word);

/// The bits of every promise: those that `pledge(2)` names and `PLEDGE_CHOWN`, which it cannot.
const PROMISES: u64 = {
    let mut bits = PLEDGE_CHOWN;
    let mut i = 0;
    while i < PLEDGENAMES.len() {
        bits |= PLEDGENAMES[i].0;
        i += 1;
    }
    bits
};

/// No copy, in a [`PledgeWord`]: the bits outside `PLEDGE_USERSET`. No promise has one of them,
/// so it is no set of promises, and whoever took it for one would find nothing promised, not
/// even "error": a misread refuses.
const NO_COPY: u64 = !PLEDGE_USERSET;

const _: () = {
    assert!(NO_COPY != 0, "pledge(\"\") is not \"no copy\"");
    assert!(PROMISES & NO_COPY == 0, "a promise is in \"no copy\"");
    let mut i = 0;
    while i < PLEDGE_SYSCALLS.len() {
        // A call that every pledged process may make asks for no promise.
        let covers = PLEDGE_SYSCALLS[i];
        assert!(covers == PLEDGE_ALWAYS || covers & !PROMISES == 0);
        i += 1;
    }
};

impl PledgeWord {
    /// No copy yet.
    pub const fn new() -> Self {
        Self(U64Word::new(NO_COPY))
    }

    /// The promises copied, if any were.
    #[inline]
    pub fn get(&self) -> Option<u64> {
        let word = self.0.get();
        (word != NO_COPY).then_some(word)
    }

    /// Copies `promises`, or forgets the copy. A bit that is no user's promise is not copied,
    /// so what is copied is never "no copy".
    #[inline]
    pub fn set(&self, promises: Option<u64>) {
        self.0.set(match promises {
            Some(promises) => promises & PLEDGE_USERSET,
            None => NO_COPY,
        });
    }
}

impl Default for PledgeWord {
    fn default() -> Self {
        Self::new()
    }
}

/// The promises that hold `p` when its process is pledged, `None` when there is nothing to
/// check. They are those of the system call it is in (`p_pledge`), not the process's of this
/// moment, unless the call is older than any promise: then the process's are all there is.
#[inline]
pub(crate) fn pledged<G: ProcGlue>(p: &Thread<G>) -> Option<u64> {
    let pr = p.process();
    if pr.ps_flags.load(Ordering::Relaxed) & PS_PLEDGE == 0 {
        return None;
    }
    Some(p.p_pledge.get().unwrap_or_else(|| in_force(pr)))
}

/// The promises of the process `pr`, whose `PS_PLEDGE` the caller saw: `restrict` stores them
/// and then the flag under `ps_mtx`, so whoever saw the flag finds them here.
#[cold]
fn in_force<G: ProcGlue>(pr: &Process<G>) -> u64 {
    let _g = pr.ps_mtx.lock();
    pr.ps_pledge.load(Ordering::Relaxed)
}

/// The check of the system call `code` again, for a `p` that has waited in it until the other
/// threads of its process stopped (`single_thread_set`): one of them may have called
/// `pledge(2)` since the call's own check. The promises of now hold `p` for the rest of the
/// call. A process that pledged nothing is left alone.
///
/// A call refused here ends as one refused when it starts. With "error" it is `ENOSYS`, and
/// the other threads go on. Without, `p` has killed its process ([`pledge_fail`]), and they
/// stay stopped until `exit1` ends them, as after any other kill: let go, they would run on in
/// a killed process, and one that calls `_exit(2)`, which needs no promise, before `p` is dead
/// would end it with a status of its own. Either way the caller has no stop left to clear.
///
/// One of them may have been refused itself, and have killed the process, while `p` waited for
/// it to stop. No promise is left then, but the program gave up none: `p` dies as well, and
/// the terminal, which has that thread's line, gets no other.
pub(crate) fn pledge_recheck<G: ProcGlue>(p: &Thread<G>, code: i32) -> Result<(), Errno> {
    if p.process().ps_flags.load(Ordering::Relaxed) & PS_PLEDGE == 0 {
        return Ok(());
    }
    let Err((error, covers)) = pledge_syscall(p, code) else {
        return Ok(());
    };
    // Alone, there is nobody to keep stopped.
    if promised_error(p) || !p.has_sibling() {
        single_thread_clear(p);
    }
    if p.process().ps_acflag.get() & APLEDGE == 0 {
        return Err(pledge_fail(p, error, covers));
    }
    let Some(p) = G::thread_pin(p) else {
        kpanic(format_args!("pledge_recheck: the glue pins no thread"))
    };
    kernel_lock();
    sigabort(p);
    kernel_unlock();
    Err(error)
}

/// `parsepledges`: the flags of the promises at the user address `promises`; `EINVAL` for a
/// name that is no promise, and `copyinstr(9)`'s errors.
fn parsepledges(promises: UserPtr<u8>) -> Result<u64, Errno> {
    let Some(mut rbuf) = MArray::new(M_TEMP, M_WAITOK, MAXPATHLEN, |_| 0u8) else {
        kpanic(format_args!("pledge: out of memory (M_WAITOK)"))
    };
    let rbuflen = promises.copyinstr(&mut rbuf)?;
    // KTRACE: not ported.
    parse_promises(&rbuf[..rbuflen.saturating_sub(1)])
}

/// The scan of [`parsepledges`] over the string without its NUL: names apart by one blank or
/// more. Blanks may end the string but not begin it: the name before them is empty, and no
/// promise.
fn parse_promises(mut rest: &[u8]) -> Result<u64, Errno> {
    let mut flags = 0;
    while !rest.is_empty() {
        let end = rest.iter().position(|&c| c == b' ').unwrap_or(rest.len());
        flags |= pledgereq_flags(&rest[..end]).ok_or(Errno::EINVAL)?;
        let blanks = rest[end..].iter().take_while(|&&c| c == b' ').count();
        rest = &rest[end + blanks..];
    }
    Ok(flags)
}

/// `pledge(2)`: the process keeps to `promises` from now on, and to `execpromises` once it
/// executes another program; a null one is left as it is. Either can only be reduced
/// (`EPERM`), except that a process with "error" has what it did not promise before ignored.
pub fn sys_pledge<G: ProcGlue>(
    p: &Thread<G>,
    promises: UserPtr<u8>,
    execpromises: UserPtr<u8>,
) -> Result<(), Errno> {
    let pr = p.process();

    // Any error in what the user gave comes before the process is looked at.
    let given = |s: UserPtr<u8>| {
        if s.is_null() {
            Ok(None)
        } else {
            parsepledges(s).map(Some)
        }
    };
    let promises = given(promises)?;
    let execpromises = given(execpromises)?;

    if restrict(pr, promises, execpromises)? {
        // No path can be looked up any more, so the unveils and their vnodes go. The process
        // has one thread meanwhile: another may be asleep in namei().
        let _ = single_thread_set(p, SINGLE_UNWIND);
        kernel_lock();
        unveil_destroy(pr);
        kernel_unlock();
        single_thread_clear(p);
    }
    Ok(())
}

/// `sys_pledge` under `ps_mtx`: both strings checked against the promises in force, then both
/// stored, or neither. Whether the process promised to look no path up, so that its unveils
/// have no use left.
pub(super) fn restrict<G: ProcGlue>(
    pr: &Process<G>,
    promises: Option<u64>,
    execpromises: Option<u64>,
) -> Result<bool, Errno> {
    let _g = pr.ps_mtx.lock();
    let flags = pr.ps_flags.load(Ordering::Relaxed);

    let promises = match promises {
        Some(new) if flags & PS_PLEDGE != 0 => {
            let now = pr.ps_pledge.load(Ordering::Relaxed);
            // In "error" mode an increase is not asked for, a decrease is accepted.
            let new = if now & PLEDGE_ERROR != 0 {
                new & now & PLEDGE_USERSET
            } else {
                new
            };
            if new | now != now {
                return Err(Errno::EPERM);
            }
            Some(new)
        }
        new => new,
    };
    if let Some(new) = execpromises
        && flags & PS_EXECPLEDGE != 0
    {
        let now = pr.ps_execpledge.get();
        if new | now != now {
            return Err(Errno::EPERM);
        }
    }

    if let Some(new) = promises {
        pr.ps_pledge.store(new, Ordering::Relaxed);
        pr.ps_flags.fetch_or(PS_PLEDGE, Ordering::SeqCst);
    }
    if let Some(new) = execpromises {
        pr.ps_execpledge.set(new);
        pr.ps_flags.fetch_or(PS_EXECPLEDGE, Ordering::SeqCst);
    }
    Ok(promises.is_some_and(|new| new & PLEDGE_PATHS == 0))
}

/// What a new process gets of `parent`'s promises: the flags that say there are any, those it
/// has now and those of its next `execve(2)`. Under `parent`'s `ps_mtx`, which `restrict` holds
/// over all three, so a `pledge(2)` is in all of it or in nothing.
pub(super) fn pledge_fork<G: ProcGlue>(
    _g: &PsGuard<'_, G>,
    parent: &Process<G>,
) -> (u32, u64, u64) {
    (
        parent.ps_flags.load(Ordering::Relaxed) & (PS_PLEDGE | PS_EXECPLEDGE),
        parent.ps_pledge.load(Ordering::Relaxed),
        parent.ps_execpledge.get(),
    )
}

/// `pledge_syscall`: whether the pledged thread `p` may make the system call `code`, whose
/// promises are the thread's until its next one. Refused, the error and the promises that
/// would have covered the call, for [`pledge_fail`].
#[inline]
pub fn pledge_syscall<G: ProcGlue>(p: &Thread<G>, code: i32) -> Result<(), (Errno, u64)> {
    p.p_pledge_syscall.set(code);

    let Some(&covers) = usize::try_from(code)
        .ok()
        .and_then(|code| PLEDGE_SYSCALLS.get(code))
    else {
        return Err((Errno::EINVAL, 0));
    };
    if covers == PLEDGE_ALWAYS {
        return Ok(());
    }

    // The checks are per thread: a sibling's pledge(2) counts from the next system call.
    let pr = p.process();
    let covered = |pledge: u64| {
        p.p_pledge.set(Some(pledge));
        pledge & covers != 0
    };
    // Refused only by what `in_force` says: with no lock, the flag of the first pledge(2) can
    // be seen before its promises.
    if covered(pr.ps_pledge.load(Ordering::Relaxed)) || covered(in_force(pr)) {
        return Ok(());
    }
    Err((Errno::EPERM, covers))
}

/// `pledge_fail`: the pledged thread `p` broke its promises; what the refused call returns.
/// [`pledge_fail_pinned`] over the thread its glue pins, when there is more to do than to
/// answer "error"; `panic(9)` for a glue that cannot, since the process must not go on.
#[cold]
pub fn pledge_fail<G: ProcGlue>(p: &Thread<G>, error: Errno, code: u64) -> Errno {
    if promised_error(p) {
        return Errno::ENOSYS;
    }
    match G::thread_pin(p) {
        Some(p) => pledge_fail_pinned(p, error, code),
        None => kpanic(format_args!("pledge_fail: the glue pins no thread")),
    }
}

/// Whether the process of `p` asked, with "error", for an error instead of the kill.
fn promised_error<G: ProcGlue>(p: &Thread<G>) -> bool {
    pledged(p).is_some_and(|pledge| pledge & PLEDGE_ERROR != 0)
}

/// `pledge_fail` over the pinned thread. With "error" the answer is `ENOSYS` and nothing more
/// happens. Otherwise the terminal is told, by the first promise of `code` (those that would
/// have covered it, 0 for none), the process is stopped as far as it can be and gets a
/// `SIGABRT` that it cannot catch, and the answer is `error`.
#[cold]
pub fn pledge_fail_pinned<G: ProcGlue>(p: Pin<&Thread<G>>, error: Errno, code: u64) -> Errno {
    let pr = p.process();
    let name = PLEDGENAMES
        .iter()
        .find(|&&(bits, _)| bits & code != 0)
        .map_or(&b""[..], |&(_, name)| name);
    // KTRACE: not ported.

    if promised_error(&p) {
        return Errno::ENOSYS;
    }

    kernel_lock();
    crate::tty::uprintf(
        pr,
        format_args!(
            "{}[{}]: pledge \"{}\", syscall {}\n",
            Str(&pr.comm()),
            pr.ps_pid,
            Str(name),
            p.p_pledge_syscall.get()
        ),
    );
    pr.ps_acflag.set(pr.ps_acflag.get() | APLEDGE);

    // The process is suspect: its other threads stop at once if they can.
    if p.has_sibling() {
        let _ = single_thread_set(&p, SINGLE_UNWIND | SINGLE_DEEP);
    }

    // The signal that cannot be caught, for the core dump.
    sigabort(p);

    // No promise is left, for whatever still runs on the way out.
    pr.ps_pledge.store(0, Ordering::Relaxed);
    kernel_unlock();
    error
}

/// `checkpledgepaths`: which path of `__pledge_open(2)` `path` (without its NUL) is, `None`
/// for any other.
fn checkpledgepaths(path: &[u8]) -> Option<PledgePath> {
    PLEDGEPATHS
        .binary_search_by(|&(name, _)| name.cmp(path))
        .ok()
        .map(|i| PLEDGEPATHS[i].1)
}

/// `checkzoneinfopath`: whether `path` (without its NUL) is under `/usr/share/zoneinfo/` and
/// has no `..` component there (the C's 0; its -1 is `false`).
pub fn checkzoneinfopath(path: &[u8]) -> bool {
    path.strip_prefix(ZONEINFO)
        .is_some_and(|rest| rest.split(|&c| c == b'/').all(|name| name != b".."))
}

/// `pledge_namei`: whether the pledged thread `p` may look up `path` (the pathname, without
/// its NUL) for what `ni.ni_pledge` says. A `__pledge_open(2)` of a path it knows may set
/// `BYPASSUNVEIL`, and `BPU_LOCALTIME` or `BPU_ZONEINFO`, in the lookup's flags. A lookup that
/// says nothing is refused, so that no caller of `namei` can forget to say it.
///
/// A process that dumps its core is not checked: the kernel opens the file, not the program.
pub fn pledge_namei<G: ProcGlue>(
    p: &Thread<G>,
    ni: &mut Nameidata<'_, G>,
    path: &[u8],
) -> Result<(), Errno> {
    let Some(ple) = pledged(p) else {
        return Ok(());
    };
    if p.process().ps_flags.load(Ordering::Relaxed) & PS_COREDUMP != 0 {
        return Ok(());
    }
    let nip = ni.ni_pledge;

    if nip == 0 {
        return Err(pledge_fail(p, Errno::EPERM, 0));
    }

    // An execve(2) that is allowed.
    if nip & PLEDGE_EXEC != 0 && ple & PLEDGE_EXEC != 0 {
        return Ok(());
    }

    // `__pledge_open(2)`, which libc alone calls, opens a few paths whatever "rpath", "wpath"
    // and the unveils say, by the promise each one is for. The descriptor is meant to be read
    // and closed at once: it is marked `UF_PLEDGEOPEN`, and little can be done with it.
    if ni.ni_unveil & UNVEIL_PLEDGEOPEN != 0 {
        let item = checkpledgepaths(path)
            .or_else(|| checkzoneinfopath(path).then_some(PledgePath::Zoneinfo));
        let Some(item) = item else {
            // Not a path of libc's.
            return Err(pledge_fail(p, Errno::EACCES, nip & !ple));
        };
        let read = nip == PLEDGE_RPATH;
        let read_write = nip & !(PLEDGE_RPATH | PLEDGE_WPATH) == 0;
        let (mark, open) = match item {
            PledgePath::Null => (0, read_write),
            PledgePath::Tty => (0, ple & PLEDGE_TTY != 0 && read_write),
            PledgePath::Spwd => {
                if ple & PLEDGE_GETPW != 0 && read {
                    return Err(Errno::EPERM);
                }
                (0, false)
            }
            PledgePath::Getpw => (0, ple & PLEDGE_GETPW != 0 && read),
            PledgePath::Dns => (0, ple & PLEDGE_DNS != 0 && read),
            PledgePath::Localtime => (BPU_LOCALTIME, read),
            PledgePath::Zoneinfo => (BPU_ZONEINFO, read),
        };
        ni.ni_cnd.cn_flags |= mark | if open { BYPASSUNVEIL } else { 0 };
    }

    if ni.ni_cnd.cn_flags & BYPASSUNVEIL != 0 {
        return Ok(());
    }

    // Each thing the lookup says it does needs its promise.
    if nip & !ple != 0 {
        return Err(pledge_fail(p, Errno::EPERM, nip & !ple));
    }

    // The unveils are the lookup's to check.
    Ok(())
}

/// The vnode of a vnode's file (`fp->f_data` of a `DTYPE_VNODE` one), `None` for any other
/// file.
fn file_vnode<F: FileGlue>(fp: &File<F>) -> Option<&'static Vnode<F::Proc>> {
    if fp.f_type() == DTYPE_VNODE {
        fp.data().and_then(F::vnode_of)
    } else {
        None
    }
}

/// Whether `fp` may be passed in a message: a socket, a pipe, a DMA buffer, a sync file, or a
/// vnode that is not a directory (whose holder could look paths up from it).
fn is_passable<F: FileGlue>(fp: &File<F>) -> bool {
    match fp.f_type() {
        DTYPE_SOCKET | DTYPE_PIPE | DTYPE_DMABUF | DTYPE_SYNC => true,
        _ => file_vnode(fp).is_some_and(|vp| vp.vtype() != VDIR),
    }
}

/// `pledge_recvfd`: whether the pledged thread `p` may receive the file `fp`; one that is not
/// safe is `EPERM`, without a kill: the process did not choose it.
pub fn pledge_recvfd<G: ProcGlue>(p: &Thread<G>, fp: &File<G::FileGlue>) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    if pledge & PLEDGE_RECVFD == 0 {
        return Err(pledge_fail(p, Errno::EPERM, PLEDGE_RECVFD));
    }
    if is_passable(fp) {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// `pledge_sendfd`: whether the pledged thread `p` may send the file `fp`; one that is not
/// safe is a violation (`EINVAL`).
pub fn pledge_sendfd<G: ProcGlue>(p: &Thread<G>, fp: &File<G::FileGlue>) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    if pledge & PLEDGE_SENDFD == 0 {
        return Err(pledge_fail(p, Errno::EPERM, PLEDGE_SENDFD));
    }
    if is_passable(fp) {
        Ok(())
    } else {
        Err(pledge_fail(p, Errno::EINVAL, PLEDGE_SENDFD))
    }
}

/// `pledge_sysctl`: whether the pledged thread `p` may read the variable `mib`: a few names
/// always, others by its promises. None may be written: `new` that is not null is a
/// violation (`EFAULT`).
pub fn pledge_sysctl<G: ProcGlue>(p: &Thread<G>, mib: &[i32], new: usize) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    if new != 0 {
        return Err(pledge_fail(p, Errno::EFAULT, 0));
    }
    if sysctl_readable(&MACHDEP, pledge, mib) {
        Ok(())
    } else {
        Err(pledge_fail(p, Errno::EINVAL, 0))
    }
}

/// Whether `pledge` lets a thread read the variable `mib` on the machine whose names of
/// `CTL_MACHDEP` are `machdep`. No name is in two classes.
#[allow(
    clippy::match_same_arms,
    reason = "one arm for each reader of the names, as the C has them apart"
)]
fn sysctl_readable(machdep: &MachdepNames, pledge: u64, mib: &[i32]) -> bool {
    let has = |promises: u64| pledge & promises != 0;
    match *mib {
        // The routing table: whole, or its tables and sources; the link addresses, which show
        // the neighbours' MACs.
        [CTL_NET, ROUTE, 0, _, NET_RT_DUMP, _]
        | [CTL_NET, ROUTE, 0, _, NET_RT_DUMP, _, _]
        | [
            CTL_NET,
            ROUTE,
            0,
            0 | INET | INET6,
            NET_RT_TABLE | NET_RT_SOURCE,
            _,
        ]
        | [CTL_NET, ROUTE, 0, 0 | INET | INET6, NET_RT_FLAGS, LLINFO, _] => has(PLEDGE_ROUTE),
        // getifaddrs(3).
        [CTL_NET, ROUTE, 0, 0 | INET | INET6, NET_RT_IFLIST, _] => {
            has(PLEDGE_ROUTE | PLEDGE_INET | PLEDGE_DNS)
        }
        // if_nameindex(3).
        [CTL_NET, ROUTE, 0, 0, NET_RT_IFNAMES, _] => true,
        // sysconf(3).
        [CTL_NET, INET6, _] => has(PLEDGE_VMINFO),

        [
            CTL_KERN,
            KERN_FSCALE | KERN_BOOTTIME | KERN_CONSDEV | KERN_CPTIME,
        ]
        | [CTL_KERN, KERN_CPTIME2 | KERN_CPUSTATS, _] => has(PLEDGE_PS | PLEDGE_VMINFO),
        [CTL_KERN, KERN_PROC_ARGS, _, KERN_PROC_ARGV | KERN_PROC_ENV]
        | [CTL_KERN, KERN_PROC, _, _, _, _]
        | [CTL_KERN, KERN_PROC_CWD, _]
        | [CTL_KERN, KERN_CCPU]
        | [CTL_VM, VM_MAXSLP] => has(PLEDGE_PS),
        [CTL_VM, VM_UVMEXP] | [CTL_VFS, VFS_GENERIC, VFS_BCACHESTAT] => has(PLEDGE_VMINFO),
        [CTL_KERN, KERN_SOMAXCONN] => has(PLEDGE_INET | PLEDGE_UNIX),
        [CTL_KERN, KERN_RAWPARTITION | KERN_MAXPARTITIONS] => has(PLEDGE_DISKLABEL),

        // ntpd(8) reads the sensors.
        [CTL_HW, HW_SENSORS, _, ..] => true,
        // getdomainname(3), gethostname(3) and uname(3); the rest by its own name.
        [
            CTL_KERN,
            KERN_DOMAINNAME | KERN_HOSTNAME | KERN_OSTYPE | KERN_OSRELEASE | KERN_OSVERSION
            | KERN_VERSION | KERN_CLOCKRATE | KERN_ARGMAX | KERN_NGROUPS | KERN_SYSVSHM
            | KERN_POSIX1 | KERN_AUTOCONF_SERIAL,
        ] => true,
        // uname(3) and getpagesize(3), the memory and the processors.
        [
            CTL_HW,
            HW_MACHINE | HW_PAGESIZE | HW_PHYSMEM64 | HW_NCPU | HW_NCPUONLINE | HW_USERMEM64,
        ] => true,
        // setproctitle(3), getloadavg(3) and malloc(3)'s options.
        [CTL_VM, VM_PSSTRINGS | VM_LOADAVG | VM_MALLOC_CONF] => true,

        // machdep.chr2blk; what libm and libcrypto read of the processor.
        [CTL_MACHDEP, name, _] => Some(name) == machdep.cpu_chr2blk && has(PLEDGE_DISKLABEL),
        [CTL_MACHDEP, name] => [
            machdep.cpu_sse,
            machdep.cpu_id_aa64isar0,
            machdep.cpu_id_aa64isar1,
        ]
        .contains(&Some(name)),
        _ => false,
    }
}

/// `pledge_chown`: without "chown", the pledged thread `p` gives a file to nobody but itself
/// and to a group it is in (`EPERM`, without a kill); -1 changes nothing.
pub fn pledge_chown<G: ProcGlue>(p: &Thread<G>, uid: Uid, gid: Gid) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    if pledge & PLEDGE_CHOWNUID != 0 {
        return Ok(());
    }

    if uid != Uid::MAX && uid != p.ucred().cr_uid.get() {
        return Err(Errno::EPERM);
    }
    if gid != Gid::MAX && !groupmember(gid, p.ucred()) {
        return Err(Errno::EPERM);
    }
    Ok(())
}

/// `pledge_adjtime`: without "settime" the pledged thread `p` reads the adjustment of the
/// clock and does not set it: `EPERM`, without a kill, for a `delta` that is not null.
pub fn pledge_adjtime<G: ProcGlue>(p: &Thread<G>, delta: usize) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    if pledge & PLEDGE_SETTIME != 0 || delta == 0 {
        Ok(())
    } else {
        Err(Errno::EPERM)
    }
}

/// `pledge_sendit`: whether the pledged thread `p` may send to the address at `to`; with no
/// address (0) a send is a write.
pub fn pledge_sendit<G: ProcGlue>(p: &Thread<G>, to: usize) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    if pledge & (PLEDGE_INET | PLEDGE_UNIX | PLEDGE_DNS) != 0 || to == 0 {
        Ok(())
    } else {
        Err(pledge_fail(p, Errno::EPERM, PLEDGE_INET))
    }
}

/// Whether `vp` is a character device of the driver `D`: the C's `vp->v_type == VCHR &&
/// cdevsw[major(vp->v_rdev)].d_open == xxopen`.
fn is_node_of<G: ProcGlue, D: CharDevice<G>>(vp: Option<&Vnode<G>>) -> bool {
    vp.is_some_and(|vp| vp.vtype() == VCHR && cdev_is::<G, D>(major(vp.rdev())))
}

/// Whether the operations of `fp` are `vnops`: the C's `fp->f_ops->fo_ioctl == vn_ioctl`, since
/// no other table has that function. By their type ([`File::has_ops`]).
fn is_vnops<F: FileGlue>(fp: &File<F>) -> bool {
    fp.has_ops::<VnodeFileOps>()
}

/// Whether `vp` is a disk, by its character or its block device (`d_type == D_DISK`).
fn is_disk<G: ProcGlue>(vp: &Vnode<G>) -> bool {
    let Some(sw) = try_devsw::<G>() else {
        return false;
    };
    let kind = match vp.vtype() {
        VCHR => sw.cdev(major(vp.rdev())).kind(),
        VBLK => sw.bdev(major(vp.rdev())).kind(),
        _ => return false,
    };
    kind == DevKind::Disk
}

/// `pledge_ioctl`: whether the pledged thread `p` may issue the request `com` on `fp`: four
/// that any file has always, the others by the promise of their class and what the file is. A
/// revoked device, and a terminal's request on what is no terminal, are `ENOTTY` without a
/// kill, as isatty(3) expects.
pub fn pledge_ioctl<G: ProcGlue>(
    p: &Thread<G>,
    com: u64,
    fp: &File<G::FileGlue>,
) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    if matches!(com, FIONREAD | FIONBIO | FIOCLEX | FIONCLEX) {
        return Ok(());
    }

    let vp = file_vnode(fp);
    if vp.is_some_and(|vp| vp.vtype() == VBAD) {
        return Err(Errno::ENOTTY);
    }

    let has = |promises: u64| pledge & promises != 0;
    let is_socket = fp.f_type() == DTYPE_SOCKET;
    let is_tty = vp.is_some_and(|vp| vp.flag() & VISTTY != 0);
    let tty_read_write = has(PLEDGE_TTY) && has(PLEDGE_RPATH) && has(PLEDGE_WPATH);

    let allowed = match com {
        SIOCATMARK | SIOCGIFGROUP => has(PLEDGE_INET) && is_socket,

        // tcpdump(8)'s child, on ^C.
        BIOCGSTATS => has(PLEDGE_BPF) && is_node_of::<G, BpfDev<G>>(vp) && is_vnops(fp),

        // pax(1) and others ask whether a file is a tape.
        MTIOCGET | MTIOCTOP if has(PLEDGE_TAPE) && vp.is_some_and(|vp| vp.vtype() == VCHR) => {
            if is_tty {
                return Err(Errno::ENOTTY);
            }
            true
        }

        AUDIO_GETDEV | AUDIO_GETPOS | AUDIO_GETPAR | AUDIO_SETPAR | AUDIO_START | AUDIO_STOP
        | AUDIO_MIXER_DEVINFO | AUDIO_MIXER_READ | AUDIO_MIXER_WRITE => {
            has(PLEDGE_AUDIO) && is_node_of::<G, AudioDev<G>>(vp)
        }

        DIOCGDINFO | DIOCGPDINFO | DIOCRLDINFO | DIOCWDINFO | BIOCDISK | BIOCINQ
        | BIOCINSTALLBOOT | BIOCVOL => has(PLEDGE_DISKLABEL) && vp.is_some_and(is_disk),
        DIOCMAP => has(PLEDGE_DISKLABEL) && is_node_of::<G, DiskmapDev<G>>(vp),

        // relayd(8) and ftp-proxy(8).
        DIOCADDRULE | DIOCGETSTATUS | DIOCNATLOOK | DIOCRADDTABLES | DIOCRCLRADDRS
        | DIOCRCLRTABLES | DIOCRCLRTSTATS | DIOCRGETTSTATS | DIOCRSETADDRS | DIOCXBEGIN
        | DIOCXCOMMIT | DIOCKILLSRCNODES => has(PLEDGE_PF) && is_node_of::<G, PfDev<G>>(vp),

        PTMGET => tty_read_write && is_node_of::<G, PtmDev<G>>(vp),
        // vmd(8).
        TIOCUCNTL => tty_read_write && is_node_of::<G, PtcDev<G>>(vp),
        // What programs ask of a file that may be no terminal; a process group is set with
        // "proc" too.
        TIOCFLUSH | TIOCSTART | TIOCGPGRP | TIOCGETA | TIOCGWINSZ | TIOCSTAT if has(PLEDGE_TTY) => {
            if !is_tty {
                return Err(Errno::ENOTTY);
            }
            true
        }
        TIOCSPGRP if has(PLEDGE_TTY) && has(PLEDGE_PROC) => {
            if !is_tty {
                return Err(Errno::ENOTTY);
            }
            true
        }
        // cu(1), script(1), mail(1), editline(3); forkpty(3) and login_tty(3).
        TIOCSWINSZ | TIOCEXT | TIOCCBRK | TIOCSBRK | TIOCCDTR | TIOCSDTR | TIOCEXCL | TIOCSETA
        | TIOCSETAW | TIOCSETAF | TIOCSCTTY => has(PLEDGE_TTY) && is_tty,

        SIOCGIFADDR | SIOCGIFAFLAG_IN6 | SIOCGIFALIFETIME_IN6 | SIOCGIFDATA | SIOCGIFDESCR
        | SIOCGIFFLAGS | SIOCGIFMETRIC | SIOCGIFGMEMB | SIOCGIFRDOMAIN | SIOCGIFDSTADDR_IN6
        | SIOCGIFNETMASK_IN6 | SIOCGIFXFLAGS | SIOCGNBRINFO_IN6 | SIOCGIFINFO_IN6
        | SIOCGIFMEDIA => has(PLEDGE_ROUTE) && is_socket,
        SIOCAIFADDR | SIOCDIFADDR | SIOCAIFADDR_IN6 | SIOCDIFADDR_IN6 | SIOCSIFMTU => {
            has(PLEDGE_WROUTE) && is_socket
        }

        // NDRM, NVIDEO, NVMM and NPSP are 0 (see the deviations).
        _ => false,
    };
    if allowed {
        Ok(())
    } else {
        Err(pledge_fail(p, Errno::EPERM, PLEDGE_TTY))
    }
}

/// `pledge_sockopt`: whether the pledged thread `p` may get or `set` the option `optname` of
/// `level` on a socket of the protocol `pr`.
///
/// What a level and its options mean is the protocol's to say, within its address family. The
/// options of `SOL_SOCKET` are the same for every socket; a family has levels that all of its
/// protocols take, as `IPPROTO_IP` is of `AF_INET`; and a protocol may be of two families, as
/// TCP is, with the same options in both.
pub fn pledge_sockopt<G: ProcGlue>(
    p: &Thread<G>,
    set: bool,
    pr: &'static dyn Protocol<G>,
    level: i32,
    optname: i32,
) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    let has = |promises: u64| pledge & promises != 0;
    let af = pr.domain().family();

    match (level, optname) {
        // Too common to be refused.
        (SOL_SOCKET, SO_RCVBUF | SO_ERROR) => return Ok(()),
        // Programs take any stream for a TCP one.
        (IPPROTO_TCP, TCP_NODELAY) if matches!(af, INET | INET6 | UNIX) => return Ok(()),
        // And any internet socket for an IPv4 one.
        (IPPROTO_IP, IP_TOS) if matches!(af, INET | INET6) => return Ok(()),
        (IPPROTO_IPV6, IPV6_TCLASS) if af == INET6 => return Ok(()),
        (SOL_SOCKET, SO_RTABLE) if has(PLEDGE_WROUTE) => return Ok(()),
        // "mcast" over `AF_FRAME`: see the deviations.
        _ => {}
    }

    if !has(PLEDGE_INET | PLEDGE_UNIX | PLEDGE_DNS) {
        return Err(pledge_fail(p, Errno::EPERM, PLEDGE_INET));
    }
    match (level, optname) {
        // Some libraries of services set it.
        (SOL_SOCKET, SO_TIMESTAMP) => return Ok(()),
        // The resolver may.
        (IPPROTO_IPV6, IPV6_RECVPKTINFO | IPV6_USE_MIN_MTU) if has(PLEDGE_DNS) && af == INET6 => {
            return Ok(());
        }
        _ => {}
    }

    if !has(PLEDGE_INET | PLEDGE_UNIX) {
        return Err(pledge_fail(p, Errno::EPERM, PLEDGE_INET));
    }
    match (level, optname) {
        (SOL_SOCKET, SO_RTABLE) => return Err(pledge_fail(p, Errno::EINVAL, PLEDGE_WROUTE)),
        (SOL_SOCKET, _) => return Ok(()),
        _ => {}
    }

    // The rest is "inet"'s, on an internet socket.
    let mcast = has(PLEDGE_MCAST);
    let allowed = has(PLEDGE_INET)
        && match (af, level) {
            (INET | INET6, IPPROTO_TCP) => {
                i32::from(pr.protocol()) == IPPROTO_TCP
                    && matches!(
                        optname,
                        TCP_MD5SIG | TCP_SACK_ENABLE | TCP_MAXSEG | TCP_NOPUSH | TCP_INFO
                    )
            }
            (INET, IPPROTO_IP) => match optname {
                IP_OPTIONS => !set,
                IP_TTL | IP_MINTTL | IP_IPDEFTTL | IP_PORTRANGE | IP_RECVDSTADDR
                | IP_RECVDSTPORT => true,
                IP_MULTICAST_IF | IP_MULTICAST_TTL | IP_MULTICAST_LOOP | IP_ADD_MEMBERSHIP
                | IP_DROP_MEMBERSHIP => mcast,
                _ => false,
            },
            (INET6, IPPROTO_IPV6) => match optname {
                IPV6_DONTFRAG | IPV6_UNICAST_HOPS | IPV6_MINHOPCOUNT | IPV6_RECVHOPLIMIT
                | IPV6_PORTRANGE | IPV6_RECVPKTINFO | IPV6_RECVDSTPORT | IPV6_RECVTCLASS
                | IPV6_V6ONLY => true,
                IPV6_MULTICAST_IF | IPV6_MULTICAST_HOPS | IPV6_MULTICAST_LOOP | IPV6_JOIN_GROUP
                | IPV6_LEAVE_GROUP => mcast,
                _ => false,
            },
            _ => false,
        };
    if allowed {
        Ok(())
    } else {
        Err(pledge_fail(p, Errno::EPERM, PLEDGE_INET))
    }
}

/// `pledge_socket`: whether the pledged thread `p` may make or name a socket of `domain` (-1
/// for `accept(2)`, whose socket has one already) in the state `state`: a `SOCK_DNS` socket
/// (`SS_DNS`) is for "dns" alone.
pub fn pledge_socket<G: ProcGlue>(p: &Thread<G>, domain: i32, state: u32) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    let needs = match domain {
        _ if state & SS_DNS != 0 => PLEDGE_DNS,
        -1 => return Ok(()),
        INET | INET6 => PLEDGE_INET,
        UNIX => PLEDGE_UNIX,
        // No promise is for another domain.
        _ => return Err(pledge_fail(p, Errno::EINVAL, PLEDGE_INET)),
    };
    if pledge & needs != 0 {
        Ok(())
    } else {
        Err(pledge_fail(p, Errno::EPERM, needs))
    }
}

/// `pledge_flock`: whether the pledged thread `p` may lock a file.
pub fn pledge_flock<G: ProcGlue>(p: &Thread<G>) -> Result<(), Errno> {
    match pledged(p) {
        Some(pledge) if pledge & PLEDGE_FLOCK == 0 => {
            Err(pledge_fail(p, Errno::EPERM, PLEDGE_FLOCK))
        }
        _ => Ok(()),
    }
}

/// `pledge_swapctl`: whether the pledged thread `p` may make the request `cmd` of
/// `swapctl(2)`: to count and to list the swap areas, with "vminfo".
pub fn pledge_swapctl<G: ProcGlue>(p: &Thread<G>, cmd: i32) -> Result<(), Errno> {
    match pledged(p) {
        Some(pledge) if pledge & PLEDGE_VMINFO == 0 || !matches!(cmd, SWAP_NSWAP | SWAP_STATS) => {
            Err(pledge_fail(p, Errno::EPERM, PLEDGE_VMINFO))
        }
        _ => Ok(()),
    }
}

/// `pledgereq_flags`: the flags of the promise `req_name`, `None` when it is none.
fn pledgereq_flags(req_name: &[u8]) -> Option<u64> {
    PLEDGEREQ
        .binary_search_by(|&(name, _)| name.cmp(req_name))
        .ok()
        .map(|i| PLEDGEREQ[i].1)
}

/// `pledge_fcntl`: whether the pledged thread `p` may make the request `cmd` of `fcntl(2)`:
/// any but `F_SETOWN`, which signals others, without "proc".
pub fn pledge_fcntl<G: ProcGlue>(p: &Thread<G>, cmd: i32) -> Result<(), Errno> {
    match pledged(p) {
        Some(pledge) if pledge & PLEDGE_PROC == 0 && cmd == F_SETOWN => {
            Err(pledge_fail(p, Errno::EPERM, PLEDGE_PROC))
        }
        _ => Ok(()),
    }
}

/// `pledge_kill`: whether the pledged thread `p` may signal `pid`: any with "proc", its own
/// process and its group (0) without.
pub fn pledge_kill<G: ProcGlue>(p: &Thread<G>, pid: Pid) -> Result<(), Errno> {
    match pledged(p) {
        Some(pledge) if pledge & PLEDGE_PROC == 0 && pid != 0 && pid != p.process().ps_pid => {
            Err(pledge_fail(p, Errno::EPERM, PLEDGE_PROC))
        }
        _ => Ok(()),
    }
}

/// `pledge_protexec`: whether the pledged thread `p` may map memory with `prot`: executable
/// memory needs "prot_exec", but for ld.so and crt0, which run before the process's first
/// `kbind(2)`.
pub fn pledge_protexec<G: ProcGlue>(p: &Thread<G>, prot: VmProt) -> Result<(), Errno> {
    let Some(pledge) = pledged(p) else {
        return Ok(());
    };
    let pr = p.process();
    if pr.ps_kbind_addr.get() == 0 && pr.ps_kbind_cookie.get() == 0 {
        return Ok(());
    }
    if pledge & PLEDGE_PROTEXEC == 0 && prot & PROT_EXEC != 0 {
        return Err(pledge_fail(p, Errno::EPERM, PLEDGE_PROTEXEC));
    }
    Ok(())
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
pub(crate) mod tests {
    // Host tests for `kern_pledge.c`. The checks are asked through `World::ask`, which says
    // what the program meets: the call goes on, it fails, or the program is killed, with the
    // error and the promise that its terminal shows; a kill is only one when all that
    // `pledge_fail` does was done. The dispatches of `pledge_sysctl`, `pledge_ioctl` and
    // `pledge_sockopt` are compared, name by name and promise by promise, with the C's tests
    // written as data; the tables of OpenBSD's regress (`sys/kern/pledge`: `generic`, `open`,
    // `sockopt`, `sendrecvfd`, `execpromise`, `ioctl`) are run over the checks. The
    // reference-backed tests read the C's own tables, and run its three long checks as they
    // are written (`mod c`).

    use core::ops::RangeInclusive;
    use core::sync::atomic::AtomicU32;
    use std::boxed::Box;
    use std::cell::RefCell;
    use std::collections::BTreeMap;
    use std::string::{String, ToString};
    use std::sync::MutexGuard;
    use std::vec::Vec;
    use std::{assert, assert_eq, assert_ne, format, vec};

    use hal::ds::pin::pin_static;
    use hal::mem::pool::PoolBox;
    use hal::sync::klock::{self, kernel_lock_held};
    use sysdefs::base::types::makedev;
    use sysdefs::dev::mtio::{MTIOCGET, MTIOCTOP};
    use sysdefs::file::filio::FIOASYNC;
    use sysdefs::file::stat::Stat;
    use sysdefs::net::pfvar::DIOCSTART;
    use sysdefs::net::sockio::SIOCSIFFLAGS;
    use sysdefs::netinet::in_::{IPPROTO_ICMP, IPPROTO_ICMPV6, IPPROTO_UDP};
    use sysdefs::netinet6::in6::{ICMP6_FILTER, IPV6_PKTINFO, IPV6_RECVHOPOPTS};
    use sysdefs::sig::signal::{SIG_IGN, SIGABRT, Sigaction, sigmask};

    use self::glue::{Pf, Pg};
    use super::*;
    use crate::dev::conf::{BlockDevice, NotDef};
    use crate::file::descrip::filedesc_init;
    use crate::file::event::Knote;
    use crate::file::uio::Uio;
    use crate::file::{FileOps, FileRef, fnew};
    use crate::fs::lookup::ndinit;
    use crate::fs::namei::{LOOKUP, NiDirp};
    use crate::fs::spec::{CLONE_SHIFT, DevSwitch, register_devsw};
    use crate::fs::subr::{bdevvp, cdevvp};
    use crate::fs::testfs::{self, up};
    use crate::fs::vnode::Vtype;
    use crate::fs::vnode::Vtype::{VFIFO, VLNK, VREG};
    use crate::net::domain::Domain;
    use crate::net::proto::Usrreqs;
    use crate::proc::cred::{CredRef, Ucred};
    use crate::proc::sysarch::sys_sysarch;
    use crate::proc::{
        enternewpgrp, pgrp_alloc, process_alloc, procinit, session_alloc, thread_alloc,
    };
    use crate::sig::{Sigctx, cursig, setsigvec, siginit, test_sigacts};
    use crate::testutil::{self, TestFileData, test_vnode};
    use crate::tty::pty::PtsDev;
    use crate::tty::{TtyRef, ttioctl, ttsetwater, ttychars, ttymalloc};
    use sysdefs::dev::termios::{TIOCOUTQ, TTYDEF_CFLAG, TTYDEF_IFLAG, TTYDEF_LFLAG, TTYDEF_OFLAG};
    use sysdefs::dev::tty::{TS_CARR_ON, TS_ISOPEN};
    use sysdefs::proc::proc_::{P_SUSPSINGLE, PS_CONTROLT, PS_SINGLEUNWIND, SSLEEP, SSTOP};

    /// A glue that pins its threads, as the kernel's does.
    mod glue {
        use core::pin::Pin;

        use crate::proc::Thread;

        crate::test_file_glue!(Pf, Pg);
        crate::test_proc_glue!(Pg, Pf, {
            fn thread_pin(p: &Thread<Self>) -> Option<Pin<&Thread<Self>>> {
                crate::testutil::pinned_thread(p)
            }
        });
    }

    /// A glue that pins none.
    mod unpinned {
        crate::test_file_glue!(Uf, Ug);
        crate::test_proc_glue!(Ug, Uf);
    }

    /// The pid of the tests' process.
    const PID: Pid = 77;
    /// Another one's.
    const OTHER: Pid = 4242;

    /// The thread of a new process of `G`, the `curproc`-to-be of the test: root's
    /// credentials, signal actions, on its process's list.
    fn thread<G: ProcGlue>() -> &'static Thread<G> {
        testutil::install();
        procinit::<G>(64, 64);
        let pr = process_alloc::<G>(PID);
        pr.set_comm(b"prog");
        drop(pr.set_ucred(CredRef::new(Ucred::new())));
        {
            let t = G::tables();
            let mut w = klock::witness();
            t.allprocess.insert_head(&mut w, pr.as_pin());
            t.pidhash(PID).insert_head(&mut w, pr.as_pin());
        }
        test_sigacts(&pr);
        siginit(&pr);
        let t = thread_alloc::<G>(&pr);
        drop(t.set_cred(pr.ucred()));
        let t: &'static PoolBox<Thread<G>> = Box::leak(Box::new(t));
        pr.ps_threads
            .insert_tail(&mut pr.ps_mtx.lock(), pin_static::<Thread<G>>(t));
        pr.ps_threadcnt.set(1);
        core::mem::forget(pr);
        t
    }

    /// What a program meets where it is checked.
    #[derive(Clone, Copy, Debug, Eq, PartialEq)]
    pub(crate) enum Met {
        /// The call goes on.
        Allowed,
        /// The call fails, and the program lives.
        Refused(Errno),
        /// The program is killed; its terminal shows this promise.
        Killed(Errno, &'static str),
    }

    use Met::{Allowed, Killed, Refused};

    /// A process of one thread, the `curproc`, that leads a session with a terminal.
    pub(crate) struct World<G: ProcGlue = Pg> {
        p: &'static Thread<G>,
        tp: TtyRef<G>,
    }

    impl World {
        fn new() -> Self {
            testutil::install();
            let _k = testutil::kernel_locked();
            let p = thread::<Pg>();
            Pg::set_curproc(Some(p));
            Self::with_terminal(p)
        }
    }

    impl<G: ProcGlue> World<G> {
        /// The world of `p`, the `curproc` of another module's fixture, whose glue takes
        /// `thread_pin` from [`testutil::pinned_thread`]: what a check at its place in a system
        /// call does to the program.
        pub(crate) fn over(p: &'static Thread<G>) -> Self {
            test_sigacts(p.process());
            siginit(p.process());
            Self::with_terminal(p)
        }

        /// `p` pinned, and its process, which has its signal actions, given the terminal.
        fn with_terminal(p: &'static Thread<G>) -> Self {
            let _k = testutil::kernel_locked();
            testutil::pin_thread(p);
            let tp = ttymalloc::<G>(9600);
            ttychars(&tp);
            tp.set_t_iflag(TTYDEF_IFLAG);
            tp.set_t_oflag(TTYDEF_OFLAG);
            tp.set_t_lflag(TTYDEF_LFLAG);
            tp.set_t_cflag(TTYDEF_CFLAG);
            ttsetwater(&tp);
            tp.t_state_set(TS_ISOPEN | TS_CARR_ON);
            enternewpgrp(
                p.process_ref(),
                pgrp_alloc::<G>(),
                Some(session_alloc::<G>()),
            );
            assert_eq!(ttioctl(&tp, TIOCSCTTY, &mut [0; 4], 0, p), Ok(true));
            let r = klock::reader();
            let sess = p.process().session(&r).unwrap();
            sess.ttyvp.set(Some(test_vnode::<G>(VCHR, VISTTY)));
            Self { p, tp }
        }

        fn process(&self) -> &'static Process<G> {
            self.p.process()
        }

        /// The process pledged to `promises`, and its thread in a system call since.
        pub(crate) fn pledged(&self, promises: u64) -> &Self {
            let pr = self.process();
            pr.ps_flags.fetch_or(PS_PLEDGE, Ordering::Relaxed);
            pr.ps_pledge.store(promises, Ordering::Relaxed);
            self.p.p_pledge.set(Some(promises));
            self
        }

        /// The process as before any `pledge(2)`.
        pub(crate) fn unpledged(&self) -> &Self {
            let gone = PS_PLEDGE | PS_EXECPLEDGE;
            self.process().ps_flags.fetch_and(!gone, Ordering::Relaxed);
            self.process().ps_pledge.store(0, Ordering::Relaxed);
            self.process().ps_execpledge.set(0);
            self.p.p_pledge.set(None);
            self
        }

        /// What was written on the terminal since the last call.
        fn shown(&self) -> String {
            let mut out = Vec::new();
            while let Ok(c) = u8::try_from(self.tp.t_outq.getc()) {
                out.push(c);
            }
            String::from_utf8(out).unwrap()
        }

        /// What the program meets in `check`. A process that is killed is brought back, with
        /// the promises it had, for the next question.
        pub(crate) fn ask(
            &self,
            check: impl FnOnce(&'static Thread<G>) -> Result<(), Errno>,
        ) -> Met {
            let (p, pr) = (self.p, self.process());
            let promises = pr.ps_pledge.load(Ordering::Relaxed);
            // Another module's fixture may hold it for the whole test.
            let held = kernel_lock_held();
            let r = check(p);
            assert_eq!(kernel_lock_held(), held, "the kernel lock was left taken");

            let shown = self.shown();
            let left = pr.ps_pledge.load(Ordering::Relaxed);
            let accounted = pr.ps_acflag.get() & APLEDGE != 0;
            let bit = sigmask(SIGABRT);
            // `sigabort` posts to the process and to `p`; the process's says it was killed.
            if pr.ps_siglist.load(Ordering::Relaxed) & bit == 0 {
                assert_eq!((shown.as_str(), accounted, left), ("", false, promises));
                return r.map_or_else(Refused, |()| Allowed);
            }

            // Killed: all of `pledge_fail`, or it is none.
            assert!(accounted);
            assert_eq!(left, 0, "no promise is left");
            let who = format!("{}[{}]: pledge \"", Str(&pr.comm()), pr.ps_pid);
            let name = shown
                .trim_end()
                .strip_prefix(&who)
                .and_then(|s| s.strip_suffix(&format!("\", syscall {}", p.p_pledge_syscall.get())))
                .unwrap_or_else(|| std::panic!("the terminal shows {shown:?}"));
            let name = PLEDGENAMES
                .iter()
                .map(|&(_, known)| core::str::from_utf8(known).unwrap())
                .find(|&known| known == name)
                .unwrap_or_else(|| {
                    assert_eq!(name, "");
                    ""
                });

            pr.ps_siglist.fetch_and(!bit, Ordering::Relaxed);
            p.p_siglist.fetch_and(!bit, Ordering::Relaxed);
            pr.ps_acflag.set(pr.ps_acflag.get() & !APLEDGE);
            pr.ps_pledge.store(promises, Ordering::Relaxed);
            Killed(r.unwrap_err(), name)
        }

        /// What the program meets in the system call `code`, whose body does `body` (the
        /// prologue's `pledge_syscall` and `pledge_fail`, then the narrower checks).
        fn call(
            &self,
            code: i32,
            body: impl FnOnce(&'static Thread<G>) -> Result<(), Errno>,
        ) -> Met {
            self.ask(|p| match pledge_syscall(p, code) {
                Ok(()) => body(p),
                Err((error, covers)) => Err(pledge_fail(p, error, covers)),
            })
        }

        /// What the lookup of `path` for `nip` meets, as `__pledge_open(2)`'s when
        /// `pledge_open`, and the flags it is left with.
        fn look(&self, path: &str, nip: u64, pledge_open: bool) -> (Met, u64) {
            self.look_with(0, path, nip, pledge_open)
        }

        /// [`World::look`] of a lookup that has the flags `given` already.
        fn look_with(&self, given: u64, path: &str, nip: u64, pledge_open: bool) -> (Met, u64) {
            let mut left = 0;
            let met = self.ask(|p| {
                let mut ni = ndinit(LOOKUP, given, NiDirp::Sys(path.as_bytes()), p);
                ni.ni_pledge = nip;
                if pledge_open {
                    ni.ni_unveil = UNVEIL_PLEDGEOPEN;
                }
                let r = pledge_namei(p, &mut ni, path.as_bytes());
                left = ni.ni_cnd.cn_flags;
                r
            });
            (met, left)
        }
    }

    /// The tests' turn at the user memory of [`up`].
    fn memory() -> MutexGuard<'static, ()> {
        testutil::memory()
    }

    /// `pledge(promises, execpromises)`.
    fn pledge<G: ProcGlue>(
        p: &Thread<G>,
        promises: Option<&str>,
        execpromises: Option<&str>,
    ) -> Result<(), Errno> {
        let at =
            |slot, s: Option<&str>| s.map_or_else(|| UserPtr::new(0), |s| up(slot, s.as_bytes()));
        sys_pledge(p, at(0, promises), at(1, execpromises))
    }

    /// The flags of the promises `s`.
    fn flags(s: &str) -> u64 {
        parse_promises(s.as_bytes()).unwrap()
    }

    /// Each promise's bit alone, none of them, and all.
    fn each_alone() -> Vec<u64> {
        let mut sets: Vec<u64> = (0..64)
            .map(|bit| 1 << bit)
            .filter(|bit| PLEDGE_USERSET & bit != 0 && bit & PLEDGE_ERROR == 0)
            .collect();
        sets.push(0);
        sets.push(PLEDGE_USERSET & !PLEDGE_ERROR);
        sets
    }

    /// A repeatable sequence (xorshift64*).
    struct Random(u64);

    impl Random {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            (self.0.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 33) as usize % n
        }
    }

    // The promises and their strings.

    #[test]
    fn promise_names() {
        assert!(
            PLEDGEREQ.windows(2).all(|w| w[0].0 < w[1].0),
            "sorted for the bisection"
        );
        for &(name, bits) in PLEDGEREQ {
            assert_eq!(pledgereq_flags(name), Some(bits));
            assert_eq!(bits & !PLEDGE_USERSET, 0);
        }
        assert_eq!(pledgereq_flags(b"fattr"), Some(PLEDGE_FATTR | PLEDGE_CHOWN));
        assert_eq!(
            pledgereq_flags(b"chown"),
            Some(PLEDGE_CHOWN | PLEDGE_CHOWNUID)
        );
        for none in ["nope", "", "stdi", "stdiox", "STDIO", " stdio"] {
            assert_eq!(pledgereq_flags(none.as_bytes()), None, "{none:?}");
        }
    }

    #[test]
    fn promise_strings_parse() {
        let three = PLEDGE_STDIO | PLEDGE_RPATH | PLEDGE_GETPW;
        for (s, parsed) in [
            ("", Ok(0)),
            ("stdio", Ok(PLEDGE_STDIO)),
            ("stdio rpath getpw", Ok(three)),
            ("stdio   rpath getpw ", Ok(three)),
            ("getpw rpath stdio rpath", Ok(three)),
            ("fattr", Ok(PLEDGE_FATTR | PLEDGE_CHOWN)),
            // The name before the first blank is none, and no promise.
            (" stdio", Err(Errno::EINVAL)),
            (" ", Err(Errno::EINVAL)),
            ("stdio bogus", Err(Errno::EINVAL)),
            ("bogus stdio", Err(Errno::EINVAL)),
            ("stdi", Err(Errno::EINVAL)),
            ("stdio\trpath", Err(Errno::EINVAL)),
        ] {
            assert_eq!(parse_promises(s.as_bytes()), parsed, "{s:?}");
        }
    }

    /// Strings of names, some of them no promise, and blanks: the promises are the union of
    /// the names when every one is known and no blank comes first; any bytes at all end in an
    /// answer.
    #[test]
    fn random_promise_strings_parse_as_they_were_made() {
        let mut rng = Random(0x9c);
        for _ in 0..20_000 {
            let mut s = Vec::new();
            let mut made = Ok(0);
            if rng.below(8) == 0 {
                s.push(b' ');
                made = Err(Errno::EINVAL);
            }
            for _ in 0..rng.below(8) {
                if !matches!(s.last(), None | Some(b' ')) {
                    s.resize(s.len() + 1 + rng.below(3), b' ');
                }
                if rng.below(16) == 0 {
                    s.extend_from_slice([&b"stdi"[..], b"abort", b"rpathx", b"\xff"][rng.below(4)]);
                    made = Err(Errno::EINVAL);
                } else {
                    let (name, bits) = PLEDGEREQ[rng.below(PLEDGEREQ.len())];
                    s.extend_from_slice(name);
                    made = made.map(|flags| flags | bits);
                }
            }
            if !s.is_empty() {
                s.resize(s.len() + rng.below(3), b' ');
            }
            assert_eq!(
                parse_promises(&s),
                made,
                "{:?}",
                String::from_utf8_lossy(&s)
            );
        }
        for _ in 0..20_000 {
            let s: Vec<u8> = (0..rng.below(40))
                .map(|_| b"  adinoprsthx"[rng.below(13)])
                .collect();
            let names = || s.split(|&c| c == b' ').filter(|name| !name.is_empty());
            let known = names().all(|name| PLEDGEREQ.iter().any(|&(n, _)| n == name));
            assert_eq!(
                parse_promises(&s).is_ok(),
                known && s.first() != Some(&b' ')
            );
        }
    }

    // `pledge(2)`.

    #[test]
    fn pledge_only_reduces() {
        let (_m, w) = (memory(), World::new());
        let (p, pr) = (w.p, w.process());
        let in_force = || {
            let flags = pr.ps_flags.load(Ordering::Relaxed);
            (
                (flags & PS_PLEDGE != 0).then(|| pr.ps_pledge.load(Ordering::Relaxed)),
                (flags & PS_EXECPLEDGE != 0).then(|| pr.ps_execpledge.get()),
            )
        };

        // Two null strings are nothing said.
        assert_eq!(pledge(p, None, None), Ok(()));
        assert_eq!(in_force(), (None, None));
        // Each string is its own.
        assert_eq!(pledge(p, None, Some("stdio rpath")), Ok(()));
        assert_eq!(in_force(), (None, Some(flags("stdio rpath"))));
        assert_eq!(pledge(p, Some("stdio rpath wpath"), None), Ok(()));
        let now = (Some(flags("stdio rpath wpath")), Some(flags("stdio rpath")));
        assert_eq!(in_force(), now);

        // An increase of either is refused, and then neither is stored.
        for (promises, execpromises) in [
            (Some("stdio rpath wpath cpath"), None),
            (Some("stdio unix"), None),
            (None, Some("stdio rpath wpath")),
            (Some("stdio rpath"), Some("stdio rpath wpath")),
            (Some("stdio unix"), Some("stdio")),
        ] {
            assert_eq!(pledge(p, promises, execpromises), Err(Errno::EPERM));
            assert_eq!(in_force(), now);
        }

        // The same, less, and nothing at all.
        assert_eq!(pledge(p, Some("stdio rpath wpath"), None), Ok(()));
        assert_eq!(pledge(p, Some("rpath"), Some("stdio")), Ok(()));
        assert_eq!(in_force(), (Some(PLEDGE_RPATH), Some(PLEDGE_STDIO)));
        assert_eq!(pledge(p, Some(""), Some("")), Ok(()));
        assert_eq!(in_force(), (Some(0), Some(0)));
        assert_eq!(pledge(p, Some("stdio"), None), Err(Errno::EPERM));
    }

    /// The strings are read, the first one first, before the promises are looked at.
    #[test]
    fn a_bad_string_comes_before_a_refused_promise() {
        let (_m, w) = (memory(), World::new());
        let p = w.p;
        assert_eq!(pledge(p, Some("stdio"), Some("stdio")), Ok(()));
        let fault = || UserPtr::<u8>::new(0x10);
        assert_eq!(pledge(p, Some("rpath"), Some("bogus")), Err(Errno::EINVAL));
        assert_eq!(pledge(p, Some("bogus"), Some("rpath")), Err(Errno::EINVAL));
        assert_eq!(sys_pledge(p, fault(), up(0, b"bogus")), Err(Errno::EFAULT));
        assert_eq!(sys_pledge(p, up(0, b"bogus"), fault()), Err(Errno::EINVAL));
        assert_eq!(sys_pledge(p, up(0, b"rpath"), fault()), Err(Errno::EFAULT));

        // `MAXPATHLEN` bytes with the NUL, and one more.
        let mut long = vec![b' '; MAXPATHLEN];
        long[..5].copy_from_slice(b"stdio");
        long[MAXPATHLEN - 1] = 0;
        let user = UserPtr::<u8>::new(testfs::UPATH);
        assert_eq!(user.copyout_slice(&long), Ok(()));
        assert_eq!(sys_pledge(p, user, UserPtr::new(0)), Ok(()));
        long[MAXPATHLEN - 1] = b' ';
        assert_eq!(user.copyout_slice(&long), Ok(()));
        assert_eq!(
            sys_pledge(p, user, UserPtr::new(0)),
            Err(Errno::ENAMETOOLONG)
        );
        assert_eq!(
            w.process().ps_pledge.load(Ordering::Relaxed),
            PLEDGE_STDIO,
            "as it was"
        );
    }

    #[test]
    fn error_mode_ignores_increases() {
        let (_m, w) = (memory(), World::new());
        let (p, pr) = (w.p, w.process());
        let now = || pr.ps_pledge.load(Ordering::Relaxed);
        assert_eq!(
            pledge(p, Some("stdio rpath error"), Some("stdio error")),
            Ok(())
        );
        assert_eq!(pledge(p, Some("stdio rpath wpath error"), None), Ok(()));
        assert_eq!(now(), flags("stdio rpath error"));
        // Only the process's own promises are so forgiven.
        assert_eq!(
            pledge(p, None, Some("stdio rpath error")),
            Err(Errno::EPERM)
        );
        // "error" is given up as any other.
        assert_eq!(pledge(p, Some("stdio wpath"), None), Ok(()));
        assert_eq!(now(), PLEDGE_STDIO);
        assert_eq!(pledge(p, Some("stdio error"), None), Err(Errno::EPERM));
    }

    /// The unveils and their references go when no promise that looks a path up is kept, and
    /// stay with any one of them.
    #[test]
    fn the_unveils_go_with_the_last_path_promise() {
        let (_g, p) = testfs::test_thread();
        let pr = p.process();
        pr.ps_threadcnt.set(1);
        let before = testfs::usecounts();
        testfs::unveil(p, b"/a", b"r");
        assert!(pr.ps_uvactive.get());
        assert_ne!(testfs::usecounts(), before);
        let unveiled = testfs::usecounts();
        for keeps in ["exec", "unix", "rpath", "wpath", "cpath", "dpath", "unveil"] {
            pr.ps_flags.fetch_and(!PS_PLEDGE, Ordering::Relaxed);
            assert_eq!(pledge(p, Some(&format!("stdio {keeps}")), None), Ok(()));
            assert!(pr.ps_uvactive.get(), "{keeps}");
            assert_eq!(testfs::usecounts(), unveiled, "{keeps}");
        }
        // execpromises alone say nothing of it.
        assert_eq!(pledge(p, None, Some("stdio")), Ok(()));
        assert!(pr.ps_uvactive.get());
        assert_eq!(pledge(p, Some("stdio"), None), Ok(()));
        assert!(!pr.ps_uvactive.get());
        assert_eq!(testfs::usecounts(), before);
        assert_eq!(pledge(p, Some("stdio"), None), Ok(()));
    }

    std::thread_local! {
        /// What [`look_around`] saw.
        static SEEN: RefCell<Vec<(bool, bool, usize)>> = const { RefCell::new(Vec::new()) };
    }

    /// Whether the kernel lock is held, whether the process of `p` runs `p` alone, and how
    /// many of its threads are held for that.
    fn look_around(p: Option<&Thread<testfs::TestGlue>>) {
        let p = p.unwrap();
        let pr = p.process();
        let g = pr.ps_mtx.lock();
        let alone = core::ptr::eq(pr.ps_single.get(), p);
        let held = pr
            .ps_threads
            .iter(&g)
            .filter(|t| t.p_flag.load(Ordering::Relaxed) & P_SUSPSINGLE != 0)
            .count();
        drop(g);
        SEEN.with(|s| s.borrow_mut().push((kernel_lock_held(), alone, held)));
    }

    /// The unveils go with the kernel lock held, which `pledge(2)` does not come with, and
    /// while the process has one thread: another may be asleep in `namei` with one of their
    /// vnodes. The others go on afterwards.
    #[test]
    fn the_unveils_go_while_one_thread_runs() {
        let (_g, p) = testfs::test_thread();
        let pr = p.process();
        // Asleep in `namei` when it was stopped, so that nothing is waited for.
        let sibling = Box::leak(Box::new(thread_alloc::<testfs::TestGlue>(p.process_ref())));
        sibling.set_stat(SSTOP);
        sibling.p_wchan.set(1);
        let sibling: Pin<&'static Thread<testfs::TestGlue>> = pin_static(&**sibling);
        pr.ps_threads.insert_tail(&mut pr.ps_mtx.lock(), sibling);
        pr.ps_threadcnt.set(2);
        testfs::unveil(p, b"/a/c", b"r");

        testfs::set_inactive_probe(Some(look_around));
        klock::kernel_unlock();
        assert!(!kernel_lock_held());
        let r = pledge(p, Some("stdio"), None);
        assert!(!kernel_lock_held());
        klock::kernel_lock();

        assert_eq!(r, Ok(()));
        assert_eq!(SEEN.with(RefCell::take), [(true, true, 1)]);
        assert!(pr.ps_single.get().is_null());
        assert_eq!(pr.ps_flags.load(Ordering::Relaxed) & PS_SINGLEUNWIND, 0);
        assert_eq!(sibling.p_flag.load(Ordering::Relaxed) & P_SUSPSINGLE, 0);
        assert_eq!(sibling.stat(), SSLEEP);
    }

    /// Two threads that pledge at once do it one after the other: the check and the store are
    /// one hold of `ps_mtx`, so neither gives back a promise that the other gave up.
    #[test]
    fn two_pledges_at_once_only_reduce() {
        let w = World::new();
        let pr = w.process();
        let [all, a, b] = ["stdio rpath inet", "stdio rpath", "stdio inet"].map(flags);

        // The second looks at the promises after the first stored its own.
        w.pledged(all);
        let g = pr.ps_mtx.lock();
        let second = std::thread::spawn(move || restrict(pr, Some(a), None));
        std::thread::sleep(std::time::Duration::from_millis(50));
        pr.ps_pledge.store(b, Ordering::Relaxed);
        drop(g);
        assert_eq!(second.join().unwrap(), Err(Errno::EPERM));
        assert_eq!(pr.ps_pledge.load(Ordering::Relaxed), b);

        // Each round starts at once on both sides, and one of them loses.
        const ROUNDS: u32 = 20_000;
        static ROUND: [AtomicU32; 2] = [const { AtomicU32::new(0) }; 2];
        let meet = |side: usize, at: u32| {
            ROUND[side].store(at, Ordering::Release);
            let mut turns = 0u32;
            while ROUND[1 - side].load(Ordering::Acquire) < at {
                turns += 1;
                if turns % 1024 == 0 {
                    std::thread::yield_now();
                }
                core::hint::spin_loop();
            }
        };
        let other = std::thread::spawn(move || {
            (0..ROUNDS)
                .map(|i| {
                    meet(1, 2 * i + 1);
                    let won = restrict(pr, Some(b), None).is_ok();
                    meet(1, 2 * i + 2);
                    won
                })
                .collect::<Vec<bool>>()
        });
        let mut won = Vec::new();
        for i in 0..ROUNDS {
            w.pledged(all);
            meet(0, 2 * i + 1);
            won.push(restrict(pr, Some(a), None).is_ok());
            meet(0, 2 * i + 2);
        }
        for (ours, theirs) in won.into_iter().zip(other.join().unwrap()) {
            assert!(ours != theirs, "one wins and the other is refused");
        }
    }

    // The system calls.

    #[test]
    fn the_system_call_table() {
        let w = World::new();
        w.pledged(PLEDGE_STDIO);
        assert_eq!(w.call(SYS_getpid, |_| Ok(())), Allowed);
        assert_eq!(w.call(SYS_exit, |_| Ok(())), Allowed);
        assert_eq!(
            pledge_syscall(w.p, SYS_open),
            Err((Errno::EPERM, PLEDGE_RPATH | PLEDGE_WPATH))
        );
        assert_eq!(w.p.p_pledge_syscall.get(), SYS_open);
        assert_eq!(w.call(SYS_open, |_| Ok(())), Killed(Errno::EPERM, "rpath"));
        // No promise covers acct(2), and no such call exists.
        assert_eq!(w.call(SYS_acct, |_| Ok(())), Killed(Errno::EPERM, ""));
        for code in [-1, i32::MIN, SYS_MAXSYSCALL as i32, i32::MAX] {
            assert_eq!(w.call(code, |_| Ok(())), Killed(Errno::EINVAL, ""));
        }

        // The promises are the process's of the moment the call is made.
        w.process()
            .ps_pledge
            .store(PLEDGE_STDIO | PLEDGE_RPATH, Ordering::Relaxed);
        assert_eq!(pledge_syscall(w.p, SYS_exit), Ok(()));
        assert_eq!(
            w.p.p_pledge.get(),
            Some(PLEDGE_STDIO),
            "not read for this one"
        );
        assert_eq!(pledge_syscall(w.p, SYS_open), Ok(()));
        assert_eq!(w.p.p_pledge.get(), Some(PLEDGE_STDIO | PLEDGE_RPATH));

        let covers = |code: i32| PLEDGE_SYSCALLS[code as usize];
        assert_eq!(covers(SYS_kbind), PLEDGE_ALWAYS);
        assert_eq!(covers(SYS_fork), PLEDGE_PROC);
        assert_eq!(covers(SYS_socket), flags("inet unix dns"));
        assert_eq!(covers(SYS_sysarch), PLEDGE_PROTEXEC);
        assert_eq!(PLEDGE_SYSCALLS.iter().filter(|&&f| f != 0).count(), 190);
    }

    /// Every call under every promise alone.
    #[test]
    fn a_promise_covers_its_calls_and_no_other() {
        let w = World::new();
        for (code, &covers) in PLEDGE_SYSCALLS.iter().enumerate() {
            for promises in each_alone() {
                let met = w.pledged(promises).call(code as i32, |_| Ok(()));
                if covers == PLEDGE_ALWAYS || covers & promises != 0 {
                    assert_eq!(met, Allowed, "{code} {promises:#x}");
                } else {
                    assert!(matches!(met, Killed(Errno::EPERM, _)), "{code} {met:?}");
                }
            }
        }
    }

    // `pledge_fail`.

    /// A violation cannot be caught, ignored nor blocked, and leaves no promise; with "error"
    /// it is an error and no more.
    #[test]
    fn a_violation_kills_the_process() {
        let w = World::new();
        let (p, pr) = (w.pledged(PLEDGE_STDIO).p, w.process());
        let bit = sigmask(SIGABRT);
        let ignore = || {
            let mut sa = Sigaction {
                sa_handler: SIG_IGN,
                ..Sigaction::default()
            };
            setsigvec(p, SIGABRT, &mut sa);
            p.p_sigmask.set(u32::MAX);
        };
        let ignored = || {
            let g = pr.ps_mtx.lock();
            pr.sigacts().get(&g).ps_sigignore & bit != 0
        };
        ignore();
        pr.ps_acflag.set(1);
        p.p_pledge_syscall.set(SYS_kill);

        w.pledged(PLEDGE_STDIO | PLEDGE_ERROR);
        assert_eq!(
            pledge_fail(p, Errno::EPERM, PLEDGE_PROC),
            Errno::ENOSYS,
            "whatever the error was"
        );
        assert!(ignored());
        assert_eq!(pr.ps_siglist.load(Ordering::Relaxed), 0);
        assert_eq!(p.p_siglist.load(Ordering::Relaxed), 0);
        assert_eq!(pr.ps_acflag.get(), 1);
        assert_eq!(w.shown(), "");
        assert_eq!(
            pr.ps_pledge.load(Ordering::Relaxed),
            PLEDGE_STDIO | PLEDGE_ERROR
        );

        w.pledged(PLEDGE_STDIO);
        // The first promise in the order of `pledgenames[]`, not of the bits.
        assert_eq!(
            pledge_fail_pinned(pin_static(p), Errno::EACCES, PLEDGE_PROC | PLEDGE_FATTR),
            Errno::EACCES
        );
        assert_eq!(
            w.shown().trim_end(),
            format!("prog[77]: pledge \"fattr\", syscall {SYS_kill}")
        );
        assert!(!ignored(), "the action is the default one");
        assert_eq!(p.p_sigmask.get() & bit, 0, "and not blocked");
        assert_eq!(pr.ps_siglist.load(Ordering::Relaxed), bit);
        assert_eq!(pr.ps_acflag.get(), 1 | APLEDGE);
        assert_eq!(pr.ps_pledge.load(Ordering::Relaxed), 0);
        assert_eq!(
            p.p_pledge.get(),
            Some(PLEDGE_STDIO),
            "the call's own are kept"
        );
        // What still runs of the process on its way out may do nothing.
        assert!(pledge_syscall(p, SYS_write).is_err());
        assert_eq!(pledge_syscall(p, SYS_exit), Ok(()));
    }

    /// Without a terminal the kill is the same.
    #[test]
    fn a_violation_without_a_terminal_kills() {
        let w = World::new();
        let (p, pr) = (w.pledged(PLEDGE_STDIO).p, w.process());
        pr.ps_flags.fetch_and(!PS_CONTROLT, Ordering::Relaxed);
        assert_eq!(pledge_fail(p, Errno::EPERM, 0), Errno::EPERM);
        assert_eq!(w.shown(), "");
        assert_eq!(pr.ps_siglist.load(Ordering::Relaxed), sigmask(SIGABRT));
        assert_ne!(pr.ps_acflag.get() & APLEDGE, 0);
    }

    /// The other threads of the process are told to unwind before the signal is sent.
    #[test]
    fn a_violation_stops_the_siblings() {
        let w = World::new();
        let (p, pr) = (w.pledged(PLEDGE_STDIO).p, w.process());
        let sibling = Box::leak(Box::new(thread_alloc::<Pg>(p.process_ref())));
        // Stopped already, so that nothing is waited for.
        sibling.set_stat(SSTOP);
        pr.ps_threads
            .insert_tail(&mut pr.ps_mtx.lock(), pin_static::<Thread<Pg>>(sibling));
        pr.ps_threadcnt.set(2);
        assert_eq!(pledge_fail(p, Errno::EPERM, 0), Errno::EPERM);
        assert!(core::ptr::eq(pr.ps_single.get(), p));
        assert_ne!(
            pr.ps_flags.load(Ordering::Relaxed) & PS_SINGLEUNWIND,
            0,
            "at their next return to userland"
        );
        assert_ne!(sibling.p_flag.load(Ordering::Relaxed) & P_SUSPSINGLE, 0);
        assert_eq!(pr.ps_siglist.load(Ordering::Relaxed), sigmask(SIGABRT));
        assert_eq!(sibling.p_siglist.load(Ordering::Relaxed), 0);
    }

    /// A second thread of `w`'s process, stopped, so that nothing is waited for, and pinned.
    fn stopped_sibling(w: &World) -> &'static Thread<Pg> {
        let sibling: &'static PoolBox<Thread<Pg>> =
            Box::leak(Box::new(thread_alloc::<Pg>(w.p.process_ref())));
        testutil::pin_thread::<Pg>(sibling);
        sibling.set_stat(SSTOP);
        let pr = w.process();
        pr.ps_threads
            .insert_tail(&mut pr.ps_mtx.lock(), pin_static::<Thread<Pg>>(sibling));
        pr.ps_threadcnt.set(2);
        sibling
    }

    /// The signal that `t` finds on its way back to its program.
    fn takes(t: &'static Thread<Pg>) -> i32 {
        Pg::set_curproc(Some(t));
        cursig(t, &mut Sigctx::default(), false)
    }

    /// A call that waited for its siblings and finds its promise given up by one that has
    /// exited since dies alone, with no stop left behind, as at the start of a call.
    #[test]
    fn a_refusal_after_the_wait_leaves_no_stop_to_one_thread() {
        let w = World::new();
        let (p, pr) = (w.pledged(PLEDGE_STDIO | PLEDGE_EXEC).p, w.process());
        assert_eq!(single_thread_set(p, SINGLE_UNWIND), Ok(()));
        assert_eq!(pledge_recheck(p, SYS_execve), Ok(()));
        assert!(
            core::ptr::eq(pr.ps_single.get(), p),
            "the caller's to clear"
        );
        pr.ps_pledge.store(PLEDGE_STDIO, Ordering::Relaxed);
        assert_eq!(pledge_recheck(p, SYS_execve), Err(Errno::EPERM));
        assert!(pr.ps_single.get().is_null());
        assert_eq!(pr.ps_flags.load(Ordering::Relaxed) & PS_SINGLEUNWIND, 0);
        assert_eq!(
            w.shown().trim_end(),
            format!("prog[77]: pledge \"exec\", syscall {SYS_execve}")
        );
        assert_eq!(takes(p), SIGABRT);
    }

    /// A call that waits for a sibling which breaks a promise meanwhile dies too, and the
    /// terminal shows the sibling's line alone: "exec" was never given up.
    #[test]
    fn a_process_killed_during_the_wait_is_not_refused_twice() {
        let w = World::new();
        let (p, pr) = (w.pledged(PLEDGE_STDIO | PLEDGE_EXEC).p, w.process());
        let sibling = stopped_sibling(&w);
        sibling.p_pledge_syscall.set(SYS_kill);
        assert_eq!(single_thread_set(p, SINGLE_UNWIND), Ok(()));
        Pg::set_curproc(Some(sibling));
        assert_eq!(
            pledge_fail(sibling, Errno::EPERM, PLEDGE_PROC),
            Errno::EPERM
        );
        assert_eq!(
            w.shown().trim_end(),
            format!("prog[77]: pledge \"proc\", syscall {SYS_kill}")
        );
        Pg::set_curproc(Some(p));
        assert_eq!(pledge_recheck(p, SYS_execve), Err(Errno::EPERM));
        assert_eq!(w.shown(), "");
        assert!(core::ptr::eq(pr.ps_single.get(), p), "they stay stopped");
        assert_eq!(takes(p), SIGABRT);
    }

    /// `OPENBSD_BUGS` 1361, fixed: a thread that broke its promises while a sibling had
    /// the process stopped dies on its way out, though the sibling, which is there first, takes
    /// the process's `SIGABRT`. The C's goes back to its program.
    #[test]
    fn a_violation_during_a_sibling_s_stop_kills_its_thread() {
        let w = World::new();
        let (p, pr) = (w.pledged(PLEDGE_STDIO).p, w.process());
        let sibling = stopped_sibling(&w);
        // The sibling waits for `p` to stop, in a `pledge(2)` that drops the unveils.
        pr.ps_single.set(core::ptr::from_ref(sibling));
        pr.ps_flags.fetch_or(PS_SINGLEUNWIND, Ordering::Relaxed);
        assert_eq!(pledge_fail(p, Errno::EPERM, 0), Errno::EPERM);
        assert!(core::ptr::eq(pr.ps_single.get(), sibling));

        // Its end lets `p` go, and both leave the kernel, the sibling first.
        pr.ps_single.set(core::ptr::null());
        pr.ps_flags.fetch_and(!PS_SINGLEUNWIND, Ordering::Relaxed);
        assert_eq!(takes(sibling), SIGABRT);
        assert_eq!(takes(p), SIGABRT);
        assert_eq!(pr.ps_siglist.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[should_panic(expected = "the glue pins no thread")]
    fn a_glue_that_cannot_kill_panics() {
        testutil::install();
        let p = {
            let _k = testutil::kernel_locked();
            thread::<unpinned::Ug>()
        };
        p.process().ps_flags.fetch_or(PS_PLEDGE, Ordering::Relaxed);
        let _ = pledge_flock(p);
    }

    /// `OPENBSD_BUGS` 1000, fixed: a thread that entered its call before the process
    /// had any promise is held to the process's by the checks that come later in it, to all of
    /// them and to nothing more.
    #[test]
    fn a_call_older_than_the_first_pledge_is_held_to_it() {
        let (_m, w) = (memory(), World::new());
        let sock = file(&w, DTYPE_SOCKET);
        let killed = Killed(Errno::EPERM, "recvfd");
        let spared = Refused(Errno::ENOSYS);
        // `pledge(2)` itself, as a sibling makes it: the thread is told nothing.
        let first = |promises: &str| {
            assert_eq!(pledge(w.unpledged().p, Some(promises), None), Ok(()));
            assert_eq!(w.p.p_pledge.get(), None);
        };
        for (promises, met) in [
            ("stdio recvfd", Allowed),
            ("stdio recvfd error", Allowed),
            ("stdio rpath", killed),
            ("stdio rpath error", spared),
            // No promise at all is a promise too.
            ("", killed),
            ("error", spared),
        ] {
            first(promises);
            assert_eq!(w.ask(|p| pledge_recvfd(p, &sock)), met, "{promises:?}");
        }

        // A lookup, whose check reads the promises itself.
        first("stdio rpath");
        assert_eq!(w.look("/f", PLEDGE_RPATH, false).0, Allowed);
        assert_eq!(
            w.look("/f", PLEDGE_RPATH | PLEDGE_WPATH, false).0,
            Killed(Errno::EPERM, "wpath")
        );
        first("");
        assert_eq!(
            w.look("/f", PLEDGE_RPATH, false).0,
            Killed(Errno::EPERM, "rpath")
        );

        // A second pledge(2) meanwhile: it has no older copy to keep, so the new ones hold it.
        first("stdio recvfd");
        assert_eq!(pledge(w.p, Some("stdio"), None), Ok(()));
        assert_eq!(w.ask(|p| pledge_recvfd(p, &sock)), killed);

        // A call that no promise is asked for brings no copy, the next one does.
        first("stdio recvfd");
        assert_eq!(
            w.call(SYS_kbind, |p| pledge_recvfd(p, &sock)),
            Allowed,
            "still the process's"
        );
        assert_eq!(w.p.p_pledge.get(), None);
        assert_eq!(w.call(SYS_recvmsg, |p| pledge_recvfd(p, &sock)), Allowed);
        assert_eq!(w.p.p_pledge.get(), Some(PLEDGE_STDIO | PLEDGE_RECVFD));
        first("error");
        assert_eq!(w.call(-1, |_| Ok(())), spared);
    }

    /// The thread's copy is one word, and "no copy" is no set of promises: not the empty one of
    /// `pledge("")`, nor any that holds a promise. Its value covers nothing, and cannot be stored
    /// as promises.
    #[test]
    fn no_copy_is_no_set_of_promises() {
        assert_eq!(size_of::<PledgeWord>(), size_of::<u64>());
        let word = PledgeWord::new();
        assert_eq!(word.get(), None);
        assert_eq!(PledgeWord::default().get(), None);

        let bits = (0..u64::BITS).map(|i| 1 << i);
        let promises: Vec<u64> = bits.filter(|bit| PROMISES & bit != 0).collect();
        assert_eq!(promises.len(), PLEDGENAMES.len() + 1, "and PLEDGE_CHOWN");
        for &set in promises.iter().chain(&[0, PROMISES, PLEDGE_USERSET]) {
            word.set(Some(set));
            assert_eq!(word.get(), Some(set), "{set:#x}");
            word.set(None);
            assert_eq!(word.get(), None, "{set:#x}");
        }

        // Taken for promises it has none, and stored as promises it is the empty set.
        for set in [NO_COPY, NO_COPY | PLEDGE_STDIO, u64::MAX] {
            word.set(Some(set));
            assert_eq!(word.get(), Some(set & PLEDGE_USERSET), "{set:#x}");
        }
        assert_eq!(NO_COPY & PROMISES, 0);
    }

    /// A process that promised nothing at all is held to nothing, its thread's copy of it being
    /// one: the next check does not look for the process's promises.
    #[test]
    fn a_copy_of_no_promise_is_a_copy() {
        let w = World::new();
        w.unpledged();
        let (p, pr) = (w.p, w.process());
        assert_eq!(p.p_pledge.get(), None);
        w.pledged(0);
        p.p_pledge.set(Some(0));
        pr.ps_pledge.store(PLEDGE_STDIO, Ordering::Relaxed);
        assert_eq!(pledged(p), Some(0));
        p.p_pledge.set(None);
        assert_eq!(pledged(p), Some(PLEDGE_STDIO));
    }

    /// A thread that has a copy keeps it until its next call, as in the C, whatever the process
    /// promises meanwhile; and a copy of no promise is one.
    #[test]
    fn a_copy_of_the_promises_lasts_until_the_next_call() {
        let (_m, w) = (memory(), World::new());
        let sock = file(&w, DTYPE_SOCKET);
        let killed = Killed(Errno::EPERM, "recvfd");
        w.pledged(PLEDGE_STDIO | PLEDGE_RECVFD);
        assert_eq!(pledge(w.p, Some("stdio"), None), Ok(()));
        assert_eq!(w.ask(|p| pledge_recvfd(p, &sock)), Allowed);
        assert_eq!(w.call(SYS_recvmsg, |p| pledge_recvfd(p, &sock)), killed);

        w.pledged(PLEDGE_STDIO | PLEDGE_RECVFD);
        w.p.p_pledge.set(Some(0));
        assert_eq!(w.ask(|p| pledge_recvfd(p, &sock)), killed);
    }

    /// A refusal waits for the promises: a prologue that met the flag of the first `pledge(2)`
    /// before its promises looks again under the lock that `pledge(2)` holds over both.
    #[test]
    fn a_refusal_is_decided_under_the_lock() {
        let w = World::new();
        let (p, pr) = (w.p, w.process());
        for (promises, met) in [
            (PLEDGE_STDIO | PLEDGE_RPATH, Ok(())),
            (PLEDGE_STDIO, Err(Errno::EPERM)),
        ] {
            w.unpledged();
            let g = pr.ps_mtx.lock();
            pr.ps_flags.fetch_or(PS_PLEDGE, Ordering::Relaxed);
            let call = std::thread::spawn(move || pledge_syscall(p, SYS_open));
            // Its look without the lock found no promise.
            while p.p_pledge.get() != Some(0) {
                assert!(!call.is_finished(), "refused without a look");
                std::thread::yield_now();
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
            assert!(!call.is_finished(), "refused without the lock");
            pr.ps_pledge.store(promises, Ordering::Relaxed);
            drop(g);
            assert_eq!(call.join().unwrap().map_err(|(error, _)| error), met);
            assert_eq!(p.p_pledge.get(), Some(promises));
        }
    }

    /// The flag of the first `pledge(2)` is never met without its promises: not by a check of a
    /// call older than it, nor by the prologue of the next call.
    #[test]
    fn the_first_pledge_is_seen_whole() {
        const ROUNDS: u32 = 20_000;
        let w = World::new();
        let pr = w.process();
        let promises = PLEDGE_STDIO | PLEDGE_RPATH;
        let turn: &'static AtomicU32 = Box::leak(Box::new(AtomicU32::new(0)));
        let wait_for = |at: u32| {
            let mut turns = 0u32;
            while turn.load(Ordering::Acquire) != at {
                turns += 1;
                if turns % 1024 == 0 {
                    std::thread::yield_now();
                }
                core::hint::spin_loop();
            }
        };
        let sibling = std::thread::spawn(move || {
            for i in 0..ROUNDS {
                wait_for(2 * i + 1);
                assert_eq!(restrict(pr, Some(promises), None), Ok(false));
                turn.store(2 * i + 2, Ordering::Release);
            }
        });
        for i in 0..ROUNDS {
            w.unpledged();
            turn.store(2 * i + 1, Ordering::Release);
            let mut turns = 0u32;
            while pr.ps_flags.load(Ordering::Relaxed) & PS_PLEDGE == 0 {
                turns += 1;
                if turns % 1024 == 0 {
                    std::thread::yield_now();
                }
                core::hint::spin_loop();
            }
            if i % 2 == 0 {
                assert_eq!(pledged(w.p), Some(promises));
            } else {
                assert_eq!(pledge_syscall(w.p, SYS_open), Ok(()));
                assert_eq!(w.p.p_pledge.get(), Some(promises));
            }
            wait_for(2 * i + 2);
        }
        sibling.join().unwrap();
    }

    // The paths.

    #[test]
    fn whitelisted_paths() {
        assert!(
            PLEDGEPATHS.windows(2).all(|w| w[0].0 < w[1].0),
            "sorted for the bisection"
        );
        for &(name, item) in PLEDGEPATHS {
            assert_eq!(checkpledgepaths(name), Some(item));
        }
        for none in ["/etc/master.passwd", "/etc/pwd.db/", "/etc/pwd.d", "/", ""] {
            assert_eq!(checkpledgepaths(none.as_bytes()), None, "{none}");
        }
        for (path, under) in [
            ("/usr/share/zoneinfo/Europe/Madrid", true),
            ("/usr/share/zoneinfo/", true),
            ("/usr/share/zoneinfo/..foo", true),
            ("/usr/share/zoneinfo/foo../a", true),
            ("/usr/share/zoneinfo/./UTC", true),
            ("/usr/share/zoneinfo/..", false),
            ("/usr/share/zoneinfo/../../etc/master.passwd", false),
            ("/usr/share/zoneinfo/posix/..", false),
            ("/usr/share/zoneinfo/posix/../UTC", false),
            ("/usr/share/zoneinfo", false),
            ("/usr/share/zoneinfoo/UTC", false),
            ("/etc/localtime", false),
        ] {
            assert_eq!(checkzoneinfopath(path.as_bytes()), under, "{path}");
        }
    }

    #[test]
    fn pledge_open_whitelist() {
        let w = World::new();
        let read = PLEDGE_RPATH;
        let write = PLEDGE_WPATH;
        let killed = |name| (Killed(Errno::EPERM, name), 0);
        let opens = (Allowed, BYPASSUNVEIL);
        for (promises, path, nip, met) in [
            // Reads of the password and group files with "getpw", past any unveil.
            ("stdio getpw", "/etc/pwd.db", read, opens),
            ("stdio getpw", "/etc/group", read, opens),
            ("stdio getpw", "/etc/netid", read, opens),
            ("stdio getpw", "/etc/pwd.db", read | write, killed("rpath")),
            ("stdio", "/etc/pwd.db", read, killed("rpath")),
            // The encrypted passwords are refused, but nobody dies of it.
            (
                "stdio getpw",
                "/etc/spwd.db",
                read,
                (Refused(Errno::EPERM), 0),
            ),
            ("stdio getpw", "/etc/spwd.db", read | write, killed("rpath")),
            ("stdio", "/etc/spwd.db", read, killed("rpath")),
            // With "rpath" the whole tree is open to it, as to open(2).
            ("stdio rpath", "/etc/spwd.db", read, (Allowed, 0)),
            ("stdio rpath", "/etc/hosts", read, (Allowed, 0)),
            ("stdio", "/dev/null", read, opens),
            ("stdio", "/dev/null", read | write, opens),
            ("stdio", "/dev/null", write, opens),
            ("stdio", "/dev/null", write | PLEDGE_CPATH, killed("wpath")),
            ("stdio", "/dev/tty", read | write, killed("rpath")),
            ("stdio tty", "/dev/tty", read | write, opens),
            ("stdio dns", "/etc/resolv.conf", read, opens),
            ("stdio dns", "/etc/hosts", read, opens),
            ("stdio dns", "/etc/services", read, opens),
            ("stdio dns", "/etc/protocols", read, opens),
            ("stdio", "/etc/hosts", read, killed("rpath")),
            // tzset(3), whatever was promised; the marks are set before the question.
            (
                "stdio",
                "/etc/localtime",
                read,
                (Allowed, BPU_LOCALTIME | BYPASSUNVEIL),
            ),
            (
                "stdio",
                "/etc/localtime",
                write,
                (Killed(Errno::EPERM, "wpath"), BPU_LOCALTIME),
            ),
            (
                "stdio",
                "/usr/share/zoneinfo/UTC",
                read,
                (Allowed, BPU_ZONEINFO | BYPASSUNVEIL),
            ),
        ] {
            let w = w.pledged(flags(promises));
            assert_eq!(w.look(path, nip, true), met, "{promises:?} {path} {nip:#x}");
        }
        // A path off the list is another error, and what it lacks is shown, if anything.
        for (promises, path, name) in [
            ("stdio getpw", "/etc/master.passwd", "rpath"),
            ("stdio", "/usr/share/zoneinfo/../../etc/spwd.db", "rpath"),
            ("stdio rpath", "/etc/master.passwd", ""),
        ] {
            assert_eq!(
                w.pledged(flags(promises)).look(path, read, true),
                (Killed(Errno::EACCES, name), 0),
                "{promises:?} {path}"
            );
        }
        // open(2) of the same paths has no list.
        w.pledged(flags("stdio getpw dns tty"));
        for path in ["/etc/pwd.db", "/dev/null", "/dev/tty", "/etc/localtime"] {
            assert_eq!(w.look(path, read, false), killed("rpath"), "{path}");
        }
    }

    #[test]
    fn plain_lookups_need_the_promise() {
        let w = World::new();
        let killed = |name| (Killed(Errno::EPERM, name), 0);
        for (promises, nip, met) in [
            ("stdio rpath", "rpath", (Allowed, 0)),
            ("stdio rpath", "rpath wpath", killed("wpath")),
            ("stdio rpath wpath cpath", "rpath wpath cpath", (Allowed, 0)),
            ("stdio", "wpath cpath", killed("wpath")),
            ("stdio exec", "exec", (Allowed, 0)),
            ("stdio rpath", "exec", killed("exec")),
            // "exec" opens what execve(2) looks up besides.
            ("stdio exec", "exec rpath", (Allowed, 0)),
        ] {
            let w = w.pledged(flags(promises));
            assert_eq!(w.look("/etc/motd", flags(nip), false), met, "{promises:?}");
        }

        // A lookup that does not say what it is for is a violation, "exec" and all.
        w.pledged(PLEDGE_USERSET & !PLEDGE_ERROR);
        for pledge_open in [false, true] {
            assert_eq!(w.look("/dev/null", 0, pledge_open), killed(""));
        }
        // The dump of the core is the kernel's own (coredump(), `PS_COREDUMP`).
        w.pledged(0);
        let flags = &w.process().ps_flags;
        flags.fetch_or(PS_COREDUMP, Ordering::Relaxed);
        assert_eq!(w.look("prog.core", 0, false), (Allowed, 0));
        flags.fetch_and(!PS_COREDUMP, Ordering::Relaxed);
        assert_eq!(w.look("prog.core", PLEDGE_CPATH, false), killed("cpath"));

        assert_eq!(w.unpledged().look("/etc/spwd.db", 0, true), (Allowed, 0));
    }

    /// `BYPASSUNVEIL` that the caller of `namei` set is an answer too, whether
    /// `__pledge_open(2)` asks or not; but the lookup says what it is for, and a path off the
    /// list is refused before it.
    #[test]
    fn a_lookup_past_the_unveils_needs_no_promise() {
        let w = World::new();
        w.pledged(PLEDGE_STDIO);
        let (given, read) = (BYPASSUNVEIL, PLEDGE_RPATH);
        let looks = |path, nip, pledge_open| w.look_with(given, path, nip, pledge_open);
        assert_eq!(looks("/etc/motd", read, false), (Allowed, given));
        assert_eq!(looks("/etc/hosts", read, true), (Allowed, given));
        assert_eq!(
            looks("/etc/motd", 0, false),
            (Killed(Errno::EPERM, ""), given)
        );
        assert_eq!(
            looks("/etc/motd", read, true),
            (Killed(Errno::EACCES, "rpath"), given)
        );
    }

    // The files.

    /// A file of `w`'s thread that is no vnode, with the operations of its type.
    fn file(w: &World, ty: i32) -> &'static FileRef<Pf> {
        let fp = fresh_file(w);
        fp.install(ty, ops_of(ty), TestFileData::default());
        fp
    }

    /// `socketops`, `pipeops`, `kqueueops`, or for another type operations of no file.
    fn ops_of(ty: i32) -> &'static dyn FileOps<Pf> {
        match ty {
            DTYPE_SOCKET => &crate::net::file::SOCKETOPS,
            DTYPE_PIPE => &crate::file::pipe::PIPEOPS,
            crate::file::DTYPE_KQUEUE => &crate::file::event::KQUEUEOPS,
            _ => &NOT_VNOPS,
        }
    }

    /// A file of `w`'s thread open on `vp`.
    fn vnode_file(w: &World, vp: &'static Vnode<Pg>) -> &'static FileRef<Pf> {
        let fp = fresh_file(w);
        let (ops, data) = <Pf as FileGlue>::vnode_file(vp);
        fp.install(DTYPE_VNODE, ops, data);
        fp
    }

    /// `fnew` for `w`'s thread, its pool made by the first call. Never closed: the pool is the
    /// process's, and its items lie in the memory of the test that took them.
    fn fresh_file(w: &World) -> &'static FileRef<Pf> {
        let _ = filedesc_init::<Pf>();
        testutil::set_test_maxfiles(4096);
        Box::leak(Box::new(fnew(w.p).unwrap()))
    }

    /// sendrecvfd.c's table, with the errors: who has the promise may pass every file but a
    /// directory; to receive one is refused, to send it is a violation.
    #[test]
    fn regress_sendrecvfd() {
        let w = World::new();
        for (vtype, passes) in [
            (VREG, true),
            (VDIR, false),
            (VBLK, true),
            (VCHR, true),
            (VLNK, true),
            (VFIFO, true),
        ] {
            let fp = vnode_file(&w, test_vnode::<Pg>(vtype, 0));
            let (send, receive) = if passes {
                (Allowed, Allowed)
            } else {
                (Killed(Errno::EINVAL, "sendfd"), Refused(Errno::EPERM))
            };
            w.pledged(flags("stdio sendfd"));
            assert_eq!(w.ask(|p| pledge_sendfd(p, &fp)), send, "{vtype:?}");
            w.pledged(flags("stdio recvfd"));
            assert_eq!(w.ask(|p| pledge_recvfd(p, &fp)), receive, "{vtype:?}");
        }
        for (ty, passes) in [
            (DTYPE_SOCKET, true),
            (DTYPE_PIPE, true),
            (DTYPE_DMABUF, true),
            (DTYPE_SYNC, true),
            (crate::file::DTYPE_KQUEUE, false),
            (crate::file::DTYPE_VMM, false),
        ] {
            assert_eq!(is_passable::<Pf>(&file(&w, ty)), passes, "{ty}");
        }

        let dir = vnode_file(&w, test_vnode::<Pg>(VDIR, 0));
        let sock = file(&w, DTYPE_SOCKET);
        for fp in [&dir, &sock] {
            w.pledged(flags("stdio recvfd"));
            assert_eq!(
                w.ask(|p| pledge_sendfd(p, fp)),
                Killed(Errno::EPERM, "sendfd")
            );
            w.pledged(flags("stdio sendfd"));
            assert_eq!(
                w.ask(|p| pledge_recvfd(p, fp)),
                Killed(Errno::EPERM, "recvfd")
            );
            w.unpledged();
            assert_eq!(w.ask(|p| pledge_sendfd(p, fp)), Allowed);
            assert_eq!(w.ask(|p| pledge_recvfd(p, fp)), Allowed);
        }
    }

    /// The row of a disk.
    struct Disk;

    impl CharDevice<Pg> for Disk {
        fn kind(&self) -> DevKind {
            DevKind::Disk
        }
    }

    impl BlockDevice<Pg> for Disk {
        fn kind(&self) -> DevKind {
            DevKind::Disk
        }
    }

    // arm64's majors of the drivers that a promise knows, and of a disk.
    const NULL: u32 = 2;
    const PTS: u32 = 5;
    const PTC: u32 = 6;
    const SD: u32 = 13;
    const SD_BLOCK: u32 = 4;
    const BPF: u32 = 23;
    const AUDIO: u32 = 42;
    const PF: u32 = 73;
    const PTM: u32 = 81;
    const DISKMAP: u32 = 90;

    /// A switch of those rows.
    fn switch() -> DevSwitch<Pg> {
        DevSwitch::of_rows(
            101,
            &[
                (PTS, &PtsDev::<Pg>::NEW),
                (PTC, &PtcDev::<Pg>::NEW),
                (SD, &Disk),
                (BPF, &BpfDev::<Pg>::NEW),
                (AUDIO, &AudioDev::<Pg>::NEW),
                (PF, &PfDev::<Pg>::NEW),
                (PTM, &PtmDev::<Pg>::NEW),
                (DISKMAP, &DiskmapDev::<Pg>::NEW),
            ],
            &NotDef,
            16,
            &[(SD_BLOCK, &Disk)],
            &NotDef,
        )
    }

    /// Operations of a vnode's file that are not `vnops`.
    struct NotVnops;

    static NOT_VNOPS: NotVnops = NotVnops;

    impl FileOps<Pf> for NotVnops {
        fn read(&self, _: &File<Pf>, _: &mut Uio<'_, Pg>, _: i32) -> Result<(), Errno> {
            Err(Errno::ENXIO)
        }
        fn write(&self, _: &File<Pf>, _: &mut Uio<'_, Pg>, _: i32) -> Result<(), Errno> {
            Err(Errno::ENXIO)
        }
        fn ioctl(&self, _: &File<Pf>, _: u64, _: &mut [u8], _: &Thread<Pg>) -> Result<(), Errno> {
            Err(Errno::ENOTTY)
        }
        fn kqfilter(&self, _: &File<Pf>, _: &Knote<Pg>) -> Result<(), Errno> {
            Err(Errno::EINVAL)
        }
        fn stat(&self, _: &File<Pf>, _: &mut Stat, _: &Thread<Pg>) -> Result<(), Errno> {
            Err(Errno::ENXIO)
        }
        fn close(&self, _: &File<Pf>, _: Option<&Thread<Pg>>) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// `is_vnops` is true of a vnode's file and of no other: a socket's, a pipe's, a kqueue's,
    /// a file of other operations on the same vnode, a file with none yet.
    #[test]
    fn vnops_are_told_by_their_type() {
        let w = World::new();
        let vp = test_vnode::<Pg>(VREG, 0);
        assert!(is_vnops(&**vnode_file(&w, vp)));
        for ty in [DTYPE_SOCKET, DTYPE_PIPE, crate::file::DTYPE_KQUEUE, 0] {
            assert!(!is_vnops(&**file(&w, ty)), "{ty}");
            assert!(!is_vnops(&**Open::on_others(&w, vp, 0, ty).fp), "{ty}");
        }
        assert!(!is_vnops(&**fresh_file(&w)));
    }

    /// An open file, and what the C's tests see of it.
    struct Open {
        fp: &'static FileRef<Pf>,
        /// `fp->f_type`.
        ty: i32,
        /// `fp->f_ops` is `vnops`.
        vnops: bool,
        /// A vnode's type and the major of its device.
        vnode: Option<(Vtype, u32)>,
        /// `VISTTY`.
        tty: bool,
    }

    impl Open {
        fn on(w: &World, vp: &'static Vnode<Pg>, major: u32) -> Self {
            Self {
                fp: vnode_file(w, vp),
                ty: DTYPE_VNODE,
                vnops: true,
                vnode: Some((vp.vtype(), major)),
                tty: vp.flag() & VISTTY != 0,
            }
        }
        /// As [`Open::on`], with the operations of a file of the type `ty`, not `vnops`.
        fn on_others(w: &World, vp: &'static Vnode<Pg>, major: u32, ty: i32) -> Self {
            let fp = fresh_file(w);
            let (_, data) = <Pf as FileGlue>::vnode_file(vp);
            fp.install(DTYPE_VNODE, ops_of(ty), data);
            Self {
                fp,
                vnops: false,
                ..Self::on(w, vp, major)
            }
        }
        /// A character device of the major `maj`.
        fn chr(&self, maj: u32) -> bool {
            self.vnode == Some((VCHR, maj))
        }
        /// A character device.
        fn any_chr(&self) -> bool {
            matches!(self.vnode, Some((VCHR, _)))
        }
    }

    /// A file of every kind that a check tells from another.
    fn open_files(w: &World) -> Vec<Open> {
        let _k = testutil::kernel_locked();
        crate::fs::init::vfsinit::<Pg>(&[], 64);
        assert!(register_devsw::<Pg>(switch()));
        let mut files: Vec<Open> = [DTYPE_SOCKET, DTYPE_PIPE, crate::file::DTYPE_KQUEUE]
            .map(|ty| Open {
                fp: file(w, ty),
                ty,
                vnops: false,
                vnode: None,
                tty: false,
            })
            .into();
        for (vtype, flag) in [(VREG, 0), (VDIR, 0), (VBAD, 0), (VBAD, VISTTY)] {
            files.push(Open::on(w, test_vnode::<Pg>(vtype, flag), 0));
        }
        let clone = makedev(PF, 1 << CLONE_SHIFT);
        for dev in [
            NULL, PTS, PTC, SD, SD_BLOCK, BPF, AUDIO, PF, PTM, DISKMAP, 300,
        ]
        .map(|maj| makedev(maj, 0))
        .into_iter()
        .chain([clone])
        {
            let vp = cdevvp::<Pg>(dev).unwrap().unwrap();
            files.push(Open::on(w, vp, major(dev)));
            if major(dev) == BPF {
                // Another table's operations on the very device: never taken for `vnops`.
                for ty in [0, DTYPE_SOCKET, DTYPE_PIPE, crate::file::DTYPE_KQUEUE] {
                    files.push(Open::on_others(w, vp, BPF, ty));
                }
            }
        }
        for maj in [SD_BLOCK, SD, PTS, 9] {
            let vp = bdevvp::<Pg>(makedev(maj, 0)).unwrap().unwrap();
            files.push(Open::on(w, vp, maj));
        }
        assert_eq!(
            files
                .iter()
                .filter(|f| f.tty && f.any_chr())
                .map(|f| f.vnode.unwrap().1)
                .collect::<Vec<_>>(),
            [PTS, PTC],
            "the terminals"
        );
        files
    }

    /// A class of `pledge_ioctl`'s requests: the promises it needs, all of them, the files
    /// it is allowed on, and those that are told that they are no terminal.
    struct Class(
        u64,
        &'static [(&'static str, u64)],
        fn(&Open) -> bool,
        fn(&Open) -> bool,
    );

    /// Constants with their names, as the C has them.
    macro_rules! named {
        ($($name:ident),* $(,)?) => { &[$((stringify!($name), $name)),*] };
    }

    impl Class {
        /// Whether `com` is one of its requests.
        fn has(&self, com: u64) -> bool {
            self.1.iter().any(|&(_, c)| c == com)
        }
    }

    /// The C's classes, in its order.
    fn ioctl_classes() -> Vec<Class> {
        let never = |_: &Open| false;
        let socket = |f: &Open| f.ty == DTYPE_SOCKET;
        let tty = |f: &Open| f.tty;
        let no_tty = |f: &Open| !f.tty;
        let pty = PLEDGE_TTY | PLEDGE_RPATH | PLEDGE_WPATH;
        vec![
            Class(PLEDGE_INET, named![SIOCATMARK, SIOCGIFGROUP], socket, never),
            Class(
                PLEDGE_BPF,
                named![BIOCGSTATS],
                |f| f.chr(BPF) && f.vnops,
                never,
            ),
            Class(
                PLEDGE_TAPE,
                named![MTIOCGET, MTIOCTOP],
                |f| f.any_chr() && !f.tty,
                |f| f.any_chr() && f.tty,
            ),
            Class(
                PLEDGE_AUDIO,
                named![
                    AUDIO_GETDEV,
                    AUDIO_GETPOS,
                    AUDIO_GETPAR,
                    AUDIO_SETPAR,
                    AUDIO_START,
                    AUDIO_STOP,
                    AUDIO_MIXER_DEVINFO,
                    AUDIO_MIXER_READ,
                    AUDIO_MIXER_WRITE,
                ],
                |f| f.chr(AUDIO),
                never,
            ),
            Class(
                PLEDGE_DISKLABEL,
                named![
                    DIOCGDINFO,
                    DIOCGPDINFO,
                    DIOCRLDINFO,
                    DIOCWDINFO,
                    BIOCDISK,
                    BIOCINQ,
                    BIOCINSTALLBOOT,
                    BIOCVOL,
                ],
                // `/dev/diskmap` is one (`cdev_disk_init`).
                |f| f.chr(SD) || f.chr(DISKMAP) || f.vnode == Some((VBLK, SD_BLOCK)),
                never,
            ),
            Class(PLEDGE_DISKLABEL, named![DIOCMAP], |f| f.chr(DISKMAP), never),
            Class(
                PLEDGE_PF,
                named![
                    DIOCADDRULE,
                    DIOCGETSTATUS,
                    DIOCNATLOOK,
                    DIOCRADDTABLES,
                    DIOCRCLRADDRS,
                    DIOCRCLRTABLES,
                    DIOCRCLRTSTATS,
                    DIOCRGETTSTATS,
                    DIOCRSETADDRS,
                    DIOCXBEGIN,
                    DIOCXCOMMIT,
                    DIOCKILLSRCNODES,
                ],
                |f| f.chr(PF),
                never,
            ),
            Class(pty, named![PTMGET], |f| f.chr(PTM), never),
            Class(pty, named![TIOCUCNTL], |f| f.chr(PTC), never),
            Class(PLEDGE_TTY | PLEDGE_PROC, named![TIOCSPGRP], tty, no_tty),
            Class(
                PLEDGE_TTY,
                named![
                    TIOCFLUSH, TIOCSTART, TIOCGPGRP, TIOCGETA, TIOCGWINSZ, TIOCSTAT,
                ],
                tty,
                no_tty,
            ),
            Class(
                PLEDGE_TTY,
                named![
                    TIOCSWINSZ, TIOCEXT, TIOCCBRK, TIOCSBRK, TIOCCDTR, TIOCSDTR, TIOCEXCL,
                    TIOCSETA, TIOCSETAW, TIOCSETAF, TIOCSCTTY,
                ],
                tty,
                never,
            ),
            Class(
                PLEDGE_ROUTE,
                named![
                    SIOCGIFADDR,
                    SIOCGIFAFLAG_IN6,
                    SIOCGIFALIFETIME_IN6,
                    SIOCGIFDATA,
                    SIOCGIFDESCR,
                    SIOCGIFFLAGS,
                    SIOCGIFMETRIC,
                    SIOCGIFGMEMB,
                    SIOCGIFRDOMAIN,
                    SIOCGIFDSTADDR_IN6,
                    SIOCGIFNETMASK_IN6,
                    SIOCGIFXFLAGS,
                    SIOCGNBRINFO_IN6,
                    SIOCGIFINFO_IN6,
                    SIOCGIFMEDIA,
                ],
                socket,
                never,
            ),
            Class(
                PLEDGE_WROUTE,
                named![
                    SIOCAIFADDR,
                    SIOCDIFADDR,
                    SIOCAIFADDR_IN6,
                    SIOCDIFADDR_IN6,
                    SIOCSIFMTU,
                ],
                socket,
                never,
            ),
        ]
    }

    /// The requests that every file has always.
    const ALWAYS: &[(&str, u64)] = named![FIONREAD, FIONBIO, FIOCLEX, FIONCLEX];

    /// Every request that a class or [`ALWAYS`] has.
    fn requests() -> Vec<(&'static str, u64)> {
        let mut all: Vec<_> = ioctl_classes().iter().flat_map(|c| c.1).copied().collect();
        all.extend(ALWAYS);
        all
    }

    /// No request is in two classes, so `pledge_ioctl`'s one dispatch finds what the C's
    /// sequence of tests finds.
    #[test]
    fn each_request_is_in_one_class() {
        let mut all: Vec<u64> = requests().iter().map(|r| r.1).collect();
        let n = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), n);
    }

    /// Every request, on every kind of file, under every promise alone, the sets that a class
    /// asks for, those sets less one promise, and some at random: `pledge_ioctl` answers what
    /// `c` does.
    fn ioctl_against(w: &World, files: &[Open], c: impl Fn(u64, u64, &Open) -> Met) {
        let mut requests: Vec<u64> = requests().iter().map(|r| r.1).collect();
        // Some of nobody's.
        requests.extend([0, u64::MAX, FIOASYNC, TIOCOUTQ, DIOCSTART, SIOCSIFFLAGS]);
        let mut sets = each_alone();
        for s in [
            "tty rpath wpath",
            "tty rpath",
            "tty wpath",
            "rpath wpath",
            "tty proc",
            "stdio tape tty route inet",
        ] {
            sets.push(flags(s));
        }
        let mut rng = Random(0x10c);
        for _ in 0..8 {
            let bits = (0..64).fold(0u64, |m, bit| m | (rng.below(2) as u64) << bit);
            sets.push(bits & PLEDGE_USERSET & !PLEDGE_ERROR);
        }

        let mut allowed = 0;
        for &pledge in &sets {
            w.pledged(pledge);
            for &com in &requests {
                for f in files {
                    let met = w.ask(|p| pledge_ioctl(p, com, &f.fp));
                    assert_eq!(met, c(pledge, com, f), "{com:#x} {:?} {pledge:#x}", f.vnode);
                    allowed += usize::from(met == Allowed);
                }
            }
        }
        assert!(allowed > ALWAYS.len() * sets.len() * files.len() + 1000);
    }

    /// The C's classes, in their order. So are the devices' rows told by their types.
    #[test]
    fn ioctl_is_the_c_s_sequence() {
        let w = World::new();
        let files = open_files(&w);
        let classes = ioctl_classes();
        ioctl_against(&w, &files, |pledge, com, f| {
            if ALWAYS.iter().any(|&(_, c)| c == com) {
                return Allowed;
            }
            if matches!(f.vnode, Some((VBAD, _))) {
                return Refused(Errno::ENOTTY);
            }
            for class in &classes {
                let &Class(promises, _, allowed, no_tty) = class;
                if pledge & promises == promises && class.has(com) {
                    if allowed(f) {
                        return Allowed;
                    }
                    if no_tty(f) {
                        return Refused(Errno::ENOTTY);
                    }
                }
            }
            Killed(Errno::EPERM, "tty")
        });
        // An unpledged process is asked nothing.
        w.unpledged();
        for f in &files {
            assert_eq!(w.ask(|p| pledge_ioctl(p, DIOCWDINFO, &f.fp)), Allowed);
        }
    }

    // `sysctl(2)`.

    /// A test of `pledge_sysctl`: the promises, any of which makes it (0: every process), the
    /// lengths, and what each name is compared with (nothing: it is not looked at).
    struct Name(u64, RangeInclusive<usize>, &'static [&'static [i32]]);

    impl Name {
        fn is(&self, mib: &[i32]) -> bool {
            self.1.contains(&mib.len())
                && self
                    .2
                    .iter()
                    .zip(mib)
                    .all(|(names, name)| names.is_empty() || names.contains(name))
        }
    }

    /// The C's tests, in its order, but for the machine's names.
    const SYSCTL_NAMES: &[Name] = {
        const FAMILY: &[i32] = &[0, INET6, INET];
        const PS_OR_VMINFO: u64 = PLEDGE_PS | PLEDGE_VMINFO;
        &[
            Name(
                PLEDGE_ROUTE,
                6..=7,
                &[&[CTL_NET], &[ROUTE], &[0], &[], &[NET_RT_DUMP]],
            ),
            Name(
                PLEDGE_ROUTE,
                6..=6,
                &[
                    &[CTL_NET],
                    &[ROUTE],
                    &[0],
                    FAMILY,
                    &[NET_RT_TABLE, NET_RT_SOURCE],
                ],
            ),
            Name(
                PLEDGE_ROUTE,
                7..=7,
                &[
                    &[CTL_NET],
                    &[ROUTE],
                    &[0],
                    FAMILY,
                    &[NET_RT_FLAGS],
                    &[LLINFO],
                ],
            ),
            Name(PS_OR_VMINFO, 2..=2, &[&[CTL_KERN], &[KERN_FSCALE]]),
            Name(PS_OR_VMINFO, 2..=2, &[&[CTL_KERN], &[KERN_BOOTTIME]]),
            Name(PS_OR_VMINFO, 2..=2, &[&[CTL_KERN], &[KERN_CONSDEV]]),
            Name(PS_OR_VMINFO, 2..=2, &[&[CTL_KERN], &[KERN_CPTIME]]),
            Name(PS_OR_VMINFO, 3..=3, &[&[CTL_KERN], &[KERN_CPTIME2]]),
            Name(PS_OR_VMINFO, 3..=3, &[&[CTL_KERN], &[KERN_CPUSTATS]]),
            Name(
                PLEDGE_PS,
                4..=4,
                &[
                    &[CTL_KERN],
                    &[KERN_PROC_ARGS],
                    &[],
                    &[KERN_PROC_ARGV, KERN_PROC_ENV],
                ],
            ),
            Name(PLEDGE_PS, 6..=6, &[&[CTL_KERN], &[KERN_PROC]]),
            Name(PLEDGE_PS, 3..=3, &[&[CTL_KERN], &[KERN_PROC_CWD]]),
            Name(PLEDGE_PS, 2..=2, &[&[CTL_KERN], &[KERN_CCPU]]),
            Name(PLEDGE_PS, 2..=2, &[&[CTL_VM], &[VM_MAXSLP]]),
            Name(PLEDGE_VMINFO, 2..=2, &[&[CTL_VM], &[VM_UVMEXP]]),
            Name(
                PLEDGE_VMINFO,
                3..=3,
                &[&[CTL_VFS], &[VFS_GENERIC], &[VFS_BCACHESTAT]],
            ),
            Name(PLEDGE_VMINFO, 3..=3, &[&[CTL_NET], &[INET6]]),
            Name(
                PLEDGE_INET | PLEDGE_UNIX,
                2..=2,
                &[&[CTL_KERN], &[KERN_SOMAXCONN]],
            ),
            Name(
                PLEDGE_ROUTE | PLEDGE_INET | PLEDGE_DNS,
                6..=6,
                &[&[CTL_NET], &[ROUTE], &[0], FAMILY, &[NET_RT_IFLIST]],
            ),
            Name(
                PLEDGE_DISKLABEL,
                2..=2,
                &[&[CTL_KERN], &[KERN_RAWPARTITION, KERN_MAXPARTITIONS]],
            ),
            Name(0, 3..=usize::MAX, &[&[CTL_HW], &[HW_SENSORS]]),
            Name(
                0,
                6..=6,
                &[&[CTL_NET], &[ROUTE], &[0], &[0], &[NET_RT_IFNAMES]],
            ),
            Name(
                0,
                2..=2,
                &[
                    &[CTL_KERN],
                    &[
                        KERN_DOMAINNAME,
                        KERN_HOSTNAME,
                        KERN_OSTYPE,
                        KERN_OSRELEASE,
                        KERN_OSVERSION,
                        KERN_VERSION,
                        KERN_CLOCKRATE,
                        KERN_ARGMAX,
                        KERN_NGROUPS,
                        KERN_SYSVSHM,
                        KERN_POSIX1,
                        KERN_AUTOCONF_SERIAL,
                    ],
                ],
            ),
            Name(
                0,
                2..=2,
                &[
                    &[CTL_HW],
                    &[
                        HW_MACHINE,
                        HW_PAGESIZE,
                        HW_PHYSMEM64,
                        HW_NCPU,
                        HW_NCPUONLINE,
                        HW_USERMEM64,
                    ],
                ],
            ),
            Name(
                0,
                2..=2,
                &[&[CTL_VM], &[VM_PSSTRINGS, VM_LOADAVG, VM_MALLOC_CONF]],
            ),
        ]
    };

    /// Whether the C lets a name be read, on a machine that defines `machdep`.
    fn c_sysctl(machdep: &MachdepNames, pledge: u64, mib: &[i32]) -> bool {
        let named = |name: Option<i32>| name.is_some() && mib.get(1).copied() == name;
        SYSCTL_NAMES
            .iter()
            .any(|n| (n.0 == 0 || pledge & n.0 != 0) && n.is(mib))
            || mib.first() == Some(&CTL_MACHDEP)
                && match mib.len() {
                    2 => {
                        named(machdep.cpu_sse)
                            || named(machdep.cpu_id_aa64isar0)
                            || named(machdep.cpu_id_aa64isar1)
                    }
                    3 => pledge & PLEDGE_DISKLABEL != 0 && named(machdep.cpu_chr2blk),
                    _ => false,
                }
    }

    /// The names a program can ask for: all of two, and, of the longer ones, the values that
    /// the C compares and others beside them.
    fn sysctl_mibs() -> Vec<Vec<i32>> {
        let mut mibs = vec![vec![], vec![CTL_KERN], vec![CTL_HW]];
        for top in 0..=12 {
            for name in -1..=100 {
                mibs.push(vec![top, name]);
                for third in [0, 1, 2, VFS_BCACHESTAT, 24] {
                    mibs.push(vec![top, name, third]);
                }
                for fourth in 0..=5 {
                    mibs.push(vec![top, name, 1, fourth]);
                }
            }
        }
        for top in [CTL_NET, CTL_KERN, CTL_HW, CTL_VFS] {
            for name in [ROUTE, INET6, UNIX, KERN_PROC, KERN_PROC_ARGS, HW_SENSORS] {
                for proto in [0, 1] {
                    for family in [0, UNIX, INET, INET6, ROUTE] {
                        for op in 0..=10 {
                            for flag in [0, LLINFO, LLINFO | 1] {
                                let mib = [top, name, proto, family, op, flag, 0, 0];
                                mibs.extend((5..=8).map(|n| mib[..n].to_vec()));
                            }
                        }
                    }
                }
            }
        }
        mibs
    }

    /// A machine that defines each of the four names.
    const EVERY: MachdepNames = MachdepNames {
        cpu_chr2blk: Some(12),
        cpu_sse: Some(5),
        cpu_id_aa64isar0: Some(2),
        cpu_id_aa64isar1: Some(3),
    };

    /// Each name of [`sysctl_mibs`] is readable under each of the promises `sets` where `c`
    /// says so, on this machine and on [`EVERY`].
    fn sysctl_against(sets: &[u64], c: impl Fn(&MachdepNames, u64, &[i32]) -> bool) {
        let mibs = sysctl_mibs();
        for machdep in [MACHDEP, EVERY] {
            let mut open = 0;
            for mib in &mibs {
                for &pledge in sets {
                    let readable = sysctl_readable(&machdep, pledge, mib);
                    assert_eq!(
                        readable,
                        c(&machdep, pledge, mib),
                        "{mib:?} {pledge:#x} {machdep:?}"
                    );
                    open += usize::from(readable);
                }
            }
            assert!(open > 1000, "{open}");
        }
    }

    #[test]
    fn sysctl_is_the_c_s_sequence() {
        let mut rng = Random(0x5c);
        let mut sets = each_alone();
        for _ in 0..8 {
            sets.push((0..64).fold(0, |m, bit| m | (rng.below(2) as u64) << bit));
        }
        sysctl_against(&sets, c_sysctl);
        // Every test of the C was met.
        let mibs = sysctl_mibs();
        for name in SYSCTL_NAMES {
            assert!(mibs.iter().any(|mib| name.is(mib)));
        }
    }

    #[test]
    fn a_pledged_process_writes_no_sysctl() {
        let w = World::new();
        let ostype = [CTL_KERN, KERN_OSTYPE];
        let procs = [CTL_KERN, KERN_PROC, 0, 0, 0, 0];
        w.pledged(PLEDGE_STDIO);
        assert_eq!(w.ask(|p| pledge_sysctl(p, &ostype, 0)), Allowed);
        assert_eq!(
            w.ask(|p| pledge_sysctl(p, &procs, 0)),
            Killed(Errno::EINVAL, "")
        );
        w.pledged(PLEDGE_USERSET & !PLEDGE_ERROR);
        assert_eq!(w.ask(|p| pledge_sysctl(p, &procs, 0)), Allowed);
        assert_eq!(
            w.ask(|p| pledge_sysctl(p, &ostype, 1)),
            Killed(Errno::EFAULT, "")
        );
        w.unpledged();
        assert_eq!(w.ask(|p| pledge_sysctl(p, &procs, 1)), Allowed);
    }

    // The sockets.

    /// A family and a protocol of it, as `pledge_sockopt` sees them.
    struct Proto(i32, i16);

    impl Domain<Pg> for Proto {
        fn family(&self) -> i32 {
            self.0
        }
        fn name(&self) -> &'static str {
            "testdom"
        }
        fn protocols(&self) -> &'static [&'static dyn Protocol<Pg>] {
            &[]
        }
    }

    impl Protocol<Pg> for Proto {
        fn domain(&self) -> &'static dyn Domain<Pg> {
            Box::leak(Box::new(Proto(self.0, self.1)))
        }
        fn ty(&self) -> i16 {
            0
        }
        fn protocol(&self) -> i16 {
            self.1
        }
        fn flags(&self) -> i16 {
            0
        }
        fn usrreqs(&self) -> Option<&'static dyn Usrreqs<Pg>> {
            None
        }
    }

    /// The protocol `proto` of the family `af`.
    fn protocol(af: i32, proto: i32) -> &'static dyn Protocol<Pg> {
        Box::leak(Box::new(Proto(af, proto as i16)))
    }

    /// `pledge_sockopt` as the C decides it, one test after another.
    fn c_sockopt(pledge: u64, set: bool, af: i32, proto: i32, level: i32, opt: i32) -> Met {
        let has = |promises: u64| pledge & promises != 0;
        let is = |of: i32, options: &[i32]| level == of && options.contains(&opt);
        let inet = [INET, INET6].contains(&af);
        let lacks_inet = Killed(Errno::EPERM, "inet");

        if is(SOL_SOCKET, &[SO_RCVBUF, SO_ERROR])
            || (inet || af == UNIX) && is(IPPROTO_TCP, &[TCP_NODELAY])
            || inet && is(IPPROTO_IP, &[IP_TOS])
            || af == INET6 && is(IPPROTO_IPV6, &[IPV6_TCLASS])
            || has(PLEDGE_WROUTE) && is(SOL_SOCKET, &[SO_RTABLE])
        {
            return Allowed;
        }
        if !has(PLEDGE_INET | PLEDGE_UNIX | PLEDGE_DNS) {
            return lacks_inet;
        }
        if is(SOL_SOCKET, &[SO_TIMESTAMP])
            || has(PLEDGE_DNS)
                && af == INET6
                && is(IPPROTO_IPV6, &[IPV6_RECVPKTINFO, IPV6_USE_MIN_MTU])
        {
            return Allowed;
        }
        if !has(PLEDGE_INET | PLEDGE_UNIX) {
            return lacks_inet;
        }
        if is(SOL_SOCKET, &[SO_RTABLE]) {
            return Killed(Errno::EINVAL, "wroute");
        }
        if level == SOL_SOCKET {
            return Allowed;
        }
        if !has(PLEDGE_INET) || !inet {
            return lacks_inet;
        }
        let tcp = [
            TCP_MD5SIG,
            TCP_SACK_ENABLE,
            TCP_MAXSEG,
            TCP_NOPUSH,
            TCP_INFO,
        ];
        let ip = [
            IP_TTL,
            IP_MINTTL,
            IP_IPDEFTTL,
            IP_PORTRANGE,
            IP_RECVDSTADDR,
            IP_RECVDSTPORT,
        ];
        let ip_mcast = [
            IP_MULTICAST_IF,
            IP_MULTICAST_TTL,
            IP_MULTICAST_LOOP,
            IP_ADD_MEMBERSHIP,
            IP_DROP_MEMBERSHIP,
        ];
        let ip6 = [
            IPV6_DONTFRAG,
            IPV6_UNICAST_HOPS,
            IPV6_MINHOPCOUNT,
            IPV6_RECVHOPLIMIT,
            IPV6_PORTRANGE,
            IPV6_RECVPKTINFO,
            IPV6_RECVDSTPORT,
            IPV6_RECVTCLASS,
            IPV6_V6ONLY,
        ];
        let ip6_mcast = [
            IPV6_MULTICAST_IF,
            IPV6_MULTICAST_HOPS,
            IPV6_MULTICAST_LOOP,
            IPV6_JOIN_GROUP,
            IPV6_LEAVE_GROUP,
        ];
        let mcast = has(PLEDGE_MCAST);
        let allowed = proto == IPPROTO_TCP && is(IPPROTO_TCP, &tcp)
            || af == INET
                && (!set && is(IPPROTO_IP, &[IP_OPTIONS])
                    || is(IPPROTO_IP, &ip)
                    || mcast && is(IPPROTO_IP, &ip_mcast))
            || af == INET6 && (is(IPPROTO_IPV6, &ip6) || mcast && is(IPPROTO_IPV6, &ip6_mcast));
        if allowed { Allowed } else { lacks_inet }
    }

    #[test]
    fn sockopt_is_the_c_s_sequence() {
        sockopt_against(c_sockopt);
    }

    /// Every option of every level, on a socket of each family, under every set of the
    /// promises that `pledge_sockopt` asks about: it answers what `c` does.
    fn sockopt_against(c: impl Fn(u64, bool, i32, i32, i32, i32) -> Met) {
        let w = World::new();
        let levels = [
            SOL_SOCKET,
            IPPROTO_IP,
            IPPROTO_IPV6,
            IPPROTO_TCP,
            IPPROTO_UDP,
        ];
        let promises = [
            PLEDGE_INET,
            PLEDGE_UNIX,
            PLEDGE_DNS,
            PLEDGE_MCAST,
            PLEDGE_WROUTE,
        ];
        let options: Vec<i32> = (-1..=80)
            .chain([SO_RCVBUF, SO_ERROR, SO_RTABLE, SO_TIMESTAMP, 0x1001])
            .collect();
        for (af, proto) in [
            (INET, IPPROTO_TCP),
            (INET, IPPROTO_UDP),
            (INET6, IPPROTO_TCP),
            (INET6, IPPROTO_UDP),
            (UNIX, 0),
            (ROUTE, 0),
        ] {
            let pr = protocol(af, proto);
            for some in 0..1 << promises.len() {
                let pledge = (0..promises.len())
                    .filter(|i| some >> i & 1 != 0)
                    .fold(PLEDGE_STDIO, |m, i| m | promises[i]);
                w.pledged(pledge);
                for level in levels {
                    for &opt in &options {
                        // Only the options of `IPPROTO_IP` tell a read from a write.
                        for set in [true, false] {
                            if !set && level != IPPROTO_IP {
                                continue;
                            }
                            assert_eq!(
                                w.ask(|p| pledge_sockopt(p, set, pr, level, opt)),
                                c(pledge, set, af, proto, level, opt),
                                "{pledge:#x} {af} {proto} {level} {opt} {set}"
                            );
                        }
                    }
                }
            }
        }
    }

    /// sockopt's table: what each call meets, and the promise its trace shows.
    #[test]
    fn regress_sockopt() {
        let w = World::new();
        let (tcp, udp) = (IPPROTO_TCP, IPPROTO_UDP);
        let inet = Killed(Errno::EPERM, "inet");
        for (promises, af, proto, set, level, opt, met) in [
            ("inet", INET, tcp, false, SOL_SOCKET, SO_ERROR, Allowed),
            ("inet", INET, tcp, true, SOL_SOCKET, SO_ERROR, Allowed),
            ("inet", INET, udp, true, SOL_SOCKET, SO_RCVBUF, Allowed),
            ("unix", UNIX, 0, true, SOL_SOCKET, SO_RCVBUF, Allowed),
            ("inet", INET, tcp, false, SOL_SOCKET, SO_TIMESTAMP, Allowed),
            (
                "inet",
                INET,
                tcp,
                true,
                SOL_SOCKET,
                SO_RTABLE,
                Killed(Errno::EINVAL, "wroute"),
            ),
            ("0", INET, tcp, true, SOL_SOCKET, SO_RTABLE, Allowed),
            ("inet", INET, tcp, true, IPPROTO_TCP, TCP_NODELAY, Allowed),
            ("inet", INET, udp, false, IPPROTO_IP, IP_OPTIONS, Allowed),
            ("inet", INET, udp, true, IPPROTO_IP, IP_OPTIONS, inet),
            ("inet", INET, udp, false, IPPROTO_IP, IP_TOS, Allowed),
            ("inet", INET, udp, true, IPPROTO_IP, IP_TOS, Allowed),
            ("0", INET, udp, true, IPPROTO_IP, IP_MULTICAST_IF, Allowed),
            ("inet", INET, udp, true, IPPROTO_IP, IP_MULTICAST_IF, inet),
            (
                "inet mcast",
                INET,
                udp,
                true,
                IPPROTO_IP,
                IP_MULTICAST_IF,
                Allowed,
            ),
            ("inet", INET, udp, true, IPPROTO_IP, IP_MULTICAST_LOOP, inet),
            (
                "inet mcast",
                INET,
                udp,
                true,
                IPPROTO_IP,
                IP_MULTICAST_LOOP,
                Allowed,
            ),
            ("inet", INET, udp, false, IPPROTO_ICMP, 0, inet),
            ("inet", INET6, udp, true, IPPROTO_ICMPV6, 0, inet),
            (
                "inet",
                INET6,
                udp,
                false,
                IPPROTO_IPV6,
                IPV6_TCLASS,
                Allowed,
            ),
            (
                "inet",
                INET6,
                udp,
                false,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                Allowed,
            ),
            ("inet", INET6, udp, true, IPPROTO_IPV6, IPV6_V6ONLY, Allowed),
            (
                "inet",
                INET6,
                udp,
                true,
                IPPROTO_IPV6,
                IPV6_MULTICAST_LOOP,
                inet,
            ),
            (
                "inet mcast",
                INET6,
                udp,
                true,
                IPPROTO_IPV6,
                IPV6_MULTICAST_LOOP,
                Allowed,
            ),
            (
                "inet",
                INET6,
                udp,
                true,
                IPPROTO_IPV6,
                IPV6_JOIN_GROUP,
                inet,
            ),
            (
                "inet mcast",
                INET6,
                udp,
                true,
                IPPROTO_IPV6,
                IPV6_JOIN_GROUP,
                Allowed,
            ),
        ] {
            if promises == "0" {
                w.unpledged();
            } else {
                w.pledged(PLEDGE_STDIO | flags(promises));
            }
            let code = if set { SYS_setsockopt } else { SYS_getsockopt };
            let pr = protocol(af, proto);
            let ask = |p| pledge_sockopt(p, set, pr, level, opt);
            // The prologue asks only of a pledged process.
            let answer = if promises == "0" {
                w.ask(ask)
            } else {
                w.call(code, ask)
            };
            assert_eq!(answer, met, "{promises} {af} {level} {opt} {set}");
        }
    }

    /// ping6's "stdio inet dns" on its raw socket, and what the other promises add.
    #[test]
    fn ipv6_socket_options() {
        let w = World::new();
        let (raw, udp, tcp) = (IPPROTO_ICMPV6, IPPROTO_UDP, IPPROTO_TCP);
        let inet = Killed(Errno::EPERM, "inet");
        let ping6 = [
            IPV6_RECVPKTINFO,
            IPV6_RECVHOPLIMIT,
            IPV6_UNICAST_HOPS,
            IPV6_TCLASS,
            IPV6_DONTFRAG,
            IPV6_V6ONLY,
        ];
        let mcast = [
            IPV6_MULTICAST_IF,
            IPV6_MULTICAST_HOPS,
            IPV6_MULTICAST_LOOP,
            IPV6_JOIN_GROUP,
            IPV6_LEAVE_GROUP,
        ];
        for (promises, proto, level, options, met) in [
            ("inet dns", raw, IPPROTO_IPV6, &ping6[..], Allowed),
            ("inet dns", udp, IPPROTO_IP, &[IP_TOS], Allowed),
            ("inet dns", tcp, IPPROTO_TCP, &[TCP_NODELAY], Allowed),
            ("inet dns", raw, IPPROTO_ICMPV6, &[ICMP6_FILTER], inet),
            (
                "inet dns",
                raw,
                IPPROTO_IPV6,
                &[IPV6_PKTINFO, IPV6_RECVHOPOPTS],
                inet,
            ),
            ("inet dns", raw, IPPROTO_IP, &[IP_TTL], inet),
            ("inet dns", udp, IPPROTO_IPV6, &mcast, inet),
            ("inet mcast", udp, IPPROTO_IPV6, &mcast, Allowed),
            // The resolver's.
            (
                "dns",
                udp,
                IPPROTO_IPV6,
                &[IPV6_USE_MIN_MTU, IPV6_RECVPKTINFO],
                Allowed,
            ),
            ("dns", udp, IPPROTO_IPV6, &[IPV6_UNICAST_HOPS], inet),
        ] {
            w.pledged(PLEDGE_STDIO | flags(promises));
            let pr = protocol(INET6, proto);
            for &opt in options {
                assert_eq!(
                    w.ask(|p| pledge_sockopt(p, true, pr, level, opt)),
                    met,
                    "{promises:?} {proto} {level} {opt}"
                );
            }
        }
    }

    /// The interface ioctls of `<netinet6/in6_var.h>`: "route" reads, "wroute" writes.
    #[test]
    fn ipv6_interface_ioctls() {
        let w = World::new();
        let sock = file(&w, DTYPE_SOCKET);
        let reads = [
            SIOCGIFAFLAG_IN6,
            SIOCGIFALIFETIME_IN6,
            SIOCGIFDSTADDR_IN6,
            SIOCGIFNETMASK_IN6,
            SIOCGNBRINFO_IN6,
            SIOCGIFINFO_IN6,
        ];
        let writes = [SIOCAIFADDR_IN6, SIOCDIFADDR_IN6];
        let refused = Killed(Errno::EPERM, "tty");
        for (promises, requests, met) in [
            ("stdio route", &reads[..], Allowed),
            ("stdio route", &writes, refused),
            ("stdio wroute", &writes, Allowed),
            ("stdio", &reads, refused),
            ("stdio", &writes, refused),
        ] {
            w.pledged(flags(promises));
            for &com in requests {
                assert_eq!(
                    w.ask(|p| pledge_ioctl(p, com, sock)),
                    met,
                    "{promises:?} {com:#x}"
                );
            }
        }
    }

    #[test]
    fn sockets_need_their_family_s_promise() {
        let w = World::new();
        for (promises, domain, state, met) in [
            ("stdio inet", INET, 0, Allowed),
            ("stdio inet", INET6, 0, Allowed),
            ("stdio unix", UNIX, 0, Allowed),
            ("stdio", INET, 0, Killed(Errno::EPERM, "inet")),
            ("stdio unix dns", INET6, 0, Killed(Errno::EPERM, "inet")),
            ("stdio inet dns", UNIX, 0, Killed(Errno::EPERM, "unix")),
            // accept(2)'s: the socket was made already.
            ("stdio", -1, 0, Allowed),
            // `SOCK_DNS`, whatever the family.
            ("stdio dns", INET, SS_DNS, Allowed),
            ("stdio dns", -1, SS_DNS, Allowed),
            ("stdio inet", INET, SS_DNS, Killed(Errno::EPERM, "dns")),
            ("stdio inet", ROUTE, SS_DNS, Killed(Errno::EPERM, "dns")),
            // No promise is for another family.
            ("stdio inet route", ROUTE, 0, Killed(Errno::EINVAL, "inet")),
            ("stdio inet", 0, 0, Killed(Errno::EINVAL, "inet")),
        ] {
            w.pledged(flags(promises));
            assert_eq!(
                w.ask(|p| pledge_socket(p, domain, state)),
                met,
                "{promises:?} {domain} {state:#x}"
            );
        }
        w.unpledged();
        assert_eq!(w.ask(|p| pledge_socket(p, ROUTE, SS_DNS)), Allowed);

        // A send that names an address is more than a write.
        for (promises, to, met) in [
            ("stdio", 0, Allowed),
            ("stdio", 0x1000, Killed(Errno::EPERM, "inet")),
            ("stdio inet", 0x1000, Allowed),
            ("stdio unix", 0x1000, Allowed),
            ("stdio dns", 0x1000, Allowed),
        ] {
            w.pledged(flags(promises));
            assert_eq!(w.ask(|p| pledge_sendit(p, to)), met, "{promises:?}");
        }
        w.unpledged();
        assert_eq!(w.ask(|p| pledge_sendit(p, 0x1000)), Allowed);
    }

    // The rest of the narrower checks.

    #[test]
    fn a_file_is_given_away_with_chown_alone() {
        const NOBODY: Uid = Uid::MAX;
        const SAME: Gid = Gid::MAX;
        let w = World::new();
        let mut cred = Ucred::new();
        cred.cr_uid.set(1000);
        cred.cr_gid.set(100);
        cred.cr_groups[0].set(101);
        cred.cr_ngroups.set(1);
        drop(w.p.set_cred(CredRef::new(cred)));
        for (uid, gid, met) in [
            (NOBODY, SAME, Allowed),
            (1000, SAME, Allowed),
            (1000, 100, Allowed),
            (NOBODY, 101, Allowed),
            (0, SAME, Refused(Errno::EPERM)),
            (1001, 100, Refused(Errno::EPERM)),
            (1000, 0, Refused(Errno::EPERM)),
            (NOBODY, 102, Refused(Errno::EPERM)),
        ] {
            // "fattr" lets chown(2) be called, "chown" lets it give a file away.
            w.pledged(flags("stdio fattr"));
            assert_eq!(w.ask(|p| pledge_chown(p, uid, gid)), met, "{uid} {gid}");
            w.pledged(flags("stdio chown"));
            assert_eq!(w.ask(|p| pledge_chown(p, uid, gid)), Allowed);
            w.unpledged();
            assert_eq!(w.ask(|p| pledge_chown(p, uid, gid)), Allowed);
        }
    }

    #[test]
    fn narrow_checks() {
        let w = World::new();
        type Check = fn(&'static Thread<Pg>) -> Result<(), Errno>;
        let proc_ = Killed(Errno::EPERM, "proc");
        let vminfo = Killed(Errno::EPERM, "vminfo");
        for (promises, check, met) in [
            ("stdio", (|p| pledge_adjtime(p, 0)) as Check, Allowed),
            ("stdio", |p| pledge_adjtime(p, 8), Refused(Errno::EPERM)),
            ("settime", |p| pledge_adjtime(p, 8), Allowed),
            ("stdio", pledge_flock, Killed(Errno::EPERM, "flock")),
            ("flock", pledge_flock, Allowed),
            ("stdio", |p| pledge_swapctl(p, SWAP_NSWAP), vminfo),
            ("vminfo", |p| pledge_swapctl(p, SWAP_NSWAP), Allowed),
            ("vminfo", |p| pledge_swapctl(p, SWAP_STATS), Allowed),
            ("vminfo", |p| pledge_swapctl(p, 1), vminfo),
            ("stdio", |p| pledge_fcntl(p, F_SETOWN), proc_),
            ("stdio", |p| pledge_fcntl(p, F_SETOWN - 1), Allowed),
            ("proc", |p| pledge_fcntl(p, F_SETOWN), Allowed),
            ("stdio", |p| pledge_kill(p, 0), Allowed),
            ("stdio", |p| pledge_kill(p, PID), Allowed),
            ("stdio", |p| pledge_kill(p, OTHER), proc_),
            ("stdio", |p| pledge_kill(p, -PID), proc_),
            ("stdio", |p| pledge_kill(p, -1), proc_),
            ("proc", |p| pledge_kill(p, OTHER), Allowed),
        ] {
            assert_eq!(w.pledged(flags(promises)).ask(check), met, "{promises:?}");
            assert_eq!(w.unpledged().ask(check), Allowed, "{promises:?}");
        }
    }

    /// "prot_exec" covers `sysarch(2)`, which then has nothing for a pledged process.
    #[test]
    fn sysarch_is_a_violation() {
        let w = World::new();
        let sysarch = |p| sys_sysarch(p, 0, 0);
        w.pledged(PLEDGE_STDIO);
        assert_eq!(
            w.call(SYS_sysarch, sysarch),
            Killed(Errno::EPERM, "prot_exec")
        );
        w.pledged(PLEDGE_STDIO | PLEDGE_PROTEXEC);
        assert_eq!(w.call(SYS_sysarch, sysarch), Killed(Errno::EINVAL, ""));
        w.unpledged();
        assert_eq!(w.ask(sysarch), Refused(Errno::EINVAL));
    }

    /// Executable memory is ld.so's until the process binds its first function.
    #[test]
    fn executable_memory_needs_prot_exec_after_kbind() {
        let w = World::new();
        let pr = w.process();
        let lacks = Killed(Errno::EPERM, "prot_exec");
        let read = PROT_EXEC << 1 | PROT_EXEC >> 1;
        w.pledged(PLEDGE_STDIO);
        assert_eq!(w.ask(|p| pledge_protexec(p, PROT_EXEC)), Allowed);
        for (addr, cookie) in [(0x1000, 0), (0, 7), (0x1000, 7)] {
            pr.ps_kbind_addr.set(addr);
            pr.ps_kbind_cookie.set(cookie);
            w.pledged(PLEDGE_STDIO);
            assert_eq!(w.ask(|p| pledge_protexec(p, PROT_EXEC)), lacks);
            assert_eq!(w.ask(|p| pledge_protexec(p, PROT_EXEC | 1)), lacks);
            assert_eq!(w.ask(|p| pledge_protexec(p, read & !PROT_EXEC)), Allowed);
            w.pledged(PLEDGE_STDIO | PLEDGE_PROTEXEC);
            assert_eq!(w.ask(|p| pledge_protexec(p, PROT_EXEC)), Allowed);
            w.unpledged();
            assert_eq!(w.ask(|p| pledge_protexec(p, PROT_EXEC)), Allowed);
        }
    }

    /// With "error" no check kills: each violation is `ENOSYS`, and what was refused without a
    /// kill is as it was.
    #[test]
    fn error_mode_kills_nobody() {
        let w = World::new();
        let sock = file(&w, DTYPE_SOCKET);
        let dir = vnode_file(&w, test_vnode::<Pg>(VDIR, 0));
        let nosys = Refused(Errno::ENOSYS);
        let udp = protocol(INET, IPPROTO_UDP);
        w.process().ps_kbind_addr.set(1);
        w.pledged(PLEDGE_STDIO | PLEDGE_ERROR);
        assert_eq!(w.call(SYS_open, |_| Ok(())), nosys);
        assert_eq!(w.call(-1, |_| Ok(())), nosys);
        assert_eq!(w.look("/etc/motd", PLEDGE_RPATH, false), (nosys, 0));
        assert_eq!(w.look("/etc/motd", PLEDGE_RPATH, true), (nosys, 0));
        assert_eq!(w.look("/etc/motd", 0, false), (nosys, 0));
        assert_eq!(w.ask(|p| pledge_sendfd(p, &sock)), nosys);
        assert_eq!(w.ask(|p| pledge_recvfd(p, &sock)), nosys);
        assert_eq!(w.ask(|p| pledge_sysctl(p, &[CTL_KERN], 0)), nosys);
        assert_eq!(w.ask(|p| pledge_sysctl(p, &[CTL_KERN], 1)), nosys);
        assert_eq!(w.ask(|p| pledge_sendit(p, 1)), nosys);
        assert_eq!(w.ask(|p| pledge_ioctl(p, TIOCGETA, &sock)), nosys);
        assert_eq!(
            w.ask(|p| pledge_sockopt(p, true, udp, IPPROTO_IP, IP_TTL)),
            nosys
        );
        assert_eq!(w.ask(|p| pledge_socket(p, INET, 0)), nosys);
        assert_eq!(w.ask(|p| pledge_socket(p, ROUTE, 0)), nosys);
        assert_eq!(w.ask(pledge_flock), nosys);
        assert_eq!(w.ask(|p| pledge_swapctl(p, SWAP_NSWAP)), nosys);
        assert_eq!(w.ask(|p| pledge_fcntl(p, F_SETOWN)), nosys);
        assert_eq!(w.ask(|p| pledge_kill(p, OTHER)), nosys);
        assert_eq!(w.ask(|p| pledge_protexec(p, PROT_EXEC)), nosys);
        assert_eq!(w.ask(|p| pledge_adjtime(p, 1)), Refused(Errno::EPERM));
        w.pledged(flags("stdio recvfd sendfd tty error"));
        assert_eq!(
            w.ask(|p| pledge_recvfd(p, &dir)),
            Refused(Errno::EPERM),
            "not a violation"
        );
        assert_eq!(w.ask(|p| pledge_sendfd(p, &dir)), nosys);
        assert_eq!(
            w.ask(|p| pledge_ioctl(p, TIOCGETA, &sock)),
            Refused(Errno::ENOTTY)
        );
    }

    // OpenBSD's regress, over the checks.

    /// generic's table (tests.out): the promises, and the calls each test makes up to the one
    /// that ends it.
    #[test]
    fn regress_generic() {
        let (_m, w) = (memory(), World::new());
        let p = w.p;
        let none = |_: &'static Thread<Pg>| Ok(());
        let socket = |w: &World| w.call(SYS_socket, |p| pledge_socket(p, INET, 0));
        let kill = |w: &World| w.call(SYS_kill, |p| pledge_kill(p, 0));
        let start = |promises: &str| {
            w.unpledged();
            pledge(p, Some(promises), None)
        };

        // test_nop
        assert_eq!(start(""), Ok(()));
        assert_eq!(w.call(SYS_exit, none), Allowed);
        // test_inet
        assert_eq!(socket(&w), Killed(Errno::EPERM, "inet"));
        assert_eq!(p.p_pledge_syscall.get(), 97);
        assert_eq!(start("abort"), Err(Errno::EINVAL));
        assert_eq!(start("stdio"), Ok(()));
        assert_eq!(socket(&w), Killed(Errno::EPERM, "inet"));
        assert_eq!(start("inet"), Ok(()));
        assert_eq!(socket(&w), Allowed);
        assert_eq!(w.call(SYS_close, none), Killed(Errno::EPERM, "stdio"));
        assert_eq!(p.p_pledge_syscall.get(), 6);
        assert_eq!(start("stdio inet"), Ok(()));
        assert_eq!(socket(&w), Allowed);
        assert_eq!(w.call(SYS_close, none), Allowed);
        // test_kill
        assert_eq!(start("fattr"), Ok(()));
        assert_eq!(kill(&w), Killed(Errno::EPERM, "stdio"));
        assert_eq!(p.p_pledge_syscall.get(), 122);
        assert_eq!(start("stdio"), Ok(()));
        assert_eq!(kill(&w), Allowed);
        // test_rpath, test_wpath, test_cpath
        for (promises, code, path, nip) in [
            ("stdio rpath", SYS_open, "/dev/zero", PLEDGE_RPATH),
            ("stdio wpath", SYS_open, "/dev/null", PLEDGE_WPATH),
            ("cpath", SYS_mkdir, "/tmp/generic-test-cpath", PLEDGE_CPATH),
            ("cpath", SYS_rmdir, "/tmp/generic-test-cpath", PLEDGE_CPATH),
        ] {
            assert_eq!(start(promises), Ok(()));
            assert_eq!(w.call(code, none), Allowed, "{promises}");
            assert_eq!(w.look(path, nip, false), (Allowed, 0), "{promises}");
        }
        // test_pledge: pledge("stdio rpath")
        for (promises, again) in [
            ("stdio rpath", Ok(())),
            ("stdio rpath wpath", Ok(())),
            ("stdio", Err(Errno::EPERM)),
            ("stdio unix", Err(Errno::EPERM)),
        ] {
            assert_eq!(start(promises), Ok(()));
            assert_eq!(w.call(SYS_pledge, none), Allowed);
            assert_eq!(pledge(p, Some("stdio rpath"), None), again, "{promises}");
        }
    }

    /// open's targets: `__pledge_open(2)` of a file for reading, and fchmod(2) of what it
    /// opened.
    #[test]
    fn regress_open() {
        let w = World::new();
        let open = |promises: &str, path: &str| {
            w.pledged(flags(promises));
            match w.call(SYS___pledge_open, |_| Ok(())) {
                Allowed => w.look(path, PLEDGE_RPATH, true).0,
                met => met,
            }
        };
        assert_eq!(
            open("stdio", "/etc/myname"),
            Killed(Errno::EACCES, "rpath"),
            "run-unknown-file"
        );
        assert_eq!(open("stdio dns fattr", "/etc/hosts"), Allowed, "run-hosts");
        assert_eq!(
            open("stdio", "/etc/hosts"),
            Killed(Errno::EPERM, "rpath"),
            "run-hosts-no-dns"
        );
        assert_eq!(
            open("stdio error", "/etc/hosts"),
            Refused(Errno::ENOSYS),
            "run-hosts-no-dns-error"
        );
        assert_eq!(
            open("stdio rpath fattr", "/etc/hosts"),
            Allowed,
            "run-hosts-no-dns-but-rpath"
        );
        assert_eq!(open("stdio", "/dev/null"), Allowed, "run-devnull");
        assert_eq!(
            open("", "/dev/null"),
            Killed(Errno::EPERM, "stdio"),
            "run-empty-promises"
        );
        assert_eq!(
            open("stdio fattr", "/usr/share/zoneinfo/Asia/Ulaanbaatar"),
            Allowed,
            "run-zoneinfo"
        );
        assert_eq!(
            open("stdio", "/usr/share/zoneinfo/Asia/.."),
            Killed(Errno::EACCES, "rpath"),
            "run-zoneinfo-dotdot"
        );
    }

    /// ioctl's programs: pfioctl1 asks of a `/dev/pf` it opened before, pfioctl2 may not open
    /// it after, and unfdpass sends it to a process that asks.
    #[test]
    fn regress_ioctl() {
        let w = World::new();
        let files = open_files(&w);
        let pf = &files.iter().find(|f| f.chr(PF)).unwrap().fp;
        let ask = |w: &World| w.call(SYS_ioctl, |p| pledge_ioctl(p, DIOCGETSTATUS, pf));

        assert_eq!(ask(w.pledged(flags("stdio pf"))), Allowed);
        assert_eq!(w.call(SYS_open, |_| Ok(())), Killed(Errno::EPERM, "rpath"));

        w.pledged(flags("stdio sendfd"));
        assert_eq!(w.call(SYS_sendmsg, |p| pledge_sendfd(p, pf)), Allowed);
        assert_eq!(ask(&w), Killed(Errno::EPERM, "tty"));
        w.pledged(flags("stdio recvfd pf"));
        assert_eq!(w.call(SYS_recvmsg, |p| pledge_recvfd(p, pf)), Allowed);
        assert_eq!(ask(&w), Allowed);
    }

    /// execpromise's targets: the program that `execve(2)` leaves with the promises made for
    /// it reduces them, and opens a socket.
    #[test]
    fn regress_execpromise() {
        let (_m, w) = (memory(), World::new());
        let child = |execpromises: &str, promises: Option<&str>| {
            w.unpledged();
            assert_eq!(pledge(w.p, Some("stdio exec"), Some(execpromises)), Ok(()));
            // As execve(2) does.
            w.pledged(w.process().ps_execpledge.get());
            if let Some(promises) = promises {
                pledge(w.p, Some(promises), Some(""))?;
            }
            Ok(w.call(SYS_socket, |p| pledge_socket(p, INET, 0)))
        };
        assert_eq!(child("stdio rpath inet", Some("stdio inet")), Ok(Allowed));
        assert_eq!(child("stdio rpath inet", None), Ok(Allowed));
        assert_eq!(child("stdio rpath", None), Ok(Killed(Errno::EPERM, "inet")));
        assert_eq!(child("stdio rpath error", None), Ok(Refused(Errno::ENOSYS)));
        assert_eq!(
            child("stdio rpath inet", Some("stdio inet wpath")),
            Err(Errno::EPERM)
        );
        assert_eq!(
            child("stdio rpath inet error", Some("stdio rpath wpath inet")),
            Ok(Allowed)
        );
    }

    // The C's own tables (`just test-ref`).

    /// `kern_pledge.c`'s text from `start` to the end of that table, without its comments.
    fn c_table(start: &str) -> String {
        let path = crate::reftest::openbsd_src().join("sys/kern/kern_pledge.c");
        let text = std::fs::read_to_string(path).unwrap();
        let (_, table) = text.split_once(start).unwrap();
        let (table, _) = table.split_once("\n};").unwrap();
        without_comments(table)
    }

    /// `text` without its comments.
    fn without_comments(text: &str) -> String {
        let mut out = String::new();
        for (i, piece) in text.split("/*").enumerate() {
            out.push_str(if i == 0 {
                piece
            } else {
                piece.split_once("*/").unwrap().1
            });
        }
        out
    }

    /// `<sys/pledge.h>`'s promises, by name.
    fn c_promises() -> BTreeMap<String, u64> {
        crate::reftest::defines("sys/sys/pledge.h")
            .into_iter()
            .filter_map(|(name, value)| {
                let hex = value.strip_prefix("0x")?.trim_end_matches(['U', 'L']);
                Some((name, u64::from_str_radix(hex, 16).ok()?))
            })
            .collect()
    }

    /// The value of `A | B` over `names`.
    fn or_of(names: &BTreeMap<String, u64>, expr: &str) -> u64 {
        expr.split('|').fold(0, |m, name| m | names[name.trim()])
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_system_call_table_is_the_c_s() {
        let numbers = crate::reftest::defines("sys/sys/syscall.h");
        let promises = c_promises();
        let mut table = vec![0; SYS_MAXSYSCALL];
        let mut rows = 0;
        for row in c_table("pledge_syscalls[SYS_MAXSYSCALL] = {").split(',') {
            let Some((name, covers)) = row.split_once('=') else {
                assert_eq!(row.trim(), "");
                continue;
            };
            let name = name.trim().strip_prefix('[').unwrap();
            let name = name.strip_suffix(']').unwrap();
            let code = crate::reftest::int(&numbers, name).unwrap();
            table[code as usize] = or_of(&promises, covers);
            rows += 1;
        }
        assert_eq!(rows, 190);
        assert_eq!(
            crate::reftest::int(&numbers, "SYS_MAXSYSCALL"),
            Some(SYS_MAXSYSCALL as i64)
        );
        for (code, (&ours, &theirs)) in PLEDGE_SYSCALLS.iter().zip(&table).enumerate() {
            assert_eq!(ours, theirs, "system call {code}");
        }
    }

    /// `{ "name", VALUE },` lines.
    fn c_pairs(start: &str) -> Vec<(String, String)> {
        c_table(start)
            .split('{')
            .skip(1)
            .map(|row| {
                let (name, value) = row.split_once(',').unwrap();
                let name = name.trim().trim_matches('"').to_string();
                (name, value.split('}').next().unwrap().trim().to_string())
            })
            .collect()
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_promises_and_the_paths_are_the_c_s() {
        let promises = c_promises();
        let ours: Vec<(String, u64)> = PLEDGEREQ
            .iter()
            .map(|&(name, bits)| (String::from_utf8_lossy(name).into_owned(), bits))
            .collect();
        let theirs: Vec<(String, u64)> = c_pairs("} pledgereq[] = {")
            .into_iter()
            .map(|(name, bits)| (name, or_of(&promises, &bits)))
            .collect();
        assert_eq!(ours, theirs);

        let ours: Vec<(String, PledgePath)> = PLEDGEPATHS
            .iter()
            .map(|&(name, item)| (String::from_utf8_lossy(name).into_owned(), item))
            .collect();
        let theirs: Vec<(String, PledgePath)> = c_pairs("} pledgepaths[] = {")
            .into_iter()
            .map(|(name, item)| {
                let item = match item.strip_prefix("PLEDGEPATH_").unwrap() {
                    "NULL" => PledgePath::Null,
                    "TTY" => PledgePath::Tty,
                    "SPWD" => PledgePath::Spwd,
                    "PWD" | "GROUP" | "NETID" => PledgePath::Getpw,
                    "RESOLVCONF" | "HOSTS" | "SERVICES" | "PROTOCOLS" => PledgePath::Dns,
                    "LOCALTIME" => PledgePath::Localtime,
                    other => std::panic!("{other}"),
                };
                (name, item)
            })
            .collect();
        assert_eq!(ours, theirs);
    }

    /// The C's own long checks, run: `pledge_sysctl`, `pledge_ioctl` and `pledge_sockopt` are
    /// read out of `kern_pledge.c` and evaluated, so nothing of them is copied by hand. Only
    /// what the three are written in is known; anything else panics, and so does a name that
    /// the test does not give.
    mod c {
        use std::boxed::Box;
        use std::collections::BTreeMap;
        use std::string::{String, ToString};
        use std::vec::Vec;

        enum Expr {
            Int(i64),
            /// A variable with its members and indexes, without blanks: `vp->v_type`.
            Name(String),
            Not(Box<Expr>),
            Two(Op, Box<Expr>, Box<Expr>),
        }

        #[derive(Clone, Copy)]
        enum Op {
            Or,
            And,
            BitOr,
            BitAnd,
            Eq,
            Ne,
            Ge,
        }

        enum Stmt {
            Block(Vec<Stmt>),
            If(Expr, Box<Stmt>, Option<Box<Stmt>>),
            /// The labels are statements among the others: a case falls into the next.
            Switch(Expr, Vec<Stmt>),
            Case(Option<Expr>),
            Break,
            Set(String, Expr),
            Return(Expr),
            /// `return pledge_fail(p, error, code)`.
            Fail(Expr, Expr),
        }

        /// What a check returned.
        #[derive(Debug)]
        pub(super) enum Answer {
            /// `return (0)`, or another error number.
            Error(i64),
            /// `pledge_fail` of the error and the promises.
            Fail(i64, i64),
        }

        /// A check of the C.
        pub(super) struct Check {
            body: Stmt,
            /// Its text, without comments and what is not configured.
            pub(super) text: String,
        }

        impl Check {
            /// The function `name`, with the `#if`s that `configured` says are on.
            pub(super) fn read(name: &str, configured: impl Fn(&str) -> bool) -> Self {
                let path = crate::reftest::openbsd_src().join("sys/kern/kern_pledge.c");
                let file = std::fs::read_to_string(path).unwrap();
                let (_, from) = file
                    .split_once(&std::format!("\nint\n{name}(struct proc *p"))
                    .unwrap();
                let from = &from[from.find("\n{\n").unwrap()..];
                let body = &from[..from.find("\n}\n").unwrap() + 2];

                let mut kept = String::new();
                let mut on = Vec::new();
                for line in super::without_comments(body).lines() {
                    match line.strip_prefix('#') {
                        Some(rest) if rest.trim_end() == "endif" => assert!(on.pop().is_some()),
                        Some(rest) => on.push(configured(rest.trim())),
                        None if on.iter().all(|&on| on) => {
                            kept.push_str(line);
                            kept.push('\n');
                        }
                        None => {}
                    }
                }
                assert!(on.is_empty());

                let mut parser = Parser {
                    tokens: tokens(&kept),
                    at: 0,
                };
                let body = parser.stmt();
                assert_eq!(parser.at, parser.tokens.len());
                Self { body, text: kept }
            }

            /// What the function returns where `names` gives the value of everything that is
            /// not a variable of its own.
            pub(super) fn run(&self, names: &dyn Fn(&str) -> i64) -> Answer {
                let mut run = Run {
                    vars: BTreeMap::new(),
                    names,
                };
                match run.stmt(&self.body) {
                    Flow::Return(answer) => answer,
                    _ => std::panic!("no return"),
                }
            }
        }

        fn tokens(text: &str) -> Vec<String> {
            let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
            let mut out = Vec::new();
            let mut rest = text.trim_start();
            while let Some(first) = rest.chars().next() {
                let len = if word(first) {
                    rest.find(|c| !word(c)).unwrap_or(rest.len())
                } else if ["->", "||", "&&", "==", "!=", ">="]
                    .iter()
                    .any(|op| rest.starts_with(op))
                {
                    2
                } else {
                    1
                };
                out.push(rest[..len].to_string());
                rest = rest[len..].trim_start();
            }
            out
        }

        struct Parser {
            tokens: Vec<String>,
            at: usize,
        }

        impl Parser {
            fn peek(&self) -> &str {
                self.tokens.get(self.at).map_or("", |t| t)
            }
            fn next(&mut self) -> String {
                self.at += 1;
                self.tokens[self.at - 1].clone()
            }
            fn eat(&mut self, token: &str) -> bool {
                let is = self.peek() == token;
                self.at += usize::from(is);
                is
            }
            fn expect(&mut self, token: &str) {
                let from = self.at.saturating_sub(8);
                assert!(
                    self.eat(token),
                    "{token:?} after {:?}",
                    &self.tokens[from..self.at]
                );
            }

            fn stmt(&mut self) -> Stmt {
                match self.next().as_str() {
                    "{" => {
                        let mut all = Vec::new();
                        while !self.eat("}") {
                            all.push(self.stmt());
                        }
                        Stmt::Block(all)
                    }
                    "if" => {
                        let test = self.in_parens();
                        let then = Box::new(self.stmt());
                        let other = self.eat("else").then(|| Box::new(self.stmt()));
                        Stmt::If(test, then, other)
                    }
                    "switch" => {
                        let on = self.in_parens();
                        let Stmt::Block(all) = self.stmt() else {
                            std::panic!("a switch without a block")
                        };
                        Stmt::Switch(on, all)
                    }
                    "case" => {
                        let label = self.expr(0);
                        self.expect(":");
                        Stmt::Case(Some(label))
                    }
                    "default" => {
                        self.expect(":");
                        Stmt::Case(None)
                    }
                    "break" => {
                        self.expect(";");
                        Stmt::Break
                    }
                    "return" if self.eat("pledge_fail") => {
                        self.expect("(");
                        self.expect("p");
                        self.expect(",");
                        let error = self.expr(0);
                        self.expect(",");
                        let code = self.expr(0);
                        self.expect(")");
                        self.expect(";");
                        Stmt::Fail(error, code)
                    }
                    "return" => {
                        let value = self.expr(0);
                        self.expect(";");
                        Stmt::Return(value)
                    }
                    // A declaration: what it sets.
                    "struct" | "int" | "short" | "uint64_t" => {
                        let mut all = Vec::new();
                        while !self.eat(";") {
                            let name = self.next();
                            if self.eat("=") {
                                all.push(Stmt::Set(name, self.expr(0)));
                            }
                        }
                        Stmt::Block(all)
                    }
                    name => {
                        self.expect("=");
                        let value = self.expr(0);
                        self.expect(";");
                        Stmt::Set(name.to_string(), value)
                    }
                }
            }

            fn in_parens(&mut self) -> Expr {
                self.expect("(");
                let e = self.expr(0);
                self.expect(")");
                e
            }

            /// An expression of operators that bind as tightly as `least`, or more.
            fn expr(&mut self, least: u8) -> Expr {
                let mut left = if self.eat("!") {
                    Expr::Not(Box::new(self.operand()))
                } else {
                    self.operand()
                };
                loop {
                    let (op, binds) = match self.peek() {
                        "||" => (Op::Or, 0),
                        "&&" => (Op::And, 1),
                        "|" => (Op::BitOr, 2),
                        "&" => (Op::BitAnd, 3),
                        "==" => (Op::Eq, 4),
                        "!=" => (Op::Ne, 4),
                        ">=" => (Op::Ge, 5),
                        _ => return left,
                    };
                    if binds < least {
                        return left;
                    }
                    self.at += 1;
                    let right = self.expr(binds + 1);
                    left = Expr::Two(op, Box::new(left), Box::new(right));
                }
            }

            fn operand(&mut self) -> Expr {
                if self.peek() == "(" {
                    return self.in_parens();
                }
                let mut name = self.next();
                if let Some(n) = crate::reftest::parse_int(&name) {
                    return Expr::Int(n);
                }
                loop {
                    let part = match self.peek() {
                        "->" | "." => self.next() + &self.next(),
                        "[" => {
                            let mut index = String::new();
                            while self.peek() != "]" {
                                index += &self.next();
                            }
                            index + &self.next()
                        }
                        _ => return Expr::Name(name),
                    };
                    name += &part;
                }
            }
        }

        enum Flow {
            On,
            Break,
            Return(Answer),
        }

        struct Run<'a> {
            vars: BTreeMap<&'a str, i64>,
            names: &'a dyn Fn(&str) -> i64,
        }

        impl<'a> Run<'a> {
            fn stmts(&mut self, all: &'a [Stmt]) -> Flow {
                for s in all {
                    match self.stmt(s) {
                        Flow::On => {}
                        out => return out,
                    }
                }
                Flow::On
            }

            fn stmt(&mut self, s: &'a Stmt) -> Flow {
                match s {
                    Stmt::Block(all) => self.stmts(all),
                    Stmt::If(test, then, other) => {
                        if self.value(test) != 0 {
                            self.stmt(then)
                        } else {
                            other.as_ref().map_or(Flow::On, |s| self.stmt(s))
                        }
                    }
                    Stmt::Switch(on, all) => {
                        let on = self.value(on);
                        let is =
                            |s: &'a Stmt| matches!(s, Stmt::Case(Some(l)) if self.value(l) == on);
                        let from = all
                            .iter()
                            .position(is)
                            .or_else(|| all.iter().position(|s| matches!(s, Stmt::Case(None))));
                        match from.map_or(Flow::On, |from| self.stmts(&all[from..])) {
                            Flow::Break => Flow::On,
                            out => out,
                        }
                    }
                    Stmt::Case(_) => Flow::On,
                    Stmt::Break => Flow::Break,
                    Stmt::Set(name, value) => {
                        let value = self.value(value);
                        self.vars.insert(name, value);
                        Flow::On
                    }
                    Stmt::Return(value) => Flow::Return(Answer::Error(self.value(value))),
                    Stmt::Fail(error, code) => {
                        Flow::Return(Answer::Fail(self.value(error), self.value(code)))
                    }
                }
            }

            fn value(&self, e: &Expr) -> i64 {
                match e {
                    Expr::Int(n) => *n,
                    Expr::Name(name) => match self.vars.get(name.as_str()) {
                        Some(&value) => value,
                        None => (self.names)(name),
                    },
                    Expr::Not(e) => i64::from(self.value(e) == 0),
                    Expr::Two(Op::Or, a, b) => i64::from(self.value(a) != 0 || self.value(b) != 0),
                    Expr::Two(Op::And, a, b) => i64::from(self.value(a) != 0 && self.value(b) != 0),
                    Expr::Two(op, a, b) => {
                        let (a, b) = (self.value(a), self.value(b));
                        match op {
                            Op::BitOr => a | b,
                            Op::BitAnd => a & b,
                            Op::Ne => i64::from(a != b),
                            Op::Ge => i64::from(a >= b),
                            _ => i64::from(a == b),
                        }
                    }
                }
            }
        }
    }

    /// The `#define`s of `headers` that are numbers, and the promises.
    fn c_constants(headers: &[&str]) -> BTreeMap<String, i64> {
        let mut defines = BTreeMap::new();
        for header in headers {
            defines.extend(crate::reftest::defines(header));
        }
        let mut all: BTreeMap<String, i64> = defines
            .keys()
            .filter_map(|name| Some((name.clone(), crate::reftest::int(&defines, name)?)))
            .collect();
        all.extend(
            c_promises()
                .into_iter()
                .map(|(name, bits)| (name, bits as i64)),
        );
        all
    }

    /// What the program meets when the C's check returns `answer`.
    fn met(answer: &c::Answer) -> Met {
        let errno = |n: i64| {
            [Errno::EPERM, Errno::EFAULT, Errno::EINVAL, Errno::ENOTTY]
                .into_iter()
                .find(|&e| e as i64 == n)
                .unwrap()
        };
        match *answer {
            c::Answer::Error(0) => Allowed,
            c::Answer::Error(n) => Refused(errno(n)),
            c::Answer::Fail(n, code) => {
                let name = PLEDGENAMES
                    .iter()
                    .find(|&&(bits, _)| bits & code as u64 != 0);
                let name = name.map_or("", |&(_, name)| core::str::from_utf8(name).unwrap());
                Killed(errno(n), name)
            }
        }
    }

    /// The names that every check of the C starts with, over a thread with the promises
    /// `pledge`, and the constants.
    fn c_name(constants: &BTreeMap<String, i64>, pledge: u64, name: &str) -> i64 {
        match name {
            "p->p_p->ps_flags" => i64::from(PS_PLEDGE),
            "p->p_pledge" => pledge as i64,
            _ => *constants
                .get(name)
                .unwrap_or_else(|| std::panic!("{name}: not known")),
        }
    }

    const PROC_H: &str = "sys/sys/proc.h";
    const ERRNO_H: &str = "sys/sys/errno.h";
    const SOCKET_H: &str = "sys/sys/socket.h";

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_sysctl_check_is_the_c_s() {
        let here = c_constants(&[
            PROC_H,
            ERRNO_H,
            SOCKET_H,
            "sys/sys/sysctl.h",
            "sys/sys/mount.h",
            "sys/net/route.h",
            "sys/uvm/uvmexp.h",
            "sys/arch/arm64/include/cpu.h",
        ]);
        let mut every = here.clone();
        for (name, value) in [
            ("CPU_CHR2BLK", EVERY.cpu_chr2blk),
            ("CPU_SSE", EVERY.cpu_sse),
            ("CPU_ID_AA64ISAR0", EVERY.cpu_id_aa64isar0),
            ("CPU_ID_AA64ISAR1", EVERY.cpu_id_aa64isar1),
        ] {
            every.insert(name.to_string(), value.unwrap().into());
        }
        let machines = [here, every].map(|constants| {
            let defined = |cond: &str| constants.contains_key(cond.strip_prefix("ifdef ").unwrap());
            let check = c::Check::read("pledge_sysctl", defined);
            (constants, check)
        });

        // Each promise that the C asks about alone, the others together, and all.
        let text = &machines[1].1.text;
        let mut sets = vec![0, u64::MAX];
        sets.extend(c_promises().into_iter().filter_map(|(name, bits)| {
            text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .any(|word| word == name)
                .then_some(bits)
        }));
        assert_eq!(sets.len(), 2 + 7);
        sets.push(!sets[2..].iter().fold(0, |m, bits| m | bits));

        sysctl_against(&sets, |machdep, pledge, mib| {
            let (constants, check) = &machines[usize::from(*machdep == EVERY)];
            let answer = check.run(&|name| match name {
                "new" => 0,
                "miblen" => mib.len() as i64,
                _ => match name.strip_prefix("mib[").and_then(|n| n.strip_suffix(']')) {
                    // A name past the end is not looked at.
                    Some(i) => mib[i.parse::<usize>().unwrap()].into(),
                    None => c_name(constants, pledge, name),
                },
            });
            match met(&answer) {
                Allowed => true,
                refused => {
                    assert_eq!(refused, Killed(Errno::EINVAL, ""));
                    false
                }
            }
        });
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_ioctl_check_is_the_c_s() {
        // The devices of this kernel, and those that no promise opens yet.
        let check = c::Check::read("pledge_ioctl", |cond| match cond {
            "if NBPFILTER > 0" | "if NAUDIO > 0" | "if NPF > 0" | "if NPTY > 0" => true,
            "if NDRM > 0" | "if NVIDEO > 0" | "if NVMM > 0" | "if NPSP > 0" => false,
            _ => std::panic!("{cond}"),
        });
        let mut constants = c_constants(&[
            PROC_H,
            ERRNO_H,
            "sys/sys/file.h",
            "sys/sys/vnode.h",
            "sys/sys/conf.h",
        ]);
        for (name, com) in requests() {
            constants.insert(name.to_string(), com as i64);
        }
        for (name, value) in [("VBAD", VBAD), ("VCHR", VCHR), ("VBLK", VBLK)] {
            constants.insert(name.to_string(), value as i64);
        }
        for (name, major) in [
            ("bpfopen", BPF),
            ("audioopen", AUDIO),
            ("pfopen", PF),
            ("ptmopen", PTM),
            ("ptcopen", PTC),
            ("diskmapioctl", DISKMAP),
            ("vn_ioctl", 1),
            ("NULL", 0),
        ] {
            constants.insert(name.to_string(), major.into());
        }

        let w = World::new();
        let files = open_files(&w);
        ioctl_against(&w, &files, |pledge, com, f| {
            // A file that is no vnode has none to look at.
            let vnode = || f.vnode.unwrap();
            let answer = check.run(&|name| match name {
                "com" => com as i64,
                "fp->f_type" => f.ty.into(),
                "fp->f_data" => 1,
                "fp->f_ops->fo_ioctl" => f.vnops.into(),
                "vp->v_type" => vnode().0 as i64,
                "vp->v_flag" => {
                    let _ = vnode();
                    if f.tty { VISTTY.into() } else { 0 }
                }
                "cdevsw[major(vp->v_rdev)].d_open" | "cdevsw[major(vp->v_rdev)].d_ioctl" => {
                    vnode().1.into()
                }
                "cdevsw[major(vp->v_rdev)].d_type" => [SD, DISKMAP].contains(&vnode().1).into(),
                "bdevsw[major(vp->v_rdev)].d_type" => (vnode().1 == SD_BLOCK).into(),
                _ => c_name(&constants, pledge, name),
            });
            met(&answer)
        });
    }

    #[test]
    #[ignore = "needs OPENBSD_SRC (just test-ref)"]
    fn the_sockopt_check_is_the_c_s() {
        let check = c::Check::read("pledge_sockopt", |cond| std::panic!("{cond}"));
        let constants = c_constants(&[
            PROC_H,
            ERRNO_H,
            SOCKET_H,
            "sys/netinet/in.h",
            "sys/netinet/tcp.h",
            "sys/netinet6/in6.h",
        ]);
        sockopt_against(|pledge, set, af, proto, level, opt| {
            met(&check.run(&|name| match name {
                "set" => set.into(),
                "level" => level.into(),
                "optname" => opt.into(),
                "pr->pr_domain->dom_family" => af.into(),
                "pr->pr_protocol" => proto.into(),
                _ => c_name(&constants, pledge, name),
            }))
        });
    }
}
/* </TESTS> */
