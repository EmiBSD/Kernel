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
/* </LICENSES> */

/* <CODE> */
//! Host microbenchmarks of the vnode layer on the kernel's shape (decision 43, N5.2:
//! `kernel::fs::subr`, `vnode`, `vops`): what `namei`'s, `open`'s and `exec`'s paths cost in
//! `vref`/`vrele`, `vget`/`vput`, `vn_lock`, `vhold`/`vdrop`, one operation's dispatch and
//! a vnode's recycling, over the kernel's doubles and its test file system
//! (`kernel::fs::testfs`, feature `doubles`). Never part of a kernel image; it measures and
//! changes nothing. Until N5.2's last bench commit `sys/benches/fs.rs` timed the same op names
//! on LZ's shape (and, at the switch, on `kernel::fs` with `bsd`'s glue); its numbers are in
//! the commits b4c27cee and the one that removed it.
//!
//! `cargo bench -p kernel --features doubles --bench fs` (release: the `bench` profile) or
//! with `--profile dev`. Arguments: `list`; the names of the benches to run (all by default).
//!
//! The file system's lock is one hal `RecursiveRwlock` the bench's vnodes share (as LZ's bench
//! shares one `Rrwlock`: ufs's discipline, `rrw_enter`/`rrw_exit`/`rrw_status`), its device
//! vnode `spec_vops`'s (nullops).
//!
//! What an op is (`ROUNDS` of `BATCH` ops per timed sample):
//! - `vref.vrele`: `vref` and `vrele` of a vnode in use (the count never reaches 0).
//! - `vref.vrele.spread4` (control, run with `vref.vrele` and printed after it): the same
//!   pair over four vnodes in use in turn, so no op reads the count the op before it wrote.
//!   `vref.vrele` is one chain of stores and loads of a single word, and on the Apple M3
//!   that chain is bimodal: about 1.5 ns per op (release) in some processes and 3.5-3.9 in
//!   others, a state of the CPU's store-to-load forwarding, likelier under load, not of the
//!   code's placement or addresses (N7 close: same addresses in both
//!   modes, ASLR off all fast, a 40-line Rust loop with no kernel code bimodal too,
//!   independent counters 0.9 ns in both). A rise of `vref.vrele` with the control flat is
//!   that state, not the code. Both rows also print their `REPS` samples in time order
//!   (`# <row> in time order: ...`), so a flip inside a run shows.
//! - `vget.vput.nolock`: `vget(vp, 0)` and `vput` of a device vnode in use (`spec_vops`:
//!   the lock operations are nullops).
//! - `vget.vput.rrw`: `vget(vp, LK_EXCLUSIVE)` and `vput` of a file system's vnode in use
//!   (its node's rrwlock taken and left).
//! - `vn_lock.unlock.rrw`: `vn_lock(vp, LK_EXCLUSIVE)` and `VOP_UNLOCK`.
//! - `vhold.vdrop`: `vhold` and `vdrop` of a vnode in use.
//! - `vop.dispatch`: one `VOP_ISLOCKED`.
//! - `getnewvnode.recycle`: `getnewvnode` recycling the one free vnode (`vgonel` of its old
//!   identity) and the `vrele` that frees it again.
//! - `vfinddev.hit`: `vfinddev` of a device vnode on its chain.
//! - `prim.vnode-mtx`: `vnode_mtx` taken and left.
//! - `prim.vnode-lists`: the free lists' lock taken and left.
//! - `spec.cdev-read` (N8.8a, decision 43's device dispatch; not in `names`, run with the rows
//!   above): `spec_read` of the device vnode in use, a one-byte kernel uio, through the device
//!   switch to the test switch's `d_read`, which returns at once (`spec_read`'s unlock and
//!   relock, nullops on a device vnode, and the dispatch: the switch's entry, the row's).
//! - `spec.cdev-read-legacy` (N8.8a review, F4): the same read on major 7, whose row is
//!   legacy-shaped as `bsd`'s `LegacyCdev` (`kernel::fs::testfs::TestLegacyCdev`): the
//!   row's `d_read` copied out of a table, bounds-checked, at each call and called through
//!   its `fn` pointer, one indirect call more than a native row. Every real device whose
//!   driver has no role yet pays this until N8.8b.
//!
//! N5.3's rows (`kernel::fs::{lookup, cache, lockf, getcwd, vnops}`), the op names and the
//! file system of `sys/benches/fs.rs` (`/a/b/c` and `/f`, `ufs_lookup`'s protocol over the
//! name cache, a lock word per node), mounted as root after the rows above, over the test
//! glue and a thread of its own:
//! - `namei.hit.1`, `namei.hit.3`: `namei("/a")`, `namei("/a/b/c")` with the names cached,
//!   and the `vrele`.
//! - `namei.miss.1`: `namei("/a", NOCACHE | FOLLOW)`.
//! - `cache.lookup.hit`: `cache_lookup` of `a` in the locked root (`LOCKPARENT | ISLASTCN`)
//!   and the `vput`.
//! - `cache.enter.zap`: `cache_enter` of a name not cached in a full cache.
//! - `lf.setlk.unlck`: `lf_advlock` `F_SETLK` and `F_UNLCK` of one owner's write lock.
//! - `getcwd.cached`: `vfs_getcwd_common` of `/a/b/c` through the reverse cache.
//! - `vn_open.close`: `vn_open("/f", FREAD)`, the unlock, `vn_close`.
//! - `prim.namecache-mtx`: the name cache's lock (D-N5.3-2's leaf) taken and left.
//!
//! N5.4's rows (`kernel::fs::syscalls`), the op names of N5.4's `sys/benches/fs.rs` (the same
//! system calls on LZ's shape and, after the switch, through `bsd`'s adapter; removed at
//! N5.4's end, its pairs in the switch's commit 04659ca5), each called as its `Native`
//! entry (`kernel::api::fs` since decision 52) calls it, the paths and the `struct stat` in the user memory of the host's double,
//! over the names bench's file system and thread:
//! - `open.close`: `open("/f", O_RDONLY)` and `close` of the descriptor.
//! - `fstat`: `fstat` of a descriptor of `/f` (`kernel::file::descrip`'s, the vnode file's stat).
//! - `lseek`: `lseek(fd, 0, SEEK_SET)`.
//! - `stat.3`: `stat("/a/b/c")` with the three names cached.
//!
//! N5.5a3's rows (`kernel::fs::ufs::ufs`), over the UFS layer's double (`testufs`: fresh
//! tables with a buffer cache, a root directory of eight files in one block), the names
//! bench's thread; no name-cache entry is made (no `MAKEENTRY`), so each lookup scans:
//! - `ufs.lookup.hit`: `ufs_lookup` of the last of the eight names, its vnode (the inode
//!   hash's) `vput`.
//! - `ufs.lookup.miss`: `ufs_lookup` of a missing name (`ENOENT`).
//! - `ufs.readdir`: `ufs_readdir` of the root's block into a 512-byte kernel buffer.
//!
//! N5.5b3's rows (`kernel::fs::ufs::ffs`, the op names and the image of `bsd`'s `ufs_bench`,
//! the decision-43 pairs of N5.5a1 to N5.5b2, which these replace), over the kernel ffs's
//! fixture (`testffs`: an FFS image of `newfs` as the disk of a block device, mounted at `/`
//! by the kernel's `ffs_mountfs`; FFS2 with feature `ffs2`, FFS1 without), a root directory of
//! nine files, each op the system calls and `namei` a thread of the test glue makes; run on a
//! thread of their own (the fixture's thread and kernel memory, the rows above give theirs
//! back first):
//! - `ffs.vtoi.dip`: `vtoi` of a vnode and its dinode's `di_size`.
//! - `ffs.lookup.hit.1`: `namei("/f")` with the name cached, and the `vrele`.
//! - `ffs.lookup.miss`: `namei("/f", NOCACHE)`: `ufs_lookup`'s scan.
//! - `ffs.readdir.1blk`: `lseek(fd, 0, SEEK_SET)` and `getdents` of the root's block.
//! - `ffs.create.remove`: `open("/n", O_CREAT)`, `close` and `unlink`.
//! - `ffs.stat`: `stat("/f")`.
//! - `ffs.rename.same_dir`: `rename("/motd", "/m")` and back (two calls; the rename race's
//!   slice, rows 1016 and 1017 of docs/OPENBSD_BUGS.md, added before it).
//!
//! N5.6c3's rows (feature `ext2fs`), the same system calls over the kernel ext2fs's fixture
//! (`testext2fs`: its one-group image of 1 KiB blocks, mounted at `/` by the kernel's
//! `ext2fs_mountfs`), a first measurement for N12 (no `bsd` row to pair them with):
//! - `ext2.lookup.hit.1`: `namei("/hello.txt")` with the name cached, and the `vrele`.
//! - `ext2.readdir.1blk`: `lseek(fd, 0, SEEK_SET)` and `getdents` of the root's block.
//! - `ext2.stat`: `stat("/hello.txt")`.
//!
//! N5.7c3's rows (feature `msdosfs`), the same system calls over the kernel msdosfs's fixture
//! (`testmsdosfs`: `mkfat`'s FAT12 image of 512-byte clusters holding `HELLO.TXT`, a
//! long-named file and a directory, mounted at `/` by the kernel's `msdosfs_mountfs`), a
//! first measurement for N12 (no `bsd` row to pair them with):
//! - `msdos.lookup.hit.1`: `namei("/hello.txt")` with the name cached, and the `vrele`.
//! - `msdos.readdir.1blk`: `lseek(fd, 0, SEEK_SET)` and `getdents` of the root's first block.
//! - `msdos.stat`: `stat("/hello.txt")`.
//!
//! N5.8c2's rows (feature `cd9660`), over the kernel cd9660's fixture (`testcd9660`: LZ's
//! makefs image of 25 blocks, Rock Ridge, mounted at `/` by the kernel's `iso_mountfs`), a
//! first measurement for N12 (no `bsd` row to pair them with):
//! - `cd9660.lookup.hit.1`: `namei("/m10c-iso.txt")` with the name cached, and the `vrele`.
//! - `cd9660.readdir.1blk`: `lseek(fd, 0, SEEK_SET)` and `getdents` of the root's block (its
//!   Rock Ridge names).
//! - `cd9660.read.1blk`: `lseek(fd, 0, SEEK_SET)` and a `read` of the file's one block (12
//!   bytes, the block cached).
//!
//! N5.8u2's rows (feature `udf`), over the kernel udf's fixture (`testudf`: mkudf's test
//! volume "M10C", LZ's, mounted at `/` by the kernel's `udf_mountfs`), a first measurement for
//! N12 (no `bsd` row to pair them with):
//! - `udf.lookup.hit.1`: `namei("/m10c-udf.txt")` with the name cached, and the `vrele`.
//! - `udf.readdir.1blk`: `lseek(fd, 0, SEEK_SET)` and `getdents` of the root's block (six
//!   entries; the C's two `udf_trans_pool` items per name, a directory stream and its
//!   buffer's read each call).
//! - `udf.read.1blk`: `lseek(fd, 0, SEEK_SET)` and a `read` of the file's one block (12
//!   bytes, the block cached).
//!
//! N5.9t1's rows (feature `tmpfs`), over the kernel tmpfs's fixture (`testtmpfs`: a mount of
//! no device; the rows call tmpfs's functions under the locked vnodes), a first measurement
//! for N12 (decision 43: tmpfs is on the mmap-fault path, the vnode pager's `VOP_READ`):
//! - `tmpfs.read.4k`: `tmpfs_uiomove` of a page at offset 0 into a kernel uio (the C's
//!   `uao_reference`, `uvm_map` of a one-page window, the page's fault on the first touch,
//!   one copy, `uvm_unmap`: a whole page is not kept).
//! - `tmpfs.read.cached`: 64 bytes at offset 128, the page kept by the previous call (the one
//!   copy through the kept window).
//! - `tmpfs.write.4k`: `tmpfs_uiomove` of a page from a kernel uio into the file's second page.
//! - `tmpfs.lookup.hit.1`: `tmpfs_dir_lookup` of the first of three names (the C's scan, a
//!   counted handle of the entry).
//! - `tmpfs.readdir.1blk`: `tmpfs_dir_getdents` of the root from offset 0 into 4 KiB (the dot
//!   entries and three names).
//! - `tmpfs.stat` (N5.9t2, the vnode operations'): `stat("/file")` with the mount made the
//!   root (`namei` with the name cached, `tmpfs_getattr` through `vn_stat`, the copy out).
//! On the host the copies go through the double's 512-byte bounce and a fault's page is the
//! kernel's page system over a heap block: the rows time the kernel's work over the doubles,
//! not the machine's copy.
//!
//! N5.9f1's row (feature `fuse`), over the kernel fuse's fixture (`testfuse`: `/dev/fuse0`
//! open with a mount structure attached), a first measurement for N12 (fuse is on no listed
//! hot path: the daemon's two context switches dominate a real request):
//! - `fuse.roundtrip`: `fb_setup` of a `FUSE_GETATTR`, `fb_queue` (the queue, the sleep's two
//!   halves around the bench's daemon: `fuseread` of the request into a buffer, `fusewrite` of
//!   a `fuse_attr_out` reply from one) and `fb_delete`: one `fmsg` item, two `arc4random()`
//!   words, the in and wait queues, no data block.
//!
//! N6.7a0's rows, the nfs client's XDR cursors over the kernel's mbufs (decision 43: every RPC
//! goes through them; written at 7a0, measured at the N6 close, decision 50; D-11's "before"
//! is the scratch harness over `bsd`'s codec, `bsd.nfs.xdr.*`):
//! - `nfs.xdr.dissect.fattr3`: a reader over a reply's `post_op_attr`, the flag word and the
//!   84-byte `fattr3` copied out across two mbufs (the C's `nfsm_disct` makes them contiguous
//!   with a fresh mbuf and a copy).
//! - `nfs.xdr.build.write8k`: a version 3 WRITE's arguments built: `nfsm_reqhead`, the handle
//!   as a counted string, the offset, the counts, the stability, then 8 KiB of data and their
//!   padding over fresh mbufs (a cluster while more than `MLEN` is left), the chain finished
//!   and freed.
//!
//! N6.8's rows, the nfs client's request path and vnode operations (decision 43; written at
//! N6.8 for 7a1, 7a3 and 7a5, which deferred them, measured at the N6 close, decision 50; no
//! "before" exists: `bsd`'s client had no benchmark, D-11), over `testnfs`'s fixture made
//! `pub` for the doubles (`lo0` with 127.0.0.1/8, the glue's own UDP and TCP, the scripted
//! server in a thread of its own that looks at its socket without pause,
//! `Peer::start_polling`); an RPC row's time is the requester's, the peer thread's and the
//! two thread switches:
//! - `nfs.rpc.null.udp`, `nfs.rpc.null.tcp`: `nfs_request` of a NULL call to the peer and
//!   its reply (`nfsm_rpchead`, the record mark over TCP, the send, `nfs_reply` asleep in
//!   `soreceive`, the reply matched by xid and its header consumed).
//! - `nfs.rexmit.udp`: a NULL call whose first datagram is never answered: two calls of
//!   `nfs_timer` from the peer (the round-trip time past the timeout of one tick, the
//!   window halved, the datagram sent again from the mount's socket), then the reply to
//!   the copy.
//! - `nfs.getattr.cached`: `nfs_getattr` of a directory whose attributes the cache holds
//!   (`nfs_getattrcache`: the stamp against the timeout, the attributes copied).
//! - `nfs.lookup.cached`: `nfs_lookup` of a name the name cache holds, the directory's
//!   access cached (the cache's entry, the access cache, the node's reference).
//! - `nfs.read.8k.cached`: `nfs_read` of 8 KiB the buffer cache holds (attributes valid,
//!   the block `B_DONE`: the buffer found, copied out, released).
//! - `nfs.read.8k.rpc`: `nfs_readrpc` of 8 KiB: one READ call to the peer, whose reply
//!   carries 8 KiB, copied into the uio.
//! - `nfs.write.8k.async`: `nfs_write` of one whole 8 KiB block: the block's WRITE sent by
//!   the buffer's I/O path to the peer (no nfsiod runs on the host, the write is made by the
//!   caller).
//!
//! N6.7b2's rows, the nfs server's request path but its procedures (`option NFSSERVER`, built
//! with the kernel's `nfsserver` feature; written at 7b2, measured at the N6 close, decision
//! 50; no "before" exists, D-13):
//! - `nfs.srv.getreq`: `nfs_getreq` of a version 3 GETATTR call with an AUTH_UNIX credential
//!   of two groups, its header split over two mbufs: the C's dissection and every bound, the
//!   credential filled.
//! - `nfs.srv.cache.hit`: `nfsrv_getcache` of a retransmitted datagram request found in the
//!   cache (done once, in progress after: the hit path either way): the chain walked under
//!   the kernel lock's reader, the entry locked and held, moved to the LRU's tail under its
//!   witness, unlocked (the C's `nfsrv_lookupcache` and its LRU move).
//! - `nfs.srv.getattr.udp`: one version 3 GETATTR request through the procedure table over an
//!   exported ffs: the request chain and the client address made, the handle resolved, the
//!   attributes read and the reply built and freed.
//! - `nfs.srv.read.8k`: the same for a READ of 8 KiB of a file (the data read into mbuf
//!   clusters, the reply joined).
//!
//! N8.9b's row, exec's second (`exec.args-64` is `proc.rs`'s), on a thread of its own over the
//! test file system (its "before" is `bsd`'s `legacy_sec` bench at the parent commit, over an
//! image in memory and `bsd`'s own malloc(9)):
//! - `exec.elf-makecmds`: `exec_elf_makecmds` of a small static PIE
//!   (`exec_elf::testelf::static_pie`, 11 program headers) open in one package, and its vmcmds
//!   dropped: what `check_exec` does for a program between the header and the limits. The C
//!   (`exec_elf.c`): the program headers read twice (the loader's and the notes'), a note, a
//!   dynamic section and a pin table read once, seven allocations and nine vmcmds in the
//!   package's own array. Not to be read against its "before": the doubles' malloc(9) gives
//!   every allocation a fresh page and never uses one again, so the allocations cost more
//!   here than the loader's own work, and the file is read through `vn_rdwr`.
//!
//! N8.9a's row, unveil(2)'s checks of a path lookup, on a thread of its own over the test file
//! system (its "before" is `bsd`'s `legacy_sec` bench at the parent commit, over tmpfs):
//! - `namei.unveil-3`: for the relative path `a/b/c` from `/u` (`c` a regular file), with four
//!   unveils (`/x` "rw", `/y` "rwc", `/z` "x" and `/u` "r", in that order), what `namei` asks
//!   of unveil for a read, in its order (`vfs_lookup.c:221-222`, `:583`):
//!   `unveil_start_relative` at `/u` and the start directory's `unveil_check_component` at
//!   `/u`, one `unveil_check_component` per component before its lookup (at `/u`, `/u/a` and
//!   `/u/a/b`), then `unveil_check_final` with `c` and its directory. The vnodes are looked up
//!   once, before the unveils, and the `Nameidata` is made once (each op sets its match
//!   again). The C (`kern_unveil.c`): `unveil_lookup` is a linear walk of the process's
//!   unveils for a vnode with some (`/u`, the fourth: four steps) and none for one without
//!   (`v_uvcount == 0`), no allocation. Ten million ops a sample: at one million the release
//!   samples were 18 % apart.
//!
//! The doubles' pools recycle their items (`testutil::set_pool_recycle`, D-N5.5b-5; until
//! N5.5b3 a copy of `proc.rs`'s recycling backend here): the doubles' pool otherwise hands out
//! a fresh zeroed page per item and never takes one back, which timed the host's `malloc` and
//! `memset` (a `namei`'s path buffer, a name cache entry, a lock, an inode), not the kernel;
//! LZ's bench (`sys/benches/fs.rs`) got its items from `pool(9)`'s free lists.
//!
//! `cargo bench -p kernel --features doubles,ffs2 --bench fs` for the ffs rows over FFS2 (the
//! image `bsd`'s `ufs_bench` used).

#![forbid(unsafe_code)]
// The proof that an mbuf is `Send` runs through all of pf's objects (sys/kernel/lib.rs).
#![recursion_limit = "256"]

use std::boxed::Box;
use std::hint::black_box;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};
use std::vec::Vec;

use hal::user::UserPtr;
use kernel::file::LockOwner;
use kernel::fs::cache::{NCLOCK, cache_counts, cache_enter, cache_lookup, nchinit};
use kernel::fs::getcwd::vfs_getcwd_common;
use kernel::fs::lockf::{LockfSlot, lf_advlock};
use kernel::fs::lookup::{namei, ndinit};
use kernel::fs::mount::{Mount, Vfsconf, mountlist_insert_tail, vfs_mount_alloc, vfs_unbusy};
use kernel::fs::namei::{
    CREATE, Componentname, FOLLOW, ISDOTDOT, ISLASTCN, LOCKPARENT, LOOKUP, MAKEENTRY, MAXPATHLEN,
    NOCACHE, NiDirp, PDIRUNLOCK, RENAME,
};
use kernel::fs::syscalls::{sys_lseek, sys_open, sys_stat};
use kernel::fs::vnode::{GETCWD_CHECK_ACCESS, LK_NOWAIT, VDIR, VROOT, Vattr};
use kernel::fs::vnops::{vn_close, vn_open};
use kernel::fs::vops::{Nd, VFS_ROOT, Vfs};
use sysdefs::file::fcntl::{F_POSIX, F_SETLK, F_UNLCK, F_WRLCK, FREAD, Flock, O_RDONLY};
use sysdefs::proc::unistd::SEEK_SET;

use hal::sync::rwlock::RecursiveRwlock;
use kernel::file::uio::{Iovec, Uio};
use kernel::fs::spec::spec_read;
use kernel::fs::subr::{cdevvp, getnewvnode, vdrop, vfinddev, vfs, vget, vhold, vput, vref, vrele};
use kernel::fs::testfs::{TestGlue, setup_root};
use kernel::fs::ufs::ufs::testufs;
use kernel::fs::vnode::{
    LK_EXCLUSIVE, LK_RWFLAGS, VCHR, VNODE_MTX, VREG, VT_NON, VT_TMPFS, Vnode, vn_lock,
};
use kernel::fs::vops::{Cred, Vnops, vop_islocked, vop_readdir, vop_unlock};
use kernel::proc::Thread;
use sysdefs::base::errno::Errno;
use sysdefs::base::types::makedev;

/// Repetitions per bench.
const REPS: usize = 7;
/// Timed batches per sample.
const ROUNDS: usize = 200;
/// Ops per timed batch.
const BATCH: usize = 100;

// ---------------------------------------------------------------------------------------
// The file systems of the bench.

/// The bench file system's node lock (every bench vnode's: one is locked at a time).
static NODE_LOCK: RecursiveRwlock = RecursiveRwlock::new("benchnode");

/// The bench file system's vnode operations: ufs's lock discipline, the rest empty (a field,
/// so the table has an address of its own).
struct BenchVops {
    _id: u8,
}

static BENCH_VOPS: BenchVops = BenchVops { _id: 2 };

impl Vnops<TestGlue> for BenchVops {
    fn lock(&self, _vp: &'static Vnode<TestGlue>, flags: i32) -> Result<(), Errno> {
        NODE_LOCK.enter(flags & LK_RWFLAGS)
    }
    fn unlock(&self, _vp: &'static Vnode<TestGlue>) -> Result<(), Errno> {
        NODE_LOCK.exit();
        Ok(())
    }
    fn islocked(&self, _vp: &'static Vnode<TestGlue>) -> i32 {
        NODE_LOCK.status()
    }
    fn inactive(
        &self,
        vp: &'static Vnode<TestGlue>,
        _p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        let _ = vop_unlock(vp);
        Ok(())
    }
    fn reclaim(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn close(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _fflag: i32,
        _cred: Cred<'_>,
        _p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn fsync(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _cred: Cred<'_>,
        _waitfor: i32,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
}

/// `/`, `/a`, `/a/b`, `/a/b/c` (directories) and `/f` (a file) of the names bench's file
/// system.
const NROOT: usize = 0;
/// `/a/b/c`.
const NC: usize = 3;
/// `/f`.
const NF: usize = 4;
/// The names bench's nodes.
const NN: usize = 5;
/// Each node's name and parent.
const NNODES: [(&[u8], usize); NN] = [(b"/", 0), (b"a", 0), (b"b", 1), (b"c", 2), (b"f", 0)];

/// Each node's vnode, once made (the "inode hash").
static NVREFS: Mutex<[Option<&'static Vnode<TestGlue>>; NN]> = Mutex::new([None; NN]);
/// Each node's lock: 1 while held.
static NLOCKED: [AtomicU32; NN] = [const { AtomicU32::new(0) }; NN];
/// The names bench's mount.
static NMP: Mutex<Option<&'static Mount<TestGlue>>> = Mutex::new(None);

/// The node a names bench vnode stands for (`v_data` is its index plus one).
fn nnode(vp: &Vnode<TestGlue>) -> usize {
    (vp.data().addr()).wrapping_sub(1)
}

/// The vnode of node `idx`, referenced and locked (`VFS_VGET`).
fn nvget(mp: &'static Mount<TestGlue>, idx: usize) -> Result<&'static Vnode<TestGlue>, Errno> {
    if let Some(vp) = NVREFS.lock().ok().and_then(|t| t[idx]) {
        vget(vp, LK_EXCLUSIVE)?;
        return Ok(vp);
    }
    let vp = getnewvnode(VT_TMPFS, Some(mp), &NAMES_VOPS)?;
    vp.set_vtype(if idx == NF { VREG } else { VDIR });
    vp.set_data(core::ptr::without_provenance_mut(idx + 1));
    if idx == NROOT {
        vp.set_flag(VROOT);
    }
    vn_lock(vp, LK_EXCLUSIVE)?;
    if let Ok(mut t) = NVREFS.lock() {
        t[idx] = Some(vp);
    }
    Ok(vp)
}

/// The names bench's vnode operations: a lock word per node, `ufs_lookup`'s protocol over
/// the name cache, the attributes `getcwd` and `vn_open` ask (a field, so the table has an
/// address of its own).
struct NamesVops {
    _id: u8,
}

static NAMES_VOPS: NamesVops = NamesVops { _id: 3 };

impl Vnops<TestGlue> for NamesVops {
    fn lock(&self, vp: &'static Vnode<TestGlue>, flags: i32) -> Result<(), Errno> {
        let l = &NLOCKED[nnode(vp)];
        if l.load(Ordering::Relaxed) != 0 {
            if flags & LK_NOWAIT != 0 {
                return Err(Errno::EBUSY);
            }
            panic!("namesfs: node {} locked twice", nnode(vp));
        }
        l.store(1, Ordering::Relaxed);
        Ok(())
    }
    fn unlock(&self, vp: &'static Vnode<TestGlue>) -> Result<(), Errno> {
        NLOCKED[nnode(vp)].store(0, Ordering::Relaxed);
        Ok(())
    }
    fn islocked(&self, vp: &'static Vnode<TestGlue>) -> i32 {
        NLOCKED[nnode(vp)].load(Ordering::Relaxed) as i32
    }
    fn inactive(
        &self,
        vp: &'static Vnode<TestGlue>,
        _p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        let _ = vop_unlock(vp);
        Ok(())
    }
    fn reclaim(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn lookup(
        &self,
        dvp: &'static Vnode<TestGlue>,
        vpp: &mut Option<&'static Vnode<TestGlue>>,
        cnp: &mut Componentname<'_, TestGlue>,
    ) -> Result<(), Errno> {
        *vpp = None;
        if dvp.vtype() != VDIR {
            return Err(Errno::ENOTDIR);
        }
        let lockparent = cnp.cn_flags & LOCKPARENT != 0;
        let islast = cnp.cn_flags & ISLASTCN != 0;
        if let Some(vp) = cache_lookup(dvp, cnp)? {
            *vpp = Some(vp);
            return Ok(());
        }
        let dir = nnode(dvp);
        let name = cnp.name();
        let found = if name == b"." {
            Some(dir)
        } else if cnp.cn_flags & ISDOTDOT != 0 {
            Some(NNODES[dir].1)
        } else {
            (1..NN).find(|&i| NNODES[i].1 == dir && NNODES[i].0 == name)
        };
        let Some(idx) = found else {
            if (cnp.cn_nameiop == CREATE || cnp.cn_nameiop == RENAME) && islast {
                return Err(Errno::EJUSTRETURN);
            }
            return Err(Errno::ENOENT);
        };
        let Some(mp) = NMP.lock().ok().and_then(|m| *m) else {
            return Err(Errno::ENOENT);
        };
        let vp = if idx == dir {
            vref(dvp);
            dvp
        } else if cnp.cn_flags & ISDOTDOT != 0 {
            let _ = vop_unlock(dvp);
            cnp.cn_flags |= PDIRUNLOCK;
            let vp = nvget(mp, idx)?;
            if lockparent && islast {
                vn_lock(dvp, LK_EXCLUSIVE)?;
                cnp.cn_flags &= !PDIRUNLOCK;
            }
            vp
        } else {
            let vp = nvget(mp, idx)?;
            if !lockparent || !islast {
                let _ = vop_unlock(dvp);
                cnp.cn_flags |= PDIRUNLOCK;
            }
            vp
        };
        if cnp.cn_flags & MAKEENTRY != 0 {
            cache_enter(dvp, Some(vp), cnp.name());
        }
        *vpp = Some(vp);
        Ok(())
    }
    fn getattr(
        &self,
        vp: &'static Vnode<TestGlue>,
        vap: &mut Vattr,
        _cred: Cred<'_>,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        *vap = Vattr::new();
        vap.va_type = vp.vtype();
        vap.va_mode = 0o755;
        vap.va_nlink = 1;
        vap.va_fsid = 98;
        vap.va_fileid = 100 + nnode(vp) as u64;
        vap.va_size = 512;
        vap.va_blocksize = 512;
        Ok(())
    }
    fn access(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _mode: i32,
        _cred: Cred<'_>,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn open(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _mode: i32,
        _cred: Cred<'_>,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn close(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _fflag: i32,
        _cred: Cred<'_>,
        _p: Option<&Thread<TestGlue>>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn print(&self, _vp: &'static Vnode<TestGlue>) -> Result<(), Errno> {
        Ok(())
    }
}

/// The names bench's file system operations: the root and the inode lookup.
struct NamesFs;

static NAMES_FS: NamesFs = NamesFs;

impl Vfs<TestGlue> for NamesFs {
    fn mount(
        &self,
        _mp: &'static Mount<TestGlue>,
        _path: &[u8],
        _data: &mut [u8],
        _ndp: &mut Nd<'_, TestGlue>,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn start(
        &self,
        _mp: &'static Mount<TestGlue>,
        _f: i32,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn unmount(
        &self,
        _mp: &'static Mount<TestGlue>,
        _f: i32,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn root(&self, mp: &'static Mount<TestGlue>) -> Result<&'static Vnode<TestGlue>, Errno> {
        nvget(mp, NROOT)
    }
    fn quotactl(
        &self,
        _mp: &'static Mount<TestGlue>,
        _cmds: i32,
        _uid: sysdefs::base::types::Uid,
        _arg: usize,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    fn statfs(
        &self,
        _mp: &'static Mount<TestGlue>,
        _sbp: &mut sysdefs::fs::mount::Statfs,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn sync(
        &self,
        _mp: &'static Mount<TestGlue>,
        _waitfor: i32,
        _stall: i32,
        _cred: Cred<'_>,
        _p: &Thread<TestGlue>,
    ) -> Result<(), Errno> {
        Ok(())
    }
    fn vget(
        &self,
        mp: &'static Mount<TestGlue>,
        ino: sysdefs::base::types::Ino,
    ) -> Result<&'static Vnode<TestGlue>, Errno> {
        nvget(mp, ino as usize)
    }
    fn fhtovp(
        &self,
        _mp: &'static Mount<TestGlue>,
        _fid: &sysdefs::fs::mount::Fid,
    ) -> Result<&'static Vnode<TestGlue>, Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    fn vptofh(
        &self,
        _vp: &'static Vnode<TestGlue>,
        _fid: &mut sysdefs::fs::mount::Fid,
    ) -> Result<(), Errno> {
        Err(Errno::EOPNOTSUPP)
    }
    /// No exports.
    fn checkexp(
        &self,
        _mp: &'static kernel::fs::mount::Mount<TestGlue>,
        _nam: &kernel::net::mbuf::Mbuf,
    ) -> Result<kernel::fs::export::ExportGrant, Errno> {
        Err(Errno::EOPNOTSUPP)
    }
}

/// The names bench's configured type.
static NAMES_CONF: Vfsconf<TestGlue> =
    Vfsconf::new(&NAMES_FS, b"namesfs", 98, sysdefs::fs::mount::MNT_LOCAL, 0);

/// The names bench's file system as root, and a thread of a process of its own with
/// credentials and a descriptor table whose current directory is that root (what
/// `testfs::test_thread` makes for its own file system).
fn names_root() -> &'static Thread<TestGlue> {
    let mp = vfs_mount_alloc(None, &NAMES_CONF);
    vfs_unbusy(mp);
    if let Ok(mut m) = NMP.lock() {
        *m = Some(mp);
    }
    mountlist_insert_tail(mp);
    mp.flag_set(sysdefs::fs::mount::MNT_ROOTFS);
    let root = need(VFS_ROOT(mp), "VFS_ROOT");
    kernel::fs::init::set_rootvnode(Some(root));
    vref(root);
    let _ = vop_unlock(root);
    kernel::proc::procinit::<TestGlue>(64, 64);
    let _ = kernel::file::descrip::filedesc_init::<kernel::fs::testfs::TestFiles>();
    kernel::testutil::set_test_maxfiles(4096);
    let pr = kernel::proc::process_alloc::<TestGlue>(1, ());
    drop(pr.set_ucred(kernel::proc::cred::CredRef::new(
        kernel::proc::cred::Ucred::new(),
    )));
    // The limits of `lim_startup` that matter here: descriptors to open.
    let mut limits = kernel::proc::resource::Plimit::new();
    for l in &mut limits.pl_rlimit {
        l.rlim_cur = kernel::proc::resource::RLIM_INFINITY;
        l.rlim_max = kernel::proc::resource::RLIM_INFINITY;
    }
    limits.pl_rlimit[kernel::proc::resource::RLIMIT_NOFILE].rlim_cur = 512;
    limits.pl_rlimit[kernel::proc::resource::RLIMIT_NOFILE].rlim_max = 512;
    drop(pr.set_limit(kernel::proc::resource::PlimitRef::new(limits)));
    pr.set_fd(kernel::file::descrip::fdinit());
    let t = kernel::proc::thread_alloc::<TestGlue>(&pr, ());
    drop(t.set_cred(pr.ucred()));
    let p: &'static Thread<TestGlue> = hal::mem::pool::PoolBox::leak(t);
    core::mem::forget(pr);
    vref(root);
    p.fd().set_cdir(Some(root));
    TestGlue::set_curproc(Some(p));
    // The glue's record of namei's hooks is the tests', not the names'.
    kernel::testutil::set_file_log(false);
    p
}

/// `namei(path, op, flags)`, its vnode released (`vrele`).
fn lookup_rele(p: &'static Thread<TestGlue>, path: &'static [u8], flags: u64) {
    let mut nd = ndinit(LOOKUP, flags, NiDirp::Sys(path), p);
    need(namei(&mut nd), "namei");
    if let Some(vp) = nd.ni_vp {
        let _ = vrele(vp);
    }
}

/// ns per op of `REPS` samples of `f` (which runs `ROUNDS * BATCH` ops and returns the time
/// they took): min, median, max.
fn measure(mut f: impl FnMut() -> Duration) -> (f64, f64, f64) {
    black_box(f());
    let mut v: Vec<f64> = (0..REPS)
        .map(|_| f().as_nanos() as f64 / (ROUNDS * BATCH) as f64)
        .collect();
    v.sort_by(f64::total_cmp);
    (v[0], v[v.len() / 2], v[v.len() - 1])
}

/// [`measure`] with the samples also in the order they were taken (ns per op).
fn measure_seq(mut f: impl FnMut() -> Duration) -> ((f64, f64, f64), Vec<f64>) {
    black_box(f());
    let seq: Vec<f64> = (0..REPS)
        .map(|_| f().as_nanos() as f64 / (ROUNDS * BATCH) as f64)
        .collect();
    let mut v = seq.clone();
    v.sort_by(f64::total_cmp);
    ((v[0], v[v.len() / 2], v[v.len() - 1]), seq)
}

/// N8.9b's row: the ELF loader over a file.
const EXEC_MAKECMDS: &str = "exec.elf-makecmds";

/// N8.9a's row: unveil(2)'s checks of a lookup.
const NAMEI_UNVEIL: &str = "namei.unveil-3";

/// The control row printed with `vref.vrele` (not in `names`: it runs only beside it).
const VREF_SPREAD: &str = "vref.vrele.spread4";

/// The device dispatch row (not in `names`: printed by `list` after them, run with the first
/// rows).
const SPEC_CDEV_READ: &str = "spec.cdev-read";

/// The device dispatch row through a legacy-shaped row (as [`SPEC_CDEV_READ`]).
const SPEC_CDEV_READ_LEGACY: &str = "spec.cdev-read-legacy";

/// `ROUNDS` batches of `BATCH` calls of `op`, each batch timed alone.
fn rounds(mut op: impl FnMut()) -> Duration {
    let mut total = Duration::ZERO;
    for _ in 0..ROUNDS {
        let t = Instant::now();
        for _ in 0..BATCH {
            op();
        }
        total += t.elapsed();
    }
    total
}

/// Exits with `what` when `x` fails.
fn need<T, E: core::fmt::Debug>(x: Result<T, E>, what: &str) -> T {
    match x {
        Ok(x) => x,
        Err(e) => {
            eprintln!("fs: {what}: {e:?}");
            std::process::exit(1);
        }
    }
}

fn main() {
    let args: Vec<String> = std::env::args()
        .skip(1)
        .filter(|a| a != "--bench")
        .collect();
    let names = [
        "vref.vrele",
        "vget.vput.nolock",
        "vget.vput.rrw",
        "vn_lock.unlock.rrw",
        "vhold.vdrop",
        "vop.dispatch",
        "getnewvnode.recycle",
        "vfinddev.hit",
        "prim.vnode-mtx",
        "prim.vnode-lists",
        "namei.hit.1",
        "namei.hit.3",
        "namei.miss.1",
        "cache.lookup.hit",
        "cache.enter.zap",
        "lf.setlk.unlck",
        "getcwd.cached",
        "vn_open.close",
        "prim.namecache-mtx",
        "open.close",
        "fstat",
        "lseek",
        "stat.3",
        "ufs.lookup.hit",
        "ufs.lookup.miss",
        "ufs.readdir",
        "ffs.vtoi.dip",
        "ffs.lookup.hit.1",
        "ffs.lookup.miss",
        "ffs.readdir.1blk",
        "ffs.create.remove",
        "ffs.stat",
        "ffs.rename.same_dir",
        #[cfg(feature = "ext2fs")]
        "ext2.lookup.hit.1",
        #[cfg(feature = "ext2fs")]
        "ext2.readdir.1blk",
        #[cfg(feature = "ext2fs")]
        "ext2.stat",
        #[cfg(feature = "msdosfs")]
        "msdos.lookup.hit.1",
        #[cfg(feature = "msdosfs")]
        "msdos.readdir.1blk",
        #[cfg(feature = "msdosfs")]
        "msdos.stat",
        #[cfg(feature = "cd9660")]
        "cd9660.lookup.hit.1",
        #[cfg(feature = "cd9660")]
        "cd9660.readdir.1blk",
        #[cfg(feature = "cd9660")]
        "cd9660.read.1blk",
        #[cfg(feature = "udf")]
        "udf.lookup.hit.1",
        #[cfg(feature = "udf")]
        "udf.readdir.1blk",
        #[cfg(feature = "udf")]
        "udf.read.1blk",
        #[cfg(feature = "tmpfs")]
        "tmpfs.read.4k",
        #[cfg(feature = "tmpfs")]
        "tmpfs.read.cached",
        #[cfg(feature = "tmpfs")]
        "tmpfs.write.4k",
        #[cfg(feature = "tmpfs")]
        "tmpfs.lookup.hit.1",
        #[cfg(feature = "tmpfs")]
        "tmpfs.readdir.1blk",
        #[cfg(feature = "tmpfs")]
        "tmpfs.stat",
        #[cfg(feature = "fuse")]
        "fuse.roundtrip",
        "nfs.xdr.dissect.fattr3",
        "nfs.xdr.build.write8k",
        "nfs.rpc.null.udp",
        "nfs.rpc.null.tcp",
        "nfs.rexmit.udp",
        "nfs.getattr.cached",
        "nfs.lookup.cached",
        "nfs.read.8k.cached",
        "nfs.read.8k.rpc",
        "nfs.write.8k.async",
        #[cfg(feature = "nfsserver")]
        "nfs.srv.getreq",
        #[cfg(feature = "nfsserver")]
        "nfs.srv.cache.hit",
        #[cfg(feature = "nfsserver")]
        "nfs.srv.getattr.udp",
        #[cfg(feature = "nfsserver")]
        "nfs.srv.read.8k",
        EXEC_MAKECMDS,
        NAMEI_UNVEIL,
    ];
    if args.first().map(String::as_str) == Some("list") {
        for n in names {
            println!("{n}");
        }
        println!("{VREF_SPREAD}");
        println!("{SPEC_CDEV_READ}");
        println!("{SPEC_CDEV_READ_LEGACY}");
        return;
    }
    let wanted = |n: &str| args.is_empty() || args.iter().any(|a| a == n);

    // The doubles with their pools recycling (D-N5.5b-5), the kernel lock, the test file
    // system mounted as root.
    kernel::testutil::install();
    kernel::testutil::set_pool_recycle(true);
    let (_memory, mp) = setup_root();
    // A file system's vnode in use (one reference kept), unlocked.
    let vp: &'static Vnode<TestGlue> =
        need(getnewvnode(VT_TMPFS, Some(mp), &BENCH_VOPS), "getnewvnode");
    vp.set_vtype(VREG);
    // A device vnode in use.
    let dev = makedev(5, 1);
    let dvp = match cdevvp::<TestGlue>(dev) {
        Ok(Some(v)) => v,
        _ => {
            eprintln!("fs: cdevvp failed");
            std::process::exit(1);
        }
    };
    // A device vnode in use whose row is legacy-shaped (major 7).
    let lvp = match cdevvp::<TestGlue>(makedev(7, 1)) {
        Ok(Some(v)) => v,
        _ => {
            eprintln!("fs: cdevvp failed");
            std::process::exit(1);
        }
    };

    println!("# bench min median max ns/op, spread (max-min)/median, reps {REPS}");
    let report = |name: &str, (min, med, max): (f64, f64, f64)| {
        println!(
            "{:<30} {:>12.1} {:>12.1} {:>12.1} {:>6.1}%",
            name,
            min,
            med,
            max,
            (max - min) / med * 100.0
        );
    };

    let in_order = |name: &str, seq: &[f64]| {
        let v: Vec<String> = seq.iter().map(|x| format!("{x:.1}")).collect();
        println!("# {name} in time order: {}", v.join(" "));
    };
    if wanted(names[0]) || wanted(VREF_SPREAD) {
        // Four more vnodes in use for the control row, taken here, after `vp` and `dvp`, so
        // the rows that use those two keep the addresses they had before the control; the
        // vnodes later rows allocate (`getnewvnode.recycle`'s, the mounts') come four pool
        // items later.
        let spread: [&'static Vnode<TestGlue>; 4] = core::array::from_fn(|_| {
            let v = need(getnewvnode(VT_TMPFS, Some(mp), &BENCH_VOPS), "getnewvnode");
            v.set_vtype(VREG);
            v
        });
        let (r, seq) = measure_seq(|| {
            rounds(|| {
                vref(black_box(vp));
                black_box(vrele(vp));
            })
        });
        report(names[0], r);
        in_order(names[0], &seq);
        let mut i = 0usize;
        let (r, seq) = measure_seq(|| {
            rounds(|| {
                let v = spread[i & 3];
                i = i.wrapping_add(1);
                vref(black_box(v));
                black_box(vrele(v));
            })
        });
        report(VREF_SPREAD, r);
        in_order(VREF_SPREAD, &seq);
    }
    if wanted(names[1]) {
        report(
            names[1],
            measure(|| {
                rounds(|| {
                    let _ = vget(black_box(dvp), 0);
                    vput(dvp);
                })
            }),
        );
    }
    if wanted(names[2]) {
        report(
            names[2],
            measure(|| {
                rounds(|| {
                    let _ = vget(black_box(vp), LK_EXCLUSIVE);
                    vput(vp);
                })
            }),
        );
    }
    if wanted(names[3]) {
        report(
            names[3],
            measure(|| {
                rounds(|| {
                    let _ = vn_lock(black_box(vp), LK_EXCLUSIVE);
                    let _ = vop_unlock(vp);
                })
            }),
        );
    }
    if wanted(names[4]) {
        report(
            names[4],
            measure(|| {
                rounds(|| {
                    vhold(black_box(vp));
                    vdrop(vp);
                })
            }),
        );
    }
    if wanted(names[5]) {
        report(
            names[5],
            measure(|| {
                rounds(|| {
                    black_box(vop_islocked(black_box(vp)));
                })
            }),
        );
    }
    if wanted(names[6]) {
        // One free vnode, and no new one allowed: each getnewvnode recycles it.
        let t = vfs::<TestGlue>();
        let first = need(getnewvnode(VT_NON, None, &BENCH_VOPS), "getnewvnode");
        first.set_vtype(VREG);
        let _ = vrele(first);
        let saved = t.maxvnodes.load(core::sync::atomic::Ordering::Relaxed);
        t.maxvnodes.store(1, core::sync::atomic::Ordering::Relaxed);
        report(
            names[6],
            measure(|| {
                rounds(|| {
                    let nvp = need(getnewvnode(VT_NON, None, &BENCH_VOPS), "getnewvnode");
                    nvp.set_vtype(VREG);
                    let _ = vrele(black_box(nvp));
                })
            }),
        );
        t.maxvnodes
            .store(saved, core::sync::atomic::Ordering::Relaxed);
    }
    if wanted(names[7]) {
        report(
            names[7],
            measure(|| {
                rounds(|| {
                    black_box(vfinddev::<TestGlue>(black_box(dev), VCHR));
                })
            }),
        );
    }
    if wanted(names[8]) {
        report(
            names[8],
            measure(|| {
                rounds(|| {
                    let g = VNODE_MTX.lock();
                    black_box(&g);
                })
            }),
        );
    }
    if wanted(names[9]) {
        let t = vfs::<TestGlue>();
        report(
            names[9],
            measure(|| {
                rounds(|| {
                    let g = t.lists.lock();
                    black_box(&g);
                })
            }),
        );
    }
    if wanted(SPEC_CDEV_READ) {
        let mut byte = [0u8; 1];
        report(
            SPEC_CDEV_READ,
            measure(|| {
                rounds(|| {
                    let mut iov = [Iovec::default()];
                    let mut uio = Uio::kernel_read(&mut iov, &mut byte, None);
                    let _ = black_box(spec_read::<TestGlue>(black_box(dvp), &mut uio, 0));
                })
            }),
        );
    }
    if wanted(SPEC_CDEV_READ_LEGACY) {
        let mut byte = [0u8; 1];
        report(
            SPEC_CDEV_READ_LEGACY,
            measure(|| {
                rounds(|| {
                    let mut iov = [Iovec::default()];
                    let mut uio = Uio::kernel_read(&mut iov, &mut byte, None);
                    let _ = black_box(spec_read::<TestGlue>(black_box(lvp), &mut uio, 0));
                })
            }),
        );
    }
    if !names[10..].iter().any(|n| wanted(n)) {
        return;
    }

    // N5.3's rows: the names bench's file system as root, every name cached once.
    let p = names_root();
    let root = need(
        kernel::fs::init::rootvnode::<TestGlue>().ok_or(Errno::ENOENT),
        "root",
    );
    lookup_rele(p, b"/a/b/c", FOLLOW);
    lookup_rele(p, b"/f", FOLLOW);
    let refs = NVREFS.lock().map(|t| *t).unwrap_or([None; NN]);
    let cvp = need(refs[NC].ok_or(Errno::ENOENT), "c");
    let fvp = need(refs[NF].ok_or(Errno::ENOENT), "f");
    vref(cvp);
    vref(fvp);
    let cred = Cred::real(p.ucred());

    if wanted(names[10]) {
        report(
            names[10],
            measure(|| rounds(|| lookup_rele(p, black_box(b"/a"), FOLLOW))),
        );
    }
    if wanted(names[11]) {
        report(
            names[11],
            measure(|| rounds(|| lookup_rele(p, black_box(b"/a/b/c"), FOLLOW))),
        );
    }
    if wanted(names[12]) {
        report(
            names[12],
            measure(|| rounds(|| lookup_rele(p, black_box(b"/a"), NOCACHE | FOLLOW))),
        );
        // Cache `a` again for the rows below.
        lookup_rele(p, b"/a", FOLLOW);
    }
    if wanted(names[13]) {
        let _ = vn_lock(root, LK_EXCLUSIVE);
        report(
            names[13],
            measure(|| {
                rounds(|| {
                    let mut cn =
                        Componentname::new(LOOKUP, MAKEENTRY | ISLASTCN | LOCKPARENT, p, cred);
                    cn.set_name_lit(b"a");
                    if let Ok(Some(vp)) = cache_lookup(black_box(root), &mut cn) {
                        vput(vp);
                    }
                })
            }),
        );
        let _ = vop_unlock(root);
    }
    if wanted(names[14]) {
        // Eight entries kept (`initialvnodes`), sixteen names entered in turn: each entry is
        // of a name that is not cached and recycles the LRU's head.
        let names16: Vec<Vec<u8>> = (0..16).map(|i| format!("z{i:02}").into_bytes()).collect();
        let (cached, _) = cache_counts::<TestGlue>();
        nchinit::<TestGlue>(cached as i32 + 8);
        let mut i = 0;
        report(
            names[14],
            measure(|| {
                rounds(|| {
                    let name = &names16[i % 16];
                    i += 1;
                    cache_enter(black_box(root), Some(fvp), name);
                })
            }),
        );
        nchinit::<TestGlue>(64);
    }
    if wanted(names[15]) {
        let slot: &'static LockfSlot = Box::leak(Box::new(LockfSlot::new()));
        let id = LockOwner::File(core::ptr::from_ref(p).addr());
        report(
            names[15],
            measure(|| {
                rounds(|| {
                    let mut fl = Flock {
                        l_start: 0,
                        l_len: 100,
                        l_pid: 0,
                        l_type: F_WRLCK,
                        l_whence: SEEK_SET as i16,
                    };
                    let _ =
                        lf_advlock::<TestGlue>(black_box(slot), 0, id, F_SETLK, &mut fl, F_POSIX);
                    fl.l_type = F_UNLCK;
                    let _ =
                        lf_advlock::<TestGlue>(slot, 0, id, i32::from(F_UNLCK), &mut fl, F_POSIX);
                })
            }),
        );
    }
    if wanted(names[16]) {
        // cache.enter.zap's row recycled the LRU's oldest entries (a, b and c among
        // them) and getcwd enters no name: the path cached again.
        lookup_rele(p, b"/a/b/c", FOLLOW);
        let mut path = [0u8; MAXPATHLEN];
        report(
            names[16],
            measure(|| {
                rounds(|| {
                    let mut bp = path.len() - 1;
                    path[bp] = 0;
                    let _ = vfs_getcwd_common(
                        black_box(cvp),
                        None,
                        Some((&mut path, &mut bp)),
                        (MAXPATHLEN / 2) as i32,
                        GETCWD_CHECK_ACCESS,
                        p,
                    );
                    black_box(bp);
                })
            }),
        );
    }
    if wanted(names[17]) {
        report(
            names[17],
            measure(|| {
                rounds(|| {
                    let mut nd = ndinit(0, 0, NiDirp::Sys(black_box(b"/f")), p);
                    if vn_open(&mut nd, FREAD, 0).is_ok()
                        && let Some(vp) = nd.ni_vp
                    {
                        let _ = vop_unlock(vp);
                        let _ = vn_close(vp, FREAD, cred, Some(p));
                    }
                })
            }),
        );
    }
    if wanted(names[18]) {
        report(
            names[18],
            measure(|| {
                rounds(|| {
                    let g = NCLOCK.lock();
                    black_box(&g);
                })
            }),
        );
    }

    // N5.4's rows: the system calls, their paths and `struct stat` in user memory.
    let upath_f = UserPtr::<u8>::new(kernel::testutil::USER_BASE + 0x1200);
    let upath_abc = UserPtr::<u8>::new(kernel::testutil::USER_BASE + 0x1240);
    let ustat = UserPtr::<u8>::new(kernel::testutil::USER_BASE + 0x1280);
    need(upath_f.copyout_slice(b"/f\0"), "copyout");
    need(upath_abc.copyout_slice(b"/a/b/c\0"), "copyout");
    lookup_rele(p, b"/a/b/c", FOLLOW);
    let fd = need(sys_open(p, upath_f, O_RDONLY, 0), "open");
    need(
        kernel::file::descrip::sys_fstat(p, fd, ustat.addr()),
        "fstat",
    );
    need(sys_lseek(p, fd, 0, SEEK_SET), "lseek");
    need(sys_stat(p, upath_abc, ustat), "stat");
    if wanted(names[19]) {
        report(
            names[19],
            measure(|| {
                rounds(|| {
                    if let Ok(fd) = sys_open(p, black_box(upath_f), O_RDONLY, 0) {
                        let _ = kernel::file::descrip::sys_close(p, fd);
                    }
                })
            }),
        );
    }
    if wanted(names[20]) {
        report(
            names[20],
            measure(|| {
                rounds(|| {
                    let _ = black_box(kernel::file::descrip::sys_fstat(
                        p,
                        black_box(fd),
                        ustat.addr(),
                    ));
                })
            }),
        );
    }
    if wanted(names[21]) {
        report(
            names[21],
            measure(|| {
                rounds(|| {
                    let _ = black_box(sys_lseek(p, black_box(fd), 0, SEEK_SET));
                })
            }),
        );
    }
    if wanted(names[22]) {
        report(
            names[22],
            measure(|| {
                rounds(|| {
                    let _ = black_box(sys_stat(p, black_box(upath_abc), ustat));
                })
            }),
        );
    }
    let _ = kernel::file::descrip::sys_close(p, fd);

    // N5.5a3's rows: the UFS layer's lookup and readdir over its double (`testufs`: a fresh
    // mount with a root directory of eight files, its blocks in the buffer cache). The
    // componentname asks for no name-cache entry (no MAKEENTRY), so every lookup scans the
    // directory block, as a miss of the name cache does. The double's setup takes the
    // kernel memory's guard afresh: the rows above give theirs back first.
    drop(_memory);
    let (_ufs_memory, ump) = testufs::setup_cached();
    let up = p;
    let ucred = up.ucred();
    let uroot = need(VFS_ROOT(ump), "ufs root");
    let files: [&'static [u8]; 8] = [b"a0", b"a1", b"a2", b"a3", b"a4", b"a5", b"a6", b"a7"];
    for name in files {
        vput(need(testufs::create(up, ucred, uroot, name), "ufs create"));
    }
    if wanted(names[23]) {
        report(
            names[23],
            measure(|| {
                rounds(|| {
                    if let Ok(vp) = testufs::lookup(up, ucred, black_box(uroot), b"a7") {
                        vput(vp);
                    }
                })
            }),
        );
    }
    if wanted(names[24]) {
        report(
            names[24],
            measure(|| {
                rounds(|| {
                    let _ = black_box(testufs::lookup(up, ucred, black_box(uroot), b"zz"));
                })
            }),
        );
    }
    if wanted(names[25]) {
        let mut buf = [0u8; 512];
        report(
            names[25],
            measure(|| {
                rounds(|| {
                    let mut eof = 0;
                    let mut iov = [Iovec::new()];
                    let mut uio = Uio::kernel_read(&mut iov, &mut buf, Some(up));
                    let _ = black_box(vop_readdir(uroot, &mut uio, Cred::real(ucred), &mut eof));
                })
            }),
        );
    }
    vput(uroot);

    // N5.5b3's rows: the kernel ffs through the system calls, on a thread of its own (the
    // fixture makes its thread and takes the kernel memory's guard afresh).
    drop(_ufs_memory);
    // The ffs rows are the names from the first `ffs.` one on.
    let ffs = names
        .iter()
        .position(|n| n.starts_with("ffs."))
        .unwrap_or(names.len());
    std::thread::scope(|s| {
        s.spawn(|| ffs_rows(&wanted, &names[ffs..], &report));
    });

    // N5.6c3's rows: the kernel ext2fs, on a thread of its own after ffs's.
    #[cfg(feature = "ext2fs")]
    {
        let ext2 = names
            .iter()
            .position(|n| n.starts_with("ext2."))
            .unwrap_or(names.len());
        std::thread::scope(|s| {
            s.spawn(|| ext2_rows(&wanted, &names[ext2..], &report));
        });
    }

    // N5.7c3's rows: the kernel msdosfs, on a thread of its own after ext2fs's.
    #[cfg(feature = "msdosfs")]
    {
        let msdos = names
            .iter()
            .position(|n| n.starts_with("msdos."))
            .unwrap_or(names.len());
        std::thread::scope(|s| {
            s.spawn(|| msdos_rows(&wanted, &names[msdos..], &report));
        });
    }

    // N5.8c2's rows: the kernel cd9660, on a thread of its own after msdosfs's.
    #[cfg(feature = "cd9660")]
    {
        let cd9660 = names
            .iter()
            .position(|n| n.starts_with("cd9660."))
            .unwrap_or(names.len());
        std::thread::scope(|s| {
            s.spawn(|| cd9660_rows(&wanted, &names[cd9660..], &report));
        });
    }

    // N5.8u2's rows: the kernel udf, on a thread of its own after cd9660's.
    #[cfg(feature = "udf")]
    {
        let udf = names
            .iter()
            .position(|n| n.starts_with("udf."))
            .unwrap_or(names.len());
        std::thread::scope(|s| {
            s.spawn(|| udf_rows(&wanted, &names[udf..], &report));
        });
    }

    // N5.9t1's rows: the kernel tmpfs, on a thread of its own after udf's.
    #[cfg(feature = "tmpfs")]
    {
        let tmpfs = names
            .iter()
            .position(|n| n.starts_with("tmpfs."))
            .unwrap_or(names.len());
        std::thread::scope(|s| {
            s.spawn(|| tmpfs_rows(&wanted, &names[tmpfs..], &report));
        });
    }

    // N5.9f1's row: the kernel fuse, on a thread of its own after tmpfs's.
    #[cfg(feature = "fuse")]
    {
        let fuse = names
            .iter()
            .position(|n| n.starts_with("fuse."))
            .unwrap_or(names.len());
        std::thread::scope(|s| {
            s.spawn(|| fuse_rows(&wanted, &names[fuse..], &report));
        });
    }

    // N6.7a0's rows: the nfs client's XDR cursors, on a thread of their own after fuse's.
    std::thread::scope(|s| {
        s.spawn(|| nfs_rows(&wanted, &report));
    });

    // N6.8's rows (written at the N6 close for 7a1, 7a3 and 7a5): the nfs client over lo0, on
    // a thread of its own.
    std::thread::scope(|s| {
        s.spawn(|| nfs_client_rows(&wanted, &report));
    });

    // N6.7b2's rows: the nfs server's request header and reply cache, on a thread of their own.
    #[cfg(feature = "nfsserver")]
    std::thread::scope(|s| {
        s.spawn(|| nfs_srv_rows(&wanted, &report));
    });

    // N6.7b3's rows: two procedures of the nfs server over an exported ffs, on a thread of
    // their own.
    #[cfg(feature = "nfsserver")]
    std::thread::scope(|s| {
        s.spawn(|| nfs_srv_proc_rows(&wanted, &report));
    });

    // N8.9b's row: exec's ELF loader, on a thread of its own.
    std::thread::scope(|s| {
        s.spawn(|| exec_row(&wanted, &report));
    });

    // N8.9a's row: unveil(2)'s checks, on a thread of its own.
    std::thread::scope(|s| {
        s.spawn(|| unveil_row(&wanted, &report));
    });
}

/// N8.9b's row (the module's docs): the ELF loader over a file of the test file system.
fn exec_row(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::fs::namei::pathbuf_get;
    use kernel::fs::testfs::{F, set_contents, test_thread};
    use kernel::proc::exec::{ExecPackage, check_exec};
    use kernel::proc::exec_elf::{exec_elf_makecmds, testelf};

    /// One call in ten of a sample is made and counts for ten: the doubles' malloc(9) leaks a
    /// page an allocation.
    const TENTH: u32 = 10;

    if !wanted(EXEC_MAKECMDS) {
        return;
    }
    let (_memory, p) = test_thread();
    kernel::testutil::set_file_log(false);
    kernel::testutil::set_copy_kernel(true);
    set_contents(F, &testelf::static_pie().bytes());
    let mut pack = need(ExecPackage::new(b"/f"), "a package");
    let mut nd = ndinit(LOOKUP, 0, NiDirp::Sys(b"/f"), p);
    nd.ni_cnd.cn_rpbuf = pathbuf_get::<TestGlue>();
    need(check_exec(p, &mut pack, &mut nd), "check_exec");
    report(
        EXEC_MAKECMDS,
        measure(|| {
            let t = Instant::now();
            for _ in 0..ROUNDS * BATCH / TENTH as usize {
                pack.ep_vmcmds.kill();
                need(exec_elf_makecmds(p, &mut pack), "the static PIE");
                black_box(&pack);
            }
            t.elapsed() * TENTH
        }),
    );
    kernel::testutil::set_copy_kernel(false);
}

/// N8.9a's row (the module's docs): what a lookup three components under an unveiled
/// directory asks of unveil(2).
fn unveil_row(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::fs::namei::{Nameidata, UNVEIL_READ, UNVEIL_WRITE};
    use kernel::fs::testfs::{Kind, ROOT, test_thread, tree_add, unveil};
    use kernel::fs::unveil::{unveil_check_component, unveil_check_final, unveil_start_relative};

    /// What `measure` divides by, this many times over in a sample.
    const MANY: u32 = 500;

    if !wanted(NAMEI_UNVEIL) {
        return;
    }
    let (_memory, p) = test_thread();
    kernel::testutil::set_file_log(false);
    let u = tree_add(b"u", ROOT, Kind::Dir, None);
    let a = tree_add(b"a", u, Kind::Dir, None);
    let b = tree_add(b"b", a, Kind::Dir, None);
    tree_add(b"c", b, Kind::Reg, None);
    for name in [b"x", b"y", b"z"] {
        tree_add(name, ROOT, Kind::Dir, None);
    }
    // The vnodes, a reference to each kept for the run.
    let [u, a, b, c] = [&b"/u"[..], b"/u/a", b"/u/a/b", b"/u/a/b/c"].map(|path| {
        let mut nd = ndinit(LOOKUP, 0, NiDirp::Sys(path), p);
        need(namei(&mut nd), "namei");
        need(nd.ni_vp.ok_or(Errno::ENOENT), "a vnode")
    });
    for (path, permissions) in [
        (&b"/x"[..], &b"rw"[..]),
        (b"/y", b"rwc"),
        (b"/z", b"x"),
        (b"/u", b"r"),
    ] {
        unveil(p, path, permissions);
    }

    let mut ni = ndinit(LOOKUP, 0, NiDirp::Sys(b"a/b/c"), p);
    ni.ni_dvp = Some(b);
    ni.ni_vp = Some(c);
    let op = |ni: &mut Nameidata<'_, TestGlue>| {
        unveil_start_relative(p, ni, u);
        unveil_check_component(p, ni, u);
        unveil_check_component(p, ni, u);
        unveil_check_component(p, ni, a);
        unveil_check_component(p, ni, b);
        unveil_check_final(p, ni)
    };
    // `/u`'s "r" decides: a write is refused, a read is not.
    ni.ni_unveil = UNVEIL_WRITE;
    if op(&mut ni) != Err(Errno::EACCES) {
        eprintln!("fs: a/b/c may be written under /u's r");
        std::process::exit(1);
    }
    ni.ni_unveil = UNVEIL_READ;
    need(op(&mut ni), "a/b/c under /u");
    let mut refused = 0usize;
    report(
        NAMEI_UNVEIL,
        measure(|| {
            let t = Instant::now();
            for _ in 0..ROUNDS * BATCH * MANY as usize {
                refused += usize::from(op(black_box(&mut ni)).is_err());
            }
            t.elapsed() / MANY
        }),
    );
    if refused != 0 {
        eprintln!("fs: {refused} unveil checks refused");
        std::process::exit(1);
    }
}

/// N6.7b2's rows (the module's docs): the nfs server's RPC header and its reply cache.
#[cfg(feature = "nfsserver")]
fn nfs_srv_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::fs::nfs::nfs_srvcache::{nfsrv_getcache, nfsrv_initcache, nfsrv_updatecache};
    use kernel::fs::nfs::nfs_srvsocket::nfs_getreq;
    use kernel::fs::nfs::nfssvc::{ND_NFSV3, NfsrvDescript, NfssvcSock};
    use kernel::net::mbuf::{M_WAIT, MT_DATA, MT_SONAME, MbufBox, m_get};

    const ROWS: [&str; 2] = ["nfs.srv.getreq", "nfs.srv.cache.hit"];
    static BENCH_NMBCLUST: core::sync::atomic::AtomicI64 =
        core::sync::atomic::AtomicI64::new(256 * 1024);
    if !ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    let _g = kernel::testutil::pages_install(64 << 20);
    kernel::testutil::kernel_maps_install();
    kernel::net::mbuf::mbinit(&BENCH_NMBCLUST);
    hal::sync::klock::kernel_lock();

    // A version 3 GETATTR call: xid, CALL, RPC 2, NFS, version 3, procedure 1, AUTH_UNIX of 28
    // bytes (stamp, an empty machine name, uid, gid, two groups), an AUTH_NULL verifier.
    let words: [u32; 17] = [7, 0, 2, 100_003, 3, 1, 1, 28, 0, 0, 0, 0, 2, 5, 6, 0, 0];
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_be_bytes()).collect();
    let chain = |b: &[u8]| -> MbufBox {
        let cut = 23;
        let mut first = need(m_get(M_WAIT, MT_DATA).ok_or(()), "an mbuf");
        let mut second = need(m_get(M_WAIT, MT_DATA).ok_or(()), "an mbuf");
        for (m, part) in [(&mut first, &b[..cut]), (&mut second, &b[cut..])] {
            m.m_len().set(part.len() as u32);
            if let Some(d) = m.data_mut() {
                d.copy_from_slice(part);
            }
        }
        drop(first.m_next.set(second));
        first
    };

    if wanted(ROWS[0]) {
        let mut nd = NfsrvDescript::default();
        report(
            ROWS[0],
            measure(|| {
                nd.nd_mrep = Some(chain(&bytes));
                rounds(|| {
                    nd.nd_off = 0;
                    black_box(nfs_getreq(black_box(&mut nd), true).ok());
                })
            }),
        );
    }
    if wanted(ROWS[1]) {
        nfsrv_initcache::<TestGlue>();
        let slp = NfssvcSock::<TestGlue>::new(None);
        let sin = [16u8, 2, 2, 188, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let mut nam = need(m_get(M_WAIT, MT_SONAME).ok_or(()), "an mbuf");
        nam.m_len().set(16);
        if let Some(d) = nam.data_mut() {
            d.copy_from_slice(&sin);
        }
        let mut nd = NfsrvDescript {
            nd_retxid: 7,
            nd_procnum: 1,
            nd_flag: ND_NFSV3,
            nd_nam2: Some(nam),
            ..NfsrvDescript::default()
        };
        // The first call makes the entry; done, it is idempotent: each later call is a hit.
        let _ = nfsrv_getcache(&mut nd, &slp);
        nfsrv_updatecache::<TestGlue>(&nd, true, None);
        report(
            ROWS[1],
            measure(|| {
                rounds(|| {
                    black_box(nfsrv_getcache(black_box(&mut nd), &slp).0);
                })
            }),
        );
    }
    hal::sync::klock::kernel_unlock();
}

/// N6.7b3's rows (the module's docs): the nfs server's GETATTR and READ over an exported ffs,
/// one request each through the procedure table, request and reply chains included.
#[cfg(feature = "nfsserver")]
fn nfs_srv_proc_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::fs::export::vfs_export;
    use kernel::fs::nfs::nfs_serv::nfsrv3_procs;
    use kernel::fs::nfs::nfsproto::{NFSPROC_GETATTR, NFSPROC_LOOKUP, NFSPROC_READ};
    use kernel::fs::nfs::nfssvc::{ND_NFSV3, NfsrvDescript, NfssvcSock};
    use kernel::fs::nfs::xdr_subs::xdr_bytes;
    use kernel::fs::ufs::ffs::testffs::{self, newfs};
    use kernel::fs::vops::VFS_VPTOFH;
    use kernel::net::mbuf::{m_devget, mbinit, nmbclust_update};
    use sysdefs::base::syslimits::NGROUPS_MAX;
    use sysdefs::fs::mount::{ExportArgs, MNT_EXPORTED, Xucred};
    use sysdefs::fs::mount::{Fhandle, Fid};

    const ROWS: [&str; 2] = ["nfs.srv.getattr.udp", "nfs.srv.read.8k"];
    if !ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    static BENCH_NMBCLUST: core::sync::atomic::AtomicI64 =
        core::sync::atomic::AtomicI64::new(256 * 1024);
    let mut img = newfs::Image::new(newfs::FFS1_4M);
    img.add_file(b"f8k", &std::vec![0x5au8; 8192]);
    let (_g, p) = testffs::attach(img.finish());
    kernel::testutil::kernel_maps_install();
    mbinit(&BENCH_NMBCLUST);
    let _ = nmbclust_update(256 * 1024);
    hal::sync::klock::kernel_lock();
    let mp = testffs::mount_root(p, 0);
    let args = ExportArgs {
        ex_flags: MNT_EXPORTED,
        ex_root: 0,
        ex_anon: Xucred {
            cr_uid: 0,
            cr_gid: 0,
            cr_ngroups: 0,
            _pad0: 0,
            cr_groups: [0; NGROUPS_MAX],
        },
        _pad0: 0,
        ex_addr: 0,
        ex_addrlen: 0,
        _pad1: 0,
        ex_mask: 0,
        ex_masklen: 0,
        _pad2: 0,
    };
    need(vfs_export(mp, mp.export(), &args), "export");
    let rvp = need(VFS_ROOT(mp), "the root");
    let mut root = Fhandle {
        fh_fsid: mp.fsid(),
        fh_fid: Fid::default(),
    };
    need(VFS_VPTOFH(rvp, &mut root.fh_fid), "the root's handle");
    vput(rvp);
    let slp = NfssvcSock::<TestGlue>::new(None);
    slp.ns_sotype
        .store(sysdefs::net::socket::SOCK_DGRAM, Ordering::Relaxed);
    let procs = nfsrv3_procs::<TestGlue>();
    let client = [16u8, 2, 3, 32, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
    // One request through procedure `procnum`: the reply, if any, is dropped.
    let call = |procnum: usize, body: &[u8]| {
        let mut nd = NfsrvDescript {
            nd_mrep: m_devget(body, 0),
            nd_retxid: 7,
            nd_procnum: procnum,
            nd_flag: ND_NFSV3,
            nd_nam2: m_devget(&client, 0),
            ..NfsrvDescript::default()
        };
        black_box(procs[procnum](black_box(&mut nd), &slp, p).0)
    };
    let fh = |h: &Fhandle| {
        let mut b = std::vec![0, 0, 0, 28];
        b.extend_from_slice(xdr_bytes(h));
        b
    };
    // The file's handle: LOOKUP "f8k", its reply read at the handle (6 header words, the
    // status, the length).
    let mut lk = fh(&root);
    lk.extend_from_slice(&[0, 0, 0, 3, b'f', b'8', b'k', 0]);
    let reply = need(call(NFSPROC_LOOKUP, &lk).ok_or(()), "a LOOKUP reply");
    let mut bytes = Vec::new();
    let mut n = Some(&*reply);
    while let Some(m) = n {
        bytes.extend_from_slice(m.data());
        n = m.m_next().get();
    }
    let file = kernel::fs::nfs::xdr_subs::xdr_get::<Fhandle>(&bytes[32..60]);
    drop(reply);

    if wanted(ROWS[0]) {
        let body = fh(&file);
        report(
            ROWS[0],
            measure(|| {
                rounds(|| {
                    drop(call(NFSPROC_GETATTR, &body));
                })
            }),
        );
    }
    if wanted(ROWS[1]) {
        let mut body = fh(&file);
        body.extend_from_slice(&[0; 8]);
        body.extend_from_slice(&8192u32.to_be_bytes());
        report(
            ROWS[1],
            measure(|| {
                rounds(|| {
                    drop(call(NFSPROC_READ, &body));
                })
            }),
        );
    }
    testffs::unmount_root(p, mp);
    hal::sync::klock::kernel_unlock();
}

/// N6.8's rows (the module's docs): the nfs client over `lo0` and the scripted server of
/// `testnfs`, which looks at its socket without pause.
#[allow(
    clippy::too_many_lines,
    reason = "one fixture shared by eight rows, each its own block"
)]
fn nfs_client_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use core::sync::atomic::Ordering::Relaxed;
    use kernel::file::uio::{Iovec, Uio};
    use kernel::fs::namei::{Componentname, ISLASTCN, LOCKPARENT, LOOKUP, MAKEENTRY};
    use kernel::fs::nfs::nfs_bio::nfs_write;
    use kernel::fs::nfs::nfs_node::nfs_nget;
    use kernel::fs::nfs::nfs_socket::{Request, nfs_request};
    use kernel::fs::nfs::nfs_subs::nfs_vfs_init;
    use kernel::fs::nfs::nfs_vnops::{nfs_getattr, nfs_lookup, nfs_read, nfs_readrpc, nfs_setcred};
    use kernel::fs::nfs::nfsm_subs::XdrWriter;
    use kernel::fs::nfs::nfsmount::NfsMount;
    use kernel::fs::nfs::nfsnode::nfstov;
    use kernel::fs::nfs::nfsproto::{
        NFDIR, NFREG, NFSPROC_ACCESS, NFSPROC_LOOKUP, NFSPROC_NULL, NFSPROC_READ, NFSPROC_WRITE,
        NFSX_V3FATTR,
    };
    use kernel::fs::nfs::testnfs::{self as tn, Out};
    use kernel::fs::subr::vput;
    use kernel::fs::vnode::{VDIR, VREG};
    use kernel::fs::vops::Cred;
    use sysdefs::fs::mount::{NFSMNT_DUMBTIMR, NFSMNT_GOTFSINFO, NFSMNT_NFSV3};
    use sysdefs::net::socket::{SOCK_DGRAM, SOCK_STREAM};

    const ROWS: [&str; 8] = [
        "nfs.rpc.null.udp",
        "nfs.rpc.null.tcp",
        "nfs.rexmit.udp",
        "nfs.getattr.cached",
        "nfs.lookup.cached",
        "nfs.read.8k.cached",
        "nfs.read.8k.rpc",
        "nfs.write.8k.async",
    ];
    /// Ops per sample of a row whose op crosses to the peer's thread.
    const RPC_OPS: usize = 2000;
    type Gl = tn::G;
    if !ROWS.iter().any(|n| wanted(n)) {
        return;
    }

    /// ns per op of `REPS` samples of `ops` calls of `f`: min, median, max.
    fn measure_ops(ops: usize, mut f: impl FnMut()) -> (f64, f64, f64) {
        for _ in 0..ops / 10 {
            f();
        }
        let mut v: Vec<f64> = (0..REPS)
            .map(|_| {
                let t = Instant::now();
                for _ in 0..ops {
                    f();
                }
                t.elapsed().as_nanos() as f64 / ops as f64
            })
            .collect();
        v.sort_by(f64::total_cmp);
        (v[0], v[v.len() / 2], v[v.len() - 1])
    }
    /// One XDR word.
    fn w(v: &mut Vec<u8>, x: u32) {
        v.extend_from_slice(&x.to_be_bytes());
    }
    /// A version 3 `fattr3` of the type `t`, mode, size, file id, time and owner.
    fn fattr3(t: u32, mode: u32, size: u64, fileid: u64, mtime: u32, uid: u32) -> Vec<u8> {
        let mut v = Vec::new();
        for x in [t, mode, 1, uid, 0] {
            w(&mut v, x);
        }
        for q in [size, size, 0, 7, fileid] {
            v.extend_from_slice(&q.to_be_bytes());
        }
        for x in [mtime, 0, mtime, 0, mtime, 0] {
            w(&mut v, x);
        }
        assert_eq!(v.len(), NFSX_V3FATTR);
        v
    }
    /// A `post_op_attr`.
    fn post(a: Option<Vec<u8>>) -> Vec<u8> {
        let mut v = Vec::new();
        match a {
            Some(a) => {
                w(&mut v, 1);
                v.extend(a);
            }
            None => w(&mut v, 0),
        }
        v
    }
    /// An `nfs_fh3`.
    fn fh3(b: &[u8]) -> Vec<u8> {
        let mut v = Vec::new();
        w(&mut v, b.len() as u32);
        v.extend_from_slice(b);
        v.resize(v.len() + (4 - b.len() % 4) % 4, 0);
        v
    }
    /// The procedure of a call.
    fn proc_of(c: &[u8]) -> u32 {
        u32::from_be_bytes(c[20..24].try_into().unwrap())
    }
    /// A version 3 READ reply of `data`.
    fn read3(data: &[u8], eof: bool) -> Vec<u8> {
        let mut v = post(None);
        w(&mut v, data.len() as u32);
        w(&mut v, u32::from(eof));
        w(&mut v, data.len() as u32);
        v.extend_from_slice(data);
        v.resize(v.len() + (4 - data.len() % 4) % 4, 0);
        v
    }
    /// A version 3 WRITE reply: the count, `FILESYNC`, the verifier.
    fn write3(count: u32) -> Vec<u8> {
        let mut v = vec![0u8; 8];
        w(&mut v, count);
        w(&mut v, 2);
        v.extend_from_slice(&[1u8; 8]);
        v
    }
    /// A server answering by `f(procedure)`: a status and the results.
    fn peer(
        fx: &tn::Fixture,
        sotype: i32,
        nmp: &kernel::fs::nfs::nfsmount::NfsMountRef<Gl>,
        mut f: impl FnMut(u32) -> (u32, Vec<u8>) + Send + 'static,
    ) -> tn::Peer {
        tn::Peer::start_polling(
            fx,
            sotype,
            nmp,
            Box::new(move |_, c| {
                let (st, body) = f(proc_of(c));
                vec![Out::Data(tn::reply(c, 0, 0, st, &body))]
            }),
            Duration::ZERO,
        )
    }

    let fx = tn::bench_setup(1000);
    // A wall clock past the servers' times (the attribute cache's stamps are seconds; 0 is
    // "no attributes").
    if kernel::time::tc::gettime() == 0 {
        kernel::time::tc::TIME_SECOND.store(1_000_000, Relaxed);
    }
    nfs_vfs_init::<Gl>(fx.mp.vfc()).expect("nfs_vfs_init");
    let rpc = |nmp: &NfsMount<Gl>| {
        let r = nfs_request(
            nmp,
            fx.vp,
            NFSPROC_NULL,
            Request {
                body: XdrWriter::reqhead(0),
                procp: Some(fx.user),
                cred: fx.user.ucred(),
            },
        );
        black_box(r.1.is_ok());
        drop(black_box(r.0));
    };

    // A NULL call over UDP: the connect first, then the peer.
    if wanted(ROWS[0]) {
        let nmp = tn::nfsmount(&fx, SOCK_DGRAM, NFSMNT_NFSV3);
        need(tn::connect(&nmp), "connect");
        let p = peer(&fx, SOCK_DGRAM, &nmp, |_| (0, Vec::new()));
        report(ROWS[0], measure_ops(RPC_OPS, || rpc(&nmp)));
        p.stop();
        tn::unmount(&fx, nmp);
    }
    // Over TCP the peer listens before the connect.
    if wanted(ROWS[1]) {
        let nmp = tn::nfsmount(&fx, SOCK_STREAM, NFSMNT_NFSV3);
        let p = peer(&fx, SOCK_STREAM, &nmp, |_| (0, Vec::new()));
        need(tn::connect(&nmp), "connect");
        report(ROWS[1], measure_ops(RPC_OPS, || rpc(&nmp)));
        tn::unmount(&fx, nmp);
        p.stop();
    }
    // A datagram lost: the peer ticks the timer twice at the first copy, answers the second.
    if wanted(ROWS[2]) {
        let nmp = tn::nfsmount(&fx, SOCK_DGRAM, NFSMNT_NFSV3 | NFSMNT_DUMBTIMR);
        nmp.nm_timeo.store(1, Relaxed);
        nmp.nm_retry.store(1_000_000, Relaxed);
        need(tn::connect(&nmp), "connect");
        let p = tn::Peer::start_polling(
            &fx,
            SOCK_DGRAM,
            &nmp,
            Box::new(|n, c| {
                if n % 2 == 1 {
                    vec![Out::Tick(2)]
                } else {
                    vec![Out::Data(tn::reply(c, 0, 0, 0, &[]))]
                }
            }),
            Duration::ZERO,
        );
        report(ROWS[2], measure_ops(RPC_OPS / 2, || rpc(&nmp)));
        p.stop();
        tn::unmount(&fx, nmp);
    }

    // The vnode rows: a version 3 mount over UDP with attribute cache bounds of 3..60 s, its
    // root a directory.
    let rootfh = [1u8; 8];
    let filefh = [2u8; 8];
    let cred = || Cred::real(fx.user.ucred());
    let mount = || {
        let nmp = tn::nfsmount(&fx, SOCK_DGRAM, NFSMNT_NFSV3 | NFSMNT_GOTFSINFO);
        for (a, v) in [
            (&nmp.nm_acregmin, 3),
            (&nmp.nm_acregmax, 60),
            (&nmp.nm_acdirmin, 30),
            (&nmp.nm_acdirmax, 60),
        ] {
            a.store(v, Relaxed);
        }
        need(tn::connect(&nmp), "connect");
        let dnp = need(nfs_nget(fx.mp, &rootfh), "the root");
        nfstov(&dnp).set_vtype(VDIR);
        let _ = dnp.n_mtime.replace(kernel::time::clock::Timespec {
            tv_sec: 1000,
            tv_nsec: 0,
        });
        (nmp, dnp)
    };
    let file = |size: u64| {
        let np = need(nfs_nget(fx.mp, &filefh), "the file");
        let vp = nfstov(&np);
        vp.set_vtype(VREG);
        np.n_size.store(size, Relaxed);
        np.n_vattr.update(|v| {
            v.va_type = VREG;
            v.va_size = size;
        });
        nfs_setcred(&np, fx.user.ucred(), false);
        nfs_setcred(&np, fx.user.ucred(), true);
        np
    };

    if wanted(ROWS[3]) {
        let (nmp, dnp) = mount();
        let p = peer(&fx, SOCK_DGRAM, &nmp, |_| {
            (0, fattr3(NFDIR as u32, 0o755, 512, 2, 1000, 1000))
        });
        let dvp = nfstov(&dnp);
        let mut va = kernel::fs::vnode::Vattr::new();
        need(
            nfs_getattr(dvp, &mut va, cred(), fx.user),
            "the first GETATTR",
        );
        report(
            ROWS[3],
            measure(|| {
                rounds(|| {
                    black_box(nfs_getattr(black_box(dvp), &mut va, cred(), fx.user).is_ok());
                })
            }),
        );
        if p.calls().len() != 1 {
            eprintln!("fs: nfs.getattr.cached went to the server");
            std::process::exit(1);
        }
        p.stop();
        drop(dnp);
        tn::unmount(&fx, nmp);
    }
    if wanted(ROWS[4]) {
        let (nmp, dnp) = mount();
        let p = peer(&fx, SOCK_DGRAM, &nmp, move |pr| match pr as usize {
            NFSPROC_LOOKUP => {
                let mut v = fh3(&filefh);
                v.extend(post(Some(fattr3(NFREG as u32, 0o644, 100, 3, 1000, 1000))));
                v.extend(post(None));
                (0, v)
            }
            NFSPROC_ACCESS => {
                let mut v = post(None);
                w(&mut v, 0x3f);
                (0, v)
            }
            _ => (5, post(None)),
        });
        let dvp = nfstov(&dnp);
        let look = || {
            let mut vpp = None;
            let mut c =
                Componentname::new(LOOKUP, LOCKPARENT | ISLASTCN | MAKEENTRY, fx.user, cred());
            c.set_name_lit(b"file");
            let r = nfs_lookup(black_box(dvp), &mut vpp, &mut c);
            if let Some(vp) = vpp {
                vput(vp);
            }
            black_box(r.is_ok());
        };
        look();
        look();
        let first = p.calls().len();
        report(ROWS[4], measure(|| rounds(look)));
        if p.calls().len() != first {
            eprintln!("fs: nfs.lookup.cached went to the server");
            std::process::exit(1);
        }
        p.stop();
        drop(dnp);
        tn::unmount(&fx, nmp);
    }
    if wanted(ROWS[5]) {
        let (nmp, dnp) = mount();
        let np = file(8192);
        let vp = nfstov(&np);
        let p = peer(&fx, SOCK_DGRAM, &nmp, move |pr| match pr as usize {
            NFSPROC_READ => (0, read3(&[b'z'; 8192], true)),
            _ => (0, fattr3(NFREG as u32, 0o644, 8192, 3, 1000, 1000)),
        });
        kernel::testutil::set_copy_kernel(true);
        let mut buf = vec![0u8; 8192];
        let mut read = || {
            let mut iov = [Iovec::new()];
            let mut uio = Uio::kernel_read(&mut iov, &mut buf, Some(fx.user));
            uio.uio_offset = 0;
            black_box(nfs_read(vp, &mut uio, 0, cred()).is_ok());
        };
        read();
        let first = p.calls().len();
        report(ROWS[5], measure(|| rounds(&mut read)));
        if p.calls().len() != first {
            eprintln!("fs: nfs.read.8k.cached went to the server");
            std::process::exit(1);
        }
        vput(vp);
        p.stop();
        drop((np, dnp));
        tn::unmount(&fx, nmp);
    }
    if wanted(ROWS[6]) {
        let (nmp, dnp) = mount();
        let np = file(1 << 30);
        let vp = nfstov(&np);
        let p = peer(&fx, SOCK_DGRAM, &nmp, |_| (0, read3(&[b'z'; 8192], false)));
        kernel::testutil::set_copy_kernel(true);
        let mut buf = vec![0u8; 8192];
        report(
            ROWS[6],
            measure_ops(RPC_OPS, || {
                let mut iov = [Iovec::new()];
                let mut uio = Uio::kernel_read(&mut iov, &mut buf, Some(fx.user));
                uio.uio_offset = 0;
                black_box(nfs_readrpc(vp, &np, &nmp, &mut uio).is_ok());
            }),
        );
        vput(vp);
        p.stop();
        drop((np, dnp));
        tn::unmount(&fx, nmp);
    }
    if wanted(ROWS[7]) {
        let (nmp, dnp) = mount();
        let np = file(8192);
        let vp = nfstov(&np);
        let p = peer(&fx, SOCK_DGRAM, &nmp, move |pr| match pr as usize {
            NFSPROC_WRITE => (0, write3(8192)),
            _ => (0, fattr3(NFREG as u32, 0o644, 8192, 3, 1000, 1000)),
        });
        kernel::testutil::set_copy_kernel(true);
        let data = vec![b'w'; 8192];
        let mut write = || {
            let mut iov = [Iovec::new()];
            let mut uio = Uio::kernel_write(&mut iov, &data, Some(fx.user));
            uio.uio_offset = 0;
            black_box(nfs_write(vp, &mut uio, 0, cred()).is_ok());
        };
        write();
        let first = p.calls().len();
        report(ROWS[7], measure_ops(RPC_OPS, &mut write));
        eprintln!(
            "fs: nfs.write.8k.async: {} calls over {} writes",
            p.calls().len() - first,
            RPC_OPS * (REPS + 1) + RPC_OPS / 10
        );
        vput(vp);
        p.stop();
        drop((np, dnp));
        tn::unmount(&fx, nmp);
    }
}

/// N6.7a0's rows (the module's docs): the nfs client's XDR cursors over the kernel's mbufs.
fn nfs_rows(wanted: &dyn Fn(&str) -> bool, report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::fs::nfs::nfsm_subs::{XdrReader, XdrWriter};
    use kernel::fs::nfs::nfsproto::{NFSX_V3FATTR, NfsFattr, Nfsfh};
    use kernel::net::mbuf::{M_WAIT, MT_DATA, m_get};

    const ROWS: [&str; 2] = ["nfs.xdr.dissect.fattr3", "nfs.xdr.build.write8k"];
    static BENCH_NMBCLUST: core::sync::atomic::AtomicI64 =
        core::sync::atomic::AtomicI64::new(256 * 1024);
    if !ROWS.iter().any(|n| wanted(n)) {
        return;
    }
    // The mbufs' pages are the kernel's: the page system and the kernel maps of the tests,
    // held for the rows.
    let _g = kernel::testutil::pages_install(64 << 20);
    kernel::testutil::kernel_maps_install();
    kernel::net::mbuf::mbinit(&BENCH_NMBCLUST);

    if wanted(ROWS[0]) {
        // A post_op_attr (the flag word and a fattr3) whose attributes straddle two mbufs, as
        // a reply's do when the RPC header leaves the first one part full.
        let mut bytes = std::vec![0u8; 4 + NFSX_V3FATTR];
        bytes[3] = 1;
        let cut = 4 + 37;
        let mut first = need(m_get(M_WAIT, MT_DATA).ok_or(()), "an mbuf");
        let mut second = need(m_get(M_WAIT, MT_DATA).ok_or(()), "an mbuf");
        for (m, part) in [(&mut first, &bytes[..cut]), (&mut second, &bytes[cut..])] {
            m.m_len().set(part.len() as u32);
            if let Some(d) = m.data_mut() {
                d.copy_from_slice(part);
            }
        }
        drop(first.m_next.set(second));
        report(
            ROWS[0],
            measure(|| {
                rounds(|| {
                    let mut r = XdrReader::new(black_box(&first));
                    if r.u32() == Ok(1) {
                        black_box(r.pod::<NfsFattr>().ok());
                    }
                })
            }),
        );
    }
    if wanted(ROWS[1]) {
        // A version 3 WRITE's arguments: the handle, the offset, the counts, the stability and
        // 8 KiB of data with their padding (the buffer's copy is the slice form of
        // `nfsm_uiotombuf`'s body: the glue's kernel uio leg is `bsd`'s until N7).
        let fh = Nfsfh::new();
        let data = std::vec![0x5au8; 8192];
        report(
            ROWS[1],
            measure(|| {
                rounds(|| {
                    let mut w = XdrWriter::reqhead(64);
                    w.fhtom(&fh, 28, true);
                    w.hyper(black_box(8192));
                    w.u32(8192);
                    w.u32(0);
                    w.u32(8192);
                    w.buftombuf(black_box(&data));
                    drop(black_box(w.into_chain()));
                })
            }),
        );
    }
}

/// N5.9f1's fuse row (the module's docs), `names` theirs in order.
#[cfg(feature = "fuse")]
fn fuse_rows(
    wanted: &dyn Fn(&str) -> bool,
    names: &[&str],
    report: &dyn Fn(&str, (f64, f64, f64)),
) {
    use kernel::fs::fuse::fuse_device::{fuseclose, fuseread, fusewrite};
    use kernel::fs::fuse::fusebuf::{fb_delete, fb_queue, fb_setup};
    use kernel::fs::fuse::fusebuf_h::{FUSE_GETATTR, FuseAttrOut, FuseInHeader, FuseOutHeader};
    use kernel::fs::fuse::testfuse;
    use sysdefs::base::types::Dev;

    /// The bench's daemon: reads the one request queued into a buffer and answers it with a
    /// `fuse_attr_out` written from another, no allocation.
    fn daemon(dev: Dev) {
        let mut req = [0u8; 256];
        let mut iov = [Iovec::new()];
        let mut uio = Uio::<TestGlue>::kernel_read(&mut iov, &mut req, None);
        if fuseread(dev, &mut uio, kernel::fs::vnode::IO_NDELAY).is_err() {
            return;
        }
        let Some(hdr) = hal::user::pod_from_bytes::<FuseInHeader>(&req) else {
            return;
        };
        let mut rep = [0u8; size_of::<FuseOutHeader>() + size_of::<FuseAttrOut>()];
        let out = FuseOutHeader {
            len: rep.len() as u32,
            error: 0,
            unique: hdr.unique,
        };
        let _ = hal::user::pod_to_bytes(&out, &mut rep);
        let mut iov = [Iovec::new()];
        let mut uio = Uio::<TestGlue>::kernel_write(&mut iov, &rep, None);
        let _ = black_box(fusewrite(dev, &mut uio, 0));
    }

    let (_memory, p) = testfuse::setup();
    kernel::testutil::set_file_log(false);
    let dev = testfuse::open_dev(p, 0);
    let fmp = testfuse::mount_fmp(dev, 4096);
    testfuse::set_daemon(Some(daemon));
    if wanted(names[0]) {
        report(
            names[0],
            measure(|| {
                rounds(|| {
                    let f = fb_setup(0, 2, FUSE_GETATTR, p);
                    let _ = black_box(fb_queue::<TestGlue>(dev, &f));
                    fb_delete(f);
                })
            }),
        );
    }
    testfuse::set_daemon(None);
    drop(fmp);
    need(fuseclose::<TestGlue>(dev, 0, 0, Some(p)), "close");
}

/// N5.9t1's tmpfs rows (the module's docs), `names` theirs in order.
#[cfg(feature = "tmpfs")]
fn tmpfs_rows(
    wanted: &dyn Fn(&str) -> bool,
    names: &[&str],
    report: &dyn Fn(&str, (f64, f64, f64)),
) {
    use kernel::fs::namei::Componentname;
    use kernel::fs::tmpfs::testtmpfs;
    use kernel::fs::tmpfs::tmpfs::vptonode;
    use kernel::fs::tmpfs::tmpfs_subr::{
        tmpfs_alloc_file, tmpfs_dir_getdents, tmpfs_dir_lookup, tmpfs_reg_resize, tmpfs_uiomove,
    };
    use kernel::fs::tmpfs::tmpfs_vfsops::{tmpfs_root, tmpfs_unmount};

    let (_memory, p) = testtmpfs::setup();
    kernel::testutil::set_file_log(false);
    let mut data = testtmpfs::args(1 << 20, 0, 0, 0o1777);
    let mp = need(testtmpfs::mount(p, &mut data), "mount");
    let dvp = need(tmpfs_root(mp), "root");
    let mut va = Vattr::new();
    va.va_type = VREG;
    va.va_mode = 0o644;
    va.va_rdev = -1;
    let mut vps = Vec::new();
    for name in [&b"file"[..], b"two", b"three"] {
        let name: &'static [u8] = Box::leak(name.to_vec().into_boxed_slice());
        let mut cnp = Componentname::new(0, 0, p, Cred::real(p.ucred()));
        cnp.set_name_lit(name);
        vps.push(need(tmpfs_alloc_file(dvp, &va, &mut cnp, None), "create"));
    }
    let fvp = vps[0];
    let node = vptonode(fvp);
    let root = vptonode(dvp);
    need(tmpfs_reg_resize(fvp, 8192), "resize");
    let mut page = std::vec![0x5au8; 4096];
    let mut small = [0u8; 64];
    let mut dents = std::vec![0u8; 4096];
    let move_at = |off: i64, buf: &mut [u8], write: bool| {
        let mut iov = [Iovec::new()];
        let len = buf.len();
        let mut uio = if write {
            Uio::<TestGlue>::kernel_write(&mut iov, buf, None)
        } else {
            Uio::<TestGlue>::kernel_read(&mut iov, buf, None)
        };
        uio.uio_offset = off;
        let _ = black_box(tmpfs_uiomove(&node, &mut uio, len));
    };
    // The warm-up: both pages faulted in.
    move_at(0, &mut page, true);
    move_at(4096, &mut page, true);

    if wanted(names[0]) {
        report(
            names[0],
            measure(|| rounds(|| move_at(0, &mut page, false))),
        );
    }
    if wanted(names[1]) {
        move_at(128, &mut small, false);
        report(
            names[1],
            measure(|| rounds(|| move_at(128, &mut small, false))),
        );
    }
    if wanted(names[2]) {
        report(
            names[2],
            measure(|| rounds(|| move_at(4096, &mut page, true))),
        );
    }
    let mut cnp = Componentname::new(0, 0, p, Cred::real(p.ucred()));
    cnp.set_name_lit(b"file");
    if wanted(names[3]) {
        report(
            names[3],
            measure(|| rounds(|| drop(black_box(tmpfs_dir_lookup(&root, black_box(&cnp)))))),
        );
    }
    if wanted(names[4]) {
        report(
            names[4],
            measure(|| {
                rounds(|| {
                    let mut iov = [Iovec::new()];
                    let mut uio = Uio::<TestGlue>::kernel_read(&mut iov, &mut dents, None);
                    let _ = black_box(tmpfs_dir_getdents(&root, &mut uio));
                })
            }),
        );
    }
    if wanted(names[5]) {
        kernel::fs::ufs::ffs::testffs::make_root(p, mp);
        let base = kernel::testutil::USER_BASE + 0x2000;
        let p_f = UserPtr::<u8>::new(base);
        let ustat = UserPtr::<u8>::new(base + 0x100);
        need(p_f.copyout_slice(b"/file\0"), "copyout");
        // The warm-up: the name cached.
        need(sys_stat(p, p_f, ustat), "stat");
        report(
            names[5],
            measure(|| {
                rounds(|| {
                    let _ = black_box(sys_stat(p, black_box(p_f), ustat));
                })
            }),
        );
    }
    drop((node, root));
    for vp in vps {
        vput(vp);
    }
    vput(dvp);
    if wanted(names[5]) {
        kernel::fs::ufs::ffs::testffs::unmount_root(p, mp);
    } else {
        need(tmpfs_unmount(mp, 0, p), "unmount");
    }
}

/// N5.8u2's udf rows (the module's docs), `names` theirs in order.
#[cfg(feature = "udf")]
fn udf_rows(wanted: &dyn Fn(&str) -> bool, names: &[&str], report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::file::descrip::{sys_close, sys_read};
    use kernel::fs::isofs::udf::testudf::{self, mkudf};
    use kernel::fs::syscalls::sys_getdents;

    let (_memory, p) = testudf::attach(mkudf::image().0);
    kernel::testutil::set_file_log(false);
    let mp = testudf::mount_root(p, 0);

    let base = kernel::testutil::USER_BASE + 0x2000;
    let p_f = UserPtr::<u8>::new(base);
    let p_root = UserPtr::<u8>::new(base + 0x20);
    let ubuf = base + 0x800;
    let udents = base + 0x1000;
    need(p_f.copyout_slice(b"/m10c-udf.txt\0"), "copyout");
    need(p_root.copyout_slice(b"/\0"), "copyout");
    let fd_root = need(sys_open(p, p_root, O_RDONLY, 0), "open /");
    let fd_f = need(sys_open(p, p_f, O_RDONLY, 0), "open /m10c-udf.txt");
    // The warm-up of each: the name cached, the blocks in the buffer cache.
    lookup_rele(p, b"/m10c-udf.txt", FOLLOW);
    need(sys_getdents(p, fd_root, udents, 4096), "getdents");
    need(sys_read(p, fd_f, ubuf, 2048), "read");

    if wanted(names[0]) {
        report(
            names[0],
            measure(|| rounds(|| lookup_rele(p, b"/m10c-udf.txt", FOLLOW))),
        );
    }
    if wanted(names[1]) {
        report(
            names[1],
            measure(|| {
                rounds(|| {
                    let _ = sys_lseek(p, fd_root, 0, SEEK_SET);
                    let _ = black_box(sys_getdents(p, black_box(fd_root), udents, 4096));
                })
            }),
        );
    }
    if wanted(names[2]) {
        report(
            names[2],
            measure(|| {
                rounds(|| {
                    let _ = sys_lseek(p, fd_f, 0, SEEK_SET);
                    let _ = black_box(sys_read(p, black_box(fd_f), ubuf, 2048));
                })
            }),
        );
    }
    let _ = sys_close(p, fd_f);
    let _ = sys_close(p, fd_root);
    testudf::unmount(p, mp);
}

/// N5.8c2's cd9660 rows (the module's docs), `names` theirs in order.
#[cfg(feature = "cd9660")]
fn cd9660_rows(
    wanted: &dyn Fn(&str) -> bool,
    names: &[&str],
    report: &dyn Fn(&str, (f64, f64, f64)),
) {
    use kernel::file::descrip::{sys_close, sys_read};
    use kernel::fs::isofs::cd9660::testcd9660::{self, image};
    use kernel::fs::syscalls::sys_getdents;
    use kernel::fs::ufs::ffs::testffs;

    let (_memory, p) = testcd9660::attach_image(image::image_bytes());
    kernel::testutil::set_file_log(false);
    let (mp, _) = testcd9660::mount_root(p, 0);

    let base = kernel::testutil::USER_BASE + 0x2000;
    let p_f = UserPtr::<u8>::new(base);
    let p_root = UserPtr::<u8>::new(base + 0x20);
    let ubuf = base + 0x800;
    let udents = base + 0x1000;
    need(p_f.copyout_slice(b"/m10c-iso.txt\0"), "copyout");
    need(p_root.copyout_slice(b"/\0"), "copyout");
    let fd_root = need(sys_open(p, p_root, O_RDONLY, 0), "open /");
    let fd_f = need(sys_open(p, p_f, O_RDONLY, 0), "open /m10c-iso.txt");
    // The warm-up of each: the name cached, the blocks in the buffer cache.
    lookup_rele(p, b"/m10c-iso.txt", FOLLOW);
    need(sys_getdents(p, fd_root, udents, 4096), "getdents");
    need(sys_read(p, fd_f, ubuf, 2048), "read");

    if wanted(names[0]) {
        report(
            names[0],
            measure(|| rounds(|| lookup_rele(p, b"/m10c-iso.txt", FOLLOW))),
        );
    }
    if wanted(names[1]) {
        report(
            names[1],
            measure(|| {
                rounds(|| {
                    let _ = sys_lseek(p, fd_root, 0, SEEK_SET);
                    let _ = black_box(sys_getdents(p, black_box(fd_root), udents, 4096));
                })
            }),
        );
    }
    if wanted(names[2]) {
        report(
            names[2],
            measure(|| {
                rounds(|| {
                    let _ = sys_lseek(p, fd_f, 0, SEEK_SET);
                    let _ = black_box(sys_read(p, black_box(fd_f), ubuf, 2048));
                })
            }),
        );
    }
    let _ = sys_close(p, fd_f);
    let _ = sys_close(p, fd_root);
    testffs::unmount_root(p, mp);
}

/// N5.7c3's msdosfs rows (the module's docs), `names` theirs in order.
#[cfg(feature = "msdosfs")]
fn msdos_rows(
    wanted: &dyn Fn(&str) -> bool,
    names: &[&str],
    report: &dyn Fn(&str, (f64, f64, f64)),
) {
    use kernel::file::descrip::sys_close;
    use kernel::fs::msdosfs::testmsdosfs::{self, mkfat};
    use kernel::fs::syscalls::sys_getdents;
    use kernel::fs::ufs::ffs::testffs;

    let mut img = mkfat::Image::new(mkfat::FAT12_1M);
    let root = img.root();
    img.add_file(root, None, b"HELLO   TXT", b"hello, fat\n");
    img.add_file(root, Some(b"m10c-fat.txt"), b"M10C-FATTXT", b"m10c-fat-42");
    img.mkdir(root, b"SUBDIR     ", 1);
    let (_memory, p) = testmsdosfs::attach(img.finish());
    kernel::testutil::set_file_log(false);
    let mp = testmsdosfs::mount_root(p, 0);

    let base = kernel::testutil::USER_BASE + 0x2000;
    let p_f = UserPtr::<u8>::new(base);
    let p_root = UserPtr::<u8>::new(base + 0x20);
    let ustat = UserPtr::<u8>::new(base + 0x100);
    let udents = base + 0x1000;
    need(p_f.copyout_slice(b"/hello.txt\0"), "copyout");
    need(p_root.copyout_slice(b"/\0"), "copyout");
    let fd_root = need(sys_open(p, p_root, O_RDONLY, 0), "open /");
    // The warm-up of each: the name cached, the blocks in the buffer cache.
    need(sys_stat(p, p_f, ustat), "stat");
    need(sys_getdents(p, fd_root, udents, 4096), "getdents");

    if wanted(names[0]) {
        report(
            names[0],
            measure(|| rounds(|| lookup_rele(p, b"/hello.txt", FOLLOW))),
        );
    }
    if wanted(names[1]) {
        report(
            names[1],
            measure(|| {
                rounds(|| {
                    let _ = sys_lseek(p, fd_root, 0, SEEK_SET);
                    let _ = black_box(sys_getdents(p, black_box(fd_root), udents, 4096));
                })
            }),
        );
    }
    if wanted(names[2]) {
        report(
            names[2],
            measure(|| {
                rounds(|| {
                    let _ = black_box(sys_stat(p, black_box(p_f), ustat));
                })
            }),
        );
    }
    let _ = sys_close(p, fd_root);
    testffs::unmount_root(p, mp);
}

/// N5.6c3's ext2fs rows (the module's docs), `names` theirs in order.
#[cfg(feature = "ext2fs")]
fn ext2_rows(
    wanted: &dyn Fn(&str) -> bool,
    names: &[&str],
    report: &dyn Fn(&str, (f64, f64, f64)),
) {
    use kernel::file::descrip::sys_close;
    use kernel::fs::syscalls::sys_getdents;
    use kernel::fs::ufs::ext2fs::testext2fs::{self, newfs};
    use kernel::fs::ufs::ffs::testffs;

    let (_memory, p) = testext2fs::attach(newfs::image(false));
    kernel::testutil::set_file_log(false);
    let mp = testext2fs::mount_root(p, 0);

    let base = kernel::testutil::USER_BASE + 0x2000;
    let p_f = UserPtr::<u8>::new(base);
    let p_root = UserPtr::<u8>::new(base + 0x20);
    let ustat = UserPtr::<u8>::new(base + 0x100);
    let udents = base + 0x1000;
    need(p_f.copyout_slice(b"/hello.txt\0"), "copyout");
    need(p_root.copyout_slice(b"/\0"), "copyout");
    let fd_root = need(sys_open(p, p_root, O_RDONLY, 0), "open /");
    // The warm-up of each: the name cached, the blocks in the buffer cache.
    need(sys_stat(p, p_f, ustat), "stat");
    need(sys_getdents(p, fd_root, udents, 4096), "getdents");

    if wanted(names[0]) {
        report(
            names[0],
            measure(|| rounds(|| lookup_rele(p, b"/hello.txt", FOLLOW))),
        );
    }
    if wanted(names[1]) {
        report(
            names[1],
            measure(|| {
                rounds(|| {
                    let _ = sys_lseek(p, fd_root, 0, SEEK_SET);
                    let _ = black_box(sys_getdents(p, black_box(fd_root), udents, 4096));
                })
            }),
        );
    }
    if wanted(names[2]) {
        report(
            names[2],
            measure(|| {
                rounds(|| {
                    let _ = black_box(sys_stat(p, black_box(p_f), ustat));
                })
            }),
        );
    }
    let _ = sys_close(p, fd_root);
    testffs::unmount_root(p, mp);
}

/// The image of the ffs rows: `ufs_bench`'s FFS2 one with `option FFS2`, FFS1 without (the
/// kernel's `ffs_mountfs` refuses an FFS2 super-block then, as the C's `ffs_validate`).
#[cfg(feature = "ffs2")]
const FFS_IMAGE: kernel::fs::ufs::ffs::testffs::newfs::Params =
    kernel::fs::ufs::ffs::testffs::newfs::FFS2_4M;
#[cfg(not(feature = "ffs2"))]
const FFS_IMAGE: kernel::fs::ufs::ffs::testffs::newfs::Params =
    kernel::fs::ufs::ffs::testffs::newfs::FFS1_4M;

/// N5.5b3's ffs rows (the module's docs), `names` theirs in order.
fn ffs_rows(wanted: &dyn Fn(&str) -> bool, names: &[&str], report: &dyn Fn(&str, (f64, f64, f64))) {
    use kernel::file::descrip::sys_close;
    use kernel::fs::syscalls::{sys_getdents, sys_rename, sys_unlink};
    use kernel::fs::ufs::ffs::testffs::{self, newfs};
    use kernel::fs::ufs::ufs::inode::vtoi;
    use sysdefs::file::fcntl::{O_CREAT, O_RDWR};

    let mut img = newfs::Image::new(FFS_IMAGE);
    img.add_file(b"f", b"hello, world\n");
    for n in [
        &b"passwd"[..],
        b"group",
        b"hosts",
        b"fstab",
        b"rc",
        b"rc.conf",
        b"motd",
        b"services",
    ] {
        img.add_file(n, b"x");
    }
    let (_memory, p) = testffs::attach(img.finish());
    kernel::testutil::set_file_log(false);
    let mp = testffs::mount_root(p, 0);

    let base = kernel::testutil::USER_BASE + 0x2000;
    let p_f = UserPtr::<u8>::new(base);
    let p_n = UserPtr::<u8>::new(base + 0x10);
    let p_root = UserPtr::<u8>::new(base + 0x20);
    let p_motd = UserPtr::<u8>::new(base + 0x30);
    let p_m = UserPtr::<u8>::new(base + 0x40);
    let ustat = UserPtr::<u8>::new(base + 0x100);
    let udents = base + 0x1000;
    need(p_f.copyout_slice(b"/f\0"), "copyout");
    need(p_n.copyout_slice(b"/n\0"), "copyout");
    need(p_root.copyout_slice(b"/\0"), "copyout");
    need(p_motd.copyout_slice(b"/motd\0"), "copyout");
    need(p_m.copyout_slice(b"/m\0"), "copyout");
    let fd_root = need(sys_open(p, p_root, O_RDONLY, 0), "open /");
    let mut nd = ndinit(LOOKUP, FOLLOW, NiDirp::Sys(b"/f"), p);
    need(namei(&mut nd), "namei /f");
    let Some(fvp) = nd.ni_vp else {
        eprintln!("fs: no /f");
        std::process::exit(1);
    };
    // The warm-up of each: the name cached, the blocks in the buffer cache.
    need(sys_stat(p, p_f, ustat), "stat");
    need(sys_getdents(p, fd_root, udents, 4096), "getdents");

    if wanted(names[0]) {
        report(
            names[0],
            measure(|| {
                rounds(|| {
                    let ip = vtoi(black_box(fvp));
                    black_box(ip.dip_size());
                })
            }),
        );
    }
    if wanted(names[1]) {
        report(
            names[1],
            measure(|| rounds(|| lookup_rele(p, b"/f", FOLLOW))),
        );
    }
    if wanted(names[2]) {
        report(
            names[2],
            measure(|| rounds(|| lookup_rele(p, b"/f", FOLLOW | NOCACHE))),
        );
    }
    if wanted(names[3]) {
        report(
            names[3],
            measure(|| {
                rounds(|| {
                    let _ = sys_lseek(p, fd_root, 0, SEEK_SET);
                    let _ = black_box(sys_getdents(p, black_box(fd_root), udents, 4096));
                })
            }),
        );
    }
    if wanted(names[4]) {
        report(
            names[4],
            measure(|| {
                rounds(|| {
                    if let Ok(fd) = sys_open(p, black_box(p_n), O_RDWR | O_CREAT, 0o644) {
                        let _ = sys_close(p, fd);
                    }
                    let _ = black_box(sys_unlink(p, p_n));
                })
            }),
        );
    }
    if wanted(names[5]) {
        report(
            names[5],
            measure(|| {
                rounds(|| {
                    let _ = black_box(sys_stat(p, black_box(p_f), ustat));
                })
            }),
        );
    }
    if wanted(names[6]) {
        need(sys_rename(p, p_motd, p_m), "rename");
        need(sys_rename(p, p_m, p_motd), "rename");
        report(
            names[6],
            measure(|| {
                rounds(|| {
                    let _ = black_box(sys_rename(p, black_box(p_motd), p_m));
                    let _ = black_box(sys_rename(p, black_box(p_m), p_motd));
                })
            }),
        );
    }
    vrele(fvp);
    let _ = sys_close(p, fd_root);
    testffs::unmount_root(p, mp);
}
/* </CODE> */
