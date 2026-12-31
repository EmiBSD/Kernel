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
 * Copyright (c) 2007, 2008, 2009 Marco Peereboom <marco@peereboom.us>
 * Copyright (c) 2008 Chris Kuethe <ckuethe@openbsd.org>
 * Copyright (c) 2009 Joel Sing <jsing@openbsd.org>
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
//! softraid(4)'s core: the I/O engine of a volume (work units, ccbs, their scheduling and
//! completion, the emulated SCSI commands every discipline shares) and the discipline's
//! default functions, the volume's metadata and the SCSI front its scsibus calls
//! ([`SrAdapter`], each volume's pool of units [`SrIo`]), a volume's shutdown and free, the
//! hot spares, the rebuild and the sensors, bio(4)'s commands, the boot assembly and the
//! attach, and the driver ([`SoftraidDriver`], N7.7f). The disciplines (`softraid_raid0`,
//! `softraid_raid1`, `softraid_concat`, ..., and since N8.3 `softraid_crypto` and
//! `softraid_raid1c`) build each unit's ccbs.
//!
//! Upstream: sys/dev/softraid.c @ 3ce1f3f79392
//! LZ: sys/dev/softraid.rs@e8249449d905
//!
//! A SCSI command arrives as a work unit (the volume's `scsi_iopool` opening); the
//! discipline's `scsi_rw` builds its ccbs ([`sr_ccb_rw`], [`sr_wu_enqueue_ccb`]) and
//! schedules it ([`sr_schedule_wu`]) in one section of the state's lock; each ccb's buffer
//! goes down its chunk's vnode and comes back through [`sr_ccb_iodone`]
//! (`sd_scsi_intr`, [`sr_raid_intr`]), whose last one queues the unit on the done queue; the
//! discipline's task ([`sr_wu_done_task`]) runs [`sr_wu_done_callback`] for each, which
//! starts a deferred collider and completes the transfer.
//!
//! ## Deviations
//! - `SR_DEBUG` (and with it `SR_FANCY_STATS`, `sr_print_stats`, `sr_meta_print`,
//!   `sr_dump_block`, `sr_dump_mem`, `sr_checksum_print`'s callers) is not configured; the
//!   `DNPRINTF` calls are left out.
//! - Functions that return the C's 0/1 return `Result<(), Errno>`, `Err(EIO)` for the C's 1;
//!   [`sr_validate_io`] returns the block number or what it found wrong ([`Invalid`]), printed
//!   once the state's lock is left.
//! - [`sr_raid_read_cap`] of a volume whose metadata gives a sector size of 0 fails the
//!   command (the C divides by zero).
//! - [`sr_validate_io`] refuses, as out of range, a block number that is negative or whose
//!   scaling overflows `daddr_t` (a 16-byte CDB's address past 2^63): the C computes it
//!   with signed overflow and lets a negative block through its `swu_blk_end > ssd_size`
//!   test, so a `WRITE(16)` through the volume's SCSI pass-through could write the chunks'
//!   metadata area (`OPENBSD_BUGS`).
//! - `sr_block_get` allocates with `malloc(9)` (`M_DEVBUF`, `M_NOWAIT`, zeroed) instead of
//!   `dma_alloc(9)`: arm64's QEMU machine has no DMA constraint, and a chunk's driver loads
//!   any kernel address through `bus_dma(9)`.
//! - A discipline without `sd_start_discipline` that is not a system disk panics with a
//!   message instead of calling through `NULL` (no discipline of the C's is such).
//! - Metadata read from a chunk (B2) is refused, not trusted: an optional item whose
//!   checksum is wrong or an old item of an unknown type prints the C's panic text as a line
//!   and fails the read (the C panics, softraid.c:844, :862, :892; the user's answer F2,
//!   2026-12-17); an item shorter than its header (the C copies its checksum past the item,
//!   :882-887), an item or a chunk table past the 32 KB area, or a chunk entry outside the
//!   table (`sr_meta_read`'s `cp`, the C reads the area past `ssd_chunk_no`) fails it with
//!   no line. A failed read is the caller's `"one of the chunks has corrupt metadata;
//!   aborting assembly"`. Optional items that do not fit the area fail [`sr_meta_save`]
//!   (the C writes past its scratch area). `OPENBSD_BUGS` has a row each.
//! - A missing chunk (`NODEV`) keeps its place in the device list as its chunk id
//!   ([`sr_meta_probe`], LZ's deviation): the C leaves it 0, so the sort of
//!   `sr_meta_attach` moves it behind chunk 0 and `sr_meta_read` gives every later chunk the
//!   next one's metadata.
//! - [`sr_meta_opt_handler`] refuses an optional item of a type no discipline takes: the C's
//!   panic text (`"unknown optional metadata type"`) is printed as a line and the volume is
//!   not assembled, [`sr_ioctl_createraid`] answering `EINVAL` after its unwind (the C
//!   panics; the user's answer F2, 2026-12-17; `OPENBSD_BUGS`).
//! - When a volume's chunks disagree on their on-disk version,
//!   [`sr_meta_native_attach_with`] passes over a missing chunk (offline since the probe)
//!   and marks offline a chunk whose second read fails: the C panics on the first
//!   (`"src_dev_mm == NODEV"`, a degraded volume at boot) and judges the second by the
//!   previous chunk's metadata (`OPENBSD_BUGS`).
//! - `sr_meta_getdevname` answers an empty name when the major has no block device name
//!   (the C leaves its caller's uninitialised buffer as it was).
//! - [`sr_validate_stripsize`] refuses a strip size of 0, which the C's loop looks for a
//!   set bit in for ever (LZ's deviation, kept; `OPENBSD_BUGS`).
//! - [`sr_ccb_free`] takes the ccb array out of the volume's state, so a later
//!   [`sr_ccb_alloc`] can make it again (the C leaves `sd_ccb` pointing at the freed array,
//!   which its `sr_ccb_alloc` refuses; no path of the C allocates twice).
//! - B4a, the C's divisions by zero (`OPENBSD_BUGS`): [`sr_rebuild_percent`] of a
//!   volume of no blocks is 0, and [`sr_rebuild`] of a volume whose sector size is under
//!   `DEV_BSIZE` does nothing.
//! - [`sr_rebuild`]'s 64 KB step buffer comes from `malloc(9)`, as `sr_block_get`'s; a unit
//!   the volume no longer has (its pool taken by a shutdown that came before the rebuild
//!   thread marked itself active: the C's thread would run on the freed volume) ends the
//!   rebuild as a failed step does, with no save.
//! - A hot spare keeps no vnode once [`sr_hotspare`] has written its metadata (the C keeps
//!   the closed vnode in `src_vn`, which nothing reads: the rebuild opens the device again).
//! - [`sr_hotspare_rebuild`] takes `sc_hs_lock` after `sc_lock`, as `sr_hotspare` does (the
//!   C takes them in both orders, so an ioctl adding a hot spare while a degraded volume
//!   looks for one deadlocks), and leaves a volume deleted while it waited alone (the C's
//!   task runs on the freed volume); [`sr_discipline_free`] takes the volume's tasks off
//!   their queues, which the C does not (`OPENBSD_BUGS`, both).
//! - [`sr_rebuild_init`] leaves the new vnode open with the chunk when the metadata cannot
//!   be saved (the C closes it and leaves the chunk, which the volume still writes to,
//!   pointing at it), and keeps the chunk's earlier vnode (the failed device's, still open)
//!   with the volume, closed with its chunks by [`sr_chunks_unwind`] (the C drops it open,
//!   one vnode and one open of the failed device lost per rebuild; `OPENBSD_BUGS`,
//!   both).
//! - B4b: a system disk created when softraid has no scsibus, or whose probed link has no
//!   disk, is refused and shut down ([`sr_createraid_attach`]: `"scsi_probe_lun failed"`,
//!   or `ENXIO` with no message): the C calls `scsi_probe_lun` with a `NULL` bus and
//!   dereferences the link's `NULL` `device_softc`.
//! - [`sr_installboot`] of a volume whose metadata gives a sector size of 0 rounds the boot
//!   block and loader to the byte (the C divides by it), and refuses with `EINVAL` and no
//!   message a boot item shorter than `struct sr_meta_boot` (the C writes the whole
//!   structure into it); both LZ's (`OPENBSD_BUGS`).
//! - The hot-plug registration is a flag per volume ([`sr_hotplug_register`]): the C keeps
//!   one entry per function, so a second volume of a discipline would never be told of a
//!   disk and its unregister would remove the first's (`OPENBSD_BUGS`; no
//!   discipline of the C's registers yet).
//! - Kept as the C: the boot assembly's `BIOC_SCNOAUTOASSEMBLE` test in
//!   [`sr_ioctl_createraid`] reads `sd_meta_flags`, which only a create sets, so it never
//!   refuses; a volume found offline, or whose discipline does not start, is shut down and
//!   its `BIOCCREATERAID` answers 0 (the offline one with its message).
//! - B4c: the boot assembly ignores a chunk whose metadata gives a chunk id past its
//!   `BIOC_CRMAXLEN` device array (the C writes past the array), and [`sr_map_root`] passes
//!   over a boot item shorter than `struct sr_meta_boot` (the C reads past it); both LZ's
//!   (`OPENBSD_BUGS`).
//! - Kept as the C (`OPENBSD_BUGS`): [`sr_detach`] leaves softraid registered with
//!   bio(4); the registry's handle keeps the node and its softc, so a later command finds no
//!   volume where the C's would use freed memory.
//! - A bio(4) command sent to a volume's own disk ([`sr_scsi_ioctl`]) needs a descriptor
//!   open for writing, but for the three that only read (`BIOCINQ`, `BIOCVOL`, `BIOCDISK`):
//!   `EPERM` without `FWRITE`. The C ignores the flag, so whoever may read the raw disk may
//!   delete the volume (`OPENBSD_BUGS`, 1013). `/dev/bio` is as it was.
//! - The metadata buffers that can hold a key disk's `SR_OPT_KEYDISK` item, whose mask key
//!   is in the clear, are wiped before they are freed: [`sr_meta_save`]'s scratch area
//!   ([`sr_meta_save_chunks`]: the item `sr_crypto_create_key_disk`'s save writes), the
//!   bounce of [`sr_rw`] (every metadata read and write, the key disk's included),
//!   [`sr_meta_native_bootprobe`]'s area (every `RAID` partition at boot, a key disk's
//!   included), the areas of [`sr_meta_native_attach_with`] and [`sr_meta_read_with`] (a
//!   key disk's partition named as a chunk at assembly: `bioctl -c 1 -l /dev/sdXd`), and the
//!   optional items: those [`sr_meta_opt_load`] loaded before it refuses one, and a volume's
//!   in [`sr_discipline_free`] (a key disk's item is the volume's when its partition was
//!   assembled as a chunk and the level is refused). The C frees them as they are
//!   (`OPENBSD_BUGS`).
//!
//! ## Redesign
//! - LZ's discipline was a `struct sr_discipline` of `Cell`s and raw links: `sd_*` function
//!   pointers in cells, the units and ccbs `TAILQ`s of `NonNull`, the ccb's `struct buf`
//!   embedded and named by address (the `(struct sr_ccb *)bp` cast of `sr_raid_intr`), the
//!   state at `splbio` and `sd_wu_mtx`. Here the functions are the [`SrDiscipline`] trait
//!   with the C's defaults as its default methods (U203); the units and ccbs are arrays
//!   inside one `Mutexed<SdState>` at `IPL_BIO` (U205: `splbio` and `sd_wu_mtx` merged),
//!   their queues index queues ([`IdxQueue`], O(1) a step as the C's `TAILQ`s), which
//!   panic on a double insert or a removal from the wrong queue instead of corrupting a
//!   list. The lock is never held across a strategy call, `scsi_done`, a sleep or a print.
//! - Each ccb owns a `bufpl` header (U206: `vmstat -m` counts them under `bufpl`, the user's
//!   answer F3) as a parked token; the token goes down `VOP_STRATEGY` and comes back
//!   through `Iodone::Shared`, whose argument is a counted handle of the discipline and
//!   whose word is the ccb's index: the I/O in flight keeps the discipline alive, and
//!   `biodone` calls [`sr_ccb_iodone`] with the token, which parks it again. The callback
//!   and `v_numoutput++` are set in one section of the cache's lock when the ccb starts
//!   ([`sr_raid_startwu`]), not when it is built: a unit abandoned after its ccbs were built
//!   (a discipline's `scsi_rw` failing half way) leaves no write counted on a chunk that
//!   no `biodone` will uncount (the C's would, `OPENBSD_BUGS`).
//! - `sr_raid_startwu` takes a unit's ccbs' tokens under the state's lock, 16 at a time
//!   ([`Starts`]), and starts them after it: a unit of more than 16 ccbs costs one section
//!   of the lock per 16 (the C walks them all at `splbio`).
//! - The per-unit `swu_task` is one task per discipline draining the done queue in
//!   completion order (the C's queue has one thread, so its callbacks run in that order
//!   too). Each unit is taken off the queue in its callback's section of the state's lock,
//!   which the discipline's `scsi_wu_done` runs in and gives back (or up, to restart the
//!   unit): one section per unit, the C's `splbio` of the callback (where the C's task
//!   queue takes its mutex per unit, this one takes it once per batch), and one more when
//!   the queue is found empty. The tasks the C adds at `splbio` (the done task,
//!   `sd_meta_save_task`, `sd_hotspare_rebuild_task`) are asked for under the state's lock
//!   ([`Kicks`]) and added by [`sr_kick`] after it.
//! - [`sr_wu_done_callback`] rebuilds a failed unit's colliders before the unit leaves the
//!   pending queue (the C removes it first, then rebuilds them at `splbio` under the kernel
//!   lock): the rebuild calls the discipline without the state's lock, and a unit arriving
//!   meanwhile must still find the failed unit pending and queue behind its colliders. The
//!   collider is then started with the unit's removal in one section. The C's
//!   `sr_raid_startwu` takes a collider off the deferred queue only when it is
//!   `SR_WU_DEFERRED`, so a collider `sr_raid_recreate_wu` made `SR_WU_REQUEUE` is put on
//!   the pending queue still linked on the deferred one through the same link; here it is
//!   taken off whatever queue it is on (`OPENBSD_BUGS`).
//! - The midlayer's transfer is the unit's ([`WuXs::Scsi`]) from `sr_scsi_cmd` to its
//!   completion, which takes it out in the done callback's section of the lock and calls
//!   `scsi_done` after; the transfers softraid makes itself are [`WuXs::Own`] (U209).
//! - The `sr_scsi_wu_put` and `sr_scsi_done` test of `sd_sync && sd_wu_pending == 0` is
//!   made once, where the unit goes back to the free queue ([`sr_wu_put`]), in the same
//!   section as `sd_wu_pending--`.
//! - The emulated SCSI commands read the I/O state's copy of the metadata ([`IoGeom`]),
//!   the metadata itself being behind a sleeping lock.
//! - The metadata (B2): `sd_meta`, `sd_meta_opt` and the chunks are the discipline's
//!   [`SdMeta`] behind its rwlock, which the metadata functions take as `&mut SdMeta` (the
//!   caller's write guard; lock order `lock`, `meta`, `state`); an area on disk is a byte
//!   array read and written only through the bounded views of `softraidvar`
//!   ([`SrMetaArea`], [`SrMetaAreaMut`]), every offset checked. The chunk list
//!   (`sv_chunk_list`) and its array (`sv_chunks`) are one `Vec`, put in chunk id order by a
//!   stable sort (the C's insertion after the last smaller id). `sd_meta_type` and the
//!   foreign-metadata branches are gone: softraid has one format (`smd[]`'s one real entry),
//!   and every discipline that reaches these functions is native (`createraid` refuses
//!   `SR_META_F_INVALID`; hot spares and the boot probe set it). The reads and writes of an
//!   area go through `smd_read`/`smd_write` as a closure ([`SrMetaIo`]); `sr_meta_rw` and
//!   the native read and write take softraid's node, the only part of the discipline they
//!   use. `sr_rw` keeps physio's shape: a `bufpl` header of its own, its token sent down
//!   `VOP_STRATEGY` and taken back by `biowait`, a bounce array of at most `MAXPHYS`.
//! - A chunk's status lives in the I/O state while the volume runs ([`IoChunk::status`]):
//!   [`sr_meta_save_with`] takes it from there before it builds the area, and a chunk whose
//!   write fails is marked offline in both.
//! - [`sr_meta_opt_load`] adds nothing unless every item loads (the C pushes each before it
//!   checks it, then panics); `sr_uuid_format` returns the 37 bytes by value.
//! - The SCSI front (B3): `sr_switch` with `saa_adapter_softc` is [`SrAdapter`], the value
//!   the scsibus holds (the softc and its node, counted), and `scsi_iopool_init(&sd_iopool,
//!   sd, sr_wu_get, sr_wu_put)` is [`SrIo`], a source that holds the volume
//!   ([`sr_iopool_init`]). The volume holds its pool in a slot that `sr_discipline_free`
//!   takes ([`Discipline::take_iopool`]), which breaks that cycle; [`sr_scsi_probe`] gives
//!   the link a counted handle of it, as the C's `link->pool = &sd->sd_iopool`.
//!   [`sr_scsi_cmd`] puts the transfer in its unit (`WuXs::Scsi`) for the discipline and the
//!   emulated commands, and takes it back out to complete it: a unit never holds a
//!   transfer the midlayer already has back. A transfer without its unit (`xs->io`, which
//!   the midlayer always sets for an adapter with pools) is a `panic(9)` instead of the C's
//!   `NULL` dereference.
//! - Cost against the C, per command: a read or a write takes the state's lock once to set
//!   its unit up (the C's one `splbio` of `sr_wu_init`; the deleted test reads the flag in
//!   that same section), then what the discipline's `scsi_rw` takes. An emulated command
//!   (TEST UNIT READY, INQUIRY, READ CAPACITY, REQUEST SENSE, START STOP, SYNCHRONIZE
//!   CACHE) takes it twice more, in its function and to take the transfer and the sense
//!   back, where the C reads both at no `spl`: those are a few per open of the volume, not
//!   its I/O, so they stay so (N12's row, with the other softraid items). A unit's put
//!   ([`SrIo`]'s `io_put`) is one section where the C raises `splbio` per ccb and takes
//!   `sd_wu_mtx` once more. A unit taken by a discipline itself ([`sr_scsi_wu_get`]: RAID
//!   5 and 6's read-modify-write, the rebuilds) counts the pool's handle in and out (two
//!   atomics and the slot's two), no lock.
//! - The volume's life (B4a): the lock order is the softc's `lock`, its `hs_lock`, the
//!   volume's `meta`, its `state` ([`Discipline`]). `sr_discipline_shutdown(sd, meta_save,
//!   dying)`'s `dying == -1` (`sr_quiesce`'s call) is [`sr_discipline_stop`], which gives the
//!   state's guard back for its caller's `sd_ready = 1`; [`sr_discipline_shutdown`] is the
//!   stop and the rest, `dying` a `bool`. [`sr_discipline_free`] gives every handle the
//!   volume's tasks, pool, target slot and list place hold back (`task_del` then
//!   `task_set(NULL)`, [`Discipline::take_iopool`]), so the volume's memory goes with the
//!   last handle; it takes no barrier on `systq`, since `sr_hotspare_rebuild` running there
//!   waits for the `sc_lock` the caller holds: a task already running keeps its own handle.
//!   `softraid0` is [`SOFTRAID0`], set once by the attach; [`sr_quiesce`] and
//!   [`sr_shutdown`] walk the list under `sc_lock` (the C takes none).
//! - Hot spares: `sc_hotspare_list` is a `Vec<Chunk>` behind `hs_lock` ([`HsState`]);
//!   [`sr_hotspare`] writes the spare's metadata through [`sr_meta_save_chunks`], the part
//!   of `sr_meta_save` that needs no running volume, over a metadata of its own (the C
//!   builds a throw-away `sr_discipline`). [`sr_chunk_in_use`] takes the list as its
//!   caller's hold of `hs_lock`. [`sr_hotspare_rebuild`] finds the spare under a read hold,
//!   waits for the failed chunk's I/O holding no lock, then takes `sc_lock` and `hs_lock`
//!   and finds the spare again by its device (only this task, on the one `systq` thread,
//!   takes spares out).
//! - The rebuild: the thread is a `kthread_create` of a counted handle of the volume
//!   ([`thread::Start::Shared`]), so a volume freed under it is never freed memory. The
//!   discipline's `sd_rebuild` is the trait's `rebuild(sd, save)`, the metadata's save
//!   passed in as a function ([`SrMetaSaveFn`], `sr_meta_save::<G>`), the trait being free
//!   of the process glue (`docs/SCAFFOLDING.md`). A step's two transfers are the units'
//!   own ([`WuXs::Own`], U209) built by `sr_rebuild_xfer`; the units are set up in one
//!   section of the state's lock that also reads the abort the C reads after the previous
//!   step's save, and the write is deferred behind the read and the read scheduled in one
//!   more (the C's `splbio` of the deferral and `sr_schedule_wu`'s own). Cost against the
//!   C per 64 KB step: the set-up section is one the C does not take (it writes the units'
//!   fields at no `spl`), the scheduling is one where the C takes two, and the wait for the
//!   write's completion tests its flag under the lock (the C's `tsleep` loop takes none):
//!   one section more a step, about 160 a second at 10 MB/s, in a background thread
//!   (N12's row with softraid's other items). `sd_reb_abort` is a word of its own
//!   ([`Discipline::reb_abort`]), as the C's: set and read under the state's lock, and
//!   cleared by [`sr_rebuild_init`] in the section that puts the chunk in rebuild, where
//!   the C clears it after the metadata's save at no `spl`: an abort asked in between (the
//!   new device failing during the save) was lost there, and the rebuild started on an
//!   offline chunk.
//! - A rebuild onto another device retires the failed chunk's vnode instead of dropping it
//!   ([`sr_chunk_set_vn`]): [`SdMeta::retired`] keeps it open with the volume, and
//!   [`sr_chunks_unwind`] closes it with the chunks, after the shutdown drained the
//!   volume's I/O. Closing it at once would need the failed chunk's I/O finished first,
//!   the hot spare task's wait of up to 120 s ([`sr_hotspare_busy`]), which
//!   `BIOCSETSTATE`'s rebuild would take holding `sc_lock`, every bio(4) command waiting
//!   behind it; a retired vnode costs one reference and one open until the volume goes.
//! - The sensors: `sc_sensor_task` lives under `sc_lock` ([`ScState::sensor_task`]) and is
//!   registered with the softc's counted handle; the volume's sensor is the discipline's
//!   pinned `Ksensor`, its fields atomic. [`sr_sensors_refresh`] walks the target table
//!   ([`sr_targets_each`]: the volumes' handles taken eight at a time, one section of the
//!   table's lock for each eight), not `sc_dis_list`: the task
//!   runs inside the sensor task's own lock, which [`sr_sensors_delete`] takes under
//!   `sc_lock` to unregister it, so the refresh cannot wait for `sc_lock`. The volumes with
//!   a sensor are exactly the system disks, which have a target; another volume's sensor
//!   value, which the C also sets, is never attached.
//! - The stack (N10.4.14): a volume's transfer goes on down its chunks' drivers from here, so
//!   nothing large is in a frame that waits for them. The tokens to start ([`Starts`], over
//!   1 KB) are lent, never moved; a unit's completion has them in `sr_wu_leave`, gone before
//!   the transfer completes; a new discipline is built in `sr_discipline_block`.
//! - The ioctls (B4b): [`sr_bio_handler`] works on the kernel's copy of the argument (bio(4) and
//!   the disk's ioctl copy it in and out); each command works on its structure in place there
//!   ([`sr_bioc`], every offset checked), and the softc's status put at the argument's
//!   `bio_status`, where the C casts `addr`. The handler is generic over the process glue, and the
//!   adapter, which its scsibus holds as a `dyn ScsiAdapter`, keeps it as a function ([`SrBioFn`],
//!   `docs/SCAFFOLDING.md`). `sr_bootuuid` and `sr_bootkey` are one `Mutexed` static ([`SrBoot`],
//!   U212) that machdep fills through [`sr_set_bootuuid`] and [`sr_set_bootkey`].
//! - `sr_ioctl_createraid` is split where the volume's metadata is complete and the volume
//!   listed: [`sr_ioctl_createraid`] (the device list, copied in from userland or the boot
//!   assembly's slice, the discipline, the probe, the create or the assembly) and
//!   [`sr_createraid_attach`] (the resources, the target and its probe, the names, the
//!   sensor or the discipline's start, the save, the rebuild), each with the C's unwind.
//!   The disciplines' `create` and `assemble` take the metadata's lock themselves, so the
//!   core holds none across them, and the optional items are lent out of the metadata to
//!   their handlers. The I/O state's copy of the metadata is made once it is complete
//!   ([`sr_io_init`]) and its names once the attach renamed the volume and its chunks.
//! - `sr_ioctl_installboot` is split at the DUID ([`sr_installboot`]), found by walking the
//!   disk list with `disk_next` (one section of its lock a step; the C walks it under the
//!   kernel lock); the boot item is the metadata's byte item seen as `struct sr_meta_boot`
//!   (`pod::view_mut`), and the chunks' statuses are the I/O state's, taken first as the
//!   save takes them. LZ printed the oversized boot block and loader sizes unsigned; they
//!   are the C's `%d` here.
//! - `sr_hotplug_callbacks` is gone (U213): a volume registers in its state, and
//!   [`sr_disk_attach`] walks the target table ([`sr_disk_hotplug`]; a volume that
//!   registers is a system disk, which has a target), calling each ready registered
//!   volume's `hotplug` with no lock held, since a disk attaches while `BIOCCREATERAID`
//!   probes a volume under `sc_lock`.
//! - Cost against the C: `BIOCINQ`, `BIOCVOL` and `BIOCDISK` read a volume's metadata under
//!   its rwlock and its state under its mutex, one section each per volume read, and the
//!   hot spares under `hs_lock` (the C reads all of it at no `spl`, under the kernel lock);
//!   [`sr_disk_hotplug`] takes the target table's lock once per eight volumes and one
//!   volume's state per volume where the C takes none. These are bioctl(8)'s commands and
//!   disk attaches, not I/O (N12's row with softraid's other items).
//! - The boot assembly (B4c): the boot chunks, volumes and disks seen are `Vec`s of values
//!   ([`SrBootChunk`], [`SrBootVolume`], the disks' `dev_t`s), freed with the function; the
//!   chunks found are taken from the end of their vector, as the C's list has the last found
//!   first, so the volumes, their chunks, the duplicate chosen and the key disk found are
//!   the C's. Each insertion is the C's walk to the first greater id, O(n) as the C's list.
//!   A boot chunk keeps its metadata's header by value, validated, where the C copies it into
//!   an allocation of its own; the probe's fake discipline is gone (the metadata functions
//!   take softraid's node, B2), and with it its allocation's message. The disk scan walks
//!   the disk list with `disk_next`, one section of its lock a step (the C's walk is under
//!   the kernel lock), and begins again after each probe, as the C. The function is split
//!   at the C's steps ([`sr_boot_scan`], [`sr_boot_volumes`], [`sr_boot_hotspares`],
//!   [`sr_boot_createraid`]), each with the C's unwind. The boot volume's mask key is
//!   copied into the assembly's buffer, wiped once its `BIOCCREATERAID` returned, and the
//!   static's own is wiped by the attach ([`sr_bootkey_wipe`]), as the C's.
//! - [`sr_map_root`]'s search is [`sr_root_duid`], which reads the volume list under a read
//!   hold of `sc_lock` and each volume's metadata under its rwlock (the C takes neither),
//!   once, at `setroot`.
//! - The attach: `sc_scsibus` is a slot the attach fills and the detach empties
//!   ([`SrSoftc::scsibus`]), since the scsibus's adapter holds the softc; the scsibus gets
//!   [`SrAdapter`] (`saa_adapter`, with `saa_adapter_softc`). The disk layer calls
//!   [`sr_disk_attach`] directly (the C's `softraid_disk_attach` pointer), which does nothing
//!   until [`sr_attach`] sets its flag and after [`sr_detach`] clears it, and `setroot` and
//!   `vfs_shutdown` call [`sr_map_root`] and [`sr_quiesce`] by name, as the C under
//!   `NSOFTRAID` (both nothing before `softraid0` attaches; from N7.1d to part D they were
//!   `fn`s `bsd`'s softraid registered with the disk layer); [`sr_detach`] takes the
//!   sensors' task out of `sc_lock` before it unregisters it. [`sr_match`], [`sr_attach`] and
//!   [`sr_detach`] are [`SoftraidDriver`]'s, generic over the process glue as sd's
//!   (its `Typed` static is in the machine's table); it attaches below
//!   [`Root`], `config_rootfound("softraid")`'s bus of no arguments (N7.14b: the device
//!   tree's one root marker, which mainbus(4) shares; it was `SoftraidRoot` here).
//! - Part D (U204) and N8.3: CRYPTO and RAID 1C implement [`SrDiscipline`] as the others,
//!   and [`sr_discipline_init`] makes them by name (from N7.7f to N8.3 through a factory
//!   `bsd` registered, a bridge). For them the trait's `create` and `assemble` take the
//!   `struct bioc_createraid` writable (crypto writes `bc_opaque_status`, as the C), a
//!   discipline that keeps an optional item finds it again in the volume's list by its type
//!   (the C keeps a pointer to it; crypto's `scr_meta`: `sr_ioctl_installboot` inserts the
//!   boot item at the head, so an index would go stale), and the done callback hands a
//!   discipline's own `sd_scsi_done` the unit's transfer and extension taken out in its
//!   section of the lock ([`ScsiDoneFn`]), so that crypto's decryption runs with no lock and
//!   puts the extension back in one section ([`sr_wu_set_ext`]): the C's `splbio` around
//!   its `sr_scsi_done`, no section more.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::any::Any;
use core::marker::PhantomData;
use core::sync::atomic::{AtomicBool, Ordering};
use core::{mem, ptr, slice};
use sysdefs::base::errno::Errno;
use sysdefs::base::ioccom::iocgroup;
use sysdefs::base::param::{DEV_BSHIFT, DEV_BSIZE, NODEV};
use sysdefs::base::pod::AbiPod;
use sysdefs::base::types::{Daddr, Dev, major};
use sysdefs::dev::biovar::{
    BIO_STATUS_ERROR, BIO_STATUS_SUCCESS, BIOC_CRMAXLEN, BIOC_SCBOOTABLE, BIOC_SCDEVT,
    BIOC_SCFORCE, BIOC_SCNOAUTOASSEMBLE, BIOC_SDHOTSPARE, BIOC_SDINVALID, BIOC_SDOFFLINE,
    BIOC_SDONLINE, BIOC_SDREBUILD, BIOC_SDSCRUB, BIOC_SSHOTSPARE, BIOC_SSOFFLINE,
    BIOC_SSOTHER_UNUSED, BIOC_SSREBUILD, BIOC_SVDEGRADED, BIOC_SVINVALID, BIOC_SVOFFLINE,
    BIOC_SVONLINE, BIOC_SVREBUILD, BIOC_SVSCRUB, BIOCALARM, BIOCBLINK, BIOCCREATERAID,
    BIOCDELETERAID, BIOCDISCIPLINE, BIOCDISK, BIOCINQ, BIOCINSTALLBOOT, BIOCSETSTATE, BIOCVOL, Bio,
    BiocCreateraid, BiocDeleteraid, BiocDiscipline, BiocDisk, BiocInq, BiocInstallboot,
    BiocSetstate, BiocVol,
};
use sysdefs::dev::disklabel::{
    Disklabel, FS_RAID, MAXPARTITIONS, RAW_PART, diskpart, diskunit, dl_getpsize, dl_partnum2name,
    dl_sectoblk, makediskdev,
};
use sysdefs::dev::dkio::{DIOCGCACHE, DIOCGDINFO, DIOCSCACHE};
use sysdefs::dev::sensors::{
    SENSOR_DRIVE, SENSOR_DRIVE_FAIL, SENSOR_DRIVE_ONLINE, SENSOR_DRIVE_PFAIL, SENSOR_DRIVE_REBUILD,
    SENSOR_S_CRIT, SENSOR_S_OK, SENSOR_S_UNKNOWN, SENSOR_S_WARN, SensorStatus,
};
use sysdefs::dev::softraidvar::{
    MD5_DIGEST_LENGTH, SR_BOOT_BLOCKS_OFFSET, SR_BOOT_BLOCKS_SIZE, SR_BOOT_LOADER_OFFSET,
    SR_BOOT_LOADER_SIZE, SR_BOOT_OFFSET, SR_BOOT_SIZE, SR_CRYPTO_MAXKEYBYTES, SR_DATA_OFFSET,
    SR_HOTSPARE_LEVEL, SR_HOTSPARE_VOLID, SR_KEYDISK_LEVEL, SR_MAGIC, SR_MAX_BOOT_DISKS,
    SR_META_DIRTY, SR_META_F_INVALID, SR_META_F_NATIVE, SR_META_OFFSET, SR_META_V3_DATA_OFFSET,
    SR_META_VERSION, SR_OLD_META_OPT_MD5, SR_OLD_META_OPT_OFFSET, SR_OPT_BOOT, SR_UUID_MAX,
    SrMetaBoot, SrMetaOptHdr, SrMetadata, SrUuid,
};
use sysdefs::file::fcntl::{FREAD, FWRITE};

use hal::cpu::intr::{IPL_BIO, IPL_NONE};
use hal::ds::owned::{OwnedList, SecondaryRef};
use hal::ds::pin::project;
use hal::mem::explicit_bzero;
use hal::mem::malloc::{M_NOWAIT, M_WAITOK, MArc, MArray, MBox};
use hal::mem::pod;
use hal::mem::pool::{AnyArc, PR_WAITOK};
use hal::random::arc4random_buf;
use hal::sync::mutex::{Mutexed, MutexedGuard};
use hal::sync::once::OnceStatic;
use hal::sync::sleep::{INFSLP, PRIBIO, PWAIT, curproc_word, tsleep_nsec, wakeup};
use hal::sync::slot::LoanSlot;
use hal::user::{UserPtr, bytes_of, bytes_of_mut, zeroed};
use libkern::string::strlcpy::strlcpy;

use crate::assert::{kassert, kpanic};
use crate::base::idxq::IdxQueue;
use crate::base::prf::{Str, printf, snprintf};
use crate::base::task::{SYSTQ, task_add, task_del, taskq_create, taskq_destroy};
use crate::dev::autoconf::{config_detach, config_found, config_suspend};
use crate::dev::bio::{bio_error, bio_register, bio_status_init};
use crate::dev::device::{
    Aux, CD_COCOVM, DETACH_FORCE, DV_DULL, DVACT_POWERDOWN, DevRef, Devclass, Device, Driver,
    Ident, Match, Root, UnitTable,
};
use crate::dev::disk::{
    DiskRef, blktochr, disk_next, duid_iszero, findblkname, rootduid, set_rootduid,
};
use crate::dev::scsi::scsi_all::{
    INQUIRY, REQUEST_SENSE, SI_EVPD, SID_CmdQue, SID_SCSI2_ALEN, SID_SCSI2_RESPONSE,
    SKEY_HARDWARE_ERROR, SKEY_ILLEGAL_REQUEST, SKEY_NOT_READY, SSD_ERRCODE_CURRENT,
    SSD_ERRCODE_VALID, START_STOP, ScsiGeneric, ScsiInquiry, ScsiInquiryData, ScsiReadCapData,
    ScsiReadCapData16, T_DIRECT, TEST_UNIT_READY,
};
use crate::dev::scsi::scsi_base::{
    scsi_copy_internal_data, scsi_done, scsi_io_get, scsi_io_put, scsi_iopool_init,
};
use crate::dev::scsi::scsi_disk::{
    READ_10, READ_16, READ_CAPACITY, READ_CAPACITY_16, READ_COMMAND, SYNCHRONIZE_CACHE, ScsiRw,
    ScsiRw10, ScsiRw16, WRITE_10, WRITE_16, WRITE_COMMAND,
};
use crate::dev::scsi::scsiconf::{
    _3btol, _4btol, _8btol, _lto4b, _lto8b, IoSource, SCSI_DATA_IN, SCSI_DATA_OUT, SCSI_REV_2,
    SDEV_NO_ADAPTER_TARGET, ScsiAdapter, ScsiIo, ScsiLink, ScsiXfer, ScsibusAttachArgs,
    XS_DRIVER_STUFFUP, XS_NOERROR, XS_SENSE, XsBox, scsi_detach_lun, scsi_get_link, scsi_probe_lun,
    scsiprint,
};
use crate::dev::sensors::{
    sensor_attach_pin, sensor_detach, sensor_task_register_shared, sensor_task_unregister,
    sensordev_deinstall, sensordev_install_pin,
};
use crate::dev::softraid_concat::sr_concat_discipline_init;
use crate::dev::softraid_crypto::sr_crypto_discipline_init;
use crate::dev::softraid_raid0::sr_raid0_discipline_init;
use crate::dev::softraid_raid1::sr_raid1_discipline_init;
use crate::dev::softraid_raid1c::sr_raid1c_discipline_init;
use crate::dev::softraid_raid5::sr_raid5_discipline_init;
use crate::dev::softraid_raid6::sr_raid6_discipline_init;
use crate::dev::softraidvar::{
    Ccb, CcbBuf, CcbData, CcbId, CcbOpaque, Chunk, Discipline, DisciplineKind, HsState, IoChunk,
    Kicks, Printed, SR_CAP_AUTO_ASSEMBLE, SR_CAP_NON_COERCED, SR_CAP_REBUILD, SR_CAP_REDUNDANT,
    SR_CAP_SYSTEM_DISK, SR_CCB_FAILED, SR_CCB_FREE, SR_CCB_INPROGRESS, SR_CCB_OK, SR_MAX_LD,
    SR_MAX_STATES, SR_META_AREA, SR_REBUILD_IO_SIZE, SR_WU_CONSTRUCT, SR_WU_DEFERRED, SR_WU_FREE,
    SR_WU_INPROGRESS, SR_WU_REQUEUE, SR_WU_RESTART, SR_WUF_DISCIPLINE, SR_WUF_REBUILD,
    SR_WUF_REBUILDIOCOMP, SR_WUF_WAKEUP, ScState, SdMeta, SdRef, SdState, Slots, SrBootChunk,
    SrBootVolume, SrMetaArea, SrMetaAreaMut, SrMetaError, SrMetaOpt, SrMetaSaveFn, SrSoftc, SrXfer,
    Workunit, WuId, WuLink, WuQueue, WuXs,
};
use crate::fs::bio::{CACHE, VnodeBufs, biowait};
use crate::fs::buf::{
    B_CALL, B_ERROR, B_PHYS, B_READ, B_WRITE, BUFPL, Buf, BufRef, ByBufhead, Iodone, MAXPHYS,
};
use crate::fs::subr::{bdevvp, cdevvp, vput};
use crate::fs::vnode::{LK_EXCLUSIVE, LK_RETRY, Vnode, vn_lock};
use crate::fs::vops::{Cred, IoBuf, vop_close, vop_ioctl, vop_open, vop_strategy};
use crate::proc::thread;
use crate::proc::{ProcGlue, Thread};
use crate::sched::MAXPRI;
use ::crypto::hash::md5::Md5Ctx;

/// `M_DEVBUF`.
pub(crate) use sysdefs::base::malloc::M_DEVBUF;

/// `SR_META_NOTCLAIMED`: the boot probe found no chunk on the disk.
pub const SR_META_NOTCLAIMED: i32 = 0;

/// `SR_META_CLAIMED`: the boot probe found a chunk.
pub const SR_META_CLAIMED: i32 = 1;

/// The ccbs [`sr_raid_startwu`] takes out of a unit in one section of the state's lock.
const START_BATCH: usize = 16;

/// The rebuild thread's name, `DEVNAME(sc)` of the one softraid.
const SR_THREAD_NAME: &[u8] = b"softraid0";

/// A ccb's buffer token, taken out of the ccb under the state's lock to be started after it.
struct Start {
    /// The ccb.
    c: CcbId,
    /// Its buffer's token.
    tok: BufRef,
}

/// The ccbs of a unit taken in one section of the state's lock ([`sr_raid_startwu`]), and
/// where the next section goes on when the unit has more.
pub struct Starts {
    /// The tokens taken, in the unit's order.
    at: [Option<Start>; START_BATCH],
    /// The unit and its next ccb not taken yet.
    more: Option<(WuId, usize)>,
}

impl Starts {
    /// Nothing taken.
    pub const fn new() -> Self {
        Self {
            at: Self::NONE,
            more: None,
        }
    }

    /// No token (a constant, so that a plan is made in its place, not copied there).
    const NONE: [Option<Start>; START_BATCH] = [const { None }; START_BATCH];
}

impl Default for Starts {
    fn default() -> Self {
        Self::new()
    }
}

/// What [`sr_validate_io`] found wrong with a transfer (`rv = 1`), reported once the state's
/// lock is left.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Invalid {
    /// The volume is offline.
    Offline,
    /// `xs->datalen == 0`: `"illegal block count"`.
    BlockCount {
        /// The caller's name.
        func: &'static str,
        /// `ssd_devname`.
        devname: [u8; 32],
    },
    /// A command length that is not 6, 10 or 16: `"illegal cmdlen"`.
    Cmdlen {
        /// The caller's name.
        func: &'static str,
        /// `ssd_devname`.
        devname: [u8; 32],
    },
    /// Past the volume's end; the sense data is set.
    Range,
}

impl Invalid {
    /// Prints what the C prints for it.
    pub fn report(&self, sd: &Discipline) {
        match self {
            Self::BlockCount { func, devname } => printf(format_args!(
                "{}: {}: illegal block count for {}\n",
                sd.sc().xname(),
                func,
                Str(devname)
            )),
            Self::Cmdlen { func, devname } => printf(format_args!(
                "{}: {}: illegal cmdlen for {}\n",
                sd.sc().xname(),
                func,
                Str(devname)
            )),
            Self::Offline | Self::Range => {}
        }
    }
}

/// Why a step of [`sr_rebuild`] did not run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RebuildStop {
    /// `sd_reb_abort` was set (by `sr_discipline_shutdown`) after the previous step.
    Aborted,
    /// The discipline could not build a transfer: the line to print.
    Failed(&'static str),
}

/// `sr_switch` with `saa_adapter_softc`: softraid's SCSI adapter, the value its scsibus
/// holds. It reaches the volumes through the softc's target table, names the node for the
/// messages (`DEVNAME(sc)`) and hands a volume's bio commands to the bio handler.
pub struct SrAdapter {
    /// `sc`.
    sc: MArc<SrSoftc>,
    /// `sc->sc_dev`.
    dev: DevRef,
    /// `sr_bio_handler` of the process glue the attach was made with.
    bio: SrBioFn,
}

impl SrAdapter {
    /// The adapter of softraid `dev`, whose softc is `sc` (`saa.saa_adapter_softc = sc`).
    pub fn new<G: ProcGlue>(dev: DevRef, sc: MArc<SrSoftc>) -> Self {
        Self {
            sc,
            dev,
            bio: sr_bio_handler::<G>,
        }
    }
}

/// `sr_wu_get`/`sr_wu_put` with their cookie `sd`: a volume's io pool's source, a unit
/// being the opening. It holds the volume, which holds the pool:
/// [`Discipline::take_iopool`] at `sr_discipline_free` breaks the cycle.
pub struct SrIo(SdRef);

/// softraid(4)'s driver (`softraid_ca`, `softraid_cd`) over the process glue `G`; the
/// machine's table has its `Typed` static.
pub struct SoftraidDriver<G>(PhantomData<fn() -> G>);

/// `softraid0`: softraid's node, set once by `sr_attach` (there is one softraid).
pub static SOFTRAID0: OnceStatic<DevRef> = OnceStatic::new();

/// `softraid_disk_attach != NULL` (`subr_disk.c`): set by `sr_attach`, cleared by
/// `sr_detach`; [`sr_disk_attach`] does nothing while it is clear.
static SR_DISK_ATTACH: AtomicBool = AtomicBool::new(false);

/// `softraid_cd`'s units.
static SR_UNITS: UnitTable = UnitTable::new();

/// Element `i` of a discipline's array; `panic(9)` past its end (a unit or ccb index is
/// always one of the discipline's).
fn at<'a, T>(a: &'a mut [T], i: usize, what: &str) -> &'a mut T {
    let n = a.len();
    match a.get_mut(i) {
        Some(e) => e,
        None => kpanic(format_args!("softraid: {what} {i} past the {n} there are")),
    }
}

/// What reads or writes one chunk's metadata area at `SR_META_OFFSET` (the C's
/// `smd_read`/`smd_write` of its one metadata driver: [`sr_meta_native_read`],
/// [`sr_meta_native_write`]).
pub type SrMetaIo<'a> = &'a mut dyn FnMut(Dev, &mut [u8]) -> Result<(), Errno>;

/// `sr_meta_attach`: the chunks' native metadata attached ([`sr_meta_native_attach`]), then
/// the chunks put in the order of their chunk ids. The in-memory metadata is the
/// discipline's own ([`SdMeta`]), so the C's allocations of it (and their failure,
/// `"could not allocate memory for metadata"`) are gone.
///
/// # Errors
///
/// `EIO` when the chunks' metadata cannot be attached (the error is in the softc's status).
pub fn sr_meta_attach<G: ProcGlue>(
    sc: &DevRef,
    ss: &mut ScState,
    m: &mut SdMeta,
    force: bool,
) -> Result<(), Errno> {
    // attach metadata
    sr_meta_native_attach::<G>(sc, ss, m, force)?;

    // Force chunks into correct order now that metadata is attached: the C inserts each chunk
    // after the last one whose id is not greater, which is a stable sort by chunk id.
    m.chunks.sort_by_key(|c| c.meta.scmi().scm_chunk_id);
    Ok(())
}

/// `sr_meta_probe`: the `dt` devices opened as the volume's chunks, in the user's order
/// (`NODEV`: an offline chunk), and the metadata format they share, `SR_META_F_NATIVE`, or
/// `SR_META_F_INVALID`. The chunks made so far stay in `m.chunks` for the caller's unwind
/// (the C's list), each opened one with its vnode.
pub fn sr_meta_probe<G: ProcGlue>(ss: &mut ScState, m: &mut SdMeta, dt: &[Dev]) -> i32 {
    if dt.is_empty() {
        return SR_META_F_INVALID;
    }

    let mut prevf = SR_META_F_INVALID;
    for (d, &dev) in dt.iter().enumerate() {
        // keep disks in user supplied order
        let mut ch = Chunk::new(dev);
        if dev == NODEV {
            ch.meta.scm_status = BIOC_SDOFFLINE as u32;
            // A missing chunk keeps its place as its chunk id (LZ's deviation): the C leaves
            // it 0, so sr_meta_attach's sort moves it behind chunk 0 and sr_meta_read gives
            // every later chunk the next one's metadata (OPENBSD_BUGS).
            ch.meta.scmi_mut().scm_chunk_id = d as u32;
            m.chunks.push(ch);
            continue;
        }
        m.chunks.push(ch);
        let i = m.chunks.len() - 1;

        let devname = sr_meta_getdevname(dev);
        let Ok(Some(vn)) = bdevvp::<G>(dev) else {
            sr_error(ss, format_args!("sr_meta_probe: cannot allocate vnode"));
            return SR_META_F_INVALID;
        };

        // XXX leaving dev open for now; move this to attach and figure out the open/close
        // dance for unwind.
        let found = G::with_curproc(|p| {
            // Every caller runs in a thread (an ioctl, the boot assembly's).
            let Some(p) = p else {
                vput(vn);
                return None;
            };
            if vop_open(vn, FREAD | FWRITE, Cred::NOCRED, p).is_err() {
                vput(vn);
                return None;
            }
            let ch = &mut m.chunks[i];
            strlcpy(&mut ch.devname, &devname);
            ch.vn = Some(&vn.bufs);

            // determine if this is a device we understand
            Some(sr_meta_native_probe(ch, vn, p))
        });
        let Some(found) = found else {
            return SR_META_F_INVALID;
        };
        if found == SR_META_F_INVALID {
            return SR_META_F_INVALID;
        }
        if prevf == SR_META_F_INVALID {
            prevf = found;
        }
        if prevf != found {
            return SR_META_F_INVALID;
        }
    }
    prevf
}

/// `sr_meta_getdevname`: the name of disk partition `dev` (`sd0a`), NUL-terminated; empty
/// when its major has no block device name (the C leaves the caller's buffer as it was).
pub(crate) fn sr_meta_getdevname(dev: Dev) -> [u8; 32] {
    let mut buf = [0u8; 32];
    let Some(name) = findblkname(major(dev) as i32) else {
        return buf;
    };
    let n = snprintf(&mut buf, format_args!("{}{}", Str(name), diskunit(dev)));
    // `%c` of `DL_PARTNUM2NAME(part)`: -1 (a 0xff byte) past the label's partitions.
    let part = dl_partnum2name(diskpart(dev) as usize).unwrap_or(0xff);
    if n + 1 < buf.len() {
        buf[n] = part;
    }
    buf
}

/// `sr_rw`: reads (`B_READ`) or writes (`B_WRITE`) `buf` at block `blkno` of `dev`, at most
/// `MAXPHYS` at a time through a bounce buffer, with a buffer header of its own (the C's
/// `struct buf` on the stack: a `bufpl` item, physio's shape) waited for as `biowait`.
///
/// # Errors
///
/// `EIO` when `dev` has no vnode or a transfer fails (both printed).
pub fn sr_rw<G: ProcGlue>(
    sc: &DevRef,
    dev: Dev,
    buf: &mut [u8],
    mut blkno: Daddr,
    flags: i64,
) -> Result<(), Errno> {
    let dma_bufsize = buf.len().min(MAXPHYS);
    let Some(mut dma_buf) = MArray::new(M_DEVBUF, M_WAITOK, dma_bufsize, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };

    let Ok(Some(vp)) = bdevvp::<G>(dev) else {
        printf(format_args!(
            "{}: sr_rw: failed to allocate vnode\n",
            sc.xname()
        ));
        return Err(Errno::EIO);
    };

    let mut own: OwnedList<ByBufhead> = OwnedList::new();
    let Some(b) = BUFPL.get(PR_WAITOK, Buf::new) else {
        kpanic(format_args!("sr_rw: pool_get"));
    };
    own.push(b);
    let mut r = SecondaryRef::new();
    r.set(own.last());
    let mut tok = BufRef::acquire(&mut CACHE.lock(), r);

    let mut rv = Ok(());
    for piece in buf.chunks_mut(MAXPHYS) {
        let bufsize = piece.len();
        if flags == B_WRITE {
            dma_buf[..bufsize].copy_from_slice(piece);
        }

        // bzero(&b): every member the transfer reads is set afresh (the previous one is
        // done: biowait).
        let bp = tok.buf();
        bp.set_flags(flags | B_PHYS);
        bp.set_proc_addr(curproc_word());
        bp.set_dev(dev);
        bp.set_error(None);
        bp.set_blkno(blkno);
        // A mutable pointer's exposed provenance: a read transfer writes through it (vnd's
        // bounce, a disk's `data_write`), as `bsd`'s `BufLegacy::set_data_ptr` stores it.
        bp.set_data_addr(dma_buf.as_mut_ptr().expose_provenance());
        bp.set_bcount(bufsize as i64);
        bp.set_bufsize(bufsize as i64);
        bp.set_resid(bufsize);
        bp.set_vp_unheld(Some(&vp.bufs));
        if !bp.isset(B_READ) {
            vp.bufs.numoutput_inc();
        }

        let Some(anchor) = tok.counted() else {
            kpanic(format_args!("sr_rw: a driver's buffer"));
        };
        let _ = vop_strategy(vp, IoBuf::Token(tok));
        let (t, _) = biowait(anchor);
        tok = t;

        let bp = tok.buf();
        if bp.isset(B_ERROR) {
            printf(format_args!(
                "{}: I/O error {} on dev {:#x} at block {}\n",
                sc.xname(),
                bp.error().map_or(0, |e| e as i32),
                dev,
                bp.blkno() as u64
            ));
            rv = Err(Errno::EIO);
            break;
        }

        if flags == B_READ {
            piece.copy_from_slice(&dma_buf[..bufsize]);
        }
        blkno += bufsize.div_ceil(DEV_BSIZE) as Daddr;
    }
    // The bounce held the metadata (a key disk's mask key among it): wiped before it is
    // freed (the C's `dma_free` frees it as it is).
    explicit_bzero(&mut dma_buf);

    // done: the header back to the pool, the vnode released.
    tok.buf().set_vp_unheld(None);
    let Some(r) = tok.into_counted(&mut CACHE.lock()) else {
        kpanic(format_args!("sr_rw: a driver's buffer"));
    };
    drop(own.take(r));
    vput(vp);
    rv
}

/// `sr_meta_rw`: reads or writes the metadata area `md` (its first `SR_META_SIZE *
/// DEV_BSIZE` bytes) at `SR_META_OFFSET` of `dev`.
///
/// # Errors
///
/// `EIO`: `md` is shorter than an area (`"invalid metadata pointer"`, the C's `NULL`), or
/// [`sr_rw`]'s error.
pub fn sr_meta_rw<G: ProcGlue>(
    sc: &DevRef,
    dev: Dev,
    md: &mut [u8],
    flags: i64,
) -> Result<(), Errno> {
    let Some(area) = md.get_mut(..SR_META_AREA) else {
        printf(format_args!(
            "{}: sr_meta_rw: invalid metadata pointer\n",
            sc.xname()
        ));
        return Err(Errno::EIO);
    };
    sr_rw::<G>(sc, dev, area, SR_META_OFFSET, flags)
}

/// `sr_meta_clear`: zeroes the metadata on every chunk (a chunk whose write fails keeps its
/// own), and the volume's in memory. The C's `"cannot clear foreign metadata"` cannot
/// happen: softraid has one metadata format.
///
/// # Errors
///
/// `ENOMEM` when the zeroed area cannot be had (never, `M_WAITOK`); the C answers 0.
pub fn sr_meta_clear<G: ProcGlue>(sc: &DevRef, m: &mut SdMeta) -> Result<(), Errno> {
    let Some(mut zero) = MArray::new(M_DEVBUF, M_WAITOK, SR_META_AREA, |_| 0u8) else {
        return Err(Errno::ENOMEM);
    };
    for ch in &mut m.chunks {
        if sr_meta_native_write::<G>(sc, ch.dev, &mut zero).is_err() {
            // XXX mark disk offline
            continue;
        }
        ch.meta = zeroed();
    }
    m.md = zeroed();
    Ok(())
}

/// `sr_meta_init`: a new volume's metadata (`level`, `no_chunk` chunks, a fresh uuid) and
/// its chunks' (in list order, all online), the chunks coerced to the smallest, the sector
/// size the largest of the chunks' and `DEV_BSIZE`.
pub fn sr_meta_init(m: &mut SdMeta, level: u32, no_chunk: u32) {
    let mut max_chunk_sz: u64 = 0;
    let mut min_chunk_sz: u64 = 0;
    let mut secsize = DEV_BSIZE as u32;

    // Initialise volume metadata.
    let vol_flags = m.meta_flags;
    let sm = &mut m.md;
    {
        let i = sm.ssdi_mut();
        i.ssd_magic = SR_MAGIC;
        i.ssd_version = SR_META_VERSION;
        i.ssd_vol_flags = vol_flags;
        i.ssd_volid = 0;
        i.ssd_chunk_no = no_chunk;
        i.ssd_level = level;
        sr_uuid_generate(&mut i.ssd_uuid);
    }
    sm.ssd_data_blkno = SR_DATA_OFFSET as u32;
    sm.ssd_ondisk = 0;
    let uuid = sm.ssdi().ssd_uuid;

    // Initialise chunk metadata and get min/max chunk sizes & secsize.
    for (cid, chunk) in m.chunks.iter_mut().enumerate() {
        let Chunk {
            meta: scm,
            devname,
            size,
            secsize: src_secsize,
            ..
        } = chunk;
        {
            let i = scm.scmi_mut();
            i.scm_size = *size;
            i.scm_chunk_id = cid as u32;
            i.scm_volid = 0;
            strlcpy(&mut i.scm_devname, devname.as_slice());
            i.scm_uuid = uuid;
        }
        scm.scm_status = BIOC_SDONLINE as u32;
        // The C checksums `sizeof(scm_checksum)` bytes from the chunk metadata's start (not
        // its invariant part): kept, it is the on-disk format.
        let sum = sr_checksum(&bytes_of(slice::from_ref(scm))[..MD5_DIGEST_LENGTH]);
        scm.scm_checksum = sum;

        let sz = scm.scmi().scm_size as u64;
        if min_chunk_sz == 0 {
            min_chunk_sz = sz;
        }
        if *src_secsize > secsize {
            secsize = *src_secsize;
        }
        min_chunk_sz = min_chunk_sz.min(sz);
        max_chunk_sz = max_chunk_sz.max(sz);
    }

    m.md.ssdi_mut().ssd_secsize = secsize;

    // Equalize chunk sizes.
    for chunk in &mut m.chunks {
        chunk.meta.scmi_mut().scm_coerced_size = min_chunk_sz as i64;
    }

    m.chunk_minsz = min_chunk_sz as i64;
    m.chunk_maxsz = max_chunk_sz as i64;
}

/// `sr_meta_init_complete`: the volume's SCSI identity: vendor `OPENBSD`, product
/// `SR <discipline>`, revision the metadata version.
pub fn sr_meta_init_complete(sd: &Discipline, m: &mut SdMeta) {
    let i = m.md.ssdi_mut();
    i.ssd_vendor = [0; 8];
    strlcpy(&mut i.ssd_vendor, b"OPENBSD");
    i.ssd_product = [0; 16];
    let _ = snprintf(&mut i.ssd_product, format_args!("SR {}", sd.name()));
    let version = i.ssd_version;
    i.ssd_revision = [0; 4];
    let _ = snprintf(&mut i.ssd_revision, format_args!("{version:03}"));
}

/// `sr_meta_opt_handler`: the optional item `om` no discipline took; only `SR_OPT_BOOT` is
/// known.
///
/// # Errors
///
/// `EINVAL` for any other item: the C panics with its text; here the text is printed as a
/// line and the volume is refused (the user's answer F2, 2026-12-17; OPENBSD_BUGS).
pub fn sr_meta_opt_handler(om: &[u8]) -> Result<(), Errno> {
    let som_type = pod::view::<SrMetaOptHdr>(om, 0).map(|h| h.som_type);
    if som_type != Some(SR_OPT_BOOT) {
        printf(format_args!("unknown optional metadata type\n"));
        return Err(Errno::EINVAL);
    }
    Ok(())
}

/// `sr_meta_save_callback`: the discipline's `sd_meta_save_task` (asked for by a chunk's
/// failure, `sr_set_chunk_state`): the metadata saved dirty, the flush request cleared.
fn sr_meta_save_callback<G: ProcGlue>(owner: &AnyArc) {
    let Some(sd) = owner.clone().downcast_arc::<Discipline>() else {
        kpanic(format_args!("sr_meta_save_callback: not a discipline"));
    };
    if sr_meta_save::<G>(&sd, &mut sd.meta.write(), SR_META_DIRTY).is_err() {
        printf(format_args!("{}: save metadata failed\n", sd.sc().xname()));
    }
    sd.state.lock().must_flush = false;
}

/// `sr_meta_save`: the volume's metadata written with `flags` to every chunk that is not
/// offline ([`sr_meta_save_with`] over [`sr_meta_native_write`]). The caller holds the
/// metadata's lock (`m` is its write guard's).
///
/// # Errors
///
/// `EIO`: no scratch area (printed), or the metadata does not fit one.
pub fn sr_meta_save<G: ProcGlue>(sd: &SdRef, m: &mut SdMeta, flags: u32) -> Result<(), Errno> {
    let sc = sd.sc();
    sr_meta_save_with(sd, m, flags, &mut |dev, area| {
        sr_meta_native_write::<G>(sc, dev, area)
    })
}

/// [`sr_meta_save`] through `smd_write`: the on-disk version bumped, the area built (the
/// header, the chunk table, the optional items with their checksums made) and written to
/// each chunk that is not offline with its chunk id and checksum; a chunk whose write fails
/// is marked offline and the save restarts. Then the discipline synced (a fake unit). The
/// chunks' states are taken from the I/O state first, their home while the volume runs.
///
/// # Errors
///
/// `EIO`: no scratch area (printed), or the metadata does not fit one (the C writes past
/// its scratch area, OPENBSD_BUGS).
pub fn sr_meta_save_with(
    sd: &SdRef,
    m: &mut SdMeta,
    flags: u32,
    smd_write: SrMetaIo<'_>,
) -> Result<(), Errno> {
    {
        let st = sd.state.lock();
        for (ch, io) in m.chunks.iter_mut().zip(st.io.chunks.iter()) {
            ch.meta.scm_status = io.status as u32;
        }
    }

    sr_meta_save_chunks(sd.sc(), m, flags, smd_write, &mut |i| {
        if let Some(io) = sd.state.lock().io.chunks.get_mut(i) {
            io.status = BIOC_SDOFFLINE;
        }
    })?;

    // Every discipline has a sync (the core's by default): a fake unit's, not counted.
    let _ = sd.dis.scsi_sync(sd, None);
    Ok(())
}

/// [`sr_meta_save_with`]'s writes, for softraid `sc`'s volume or hot spare `m`: the on-disk
/// version bumped, the area built and written to each chunk that is not offline; a chunk
/// whose write fails is marked offline in `m`, `offline` is told its index, and the save
/// restarts. The scratch area is wiped before it is freed. A hot spare (`sr_hotspare`'s
/// discipline of its own, whose `sd_scsi_sync` is `NULL`) is saved through this alone.
///
/// # Errors
///
/// `EIO`: no scratch area (printed), or the metadata does not fit one.
pub(crate) fn sr_meta_save_chunks(
    sc: &DevRef,
    m: &mut SdMeta,
    flags: u32,
    smd_write: SrMetaIo<'_>,
    offline: &mut dyn FnMut(usize),
) -> Result<(), Errno> {
    // meta scratchpad
    let Some(mut area) = MArray::new(M_DEVBUF, M_NOWAIT, SR_META_AREA, |_| 0u8) else {
        printf(format_args!(
            "{}: could not allocate metadata scratch area\n",
            sc.xname()
        ));
        return Err(Errno::EIO);
    };
    let rv = sr_meta_save_writes(sc, m, flags, smd_write, offline, &mut area);
    // The area held the optional items in the clear (a key disk's mask key, saved by
    // `sr_crypto_create_key_disk`): wiped before it is freed (the C frees it as it is).
    explicit_bzero(&mut area);
    rv
}

/// [`sr_meta_save_chunks`]'s loop over the scratch area `area`: built, sealed and written
/// to each chunk that is not offline, restarted when a write fails.
fn sr_meta_save_writes(
    sc: &DevRef,
    m: &mut SdMeta,
    flags: u32,
    smd_write: SrMetaIo<'_>,
    offline: &mut dyn FnMut(usize),
    area: &mut [u8],
) -> Result<(), Errno> {
    let chunk_no = (m.md.ssdi().ssd_chunk_no as usize).min(m.chunks.len());

    // from here on out metadata is updated
    'restart: loop {
        m.md.ssd_ondisk = m.md.ssd_ondisk.wrapping_add(1);
        m.md.ssd_meta_flags = flags;
        sr_meta_save_area(m, area).map_err(|_| Errno::EIO)?;

        for i in 0..chunk_no {
            // skip disks that are offline
            if m.chunks[i].meta.scm_status == BIOC_SDOFFLINE as u32 {
                continue;
            }

            // calculate metadata checksum for correct chunk
            sr_meta_seal(area, i).map_err(|_| Errno::EIO)?;

            // translate and write to disk
            if smd_write(m.chunks[i].dev, area).is_err() {
                printf(format_args!(
                    "{}: could not write metadata to {}\n",
                    sc.xname(),
                    Str(&m.chunks[i].devname)
                ));
                // restart the meta write
                m.chunks[i].meta.scm_status = BIOC_SDOFFLINE as u32;
                offline(i);
                // XXX recalculate volume status
                continue 'restart;
            }
        }
        break;
    }
    Ok(())
}

/// The area `sr_meta_save` writes: `m`'s header, its first `ssd_chunk_no` chunks'
/// metadata (a chunk the volume does not have is left as it was), and its optional items in
/// list order, each with its checksum made (in `m` too, as the C).
pub fn sr_meta_save_area(m: &mut SdMeta, area: &mut [u8]) -> Result<(), SrMetaError> {
    let chunk_no = m.md.ssdi().ssd_chunk_no as usize;
    let mut a = SrMetaAreaMut::new(area)?;
    *a.header_mut()? = m.md;

    // Chunk metadata.
    for (i, ch) in m.chunks.iter().enumerate().take(chunk_no) {
        *a.chunk_at_mut(i)? = ch.meta;
    }

    // Optional metadata.
    let opt = a.opt_area_mut()?;
    let mut off = 0usize;
    for om in &mut m.opt {
        let len = sr_meta_opt_seal(om)?;
        let end = off.checked_add(len).ok_or(SrMetaError::OptPastEnd)?;
        let Some(dst) = opt.get_mut(off..end) else {
            return Err(SrMetaError::OptPastEnd);
        };
        dst.copy_from_slice(&om[..len]);
        off = end;
    }
    Ok(())
}

/// An optional item's checksum made over its `som_length` bytes, the checksum field zeroed
/// first; its length answered.
fn sr_meta_opt_seal(om: &mut [u8]) -> Result<usize, SrMetaError> {
    let Some(hdr) = pod::view_mut::<SrMetaOptHdr>(om, 0) else {
        return Err(SrMetaError::OptPastEnd);
    };
    let len = hdr.som_length as usize;
    hdr.som_checksum = [0; MD5_DIGEST_LENGTH];
    let Some(item) = om.get(..len) else {
        return Err(SrMetaError::OptPastEnd);
    };
    let sum = sr_checksum(item);
    if let Some(hdr) = pod::view_mut::<SrMetaOptHdr>(om, 0) {
        hdr.som_checksum = sum;
    }
    Ok(len)
}

/// The area's header made chunk `i`'s: its chunk id, then the checksum of its invariant
/// part.
fn sr_meta_seal(area: &mut [u8], i: usize) -> Result<(), SrMetaError> {
    let Some(hdr) = pod::view_mut::<SrMetadata>(area, 0) else {
        return Err(SrMetaError::Short);
    };
    hdr.ssdi_mut().ssd_chunk_id = i as u32;
    let sum = sr_checksum(bytes_of(slice::from_ref(hdr.ssdi())));
    hdr.ssd_checksum = sum;
    Ok(())
}

/// `sr_meta_read`: [`sr_meta_read_with`] over [`sr_meta_native_read`].
pub fn sr_meta_read<G: ProcGlue>(sc: &DevRef, ss: &mut ScState, m: &mut SdMeta) -> i32 {
    sr_meta_read_with(sc, ss, m, &mut |dev, area| {
        sr_meta_native_read::<G>(sc, dev, area)
    })
}

/// `sr_meta_read` through `smd_read`: each chunk that is not offline read and validated; the
/// first one's header and optional items become the volume's, and each chunk takes its own
/// entry of the chunk table (by its place among the chunks: an offline or unreadable chunk
/// counts, one without softraid's magic does not, as the C). Answers the chunks with
/// metadata, or -1 for corrupt metadata on one of them: an invalid header, an optional item
/// refused, or a chunk entry outside the table. The area is wiped before it is freed.
pub fn sr_meta_read_with(
    sc: &DevRef,
    ss: &mut ScState,
    m: &mut SdMeta,
    smd_read: SrMetaIo<'_>,
) -> i32 {
    let Some(mut sm) = MArray::new(M_DEVBUF, M_WAITOK, SR_META_AREA, |_| 0u8) else {
        return 0;
    };
    let no_disk = sr_meta_read_chunks(sc, ss, m, smd_read, &mut sm);
    // The area held the first chunk's optional items in the clear (a key disk's mask key):
    // wiped before it is freed (the C frees it as it is).
    explicit_bzero(&mut sm);
    no_disk
}

/// [`sr_meta_read_with`]'s loop over the chunks, each read into the area `sm`.
fn sr_meta_read_chunks(
    sc: &DevRef,
    ss: &mut ScState,
    m: &mut SdMeta,
    smd_read: SrMetaIo<'_>,
    sm: &mut [u8],
) -> i32 {
    let mut no_disk = 0;
    let mut got_meta = false;
    let mut cp = 0usize;

    for idx in 0..m.chunks.len() {
        let dev = m.chunks[idx].dev;
        // skip disks that are offline
        if m.chunks[idx].meta.scm_status == BIOC_SDOFFLINE as u32 {
            cp += 1; // adjust chunk pointer to match failure
            continue;
        }
        if smd_read(dev, &mut *sm).is_err() {
            // read and translate
            // XXX mark chunk offline, elsewhere!!
            m.chunks[idx].meta.scm_status = BIOC_SDOFFLINE as u32;
            cp += 1; // adjust chunk pointer to match failure
            continue;
        }

        let Some(hdr) = pod::view_mut::<SrMetadata>(sm, 0) else {
            return -1;
        };
        if hdr.ssdi().ssd_magic != SR_MAGIC {
            continue;
        }

        // validate metadata
        if sr_meta_validate(ss, dev, hdr).is_err() {
            return -1;
        }
        let hdr = *hdr;

        // assume first chunk contains metadata
        if !got_meta {
            if sr_meta_opt_load(sc, sm, &mut m.opt).is_err() {
                return -1;
            }
            m.md = hdr;
            got_meta = true;
        }

        match SrMetaArea::new(sm).and_then(|a| a.chunk_at(cp)) {
            Ok(c) => m.chunks[idx].meta = *c,
            Err(_) => return -1,
        }

        no_disk += 1;
        cp += 1;
    }

    no_disk
}

/// `sr_meta_opt_load`: the optional items of area `sm` (after its chunk table), each put at
/// the head of `som` (the C's `SLIST_INSERT_HEAD`, so `som` holds them in reverse), an old
/// fixed-length item converted to its type's item. Nothing is added unless every item loads;
/// the items loaded before a refused one, and the refused one, are wiped before they are freed
/// (a key disk's `SR_OPT_KEYDISK` item holds its mask key in the clear).
///
/// # Errors
///
/// - An item whose checksum is wrong, or an old item of a type the C does not know: the C
///   panics with its text; here the text is printed and the item refused (the user's
///   answer F2, 2026-12-17).
/// - An item shorter than its header, or a table or an item past the area's end: refused
///   (the C reads or writes past its buffers, OPENBSD_BUGS).
pub(crate) fn sr_meta_opt_load(
    sc: &DevRef,
    sm: &[u8],
    som: &mut Vec<MArray<u8>>,
) -> Result<(), SrMetaError> {
    let area = SrMetaArea::new(sm)?;
    let mut loaded = Vec::new();
    if let Err(e) = sr_meta_opt_load_items(sc, &area, &mut loaded) {
        // The C keeps what it loaded; refused here, the items go, wiped first.
        sr_meta_opt_wipe(&mut loaded);
        return Err(e);
    }

    for om in loaded {
        som.insert(0, om);
    }
    Ok(())
}

/// [`sr_meta_opt_load`]'s loop: each optional item of `area` copied into `loaded`, in the
/// area's order. An item refused for its checksum is wiped before it is freed.
fn sr_meta_opt_load_items(
    sc: &DevRef,
    area: &SrMetaArea<'_>,
    loaded: &mut Vec<MArray<u8>>,
) -> Result<(), SrMetaError> {
    let hl = size_of::<SrMetaOptHdr>();

    // Process optional metadata.
    for opt in area.opt_iter() {
        let opt = opt?;
        let om = match opt {
            SrMetaOpt::Old { hdr, record } => {
                // Load old fixed length optional metadata. Validate checksum.
                let (body, stored) = record.split_at(SR_OLD_META_OPT_MD5);
                if sr_checksum(body) != stored {
                    printf(format_args!(
                        "{}: invalid optional metadata checksum\n",
                        sc.xname()
                    ));
                    return Err(SrMetaError::OptChecksum);
                }

                // Determine correct length.
                let len = match opt.loaded_length() {
                    Ok(len) => len,
                    Err(e) => {
                        let som_type = hdr.som_type;
                        printf(format_args!(
                            "unknown old optional metadata type {som_type}\n"
                        ));
                        return Err(e);
                    }
                };
                let Some(src) =
                    record.get(SR_OLD_META_OPT_OFFSET..SR_OLD_META_OPT_OFFSET + len - hl)
                else {
                    return Err(SrMetaError::OptPastEnd);
                };
                let Some(mut om) = MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0u8) else {
                    return Err(SrMetaError::OptPastEnd);
                };
                om[hl..].copy_from_slice(src);
                if let Some(h) = pod::view_mut::<SrMetaOptHdr>(&mut om, 0) {
                    h.som_type = hdr.som_type;
                    h.som_length = len as u32;
                }
                om
            }
            SrMetaOpt::Var { item, .. } => {
                // Load variable length optional metadata.
                let Some(mut om) = MArray::new(M_DEVBUF, M_WAITOK, item.len(), |_| 0u8) else {
                    return Err(SrMetaError::OptPastEnd);
                };
                om.copy_from_slice(item);

                // Validate checksum.
                let checksum = pod::view::<SrMetaOptHdr>(&om, 0).map(|h| h.som_checksum);
                let sealed = sr_meta_opt_seal(&mut om);
                let sum = pod::view::<SrMetaOptHdr>(&om, 0).map(|h| h.som_checksum);
                if let Err(e) = sealed {
                    explicit_bzero(&mut om);
                    return Err(e);
                }
                if checksum != sum {
                    printf(format_args!(
                        "{}: invalid optional metadata checksum\n",
                        sc.xname()
                    ));
                    explicit_bzero(&mut om);
                    return Err(SrMetaError::OptChecksum);
                }
                om
            }
        };
        loaded.push(om);
    }
    Ok(())
}

/// Optional items `opt` wiped in place: each may be a key disk's `SR_OPT_KEYDISK` item, whose
/// mask key is in the clear (the C frees them as they are, `OPENBSD_BUGS`).
fn sr_meta_opt_wipe(opt: &mut [MArray<u8>]) {
    for om in opt {
        explicit_bzero(om);
    }
}

/// `sr_meta_validate`: the header `sm` read from `dev` checked (softraid's magic, the
/// checksum of its invariant part) and brought from versions 3 to 5 up to the current one.
///
/// # Errors
///
/// `EIO`, with the error in the softc's status.
pub(crate) fn sr_meta_validate(
    ss: &mut ScState,
    dev: Dev,
    sm: &mut SrMetadata,
) -> Result<(), Errno> {
    let devname = sr_meta_getdevname(dev);

    // All metadata is native (softraid has one format, so the C's translation of foreign
    // metadata and its "invalid foreign metadata" cannot happen).
    if sm.ssdi().ssd_magic != SR_MAGIC {
        sr_error(ss, format_args!("not valid softraid metadata"));
        return Err(Errno::EIO);
    }

    // Verify metadata checksum.
    if sr_checksum(bytes_of(slice::from_ref(sm.ssdi()))) != sm.ssd_checksum {
        sr_error(ss, format_args!("invalid metadata checksum"));
        return Err(Errno::EIO);
    }

    // Handle changes between versions.
    match sm.ssdi().ssd_version {
        3 => {
            // Version 3 - update metadata version and fix up data blkno value since this did
            // not exist in version 3.
            if sm.ssd_data_blkno == 0 {
                sm.ssd_data_blkno = SR_META_V3_DATA_OFFSET as u32;
            }
            sm.ssdi_mut().ssd_secsize = DEV_BSIZE as u32;
        }
        4 => {
            // Version 4 - original metadata format did not store data blkno so fix this up if
            // necessary.
            if sm.ssd_data_blkno == 0 {
                sm.ssd_data_blkno = SR_DATA_OFFSET as u32;
            }
            sm.ssdi_mut().ssd_secsize = DEV_BSIZE as u32;
        }
        5 => {
            // Version 5 - variable length optional metadata. Migration from earlier fixed
            // length optional metadata is handled in sr_meta_read().
            sm.ssdi_mut().ssd_secsize = DEV_BSIZE as u32;
        }
        SR_META_VERSION => {
            // Version 6 - store & report a sector size.
        }
        v => {
            sr_error(
                ss,
                format_args!(
                    "cannot read metadata version {} on {}, expected version {} or earlier",
                    v,
                    Str(&devname),
                    SR_META_VERSION
                ),
            );
            return Err(Errno::EIO);
        }
    }

    // Update version number and revision string.
    let i = sm.ssdi_mut();
    i.ssd_version = SR_META_VERSION;
    i.ssd_revision = [0; 4];
    let _ = snprintf(&mut i.ssd_revision, format_args!("{SR_META_VERSION:03}"));

    // we have meta data on disk
    Ok(())
}

/// `sr_meta_native_bootprobe`: the disklabel of the disk `devno` is on read through its raw
/// partition's character device (no complaint from a removable disk without its medium),
/// then each `RAID` partition's native metadata read and validated; each partition whose
/// metadata is valid is pushed on `bch` as a boot chunk. Called under `sc_lock` (`ss`),
/// whose status takes the messages. Answers [`SR_META_CLAIMED`] when it found one.
pub fn sr_meta_native_bootprobe<G: ProcGlue>(
    sc: &DevRef,
    ss: &mut ScState,
    devno: Dev,
    bch: &mut Vec<SrBootChunk>,
) -> i32 {
    let mut rv = SR_META_NOTCLAIMED;

    // Use character raw device to avoid SCSI complaints about missing media on removable
    // media devices.
    let chrdev = blktochr::<G>(devno);
    let rawdev = makediskdev(major(chrdev), diskunit(devno), RAW_PART);
    let Ok(Some(vn)) = cdevvp::<G>(rawdev) else {
        sr_error(
            ss,
            format_args!("sr_meta_native_bootprobe: cannot allocate vnode"),
        );
        return rv;
    };

    G::with_curproc(|p| {
        // The attach runs in a thread (proc0's at autoconfiguration).
        let Some(p) = p else {
            vput(vn);
            return rv;
        };

        // open device
        if vop_open(vn, FREAD, Cred::NOCRED, p).is_err() {
            vput(vn);
            return rv;
        }

        // get disklabel
        let Some(label) = sr_getlabel(vn, p) else {
            let _ = vop_close(vn, FREAD, Cred::NOCRED, Some(p));
            vput(vn);
            return rv;
        };

        // we are done, close device
        if vop_close(vn, FREAD, Cred::NOCRED, Some(p)).is_err() {
            vput(vn);
            return rv;
        }
        vput(vn);

        let Some(mut md) = MArray::new(M_DEVBUF, M_NOWAIT, SR_META_AREA, |_| 0u8) else {
            sr_error(ss, format_args!("not enough memory for metadata buffer"));
            return rv;
        };

        // A partition opened here is closed again whatever it holds.
        let close = |vn: &'static Vnode<G>| {
            let _ = vop_close(vn, FREAD, Cred::NOCRED, Some(p));
            vput(vn);
        };
        for (i, pp) in label.d_partitions.iter().enumerate().take(MAXPARTITIONS) {
            if pp.p_fstype != FS_RAID {
                continue;
            }

            // open partition
            let rawdev = makediskdev(major(devno), diskunit(devno), i as u32);
            let Ok(Some(vn)) = bdevvp::<G>(rawdev) else {
                sr_error(
                    ss,
                    format_args!("sr_meta_native_bootprobe: cannot allocate vnode for partition"),
                );
                break;
            };
            if vop_open(vn, FREAD, Cred::NOCRED, p).is_err() {
                vput(vn);
                continue;
            }

            if sr_meta_native_read::<G>(sc, rawdev, &mut md).is_err() {
                sr_error(
                    ss,
                    format_args!("native bootprobe could not read native metadata"),
                );
                close(vn);
                continue;
            }

            // are we a softraid partition? (The header is copied out of the area: a boot
            // chunk keeps the header alone, which the validation updates.)
            let Ok(area) = SrMetaArea::new(&md) else {
                close(vn);
                continue;
            };
            let mut sm = *area.header();
            if sm.ssdi().ssd_magic != SR_MAGIC {
                close(vn);
                continue;
            }

            if sr_meta_validate(ss, rawdev, &mut sm).is_ok() {
                bch.push(SrBootChunk {
                    md: sm,
                    mm: rawdev,
                    chunk_id: 0,
                });
                rv = SR_META_CLAIMED;
            }

            // we are done, close partition
            close(vn);
        }
        // The area held each partition's metadata, a key disk's mask key among it: wiped
        // before it is freed (the C frees it as it is).
        explicit_bzero(&mut md);
        rv
    })
}

/// `sr_boot_assembly`: the chunks on every `sd` and `wd` disk gathered into volumes, the
/// hot spares among them added to softraid's, and every other volume assembled through
/// `BIOCCREATERAID` (the crypto one machdep booted from with its mask key). Answers the
/// volumes it tried; 0 when it ran out of memory first (the C's `goto unwind`).
pub fn sr_boot_assembly<G: ProcGlue>(dev: &DevRef, sc: &SrSoftc) -> i32 {
    let mut rv = 0;

    let Some(bch) = sr_boot_scan::<G>(dev, sc) else {
        return rv;
    };

    // Create a list of volumes and associate chunks with each volume.
    let Some((mut bvh, kdh)) = sr_boot_volumes(dev, bch) else {
        return rv;
    };

    // Allocate memory for device and ondisk version arrays.
    let n = BIOC_CRMAXLEN as usize;
    let mut devs: Vec<Dev> = Vec::new();
    if devs.try_reserve_exact(n).is_err() {
        printf(format_args!(
            "{}: failed to allocate device array\n",
            dev.xname()
        ));
        return rv;
    }
    devs.resize(n, NODEV);
    let mut ondisk: Vec<u64> = Vec::new();
    if ondisk.try_reserve_exact(n).is_err() {
        printf(format_args!(
            "{}: failed to allocate ondisk array\n",
            dev.xname()
        ));
        return rv;
    }
    ondisk.resize(n, 0);

    // Assemble hotspare "volumes".
    if sr_boot_hotspares(dev, sc, &bvh).is_err() {
        return rv;
    }

    // Assemble RAID volumes.
    let boot = sr_bootuuid();
    for bv in &mut bvh {
        let Some(mut bcr) = sr_boot_createraid(dev, bv, &kdh, &boot, &mut devs, &mut ondisk) else {
            continue;
        };

        // The key of the crypto volume machdep booted from, in a copy wiped after it.
        let mut key = [0u8; SR_CRYPTO_MAXKEYBYTES];
        let keyed = (bv.level == u32::from(b'C') || bv.level == 0x1C) && boot == bv.uuid;
        if keyed {
            sr_bootkey_copy(&mut key);
        }

        {
            let mut ss = sc.lock.write();
            bio_status_init(&mut ss.status, dev);
            let _ = sr_ioctl_createraid::<G>(
                dev,
                sc,
                &mut ss,
                &mut bcr,
                Some((&devs[..], keyed.then_some(&key[..]))),
            );
        }
        explicit_bzero(&mut key);

        rv += 1;
    }

    // done with metadata
    rv
}

/// `sr_boot_assembly`'s disk scan: every attached disk looked at once, the `sd` and `wd`
/// ones probed for native chunks under `sc_lock` ([`sr_meta_native_bootprobe`]) and the
/// scan begun again after each probe (the probe sleeps), as the C. The chunks come back in
/// the order they were found; `None` when the list of the disks seen cannot grow (the C's
/// `goto unwind`, with no message).
fn sr_boot_scan<G: ProcGlue>(dev: &DevRef, sc: &SrSoftc) -> Option<Vec<SrBootChunk>> {
    let mut sdklist: Vec<Dev> = Vec::new();
    let mut bch = Vec::new();

    let mut next = disk_next(None);
    while let Some(dk) = next {
        // See if this disk has been checked.
        let devno = dk.devno();
        if devno == NODEV || sdklist.contains(&devno) {
            next = disk_next(Some(&dk));
            continue;
        }

        // Add this disk to the list that we've checked.
        sdklist.try_reserve(1).ok()?;
        sdklist.push(devno);

        // Only check sd(4) and wd(4) devices.
        let name = dk.name();
        if !name.starts_with(b"sd") && !name.starts_with(b"wd") {
            next = disk_next(Some(&dk));
            continue;
        }

        // native softraid uses partitions
        {
            let mut ss = sc.lock.write();
            bio_status_init(&mut ss.status, dev);
            sr_meta_native_bootprobe::<G>(dev, &mut ss, devno, &mut bch);
        }

        // probe non-native disks if native failed.

        // Restart scan since we may have slept.
        next = disk_next(None);
    }
    Some(bch)
}

/// `sr_boot_assembly`'s grouping: the chunks `bch` found (in that order) gathered into
/// volumes by uuid, the volumes by volume id and each volume's chunks by chunk id, each
/// after those of its id taken before it; the key disks apart, in the order taken. The C's
/// list of chunks has the last found first, so they are taken from the end. `None` when a
/// volume cannot be allocated (the C's `goto unwind`).
fn sr_boot_volumes(
    dev: &Device,
    mut bch: Vec<SrBootChunk>,
) -> Option<(Vec<SrBootVolume>, Vec<SrBootChunk>)> {
    let mut bvh: Vec<SrBootVolume> = Vec::new();
    let mut kdh: Vec<SrBootChunk> = Vec::new();

    while let Some(mut bc) = bch.pop() {
        let i = *bc.md.ssdi();
        bc.chunk_id = i.ssd_chunk_id;

        // Handle key disks separately.
        if i.ssd_level == SR_KEYDISK_LEVEL {
            kdh.push(bc);
            continue;
        }

        let at = if let Some(at) = bvh.iter().position(|bv| bv.uuid == i.ssd_uuid) {
            at
        } else {
            if bvh.try_reserve(1).is_err() {
                printf(format_args!(
                    "{}: failed to allocate boot volume\n",
                    dev.xname()
                ));
                return None;
            }
            // Maintain volume order.
            let at = bvh
                .iter()
                .position(|bv1| bv1.volid > i.ssd_volid)
                .unwrap_or(bvh.len());
            bvh.insert(
                at,
                SrBootVolume {
                    uuid: i.ssd_uuid,
                    level: i.ssd_level,
                    volid: i.ssd_volid,
                    chunk_no: i.ssd_chunk_no,
                    flags: i.ssd_vol_flags,
                    chunks_found: 0,
                    chunks: Vec::new(),
                },
            );
            at
        };
        let bv = &mut bvh[at];

        // Maintain chunk order.
        let c = bv
            .chunks
            .iter()
            .position(|bc1| bc1.chunk_id > bc.chunk_id)
            .unwrap_or(bv.chunks.len());
        bv.chunks.insert(c, bc);

        bv.chunks_found = bv.chunks_found.wrapping_add(1);
    }
    Some((bvh, kdh))
}

/// `sr_boot_assembly`'s hot spares: each volume of `bvh` that is a hot spare (its level
/// `SR_HOTSPARE_LEVEL`, one chunk) appended to softraid's spares as `sr_hotspare` makes
/// one, its metadata the chunk's header's. `Err` when the list cannot grow (the C's
/// `goto unwind` after its message).
fn sr_boot_hotspares(dev: &DevRef, sc: &SrSoftc, bvh: &[SrBootVolume]) -> Result<(), ()> {
    for bv in bvh {
        // Check if this is a hotspare "volume".
        if bv.level != SR_HOTSPARE_LEVEL || bv.chunk_no != 1 {
            continue;
        }

        // A volume exists for the chunk that made it.
        let Some(bc) = bv.chunks.first() else {
            continue;
        };

        // Create hotspare chunk metadata.
        let i = bc.md.ssdi();
        let devname = sr_meta_getdevname(bc.mm);
        let mut hotspare = Chunk::new(bc.mm);
        strlcpy(&mut hotspare.devname, &devname);
        hotspare.size = i.ssd_size;

        let hm = &mut hotspare.meta;
        {
            let s = hm.scmi_mut();
            s.scm_volid = SR_HOTSPARE_VOLID;
            s.scm_chunk_id = 0;
            s.scm_size = i.ssd_size;
            s.scm_coerced_size = i.ssd_size;
            strlcpy(&mut s.scm_devname, &devname);
            s.scm_uuid = i.ssd_uuid;
        }
        hm.scm_checksum = sr_checksum(bytes_of(slice::from_ref(hm.scmi())));
        hm.scm_status = BIOC_SDHOTSPARE as u32;

        // Add chunk to hotspare list.
        let mut hs = sc.hs_lock.write();
        if hs.list.try_reserve(1).is_err() {
            drop(hs);
            printf(format_args!(
                "{}: failed to allocate hotspare\n",
                dev.xname()
            ));
            return Err(());
        }
        hs.list.push(hotspare);
        hs.no += 1;
    }
    Ok(())
}

/// `sr_boot_assembly`'s `bioc_createraid` for volume `bv`: its device list in `devs` (by
/// chunk id, the newest copy of a chunk found twice), its key disk from `kdh` for a crypto
/// volume, its level and flags. `None` for a hot spare "volume", or one that does not
/// assemble at boot and is not the volume machdep booted from (`boot`). A chunk id past
/// the arrays is ignored (the C writes past them).
fn sr_boot_createraid(
    dev: &Device,
    bv: &mut SrBootVolume,
    kdh: &[SrBootChunk],
    boot: &SrUuid,
    devs: &mut [Dev],
    ondisk: &mut [u64],
) -> Option<BiocCreateraid> {
    let mut bcr: BiocCreateraid = zeroed();

    // Check if this is a hotspare "volume".
    if bv.level == SR_HOTSPARE_LEVEL && bv.chunk_no == 1 {
        return None;
    }

    // Skip volumes that are marked as no auto assemble, unless this was the volume which we
    // actually booted from.
    if *boot != bv.uuid && bv.flags & BIOC_SCNOAUTOASSEMBLE != 0 {
        return None;
    }

    // If this is a crypto volume, try to find a matching key disk... (The C's list of key
    // disks has the last taken first and keeps its last match: the first taken here.)
    bcr.bc_key_disk = NODEV;
    if (bv.level == u32::from(b'C') || bv.level == 0x1C)
        && let Some(kd) = kdh.iter().find(|bc| bc.md.ssdi().ssd_uuid == bv.uuid)
    {
        bcr.bc_key_disk = kd.mm;
    }

    devs.fill(NODEV); // mark device as illegal
    ondisk.fill(0);

    for bc in &bv.chunks {
        let id = bc.chunk_id as usize;
        let (Some(&d), Some(&v)) = (devs.get(id), ondisk.get(id)) else {
            continue;
        };
        if d != NODEV {
            bv.chunks_found = bv.chunks_found.wrapping_sub(1);
            let devname = sr_meta_getdevname(bc.mm);
            printf(format_args!(
                "{}: found duplicate chunk {} for volume {} on device {}\n",
                dev.xname(),
                bc.chunk_id,
                bv.volid,
                Str(&devname)
            ));
        }

        let version = bc.md.ssd_ondisk;
        if d == NODEV || version > v {
            devs[id] = bc.mm;
            ondisk[id] = version;
        }
    }

    if bv.chunk_no != bv.chunks_found {
        printf(format_args!(
            "{}: not all chunks were provided; attempting to bring volume {} online\n",
            dev.xname(),
            bv.volid as i32
        ));
    }

    bcr.bc_level = bv.level as u16;
    bcr.bc_dev_list_len = (u64::from(bv.chunk_no) * size_of::<Dev>() as u64) as u16;
    bcr.bc_flags = BIOC_SCDEVT | (bv.flags & BIOC_SCNOAUTOASSEMBLE);
    Some(bcr)
}

/// `sr_map_root`: the root disk named by the DUID of a chunk of a bootable volume
/// (`sbm_boot_duid`) becomes the volume's own (`sbm_root_duid`) in `rootduid`.
pub fn sr_map_root() {
    let Some(dev) = SOFTRAID0.get() else {
        return;
    };

    let root = rootduid();
    if duid_iszero(&root) {
        return;
    }

    if let Some(duid) = sr_root_duid(&sr_softc(dev), &root) {
        set_rootduid(duid);
    }
}

/// `sr_map_root`'s search: the `sbm_root_duid` of the first boot item, volume by volume,
/// that lists `root` among its `sbm_boot_duid`; the volume list under a read hold of
/// `sc_lock` and each volume's metadata under its own (the C takes neither). A boot item
/// shorter than `struct sr_meta_boot` is passed over (the C reads past it).
pub fn sr_root_duid(sc: &SrSoftc, root: &[u8; 8]) -> Option<[u8; 8]> {
    let ss = sc.lock.read();
    for sd in &ss.dis_list {
        let m = sd.meta.read();
        for om in &m.opt {
            if pod::view::<SrMetaOptHdr>(om, 0).map(|h| h.som_type) != Some(SR_OPT_BOOT) {
                continue;
            }
            let Some(sbm) = pod::view::<SrMetaBoot>(om, 0) else {
                continue;
            };
            let boot = sbm.sbm_boot_duid;
            if boot.iter().any(|duid| duid == root) {
                return Some(sbm.sbm_root_duid);
            }
        }
    }
    None
}

/// `sr_meta_native_probe`: chunk `ch`'s partition (opened as `vn`) checked through its
/// disklabel: of type RAID, larger than the softraid header and at most `INT64_MAX` blocks
/// of data; its size, sector size and disklabel UID recorded. Answers `SR_META_F_NATIVE` or
/// `SR_META_F_INVALID`.
pub fn sr_meta_native_probe<G: ProcGlue>(
    ch: &mut Chunk,
    vn: &'static Vnode<G>,
    p: &Thread<G>,
) -> i32 {
    let part = diskpart(ch.dev) as usize;
    let Some(mut label) = MBox::new(M_DEVBUF, M_WAITOK, zeroed::<Disklabel>()) else {
        return SR_META_F_INVALID;
    };

    // get disklabel
    if vop_ioctl(
        vn,
        DIOCGDINFO,
        bytes_of_mut(slice::from_mut(&mut *label)),
        FREAD,
        Cred::NOCRED,
        p,
    )
    .is_err()
    {
        return SR_META_F_INVALID;
    }
    ch.duid = label.d_uid;

    // make sure the partition is of the right type
    let Some(pp) = label.d_partitions.get(part) else {
        return SR_META_F_INVALID;
    };
    if pp.p_fstype != FS_RAID {
        return SR_META_F_INVALID;
    }

    let size = dl_sectoblk(&label, dl_getpsize(pp));
    if size <= SR_DATA_OFFSET as u64 {
        return SR_META_F_INVALID;
    }
    // partition too large
    let Ok(size) = i64::try_from(size - SR_DATA_OFFSET as u64) else {
        return SR_META_F_INVALID;
    };
    ch.size = size;
    ch.secsize = label.d_secsize;
    SR_META_F_NATIVE
}

/// `sr_meta_native_attach`: [`sr_meta_native_attach_with`] over [`sr_meta_native_read`].
///
/// # Errors
///
/// [`sr_meta_native_attach_with`]'s.
pub fn sr_meta_native_attach<G: ProcGlue>(
    sc: &DevRef,
    ss: &mut ScState,
    m: &mut SdMeta,
    force: bool,
) -> Result<(), Errno> {
    sr_meta_native_attach_with(ss, m, force, &mut |dev, md| {
        sr_meta_native_read::<G>(sc, dev, md)
    })
}

/// `sr_meta_native_attach` through `smd_read`: every chunk's native metadata read (a
/// missing chunk skipped); each one with softraid's magic takes its chunk id from it, and
/// all of them must be of one volume; a mix of softraid and other chunks is refused unless
/// `force`. When their on-disk versions differ, each chunk is read again and the ones
/// with an older version, or whose second read fails, are marked offline; a missing chunk
/// is offline already ([`sr_meta_probe`]) and is passed over (the C panics on it and
/// judges a chunk whose second read failed by the previous chunk's buffer;
/// `OPENBSD_BUGS`). The area is wiped before it is freed.
///
/// # Errors
///
/// `EIO`, with the error in the softc's status.
pub fn sr_meta_native_attach_with(
    ss: &mut ScState,
    m: &mut SdMeta,
    force: bool,
    smd_read: SrMetaIo<'_>,
) -> Result<(), Errno> {
    let Some(mut md) = MArray::new(M_DEVBUF, M_NOWAIT, SR_META_AREA, |_| 0u8) else {
        sr_error(ss, format_args!("not enough memory for metadata buffer"));
        return Err(Errno::EIO);
    };
    let rv = sr_meta_native_attach_reads(ss, m, force, smd_read, &mut md);
    // The area held each chunk's metadata, a key disk's mask key among it when a key disk
    // is named as a chunk: wiped before it is freed (the C frees it as it is).
    explicit_bzero(&mut md);
    rv
}

/// [`sr_meta_native_attach_with`]'s reads of every chunk's metadata into the area `md`.
fn sr_meta_native_attach_reads(
    ss: &mut ScState,
    m: &mut SdMeta,
    force: bool,
    smd_read: SrMetaIo<'_>,
    md: &mut [u8],
) -> Result<(), Errno> {
    let mut uuid = SrUuid::default();
    let mut version: u64 = 0;
    let (mut sr, mut not_sr) = (0u32, 0u32);
    let mut first = true;
    let mut old_meta = false;

    for ch in &mut m.chunks {
        if ch.dev == NODEV {
            continue;
        }
        if smd_read(ch.dev, &mut *md).is_err() {
            sr_error(ss, format_args!("could not read native metadata"));
            return Err(Errno::EIO);
        }
        let h = SrMetaArea::new(md).map_err(|_| Errno::EIO)?.header();
        if h.ssdi().ssd_magic == SR_MAGIC {
            sr += 1;
            ch.meta.scmi_mut().scm_chunk_id = h.ssdi().ssd_chunk_id;
            if first {
                uuid = h.ssdi().ssd_uuid;
                version = h.ssd_ondisk;
                first = false;
                continue;
            } else if h.ssdi().ssd_uuid.sui_id != uuid.sui_id {
                sr_error(ss, format_args!("not part of the same volume"));
                return Err(Errno::EIO);
            }
            if h.ssd_ondisk != version {
                old_meta = true;
                version = version.max(h.ssd_ondisk);
            }
        } else {
            not_sr += 1;
        }
    }

    if sr != 0 && not_sr != 0 && !force {
        sr_error(
            ss,
            format_args!("not all chunks are of the native metadata format"),
        );
        return Err(Errno::EIO);
    }

    // mixed metadata versions; mark bad disks offline
    if old_meta {
        for ch in &mut m.chunks {
            // XXX do we want to read this again?
            // A missing chunk is offline since the probe (the C panics here).
            if ch.dev == NODEV {
                continue;
            }
            // A chunk read again in vain is offline (the C goes on with the buffer of
            // the chunk before it).
            let ondisk = if smd_read(ch.dev, &mut *md).is_err() {
                sr_warn(ss, format_args!("could not read native metadata"));
                None
            } else {
                Some(
                    SrMetaArea::new(md)
                        .map_err(|_| Errno::EIO)?
                        .header()
                        .ssd_ondisk,
                )
            };
            if ondisk != Some(version) {
                ch.meta.scm_status = BIOC_SDOFFLINE as u32;
            }
        }
    }

    Ok(())
}

/// `sr_meta_native_read`: the metadata area of `dev` into `md`.
///
/// # Errors
///
/// [`sr_meta_rw`]'s.
pub(crate) fn sr_meta_native_read<G: ProcGlue>(
    sc: &DevRef,
    dev: Dev,
    md: &mut [u8],
) -> Result<(), Errno> {
    sr_meta_rw::<G>(sc, dev, md, B_READ)
}

/// `sr_meta_native_write`: `md` onto the metadata area of `dev`.
///
/// # Errors
///
/// [`sr_meta_rw`]'s.
pub(crate) fn sr_meta_native_write<G: ProcGlue>(
    sc: &DevRef,
    dev: Dev,
    md: &mut [u8],
) -> Result<(), Errno> {
    sr_meta_rw::<G>(sc, dev, md, B_WRITE)
}

/// `sr_info`: an informational message into the softc's status (`sc_lock` held: the
/// status is lent by its write guard).
pub fn sr_info(ss: &mut ScState, args: core::fmt::Arguments<'_>) {
    crate::dev::bio::bio_info(&mut ss.status, false, args);
}

/// `sr_warn`: a warning into the softc's status, printed.
pub fn sr_warn(ss: &mut ScState, args: core::fmt::Arguments<'_>) {
    crate::dev::bio::bio_warn(&mut ss.status, true, args);
}

/// `sr_error`: an error into the softc's status, printed.
pub fn sr_error(ss: &mut ScState, args: core::fmt::Arguments<'_>) {
    bio_error(&mut ss.status, true, args);
}

/// `sr_ccb_alloc`: the discipline's `sd_max_wu * sd_max_ccb_per_wu` ccbs, each with the
/// buffer header it owns (U206), all on the free queue.
///
/// # Errors
///
/// `ENOMEM`: the ccbs exist already (the C's `1`), or their array cannot be had.
pub(crate) fn sr_ccb_alloc(sd: &Discipline) -> Result<(), Errno> {
    if sd.state.lock().ccb.is_some() {
        return Err(Errno::ENOMEM);
    }
    let n = (sd.max_wu() as usize).saturating_mul(sd.max_ccb_per_wu() as usize);
    let Some(mut ccbs) = MArray::new(M_DEVBUF, M_WAITOK, n, |_| Ccb::new()) else {
        return Err(Errno::ENOMEM);
    };
    for c in ccbs.iter_mut() {
        // The ccb's `struct buf`: a bufpl item on the discipline's own list, its token
        // parked in the ccb.
        let Some(b) = BUFPL.get(PR_WAITOK, Buf::new) else {
            kpanic(format_args!("sr_ccb_alloc: pool_get"));
        };
        let r = {
            let mut own = sd.bufs().lock();
            own.push(b);
            let mut r = SecondaryRef::new();
            r.set(own.last());
            r
        };
        c.buf = CcbBuf::Parked(BufRef::acquire(&mut CACHE.lock(), r));
    }
    let mut st = sd.state.lock();
    st.ccb = Slots::of(ccbs);
    st.ccb_freeq = IdxQueue::new();
    for i in 0..n {
        sr_ccb_put(&mut st, CcbId(i));
    }
    Ok(())
}

/// `sr_ccb_free`: the ccbs and their buffer headers; `panic(9)` for a ccb whose I/O is in
/// flight (the C frees it under the I/O).
pub(crate) fn sr_ccb_free(sd: &Discipline) {
    let ccbs = {
        let mut st = sd.state.lock();
        st.ccb_freeq = IdxQueue::new();
        st.ccb.take()
    };
    if let Some(mut ccbs) = ccbs {
        sr_ccb_free_bufs(sd.sc(), sd.bufs(), &mut ccbs);
    }
}

/// The buffer headers of `ccbs` back to `bufpl` through the discipline's list `bufs`
/// ([`sr_ccb_free`], and the discipline's drop for one freed with its ccbs).
pub fn sr_ccb_free_bufs(sc: &DevRef, bufs: &Mutexed<OwnedList<ByBufhead>>, ccbs: &mut [Ccb]) {
    for (i, c) in ccbs.iter_mut().enumerate() {
        match mem::replace(&mut c.buf, CcbBuf::None) {
            CcbBuf::Parked(tok) => {
                let Some(r) = tok.into_counted(&mut CACHE.lock()) else {
                    kpanic(format_args!("sr_ccb_free: ccb {i}'s buffer is not its own"));
                };
                let b = bufs.lock().take(r);
                drop(b);
            }
            CcbBuf::InFlight => kpanic(format_args!(
                "{}: sr_ccb_free: ccb {i} in flight",
                sc.xname()
            )),
            CcbBuf::None => {}
        }
    }
}

/// `sr_ccb_get`: a free ccb, `SR_CCB_INPROGRESS` (`None`: none left).
pub fn sr_ccb_get(st: &mut SdState) -> Option<CcbId> {
    let c = st.ccb_freeq.pop_head(&mut st.ccb)?;
    at(&mut st.ccb, c, "ccb").state = SR_CCB_INPROGRESS;
    Some(CcbId(c))
}

/// `sr_ccb_put`: ccb `c` back on the free queue, its unit, target and opaque forgotten (a
/// block it owned, `SR_CCBF_FREEBUF`, freed with them).
pub fn sr_ccb_put(st: &mut SdState, c: CcbId) {
    let x = st.ccb_mut(c);
    x.wu = None;
    x.state = SR_CCB_FREE;
    x.target = -1;
    x.opaque = CcbOpaque::None;
    x.data = CcbData::None;
    st.ccb_freeq.insert_tail(&mut st.ccb, c.0);
}

/// `sr_ccb_rw`: a ccb for `len` bytes at `data` from or to block `blkno` of the volume's
/// data on chunk `chunk` (`SCSI_DATA_IN` in `xsflags`: a read), its buffer set up for the
/// strategy call (`None`: no ccb left).
#[allow(
    clippy::too_many_arguments,
    reason = "the C's sr_ccb_rw, with the state's section of the lock"
)]
pub fn sr_ccb_rw(
    sd: &Discipline,
    st: &mut SdState,
    chunk: usize,
    blkno: Daddr,
    len: i64,
    data: CcbData,
    xsflags: i32,
    ccbflags: i32,
) -> Option<CcbId> {
    let (vn, dev) = match st.io.chunks.get(chunk) {
        Some(ch) => (ch.vn, ch.dev),
        None => kpanic(format_args!(
            "{}: sr_ccb_rw: chunk {chunk} past the volume's",
            sd.sc().xname()
        )),
    };
    let c = sr_ccb_get(st)?;
    let data_blkno = st.io.data_blkno;
    let x = st.ccb_mut(c);
    x.flags = ccbflags;
    x.target = i32::try_from(chunk).unwrap_or(-1);
    let addr = data.addr();
    x.data = data;
    let CcbBuf::Parked(tok) = &x.buf else {
        kpanic(format_args!(
            "{}: sr_ccb_rw: ccb {} has no buffer",
            sd.sc().xname(),
            c.0
        ));
    };
    let bp = tok.buf();
    let rw = if xsflags & SCSI_DATA_IN != 0 {
        B_READ
    } else {
        B_WRITE
    };
    bp.set_flags(B_PHYS | B_CALL | rw);
    bp.set_blkno(blkno.wrapping_add(data_blkno));
    bp.set_bcount(len);
    bp.set_bufsize(len);
    bp.set_resid(usize::try_from(len).unwrap_or(0));
    bp.set_data_addr(addr);
    bp.set_error(None);
    bp.set_proc_addr(curproc_word());
    bp.set_dev(dev);
    bp.set_vp_unheld(vn);
    // b_iodone and the write's v_numoutput: when the ccb starts (sr_raid_startwu).
    Some(c)
}

/// `sr_ccb_done`: ccb `c`'s I/O is over (its token parked again): the unit's counts, and
/// for a failed one the chunk offlined (a redundant volume) or the error to print.
pub fn sr_ccb_done(sd: &Discipline, st: &mut SdState, c: CcbId) -> Printed {
    let x = st.ccb_mut(c);
    let (wu, target) = (x.wu, x.target);
    let Some(w) = wu else {
        kpanic(format_args!(
            "{}: sr_ccb_done: ccb {} has no unit",
            sd.sc().xname(),
            c.0
        ));
    };
    if target == -1 {
        kpanic(format_args!(
            "{}: invalid target on wu: {}",
            sd.sc().xname(),
            w.0
        ));
    }
    let CcbBuf::Parked(tok) = &x.buf else {
        kpanic(format_args!(
            "{}: sr_ccb_done: ccb {} has no buffer",
            sd.sc().xname(),
            c.0
        ));
    };
    let bp = tok.buf();
    let (failed, error, blkno) = (bp.isset(B_ERROR), bp.error(), bp.blkno());
    let mut printed = Printed::Nothing;
    if failed {
        if sd.capabilities() & SR_CAP_REDUNDANT != 0 {
            sd.dis.set_chunk_state(
                sd,
                st,
                usize::try_from(target).unwrap_or(usize::MAX),
                BIOC_SDOFFLINE,
            );
        } else {
            printed = Printed::IoError {
                error: error.map_or(0, |e| e as i32),
                blkno,
                devname: st.io.devname,
            };
        }
        st.ccb_mut(c).state = SR_CCB_FAILED;
        st.unit(w).ios_failed += 1;
    } else {
        st.ccb_mut(c).state = SR_CCB_OK;
        st.unit(w).ios_succeeded += 1;
    }
    st.unit(w).ios_complete += 1;
    printed
}

/// Prints what an interrupt asked for ([`Printed`]), the state's lock left.
pub fn sr_print(sd: &Discipline, p: Printed) {
    if let Printed::IoError {
        error,
        blkno,
        devname,
    } = p
    {
        printf(format_args!(
            "{}: {}: i/o error {} @ {} block {}\n",
            sd.sc().xname(),
            Str(&devname),
            error,
            sd.name(),
            blkno
        ));
    }
}

/// `sr_wu_alloc`: the discipline's `sd_max_wu` units (one array, the C mallocs each), all
/// on the free queue.
///
/// # Errors
///
/// `ENOMEM`: the units exist already, or their array cannot be had.
pub(crate) fn sr_wu_alloc(sd: &Discipline) -> Result<(), Errno> {
    if sd.state.lock().wu.is_some() {
        return Err(Errno::ENOMEM);
    }
    let n = sd.max_wu() as usize;
    let Some(units) = MArray::new(M_DEVBUF, M_WAITOK, n, |_| Workunit::new()) else {
        return Err(Errno::ENOMEM);
    };
    let mut st = sd.state.lock();
    st.wu_pending = i32::try_from(n).unwrap_or(i32::MAX);
    st.wu = Slots::of(units);
    st.wu_freeq = IdxQueue::new();
    st.wu_pendq = IdxQueue::new();
    st.wu_defq = IdxQueue::new();
    st.wu_doneq = IdxQueue::new();
    for i in 0..n {
        let _ = sr_wu_put_locked(sd, &mut st, WuId(i));
    }
    Ok(())
}

/// `sr_wu_free`: the units; `panic(9)` for one that still holds the midlayer's transfer.
pub(crate) fn sr_wu_free(sd: &Discipline) {
    let units = {
        let mut st = sd.state.lock();
        st.wu_freeq = IdxQueue::new();
        st.wu_pendq = IdxQueue::new();
        st.wu_defq = IdxQueue::new();
        st.wu_doneq = IdxQueue::new();
        st.wu.take()
    };
    if let Some(units) = &units
        && let Some(i) = units.iter().position(|u| matches!(u.xs, WuXs::Scsi(_)))
    {
        kpanic(format_args!(
            "{}: sr_wu_free: unit {i} holds a transfer",
            sd.sc().xname()
        ));
    }
    drop(units);
}

/// `sr_wu_get`: a unit off the free queue, counted pending (`None`: none free). The
/// volume's `scsi_iopool` `io_get`.
pub fn sr_wu_get(sd: &Discipline) -> Option<WuId> {
    let mut st = sd.state.lock();
    let w = WuId(st.wu_freeq.first()?);
    st.wu_dequeue(w);
    st.wu_pending += 1;
    Some(w)
}

/// `sr_wu_put`: unit `w` back on the free queue, its ccbs released; the pool's `io_put`.
/// Wakes `sr_raid_sync` when it waits and this was the last unit out (`sr_scsi_done`'s and
/// `sr_scsi_wu_put`'s test, made here once).
pub fn sr_wu_put(sd: &Discipline, w: WuId) {
    let mut st = sd.state.lock();
    let wake = sr_wu_put_locked(sd, &mut st, w);
    drop(st);
    if wake {
        wakeup(sd.chan());
    }
}

impl IoSource for SrIo {
    /// `sr_wu_get`.
    fn io_get(&self) -> Option<ScsiIo> {
        sr_wu_get(&self.0).map(sr_wu_io)
    }

    /// `sr_wu_put`.
    fn io_put(&self, io: ScsiIo) {
        sr_wu_put(&self.0, sr_io_wu(io));
    }
}

/// `scsi_iopool_init(&sd->sd_iopool, sd, sr_wu_get, sr_wu_put)`: the volume's pool of units,
/// set once (`sr_ioctl_createraid`). `panic(9)` when it cannot be had (`M_WAITOK`: the C's
/// pool is part of the discipline and cannot fail) or when the volume has one.
pub fn sr_iopool_init(sd: &SdRef) {
    let Some(pool) = scsi_iopool_init(Some(Box::new(SrIo(sd.clone()))), M_WAITOK) else {
        kpanic(format_args!(
            "{}: sr_iopool_init: malloc(M_WAITOK) failed",
            sd.sc().xname()
        ));
    };
    if !sd.set_iopool(pool) {
        kpanic(format_args!(
            "{}: sr_iopool_init: the volume has a pool",
            sd.sc().xname()
        ));
    }
}

/// [`sr_wu_put`] under the state's lock: whether a sync waits for the last unit.
fn sr_wu_put_locked(sd: &Discipline, st: &mut SdState, w: WuId) -> bool {
    sr_wu_release_ccbs(st, w);
    sr_wu_init(sd, st.unit(w));
    st.wu_enqueue(w, WuQueue::Free);
    st.wu_pending -= 1;
    st.sync && st.wu_pending == 0
}

/// `sr_wu_init`: a unit's transfer, state, flags, blocks and collider cleared; `panic(9)`
/// when its ccbs are being started, or when it still holds the midlayer's transfer.
pub fn sr_wu_init(sd: &Discipline, u: &mut Workunit) {
    if u.cb_active {
        kpanic(format_args!(
            "{}: sr_wu_init got active wu",
            sd.sc().xname()
        ));
    }
    if matches!(u.xs, WuXs::Scsi(_)) {
        kpanic(format_args!(
            "{}: sr_wu_init: the unit holds a transfer",
            sd.sc().xname()
        ));
    }
    u.xs = WuXs::None;
    u.state = SR_WU_FREE;
    u.flags = 0;
    u.blk_start = 0;
    u.blk_end = 0;
    u.collider = None;
}

/// `sr_wu_enqueue_ccb`: ccb `c` onto unit `w`'s list; `panic(9)` when the unit's ccbs are
/// being started.
pub fn sr_wu_enqueue_ccb(sd: &Discipline, st: &mut SdState, w: WuId, c: CcbId) {
    if st.unit(w).cb_active {
        kpanic(format_args!(
            "{}: sr_wu_enqueue_ccb got active wu",
            sd.sc().xname()
        ));
    }
    st.ccb_mut(c).wu = Some(w);
    let u = at(&mut st.wu, w.0, "work unit");
    u.io_count += 1;
    u.ccbs.insert_tail(&mut st.ccb, c.0);
}

/// `sr_wu_release_ccbs`: every ccb of unit `w` back on the free queue, its counts zeroed.
pub fn sr_wu_release_ccbs(st: &mut SdState, w: WuId) {
    loop {
        let u = at(&mut st.wu, w.0, "work unit");
        let Some(c) = u.ccbs.pop_head(&mut st.ccb) else {
            break;
        };
        sr_ccb_put(st, CcbId(c));
    }
    let u = st.unit(w);
    u.io_count = 0;
    u.ios_complete = 0;
    u.ios_failed = 0;
    u.ios_succeeded = 0;
}

/// `sr_wu_done`: when every I/O of unit `w` is complete, the unit onto the done queue and
/// its task asked for (`task_add` of a pending `swu_task` does nothing: a unit already
/// queued stays where it is).
pub fn sr_wu_done(st: &mut SdState, w: WuId) {
    let u = st.unit(w);
    if u.ios_complete < u.io_count {
        return;
    }
    if !u.is_done_queued() {
        st.wu_doneq.insert_tail(&mut st.wu, w.0);
    }
    st.kick.done = true;
}

/// The discipline's done task (the C's `swu_task`s): [`sr_wu_done_callback`] for each unit
/// of the done queue, in completion order, each taken in its callback's section of the
/// state's lock.
fn sr_wu_done_task(owner: &AnyArc) {
    let Some(sd) = owner.clone().downcast_arc::<Discipline>() else {
        kpanic(format_args!("sr_wu_done_task: not a discipline"));
    };
    loop {
        let mut st = sd.state.lock();
        let Some(w) = sr_wu_done_pop(&mut st) else {
            return;
        };
        sr_wu_done_callback(&sd, st, w);
    }
}

/// The done queue's next unit, its transfer's error set from its I/O (`None`: empty).
fn sr_wu_done_pop(st: &mut SdState) -> Option<WuId> {
    let w = WuId(st.wu_doneq.pop_head(&mut st.wu)?);
    let u = st.unit(w);
    // The SR_WUF_DISCIPLINE or SR_WUF_REBUILD flag must be set if the work unit is not
    // associated with a scsi_xfer.
    kassert!(!u.xs.is_none() || u.flags & (SR_WUF_DISCIPLINE | SR_WUF_REBUILD) != 0);
    if !u.xs.is_none() {
        let e = if u.ios_failed != 0 {
            XS_DRIVER_STUFFUP
        } else {
            XS_NOERROR
        };
        u.xs.set_error(e);
    }
    Some(w)
}

/// `sr_wu_done_callback`: unit `w`'s I/O is complete, in `st`, the section of the state's
/// lock it was taken from the done queue in; the discipline may restart it
/// (`sd_scsi_wu_done`, which then gives the lock up), else it leaves the pending queue, its
/// collider starts (rebuilt first when the unit failed) and the transfer completes.
pub fn sr_wu_done_callback<'a>(sd: &'a SdRef, st: MutexedGuard<'a, SdState>, w: WuId) {
    let Some(mut st) = sd.dis.scsi_wu_done(sd, st, w) else {
        return;
    };
    let done_fn = sd.dis.scsi_done();
    let mut rebuilt = false;
    loop {
        if st.unit(w).on() != WuQueue::Pend {
            drop(st);
            kpanic(format_args!(
                "{}: wu {} not on pending queue",
                sd.sc().xname(),
                w.0
            ));
        }
        let u = st.unit(w);
        match u.collider {
            Some(c) if u.ios_failed != 0 && !rebuilt => {
                // XXX Should the collider be failed if this xs failed?
                drop(st);
                sr_raid_recreate_wu(sd, c);
                rebuilt = true;
                st = sd.state.lock();
            }
            _ => break,
        }
    }
    let (flags, chan, xs, ext) = sr_wu_leave(sd, st, w, done_fn.is_some());
    if flags & SR_WUF_WAKEUP != 0 {
        wakeup(chan);
    }
    // If a discipline provides its own sd_scsi_done function, then it is responsible for
    // calling sr_scsi_done() once I/O is complete.
    match done_fn {
        Some(f) => f(sd, w, xs, ext),
        None if flags & SR_WUF_DISCIPLINE != 0 => sr_scsi_wu_put(sd, w),
        None if flags & SR_WUF_REBUILD == 0 => match xs {
            WuXs::Scsi(xs) => sr_scsi_done(sd, xs),
            _ => kpanic(format_args!(
                "{}: wu {} completes without a transfer",
                sd.sc().xname(),
                w.0
            )),
        },
        None => {}
    }
}

/// `sr_wu_done_callback`'s middle: unit `w` off the pending queue and its collider started,
/// in `st`'s section of the lock, given up here. The unit's flags, its wait channel and, for
/// a client's, its transfer (and its extension when the discipline has its own done,
/// `own_done`).
///
/// Never inlined: the collider's tokens ([`Starts`]) are off the stack before the transfer
/// completes, since its completion may start the volume's next one from there.
#[inline(never)]
fn sr_wu_leave(
    sd: &SdRef,
    mut st: MutexedGuard<'_, SdState>,
    w: WuId,
    own_done: bool,
) -> (i32, *const Workunit, WuXs, Option<Box<dyn Any + Send>>) {
    st.wu_dequeue(w);
    let mut starts = Starts::new();
    if let Some(c) = st.unit(w).collider {
        sr_raid_startwu(sd, &mut st, c, &mut starts);
    }
    let u = st.unit(w);
    if u.flags & SR_WUF_REBUILD != 0 {
        u.flags |= SR_WUF_REBUILDIOCOMP;
    }
    let flags = u.flags;
    let chan = ptr::from_ref::<Workunit>(u);
    // A client unit's transfer leaves it here; with a discipline's own done, its extension
    // too, in this one section (the C's `sd_scsi_done` reads both through the unit).
    let client = flags & (SR_WUF_DISCIPLINE | SR_WUF_REBUILD) == 0;
    let (xs, ext) = if client {
        let ext = if own_done { u.ext.take() } else { None };
        (mem::replace(&mut u.xs, WuXs::None), ext)
    } else {
        (WuXs::None, None)
    };
    drop(st);
    sr_start_ccbs(sd, &mut starts);
    (flags, chan, xs, ext)
}

/// Unit `w` as a wait channel (`wakeup(wu)` of `SR_WUF_WAKEUP`, `sr_rebuild`'s
/// `"sr_rebuild"`): its place in the discipline's array, fixed while the units exist.
pub fn sr_wu_chan(st: &mut SdState, w: WuId) -> *const Workunit {
    ptr::from_ref::<Workunit>(st.unit(w))
}

/// Unit `w`'s extension back (`ext`, taken by the done callback for the discipline's
/// `sd_scsi_done`), before the unit goes back to its pool: one section of the lock.
pub(crate) fn sr_wu_set_ext(sd: &Discipline, w: WuId, ext: Option<Box<dyn Any + Send>>) {
    sd.state.lock().unit(w).ext = ext;
}

/// The `scsi_io` of unit `w` (`xs->io`): its index plus one, never 0.
pub fn sr_wu_io(w: WuId) -> ScsiIo {
    ScsiIo(w.0 + 1)
}

/// The unit of the `scsi_io` [`sr_wu_io`] made.
pub fn sr_io_wu(io: ScsiIo) -> WuId {
    match io.0.checked_sub(1) {
        Some(i) => WuId(i),
        None => kpanic(format_args!("softraid: scsi_io 0")),
    }
}

/// `sr_scsi_wu_get`: a unit from the volume's pool (`scsi_io_get`, `flags` its
/// `SCSI_NOSLEEP`), `None` when there is none.
pub fn sr_scsi_wu_get(sd: &Discipline, flags: i32) -> Option<WuId> {
    let pool = sd.iopool()?;
    scsi_io_get(&pool, flags).map(sr_io_wu)
}

/// `sr_scsi_wu_put`: unit `w` back to the volume's pool (`scsi_io_put`), which puts it
/// ([`sr_wu_put`]).
pub fn sr_scsi_wu_put(sd: &Discipline, w: WuId) {
    match sd.iopool() {
        Some(pool) => scsi_io_put(&pool, sr_wu_io(w)),
        None => kpanic(format_args!(
            "{}: sr_scsi_wu_put without a pool",
            sd.sc().xname()
        )),
    }
}

/// `sr_scsi_done`: the transfer back to the midlayer (`resid` 0 when it succeeded); its
/// unit comes back through the pool's put ([`sr_wu_put`]).
pub(crate) fn sr_scsi_done(_sd: &Discipline, mut xs: XsBox) {
    if xs.error == XS_NOERROR {
        xs.resid = 0;
    }
    scsi_done(xs);
}

/// `sr_scsi_cmd`: a command for volume `xs->sc_link->target`, its unit the transfer's io.
/// A read or a write goes to the discipline's `sd_scsi_rw`, which completes it later; the
/// other commands the volume emulates complete here; anything else, a failed command and
/// a volume being deleted complete with the discipline's sense data, else a driver
/// stuffup. `panic(9)` for a target with no volume.
pub fn sr_scsi_cmd(sc: &SrSoftc, dev: &DevRef, mut xs: XsBox) {
    let target = usize::from(xs.link().target);
    let Some(sd) = sc.target(target) else {
        kpanic(format_args!("{}: sr_scsi_cmd NULL discipline", dev.xname()));
    };
    let Some(io) = xs.io else {
        kpanic(format_args!("{}: sr_scsi_cmd without a unit", dev.xname()));
    };
    let w = sr_io_wu(io);
    let opcode = xs.cmd.opcode;

    let mut st = sd.state.lock();
    if st.deleted {
        let devname = st.io.devname;
        drop(st);
        printf(format_args!(
            "{}: {} device is being deleted, failing io\n",
            dev.xname(),
            Str(&devname)
        ));
        sr_scsi_stuffup(&mut sd.state.lock(), &mut xs);
        sr_scsi_done(&sd, xs);
        return;
    }

    // scsi layer *can* re-send wu without calling sr_wu_put().
    sr_wu_release_ccbs(&mut st, w);
    let u = st.unit(w);
    sr_wu_init(&sd, u);
    u.state = SR_WU_INPROGRESS;
    u.xs = WuXs::Scsi(xs);
    drop(st);

    let rv = match opcode {
        READ_COMMAND | READ_10 | READ_16 | WRITE_COMMAND | WRITE_10 | WRITE_16 => {
            if sd.dis.scsi_rw(&sd, w).is_ok() {
                return;
            }
            Err(Errno::EIO)
        }
        SYNCHRONIZE_CACHE => sd.dis.scsi_sync(&sd, Some(w)),
        TEST_UNIT_READY => sd.dis.scsi_tur(&sd, w),
        START_STOP => sd.dis.scsi_start_stop(&sd, w),
        INQUIRY => sd.dis.scsi_inquiry(&sd, w),
        READ_CAPACITY | READ_CAPACITY_16 => sd.dis.scsi_read_cap(&sd, w),
        REQUEST_SENSE => sd.dis.scsi_req_sense(&sd, w),
        // XXX might need to add generic function to handle others
        _ => Err(Errno::EINVAL),
    };

    let mut st = sd.state.lock();
    let WuXs::Scsi(mut xs) = mem::replace(&mut st.unit(w).xs, WuXs::None) else {
        drop(st);
        kpanic(format_args!(
            "{}: sr_scsi_cmd: wu {} lost its transfer",
            dev.xname(),
            w.0
        ));
    };
    if rv.is_err() {
        sr_scsi_stuffup(&mut st, &mut xs);
    }
    drop(st);
    sr_scsi_done(&sd, xs);
}

/// `sr_scsi_cmd`'s `stuffup:`: the discipline's sense data into the transfer (and cleared),
/// `XS_SENSE`; without any, `XS_DRIVER_STUFFUP`.
fn sr_scsi_stuffup(st: &mut SdState, xs: &mut ScsiXfer) {
    if st.sense.error_code != 0 {
        xs.error = XS_SENSE;
        xs.sense = mem::take(&mut st.sense);
    } else {
        xs.error = XS_DRIVER_STUFFUP;
    }
}

/// `sr_scsi_probe`: a link of volume `link->target` takes the volume's pool of units and
/// its openings (the discipline's `sd_openings`, else `sd_max_wu`).
///
/// # Errors
///
/// `ENODEV`: no volume at that target.
pub fn sr_scsi_probe(sc: &SrSoftc, link: &ScsiLink) -> Result<(), Errno> {
    kassert!(usize::from(link.target) < SR_MAX_LD && link.lun == 0);

    let Some(sd) = sc.target(usize::from(link.target)) else {
        return Err(Errno::ENODEV);
    };

    // A link is probed once: its pool is set here or not at all.
    if let Some(pool) = sd.iopool() {
        let _ = link.set_pool(pool);
    }
    let openings = sd.dis.openings(&sd).unwrap_or(sd.max_wu() as i32);
    link.openings.store(openings as u16, Ordering::Relaxed);
    Ok(())
}

impl ScsiAdapter for SrAdapter {
    /// `sr_scsi_cmd`.
    fn scsi_cmd(&self, xs: XsBox) {
        sr_scsi_cmd(&self.sc, &self.dev, xs);
    }

    /// `sr_scsi_probe`.
    fn dev_probe(&self, link: &ScsiLink) -> Result<(), Errno> {
        sr_scsi_probe(&self.sc, link)
    }

    /// `sr_scsi_ioctl`.
    fn ioctl(&self, link: &ScsiLink, cmd: u64, data: &mut [u8], flag: i32) -> Result<(), Errno> {
        sr_scsi_ioctl(self, link, cmd, data, flag)
    }
}

/// softraid's softc, from its node (`(struct sr_softc *)sd->sd_sc`).
pub fn sr_softc(dev: &DevRef) -> MArc<SrSoftc> {
    match dev.softc().clone().downcast_arc::<SrSoftc>() {
        Some(sc) => sc,
        None => kpanic(format_args!("{}: not softraid's node", dev.xname())),
    }
}

/// `strncmp(a, b, n) == 0` of two NUL-padded names.
fn sr_name_eq(a: &[u8], b: &[u8], n: usize) -> bool {
    fn upto(s: &[u8], n: usize) -> &[u8] {
        let s = &s[..n.min(s.len())];
        &s[..s.iter().position(|&c| c == 0).unwrap_or(s.len())]
    }
    upto(a, n) == upto(b, n)
}

/// `sr_chunk_in_use`: the state of device `dev` in a volume (its chunks' states are the
/// I/O state's, their home while the volume runs) or among the hot spares `hs` (the caller's
/// hold of `sc_hs_lock`, which the C does not take), else `BIOC_SDINVALID`.
pub(crate) fn sr_chunk_in_use(ss: &ScState, hs: &HsState, dev: Dev) -> i32 {
    if dev == NODEV {
        return BIOC_SDINVALID;
    }

    // See if chunk is already in use.
    for sd in &ss.dis_list {
        let st = sd.state.lock();
        let n = st.io.chunk_no as usize;
        if let Some(c) = st.io.chunks.iter().take(n).find(|c| c.dev == dev) {
            return c.status;
        }
    }

    // Check hotspares list.
    hs.list
        .iter()
        .find(|c| c.dev == dev)
        .map_or(BIOC_SDINVALID, |c| c.meta.scm_status as i32)
}

/// `VOP_CLOSE(vn, FREAD | FWRITE, NOCRED, p); vput(vn)`.
fn sr_close<G: ProcGlue>(vn: &'static Vnode<G>, p: Option<&Thread<G>>) {
    let _ = vop_close(vn, FREAD | FWRITE, Cred::NOCRED, p);
    vput(vn);
}

/// `VOP_IOCTL(vn, DIOCGDINFO, label, FREAD, NOCRED, p)`: the disklabel of the opened
/// partition `vn` (`None`: the ioctl failed).
pub(crate) fn sr_getlabel<G: ProcGlue>(
    vn: &'static Vnode<G>,
    p: &Thread<G>,
) -> Option<MBox<Disklabel>> {
    let mut label = MBox::new(M_DEVBUF, M_WAITOK, zeroed::<Disklabel>())?;
    vop_ioctl(
        vn,
        DIOCGDINFO,
        bytes_of_mut(slice::from_mut(&mut *label)),
        FREAD,
        Cred::NOCRED,
        p,
    )
    .ok()?;
    Some(label)
}

/// `sr_hotspare`: device `dev` added to softraid `sc`'s hot spares: a RAID partition not in
/// use, its metadata written as a volume of one chunk of its own (`SR_HOTSPARE_LEVEL`,
/// `SR_HOTSPARE_VOLID`), then appended to the list. The device is closed again whatever
/// happens (the C keeps the closed vnode in the chunk; here the hot spare holds none).
///
/// # Errors
///
/// `EINVAL`, with the error in the softc's status when the C sets one.
pub fn sr_hotspare<G: ProcGlue>(
    dev_sc: &DevRef,
    sc: &SrSoftc,
    ss: &mut ScState,
    dev: Dev,
) -> Result<(), Errno> {
    // Add device to global hotspares list.
    let devname = sr_meta_getdevname(dev);

    // Make sure chunk is not already in use.
    let c = sr_chunk_in_use(ss, &sc.hs_lock.read(), dev);
    if c != BIOC_SDINVALID && c != BIOC_SDOFFLINE {
        if c == BIOC_SDHOTSPARE {
            sr_error(ss, format_args!("{} is already a hotspare", Str(&devname)));
        } else {
            sr_error(ss, format_args!("{} is already in use", Str(&devname)));
        }
        return Err(Errno::EINVAL);
    }

    // XXX - See if there is an existing degraded volume...

    // Open device.
    let Ok(Some(vn)) = bdevvp::<G>(dev) else {
        sr_error(ss, format_args!("sr_hotspare: cannot allocate vnode"));
        return Err(Errno::EINVAL);
    };
    G::with_curproc(|p| {
        // Every caller runs in a thread (the ioctl's).
        let Some(p) = p else {
            vput(vn);
            return Err(Errno::EINVAL);
        };
        if vop_open(vn, FREAD | FWRITE, Cred::NOCRED, p).is_err() {
            vput(vn);
            return Err(Errno::EINVAL);
        }
        // close dev on error, and on success too
        let r = 'open: {
            // Get partition details.
            let Some(label) = sr_getlabel(vn, p) else {
                break 'open Err(Errno::EINVAL);
            };
            let Some(pp) = label.d_partitions.get(diskpart(dev) as usize) else {
                break 'open Err(Errno::EINVAL);
            };
            if pp.p_fstype != FS_RAID {
                sr_error(
                    ss,
                    format_args!(
                        "{} partition not of type RAID ({})",
                        Str(&devname),
                        pp.p_fstype
                    ),
                );
                break 'open Err(Errno::EINVAL);
            }

            // Calculate partition size.
            let size = dl_sectoblk(&label, dl_getpsize(pp));
            if size <= SR_DATA_OFFSET as u64 {
                break 'open Err(Errno::EINVAL);
            }
            // partition too large
            let Ok(size) = i64::try_from(size - SR_DATA_OFFSET as u64) else {
                break 'open Err(Errno::EINVAL);
            };

            // Create and populate chunk metadata.
            let mut uuid = SrUuid::default();
            sr_uuid_generate(&mut uuid);
            let mut hotspare = Chunk::new(dev);
            strlcpy(&mut hotspare.devname, &devname);
            hotspare.size = size;
            let hm = &mut hotspare.meta;
            {
                let i = hm.scmi_mut();
                i.scm_volid = SR_HOTSPARE_VOLID;
                i.scm_chunk_id = 0;
                i.scm_size = size;
                i.scm_coerced_size = size;
                strlcpy(&mut i.scm_devname, &devname);
                i.scm_uuid = uuid;
            }
            hm.scm_checksum = sr_checksum(bytes_of(slice::from_ref(hm.scmi())));
            hm.scm_status = BIOC_SDHOTSPARE as u32;

            // Create and populate our own discipline and metadata.
            let mut m = SdMeta::new();
            {
                let i = m.md.ssdi_mut();
                i.ssd_magic = SR_MAGIC;
                i.ssd_version = SR_META_VERSION;
                i.ssd_vol_flags = 0;
                i.ssd_uuid = uuid;
                i.ssd_chunk_no = 1;
                i.ssd_volid = SR_HOTSPARE_VOLID;
                i.ssd_level = SR_HOTSPARE_LEVEL;
                i.ssd_size = size;
                i.ssd_secsize = label.d_secsize;
                strlcpy(&mut i.ssd_vendor, b"OPENBSD");
                let _ = snprintf(&mut i.ssd_product, format_args!("SR {}", "HOTSPARE"));
                let _ = snprintf(&mut i.ssd_revision, format_args!("{SR_META_VERSION:03}"));
            }
            m.md.ssd_ondisk = 0;

            // Add chunk to volume.
            m.chunks.push(hotspare);

            // Save metadata (a chunk whose write fails is marked offline, as the C's).
            let saved = sr_meta_save_chunks(
                dev_sc,
                &mut m,
                SR_META_DIRTY,
                &mut |d, area| sr_meta_native_write::<G>(dev_sc, d, area),
                &mut |_| {},
            );
            if saved.is_err() {
                sr_error(
                    ss,
                    format_args!("could not save metadata to {}", Str(&devname)),
                );
                break 'open Err(Errno::EINVAL);
            }
            let Some(hotspare) = m.chunks.pop() else {
                break 'open Err(Errno::EINVAL);
            };

            // Add chunk to hotspare list.
            let mut hs = sc.hs_lock.write();
            hs.list.push(hotspare);
            hs.no += 1;
            Ok(())
        };
        sr_close(vn, Some(p));
        r
    })
}

/// `sr_hotspare_rebuild_callback`: the discipline's `sd_hotspare_rebuild_task` (asked for by
/// RAID 1's and RAID 5's chunk failures), on `systq`.
fn sr_hotspare_rebuild_callback<G: ProcGlue>(owner: &AnyArc) {
    let Some(sd) = owner.clone().downcast_arc::<Discipline>() else {
        kpanic(format_args!(
            "sr_hotspare_rebuild_callback: not a discipline"
        ));
    };
    sr_hotspare_rebuild::<G>(&sd);
}

/// Whether a unit pending or deferred on volume `sd` has a ccb on chunk `cid`.
fn sr_hotspare_busy(st: &SdState, cid: usize) -> bool {
    let on_chunk = |q: &IdxQueue<WuLink>| {
        q.iter(&st.wu).any(|w| {
            st.wu[w]
                .ccbs
                .iter(&st.ccb)
                .any(|c| usize::try_from(st.ccb[c].target) == Ok(cid))
        })
    };
    on_chunk(&st.wu_pendq) || on_chunk(&st.wu_defq)
}

/// `sr_hotspare_rebuild`: the first offline chunk of volume `sd` rebuilt onto the first hot
/// spare large enough (its sector size not over the volume's), once no I/O is pending on the
/// failed chunk (at most 120 s), the hot spare then out of the list.
///
/// The C holds `sc_hs_lock` throughout and takes `sc_lock` inside it, the reverse of
/// `sr_hotspare`'s order (an ioctl adding a hot spare while this runs deadlocks); here the
/// hot spare is found under a read hold, the wait holds neither lock, and the rebuild starts
/// under `sc_lock` then `sc_hs_lock`, the hot spare found again by its device (only this
/// task, on the one `systq` thread, takes hot spares out). A volume deleted while the task
/// waited is left alone (the C's task would run on its freed memory).
pub fn sr_hotspare_rebuild<G: ProcGlue>(sd: &SdRef) {
    let dev = sd.sc();
    let sc = sr_softc(dev);

    // Attempt to locate a hotspare and initiate rebuild.

    // Find first offline chunk.
    let (vol_name, offline) = {
        let m = sd.meta.read();
        let st = sd.state.lock();
        let n = st.io.chunk_no as usize;
        let cid = (0..n).find(|&c| st.io.status(c) == BIOC_SDOFFLINE);
        let chunk = cid.and_then(|c| m.chunks.get(c).map(|ch| (c, ch.size, ch.devname)));
        (
            m.md.ssd_devname,
            chunk.map(|(c, size, name)| (c, size, name, st.io.secsize)),
        )
    };
    let Some((cid, size, chunk_name, secsize)) = offline else {
        printf(format_args!(
            "{}: no offline chunk found on {}!\n",
            dev.xname(),
            Str(&vol_name)
        ));
        return;
    };

    // See if we have a suitable hotspare...
    let found = sc
        .hs_lock
        .read()
        .list
        .iter()
        .find(|h| h.size >= size && h.secsize <= secsize)
        .map(|h| (h.dev, h.devname));
    let Some((hs_dev, hs_name)) = found else {
        return;
    };

    printf(format_args!(
        "{}: {} volume degraded, will attempt to rebuild on hotspare {}\n",
        dev.xname(),
        Str(&vol_name),
        Str(&hs_name)
    ));

    // Ensure that all pending I/O completes on the failed chunk before trying to initiate a
    // rebuild.
    let mut i = 0;
    loop {
        let busy = sr_hotspare_busy(&sd.state.lock(), cid);
        if busy {
            let _ = tsleep_nsec(sd.chan(), PRIBIO, "sr_hotspare", 1_000_000_000);
            i += 1;
        }
        if !busy {
            break;
        }
        if i >= 120 {
            printf(format_args!(
                "{}: pending I/O failed to complete on failed chunk {}, hotspare rebuild \
                 aborted...\n",
                dev.xname(),
                Str(&chunk_name)
            ));
            return;
        }
    }

    let mut ss = sc.lock.write();
    if !ss.dis_list.iter().any(|x| MArc::ptr_eq(x, sd)) {
        return;
    }
    let mut hs = sc.hs_lock.write();
    let Some(at) = hs.list.iter().position(|h| h.dev == hs_dev) else {
        return;
    };
    bio_status_init(&mut ss.status, dev);
    if sr_rebuild_init::<G>(sd, &mut ss, &hs, hs_dev, true).is_ok() {
        // Remove hotspare from available list.
        hs.no -= 1;
        hs.list.remove(at);
    }
}

/// `sr_rebuild_init`: a rebuild of volume `sd`'s first offline chunk onto device `dev`
/// started: the volume degraded and able to rebuild, `dev` a RAID partition large enough,
/// its sector size not over the volume's, and not in use (a hot spare may be, when
/// `hotspare`); the chunk then is `dev`, opened and left open, its metadata the volume's,
/// its state `BIOC_SDREBUILD`, the metadata saved and the rebuild thread asked for. `ss` is
/// the caller's hold of `sc_lock`, `hs` of `sc_hs_lock` (`sr_chunk_in_use`'s list).
///
/// The chunk's earlier vnode, when it had one (the failed device's, still open), is kept
/// with the volume and closed with its chunks ([`sr_chunk_set_vn`]; the C drops it open);
/// the new one stays with the chunk when the metadata cannot be saved (the C closes it
/// under the chunk; `OPENBSD_BUGS`, both).
///
/// # Errors
///
/// `EINVAL`, with the error in the softc's status when the C sets one.
pub fn sr_rebuild_init<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    hs: &HsState,
    dev: Dev,
    hotspare: bool,
) -> Result<(), Errno> {
    let sc = sd.sc();

    // Attempt to initiate a rebuild onto the specified device.

    if sd.capabilities() & SR_CAP_REBUILD == 0 {
        sr_error(ss, format_args!("discipline does not support rebuild"));
        return Err(Errno::EINVAL);
    }

    let (vol_status, cid, csize, data_blkno, secsize) = {
        let st = sd.state.lock();
        let n = st.io.chunk_no as usize;
        // Find first offline chunk.
        let cid = (0..n).find(|&c| st.io.status(c) == BIOC_SDOFFLINE);
        // Get coerced size from another online chunk.
        let csize = (0..n)
            .find(|&c| st.io.status(c) == BIOC_SDONLINE)
            .and_then(|c| st.io.chunks.get(c))
            .map_or(0, |c| c.coerced_size);
        (st.vol_status, cid, csize, st.io.data_blkno, st.io.secsize)
    };

    // make sure volume is in the right state
    if vol_status == BIOC_SVREBUILD {
        sr_error(ss, format_args!("rebuild already in progress"));
        return Err(Errno::EINVAL);
    }
    if vol_status != BIOC_SVDEGRADED {
        sr_error(ss, format_args!("volume not degraded"));
        return Err(Errno::EINVAL);
    }
    let Some(cid) = cid else {
        sr_error(ss, format_args!("no offline chunks available to rebuild"));
        return Err(Errno::EINVAL);
    };
    if csize == 0 {
        sr_error(ss, format_args!("no online chunks available for rebuild"));
        return Err(Errno::EINVAL);
    }

    let devname = sr_meta_getdevname(dev);
    let Ok(Some(vn)) = bdevvp::<G>(dev) else {
        printf(format_args!(
            "{}: sr_rebuild_init: can't allocate vnode\n",
            sc.xname()
        ));
        return Err(Errno::EINVAL);
    };
    G::with_curproc(|p| {
        // Every caller runs in a thread (the ioctl's, systq's).
        let Some(p) = p else {
            vput(vn);
            return Err(Errno::EINVAL);
        };
        if vop_open(vn, FREAD | FWRITE, Cred::NOCRED, p).is_err() {
            vput(vn);
            return Err(Errno::EINVAL);
        }
        // close dev on error
        let mut close = true;
        let r = 'open: {
            // Get disklabel and check partition.
            let Some(label) = sr_getlabel(vn, p) else {
                break 'open Err(Errno::EINVAL);
            };
            let Some(pp) = label.d_partitions.get(diskpart(dev) as usize) else {
                break 'open Err(Errno::EINVAL);
            };
            if pp.p_fstype != FS_RAID {
                sr_error(
                    ss,
                    format_args!(
                        "{} partition not of type RAID ({})",
                        Str(&devname),
                        pp.p_fstype
                    ),
                );
                break 'open Err(Errno::EINVAL);
            }

            // Is the partition large enough?
            let size = dl_sectoblk(&label, dl_getpsize(pp));
            let data_blkno = data_blkno as u64;
            if size <= data_blkno {
                sr_error(
                    ss,
                    format_args!("{}: {} partition too small", sc.xname(), Str(&devname)),
                );
                break 'open Err(Errno::EINVAL);
            }
            let Ok(size) = i64::try_from(size - data_blkno) else {
                sr_error(
                    ss,
                    format_args!("{}: {} partition too large", sc.xname(), Str(&devname)),
                );
                break 'open Err(Errno::EINVAL);
            };
            if size < csize {
                sr_error(
                    ss,
                    format_args!(
                        "{} partition too small, at least {} bytes required",
                        Str(&devname),
                        csize << DEV_BSHIFT
                    ),
                );
                break 'open Err(Errno::EINVAL);
            } else if size > csize {
                sr_warn(
                    ss,
                    format_args!(
                        "{} partition too large, wasting {} bytes",
                        Str(&devname),
                        (size - csize) << DEV_BSHIFT
                    ),
                );
            }
            if label.d_secsize > secsize {
                sr_error(
                    ss,
                    format_args!(
                        "{} sector size too large, <= {} bytes required",
                        Str(&devname),
                        secsize
                    ),
                );
                break 'open Err(Errno::EINVAL);
            }

            // Ensure that this chunk is not already in use.
            let status = sr_chunk_in_use(ss, hs, dev);
            if status != BIOC_SDINVALID
                && status != BIOC_SDOFFLINE
                && !(hotspare && status == BIOC_SDHOTSPARE)
            {
                sr_error(ss, format_args!("{} is already in use", Str(&devname)));
                break 'open Err(Errno::EINVAL);
            }

            let mut m = sd.meta.write();
            // Reset rebuild counter since we rebuilding onto a new chunk.
            m.md.ssd_rebuild = 0;

            // leave dev open from here on out: the chunk holds it, also when the metadata
            // cannot be saved (the C closes it then, the chunk still pointing at it)
            close = false;

            // Fix up chunk.
            let volid = m.md.ssdi().ssd_volid;
            let uuid = m.md.ssdi().ssd_uuid;
            let vol_name = m.md.ssd_devname;
            let Some(chunk) = sr_chunk_set_vn(&mut m, cid, &vn.bufs) else {
                kpanic(format_args!(
                    "{}: chunk {cid} past the volume's",
                    sc.xname()
                ));
            };
            chunk.duid = label.d_uid;
            chunk.dev = dev;

            // Reconstruct metadata.
            let meta = &mut chunk.meta;
            {
                let i = meta.scmi_mut();
                i.scm_volid = volid;
                i.scm_chunk_id = cid as u32;
                strlcpy(&mut i.scm_devname, &devname);
                i.scm_size = size;
                i.scm_coerced_size = csize;
                i.scm_uuid = uuid;
            }
            meta.scm_checksum = sr_checksum(bytes_of(slice::from_ref(meta.scmi())));

            // The I/O path's half of the chunk follows, its state then set (the C's
            // `sv_chunks[cid]` is the chunk).
            let kicks = sr_rebuild_chunk(sd, cid, &chunk.io());
            sr_kick(sd, kicks);

            if sr_meta_save::<G>(sd, &mut m, SR_META_DIRTY).is_err() {
                sr_error(
                    ss,
                    format_args!("could not save metadata to {}", Str(&devname)),
                );
                break 'open Err(Errno::EINVAL);
            }
            drop(m);

            sr_warn(
                ss,
                format_args!("rebuild of {} started on {}", Str(&vol_name), Str(&devname)),
            );

            thread::create_deferred(thread::Start::Shared(
                sr_rebuild_start::<G>,
                MArc::erase(sd.clone()),
            ));
            Ok(())
        };
        if close {
            sr_close(vn, Some(p));
        }
        r
    })
}

/// The I/O path's half of chunk `cid` given its new device (`fresh`, its state kept), then
/// the chunk put in rebuild and `sd_reb_abort` cleared, in one section of the state's lock
/// (`sr_rebuild_init`): an abort asked once the chunk is in rebuild (its device failing
/// again, `sr_discipline_shutdown`) is never cleared. The kicks the state change asked for.
fn sr_rebuild_chunk(sd: &SdRef, cid: usize, fresh: &IoChunk) -> Kicks {
    let mut st = sd.state.lock();
    if let Some(io) = st.io.chunks.get_mut(cid) {
        *io = IoChunk {
            status: io.status,
            ..*fresh
        };
    }
    sd.dis.set_chunk_state(sd, &mut st, cid, BIOC_SDREBUILD);
    sd.set_reb_abort(false);
    st.take_kicks()
}

/// `chunk->src_vn = vn` of `sr_rebuild_init`: chunk `cid` of `m` given the opened device
/// `vn`. The vnode it had (a failed device's, still open, its last I/O perhaps still
/// pending) goes to the volume's retired vnodes, which [`sr_chunks_unwind`] closes once the
/// volume is drained: the C drops it open (`OPENBSD_BUGS`). `None` when the volume
/// has no chunk `cid`.
fn sr_chunk_set_vn<'m>(
    m: &'m mut SdMeta,
    cid: usize,
    vn: &'static VnodeBufs,
) -> Option<&'m mut Chunk> {
    let chunk = m.chunks.get_mut(cid)?;
    if let Some(old) = chunk.vn.replace(vn) {
        m.retired.push(old);
    }
    Some(chunk)
}

/// `sr_rebuild_percent`: how much of a volume of `ssd_size` blocks is rebuilt, from its
/// last rebuilt block (`ssd_rebuild`). A volume of no blocks is at 0 (the C divides by
/// zero).
pub fn sr_rebuild_percent(md: &SrMetadata) -> i32 {
    let sz = md.ssdi().ssd_size;
    let rb = md.ssd_rebuild;

    if rb > 0 && sz != 0 {
        let gone = sz.wrapping_mul(100).wrapping_sub(rb.wrapping_mul(100)) / sz;
        return (100 - gone - 1) as i32;
    }

    0
}

/// `sr_roam_chunks`: a chunk whose device name changed since its metadata was written
/// (`scm_devname` against the device it was opened as) gets the new one, printed; the
/// metadata is then saved when one did. `m` is the caller's write guard of `sd`'s metadata.
pub fn sr_roam_chunks<G: ProcGlue>(sd: &SdRef, m: &mut SdMeta) {
    let mut roamed = 0;

    // Have any chunks roamed?
    for chunk in &mut m.chunks {
        let meta = chunk.meta.scmi_mut();
        if !sr_name_eq(&meta.scm_devname, &chunk.devname, meta.scm_devname.len()) {
            printf(format_args!(
                "{}: roaming device {} -> {}\n",
                sd.sc().xname(),
                Str(&meta.scm_devname),
                Str(&chunk.devname)
            ));

            strlcpy(&mut meta.scm_devname, &chunk.devname);

            roamed += 1;
        }
    }

    if roamed != 0 {
        let _ = sr_meta_save::<G>(sd, m, SR_META_DIRTY);
    }
}

/// `sr_chunks_unwind`: every chunk of `m` closed (`vn_lock`, `VOP_CLOSE`, `vput`) and
/// dropped, then the vnodes rebuilds retired ([`sr_chunk_set_vn`]). A chunk whose buffers
/// are not a vnode of `G`'s (a host test's double) is only dropped.
pub fn sr_chunks_unwind<G: ProcGlue>(m: &mut SdMeta) {
    let retired = mem::take(&mut m.retired);
    for bufs in m.chunks.drain(..).filter_map(|ch| ch.vn).chain(retired) {
        let Some(vn) = bufs.owner().as_any().downcast_ref::<Vnode<G>>() else {
            continue;
        };
        // XXX - explicitly lock the vnode until we can resolve the problem introduced by
        // vnode aliasing... specfs has no locking, whereas ufs/ffs does!
        let _ = vn_lock(vn, LK_EXCLUSIVE | LK_RETRY);
        G::with_curproc(|p| {
            let _ = vop_close(vn, FREAD | FWRITE, Cred::NOCRED, p);
        });
        vput(vn);
    }
}

/// `sr_discipline_free`: volume `sd`'s resources and metadata freed, its target and its
/// place in the volume list (`ss`, the caller's hold of `sc_lock`) given up, its pool taken
/// out (which breaks the cycle with the pool's source) and its tasks taken off their queues
/// and given their handles back. Its memory goes with its last handle, where its
/// implementer's `Drop` is the C's `explicit_bzero`.
///
/// A `systq` task running meanwhile keeps its own handle (the C's would run on freed
/// memory): `sr_hotspare_rebuild` finds the volume gone, `sr_meta_save_callback` has no
/// chunk left to write. The C neither deletes nor waits for the tasks; a barrier is not
/// taken here either, since `sr_hotspare_rebuild` waits for the `sc_lock` the caller holds.
pub fn sr_discipline_free(sd: &SdRef, ss: &mut ScState) {
    sd.dis.free_resources(sd);
    {
        let mut m = sd.meta.write();
        m.chunks.clear();
        // A key disk's item holds its mask key in the clear: wiped before it is freed.
        sr_meta_opt_wipe(&mut m.opt);
        m.opt.clear();
        m.retired.clear();
    }
    let chunks = mem::replace(&mut sd.state.lock().io.chunks, Slots::none());
    drop(chunks);

    let t = usize::from(sd.target());
    if t != 0 {
        let sc = sr_softc(sd.sc());
        let old = {
            let mut tg = sc.targets.lock();
            let slot = at(&mut tg[..], t, "target");
            kassert!(slot.as_ref().is_some_and(|x| MArc::ptr_eq(x, sd)));
            slot.take()
        };
        drop(old);
    }

    if let Some(i) = ss.dis_list.iter().position(|x| MArc::ptr_eq(x, sd)) {
        drop(ss.dis_list.remove(i));
    }

    drop(sd.take_iopool());
    task_del(&SYSTQ, sd.meta_save_task());
    sd.meta_save_task().clear();
    task_del(&SYSTQ, sd.hotspare_rebuild_task());
    sd.hotspare_rebuild_task().clear();
    task_del(sd.taskq(), sd.done_task());
    sd.done_task().clear();
}

/// `sr_discipline_shutdown(sd, meta_save, dying)` up to its `dying == -1` return, which
/// `sr_quiesce` takes: a rebuild aborted and waited for, the metadata saved (`meta_save`),
/// the volume no longer ready, a pending sync woken and waited for (with a flush the
/// metadata task owes, at most 60 s). The state's guard is given back for the caller's
/// last word in the same section (the C's `splbio`).
pub fn sr_discipline_stop<G: ProcGlue>(sd: &SdRef, meta_save: bool) -> MutexedGuard<'_, SdState> {
    // If rebuilding, abort rebuild and drain I/O.
    {
        let mut st = sd.state.lock();
        if st.reb_active {
            sd.set_reb_abort(true);
            while st.reb_active {
                let _ = st.sleep_nsec(sd.chan(), PWAIT, "sr_shutdown", 1_000_000);
            }
        }
    }

    if meta_save {
        let _ = sr_meta_save::<G>(sd, &mut sd.meta.write(), 0);
    }

    let mut st = sd.state.lock();
    st.ready = false;

    // make sure there isn't a sync pending and yield
    wakeup(sd.chan());
    while st.sync || st.must_flush {
        let r = st.sleep_nsec(sd.sync_chan(), MAXPRI as i32, "sr_down", 60_000_000_000);
        if r == Err(Errno::EWOULDBLOCK) {
            break;
        }
    }
    st
}

/// `sr_discipline_shutdown`: volume `sd` stopped ([`sr_discipline_stop`]), its sensor
/// deleted, its SCSI target detached (forced unless `dying`), its chunks closed, its task
/// queue destroyed and the volume freed. `ss` is the caller's hold of `sc_lock`.
pub fn sr_discipline_shutdown<G: ProcGlue>(
    sd: &SdRef,
    ss: &mut ScState,
    meta_save: bool,
    dying: bool,
) {
    drop(sr_discipline_stop::<G>(sd, meta_save));

    sr_sensors_delete(sd, ss);

    let t = sd.target();
    if t != 0 {
        let sc = sr_softc(sd.sc());
        if let Some(bus) = sc.scsibus() {
            let flags = if dying { 0 } else { DETACH_FORCE };
            let _ = scsi_detach_lun(&bus, i32::from(t), 0, flags);
        }
    }

    sr_chunks_unwind::<G>(&mut sd.meta.write());

    taskq_destroy(sd.taskq().clone());

    sr_discipline_free(sd, ss);
}

/// `sr_discipline_init`: the discipline of RAID level `level` (0, 1, 5, 6, `'c'` CONCAT;
/// `'C'` CRYPTO and `0x1C` RAID 1C under `CRYPTO`), with its functions and words; `None`
/// for a level softraid does not know. The tasks are set once the volume is shared
/// ([`sr_discipline_tasks`]).
pub fn sr_discipline_init<G: ProcGlue>(level: i32) -> Option<DisciplineKind> {
    match level {
        0 => Some(sr_raid0_discipline_init()),
        1 => Some(sr_raid1_discipline_init()),
        5 => Some(sr_raid5_discipline_init()),
        6 => Some(sr_raid6_discipline_init()),
        l if l == i32::from(b'c') => Some(sr_concat_discipline_init()),
        l if l == i32::from(b'C') => Some(sr_crypto_discipline_init::<G>()),
        0x1C => Some(sr_raid1c_discipline_init::<G>()),
        _ => None,
    }
}

/// The midlayer's transfer of unit `w`; `panic(9)` for a unit without one (the C's
/// `wu->swu_xs` of an emulated command is always set).
fn unit_xs<'a>(sd: &Discipline, st: &'a mut SdState, w: WuId) -> &'a mut ScsiXfer {
    match &mut st.unit(w).xs {
        WuXs::Scsi(xs) => xs,
        _ => kpanic(format_args!(
            "{}: wu {} has no transfer",
            sd.sc().xname(),
            w.0
        )),
    }
}

/// `sr_raid_inquiry`: the volume's INQUIRY data (vendor, product and revision of its
/// metadata).
///
/// # Errors
///
/// `EINVAL` for a CDB of another length, `EOPNOTSUPP` for vital product data.
pub fn sr_raid_inquiry(sd: &SdRef, w: WuId) -> Result<(), Errno> {
    let mut st = sd.state.lock();
    let (vendor, product, revision) = (st.io.vendor, st.io.product, st.io.revision);
    let xs = unit_xs(sd, &mut st, w);
    if xs.cmdlen != size_of::<ScsiInquiry>() {
        return Err(Errno::EINVAL);
    }
    if xs.cmd_as::<ScsiInquiry>().flags & SI_EVPD != 0 {
        return Err(Errno::EOPNOTSUPP);
    }
    let mut inq = ScsiInquiryData::new();
    inq.device = T_DIRECT;
    inq.dev_qual2 = 0;
    inq.version = SCSI_REV_2;
    inq.response_format = SID_SCSI2_RESPONSE;
    inq.additional_length = SID_SCSI2_ALEN as u8;
    inq.flags |= SID_CmdQue;
    strlcpy(&mut inq.vendor, &vendor);
    strlcpy(&mut inq.product, &product);
    strlcpy(&mut inq.revision, &revision);
    scsi_copy_internal_data(xs, bytes_of(slice::from_ref(&inq)));
    Ok(())
}

/// `sr_raid_read_cap`: READ CAPACITY (10), clamped to `0xffffffff`, or (16).
///
/// # Errors
///
/// `EIO` for another command (the C's 1), or a sector size of 0.
pub fn sr_raid_read_cap(sd: &SdRef, w: WuId) -> Result<(), Errno> {
    let mut st = sd.state.lock();
    let (size, secsize) = (st.io.size, st.io.secsize);
    let xs = unit_xs(sd, &mut st, w);
    let Some(blocks) = size
        .wrapping_mul(DEV_BSIZE as i64)
        .checked_div(i64::from(secsize))
    else {
        return Err(Errno::EIO);
    };
    let addr = blocks.wrapping_sub(1) as u64;
    match xs.cmd.opcode {
        READ_CAPACITY => {
            let mut rcd = ScsiReadCapData::default();
            _lto4b(u32::try_from(addr).unwrap_or(0xffff_ffff), &mut rcd.addr);
            _lto4b(secsize, &mut rcd.length);
            scsi_copy_internal_data(xs, bytes_of(slice::from_ref(&rcd)));
            Ok(())
        }
        READ_CAPACITY_16 => {
            let mut rcd16 = ScsiReadCapData16::default();
            _lto8b(addr, &mut rcd16.addr);
            _lto4b(secsize, &mut rcd16.length);
            scsi_copy_internal_data(xs, bytes_of(slice::from_ref(&rcd16)));
            Ok(())
        }
        _ => Err(Errno::EIO),
    }
}

/// `sr_raid_tur`: TEST UNIT READY; an offline or invalid volume sets the sense data.
///
/// # Errors
///
/// `EIO` when the volume is not ready (the C's 1).
pub fn sr_raid_tur(sd: &SdRef, _w: WuId) -> Result<(), Errno> {
    let mut st = sd.state.lock();
    let (key, asc, ascq) = match st.vol_status {
        BIOC_SVOFFLINE => (SKEY_NOT_READY, 0x04, 0x11),
        BIOC_SVINVALID => (SKEY_HARDWARE_ERROR, 0x05, 0x00),
        _ => return Ok(()),
    };
    st.sense.error_code = SSD_ERRCODE_CURRENT;
    st.sense.flags = key;
    st.sense.add_sense_code = asc;
    st.sense.add_sense_code_qual = ascq;
    st.sense.extra_len = 4;
    Err(Errno::EIO)
}

/// `sr_raid_request_sense`: the latest sense data into the transfer, then cleared.
///
/// # Errors
///
/// None; the `Result` is the discipline's function's.
pub fn sr_raid_request_sense(sd: &SdRef, w: WuId) -> Result<(), Errno> {
    let mut st = sd.state.lock();
    let sense = mem::take(&mut st.sense);
    unit_xs(sd, &mut st, w).sense = sense;
    Ok(())
}

/// `sr_raid_start_stop`: nothing to do, a discipline always reflects the correct status
/// (the C's test of `ss != NULL` cannot fail: it is the transfer's own CDB).
///
/// # Errors
///
/// None; the `Result` is the discipline's function's.
pub fn sr_raid_start_stop(_sd: &SdRef, _w: WuId) -> Result<(), Errno> {
    Ok(())
}

/// `sr_raid_sync`: waits until no unit is out but the caller's (`wu`; `None`: a fake one,
/// `SR_WUF_FAKE`, not counted), 15 seconds at a time; `sr_discipline_shutdown` waits for
/// its end on `&sd->sd_sync`.
///
/// # Errors
///
/// `EIO` when a wait timed out (the C's 1).
pub fn sr_raid_sync(sd: &SdRef, wu: Option<WuId>) -> Result<(), Errno> {
    // when doing a fake sync don't count the wu
    let ios = i32::from(wu.is_some());
    let mut rv = Ok(());
    let mut st = sd.state.lock();
    st.sync = true;
    while st.wu_pending > ios {
        if st
            .sleep_nsec(sd.chan(), PRIBIO, "sr_sync", 15_000_000_000)
            .is_err_and(|e| e == Errno::EWOULDBLOCK)
        {
            rv = Err(Errno::EIO);
            break;
        }
    }
    st.sync = false;
    drop(st);
    wakeup(sd.sync_chan());
    rv
}

/// `sr_raid_intr`: ccb `c`'s I/O is done (`sd_scsi_intr`), under the state's lock: its
/// counts ([`sr_ccb_done`]) and its unit's completion ([`sr_wu_done`]).
pub fn sr_raid_intr(sd: &Discipline, st: &mut SdState, c: CcbId) -> Printed {
    let printed = sr_ccb_done(sd, st, c);
    if let Some(w) = st.ccb_mut(c).wu {
        sr_wu_done(st, w);
    }
    printed
}

/// `sr_schedule_wu`: unit `w`, its ccbs built under `st` (the caller's section of the
/// state's lock, given up here), is started, deferred behind a pending unit whose blocks
/// it overlaps, or left as it is (a unit being constructed or rebuilt).
pub fn sr_schedule_wu(sd: &SdRef, mut st: MutexedGuard<'_, SdState>, w: WuId) {
    kassert!(st.unit(w).io_count > 0);
    let mut starts = Starts::new();
    match st.unit(w).state {
        // Construct the work unit, do not schedule it; a deferred work unit being
        // reconstructed, do not start.
        SR_WU_CONSTRUCT | SR_WU_REQUEUE => return,
        // Current work unit failed, restart.
        SR_WU_RESTART => sr_raid_startwu(sd, &mut st, w, &mut starts),
        SR_WU_INPROGRESS => {
            if !sr_wu_collide(&mut st, w) {
                sr_raid_startwu(sd, &mut st, w, &mut starts);
            }
        }
        s => {
            drop(st);
            kpanic(format_args!(
                "sr_schedule_wu: work unit not in progress (state {s})"
            ));
        }
    }
    drop(st);
    sr_start_ccbs(sd, &mut starts);
}

/// `sr_schedule_wu`'s walk of the pending queue backwards: whether unit `w` overlaps a
/// pending unit, which then gets it as the last collider of its chain (`w` deferred).
fn sr_wu_collide(st: &mut SdState, w: WuId) -> bool {
    let (start, end) = {
        let u = st.unit(w);
        (u.blk_start, u.blk_end)
    };
    let mut at_ = st.wu_pendq.last();
    while let Some(i) = at_ {
        let p = at(&mut st.wu, i, "work unit");
        if !(end < p.blk_start || p.blk_end < start) {
            // Defer work unit due to LBA collision.
            st.unit(w).state = SR_WU_DEFERRED;
            let mut tail = WuId(i);
            while let Some(c) = st.unit(tail).collider {
                tail = c;
            }
            st.unit(tail).collider = Some(w);
            st.wu_enqueue(w, WuQueue::Def);
            st.collisions += 1;
            return true;
        }
        at_ = st.wu_pendq.prev(&st.wu, i);
    }
    false
}

/// `sr_raid_startwu`: unit `w` off the deferred queue and onto the pending one (a restarted
/// unit is there already), then its ccbs' tokens taken into `starts` for the caller to start
/// once the lock is left ([`sr_start_ccbs`]).
pub fn sr_raid_startwu(sd: &Discipline, st: &mut SdState, w: WuId, starts: &mut Starts) {
    // The unit is taken off the queue it is on: a collider sr_raid_recreate_wu made
    // SR_WU_REQUEUE is still on the deferred queue (the C only takes off a DEFERRED one).
    if st.unit(w).on() == WuQueue::Def {
        st.wu_dequeue(w);
    }
    let u = st.unit(w);
    if u.state == SR_WU_DEFERRED {
        u.state = SR_WU_INPROGRESS;
    }
    if u.state != SR_WU_RESTART {
        st.wu_enqueue(w, WuQueue::Pend);
    }
    // Start all of the individual I/Os.
    let u = st.unit(w);
    if u.cb_active {
        kpanic(format_args!("{}: sr_startwu_callback", sd.sc().xname()));
    }
    u.cb_active = true;
    let first = u.ccbs.first();
    sr_collect(sd, st, w, first, starts);
}

/// The tokens of unit `w`'s ccbs from `from` on, at most [`START_BATCH`], into `starts`
/// (each ccb in flight); the unit's collection is over (`swu_cb_active` cleared) when no
/// ccb is left.
fn sr_collect(
    sd: &Discipline,
    st: &mut SdState,
    w: WuId,
    from: Option<usize>,
    starts: &mut Starts,
) {
    let mut next = from;
    for slot in &mut starts.at {
        let Some(i) = next else {
            break;
        };
        next = at(&mut st.wu, w.0, "work unit").ccbs.next(&st.ccb, i);
        let x = at(&mut st.ccb, i, "ccb");
        let CcbBuf::Parked(tok) = mem::replace(&mut x.buf, CcbBuf::InFlight) else {
            kpanic(format_args!(
                "{}: ccb {i} of wu {} is not idle",
                sd.sc().xname(),
                w.0
            ));
        };
        *slot = Some(Start { c: CcbId(i), tok });
    }
    starts.more = next.map(|i| (w, i));
    if starts.more.is_none() {
        st.unit(w).cb_active = false;
    }
}

/// Starts the ccbs [`sr_raid_startwu`] took, and the rest of a unit of more than
/// [`START_BATCH`], one section of the state's lock per batch. `starts` stays where its owner
/// made it: the strategies below go down the chunks' drivers from here.
pub fn sr_start_ccbs(sd: &SdRef, starts: &mut Starts) {
    loop {
        for slot in &mut starts.at {
            if let Some(s) = slot.take() {
                sr_ccb_start(sd, s);
            }
        }
        let Some((w, i)) = starts.more.take() else {
            return;
        };
        let mut st = sd.state.lock();
        sr_collect(sd, &mut st, w, Some(i), starts);
    }
}

/// `VOP_STRATEGY(ccb->ccb_buf.b_vp, &ccb->ccb_buf)`: the ccb's callback (and a write's
/// `v_numoutput++`) set in one section of the cache's lock, then the buffer down its
/// chunk's vnode. The strategy's answer is not looked at, as the C's: an error comes back
/// through `biodone`.
fn sr_ccb_start(sd: &SdRef, s: Start) {
    let Start { c, tok } = s;
    let Some(vn) = tok.buf().vnode_bufs() else {
        kpanic(format_args!(
            "{}: ccb {} has no vnode",
            sd.sc().xname(),
            c.0
        ));
    };
    let Ok(word) = u32::try_from(c.0) else {
        kpanic(format_args!("{}: ccb {} past u32", sd.sc().xname(), c.0));
    };
    let write = !tok.buf().isset(B_READ);
    let mut g = CACHE.lock();
    let old = tok.buf().set_iodone_locked(
        &mut g,
        Some(Iodone::Shared(sr_ccb_iodone, MArc::erase(sd.clone()), word)),
    );
    if write {
        vn.numoutput_inc_locked(&mut g);
    }
    drop(g);
    drop(old);
    let _ = vn.owner().strategy(tok);
}

/// The ccb's `b_iodone` (`sd_scsi_intr` called by `biodone`): the token parked again in
/// ccb `word`, the discipline's interrupt function run under the state's lock, then what
/// it asked to print and the tasks it asked for.
fn sr_ccb_iodone(owner: &AnyArc, t: BufRef, word: u32) {
    let Some(sd) = owner.downcast_ref::<Discipline>() else {
        kpanic(format_args!("sr_ccb_iodone: not a discipline"));
    };
    let c = CcbId(word as usize);
    let mut st = sd.state.lock();
    let x = st.ccb_mut(c);
    if !matches!(x.buf, CcbBuf::InFlight) {
        drop(st);
        kpanic(format_args!(
            "{}: ccb {} done while not in flight",
            sd.sc().xname(),
            c.0
        ));
    }
    x.buf = CcbBuf::Parked(t);
    let printed = sd.dis.scsi_intr(sd, &mut st, c);
    let kicks = st.take_kicks();
    drop(st);
    sr_print(sd, printed);
    if kicks.any() {
        match owner.clone().downcast_arc::<Discipline>() {
            Some(sd) => sr_kick(&sd, kicks),
            None => kpanic(format_args!("sr_ccb_iodone: not a discipline")),
        }
    }
}

/// Adds the tasks asked for under the state's lock ([`Kicks`]), the lock left.
pub fn sr_kick(sd: &SdRef, k: Kicks) {
    let p = sd.as_pin();
    if k.done {
        task_add(sd.taskq(), project(p, Discipline::done_task));
    }
    if k.meta_save {
        task_add(&SYSTQ, project(p, Discipline::meta_save_task));
    }
    if k.hotspare_rebuild {
        task_add(&SYSTQ, project(p, Discipline::hotspare_rebuild_task));
    }
}

/// `task_set` of the discipline's tasks (`sr_discipline_init`'s two and the done queue's),
/// each holding a counted handle of it: a cycle [`sr_discipline_free`] breaks, each task
/// taken off its queue and given its handle back.
pub fn sr_discipline_tasks<G: ProcGlue>(sd: &SdRef) {
    sd.done_task()
        .set_shared(sr_wu_done_task, MArc::erase(sd.clone()));
    sd.meta_save_task()
        .set_shared(sr_meta_save_callback::<G>, MArc::erase(sd.clone()));
    sd.hotspare_rebuild_task()
        .set_shared(sr_hotspare_rebuild_callback::<G>, MArc::erase(sd.clone()));
}

/// `sr_raid_recreate_wu`: unit `w` and each collider after it rebuilt (`SR_WU_REQUEUE`:
/// its ccbs released and `sd_scsi_rw` called again, which builds them without scheduling).
pub fn sr_raid_recreate_wu(sd: &SdRef, w: WuId) {
    let mut next = Some(w);
    while let Some(u) = next {
        next = {
            let mut st = sd.state.lock();
            sr_wu_release_ccbs(&mut st, u);
            let x = st.unit(u);
            x.state = SR_WU_REQUEUE;
            x.collider
        };
        if sd.dis.scsi_rw(sd, u).is_err() {
            kpanic(format_args!("could not requeue I/O"));
        }
    }
}

/// `sr_alloc_resources`: the units and the ccbs.
///
/// # Errors
///
/// `ENOMEM`, with the error in the softc's status.
pub fn sr_alloc_resources(sd: &SdRef, ss: &mut ScState) -> Result<(), Errno> {
    if sr_wu_alloc(sd).is_err() {
        sr_error(ss, format_args!("unable to allocate work units"));
        return Err(Errno::ENOMEM);
    }
    if sr_ccb_alloc(sd).is_err() {
        sr_error(ss, format_args!("unable to allocate ccbs"));
        return Err(Errno::ENOMEM);
    }
    Ok(())
}

/// `sr_free_resources`: the units, then the ccbs.
pub fn sr_free_resources(sd: &SdRef) {
    sr_wu_free(sd);
    sr_ccb_free(sd);
}

/// `sr_set_chunk_state`: chunk `c` to `new_state` (only online to offline; anything else
/// is `panic(9)`), the volume's state recomputed, the metadata saved by its task.
pub fn sr_set_chunk_state(sd: &Discipline, st: &mut SdState, c: usize, new_state: i32) {
    let old_state = st.io.status(c);
    // multiple IOs to the same chunk that fail will come through here
    if old_state == new_state {
        return;
    }
    if old_state != BIOC_SDONLINE || new_state != BIOC_SDOFFLINE {
        kpanic(format_args!(
            "{}: {}: {}: invalid chunk state transition {} -> {}",
            sd.sc().xname(),
            Str(&st.io.devname),
            Str(&st.io.chunks[c].devname),
            old_state,
            new_state
        ));
    }
    at(&mut st.io.chunks, c, "chunk").status = new_state;
    sd.dis.set_vol_state(sd, st);
    st.must_flush = true;
    st.kick.meta_save = true;
}

/// The number of the volume's chunks in each state (`states[BIOC_SD*]`), as
/// `sd_set_vol_state` counts them; `panic(9)` on a state past `SR_MAX_STATES`.
pub fn sr_chunk_states(sd: &Discipline, st: &SdState) -> [usize; SR_MAX_STATES] {
    let mut states = [0usize; SR_MAX_STATES];
    for i in 0..st.io.chunk_no as usize {
        let s = st.io.status(i);
        match usize::try_from(s) {
            Ok(s) if s < SR_MAX_STATES => states[s] += 1,
            _ => kpanic(format_args!(
                "{}: {}: {}: invalid chunk state",
                sd.sc().xname(),
                Str(&st.io.devname),
                Str(&st.io.chunks[i].devname)
            )),
        }
    }
    states
}

/// `sr_set_vol_state`: online when every chunk is, else offline; from a volume that is not
/// online, `panic(9)`.
pub fn sr_set_vol_state(sd: &Discipline, st: &mut SdState) {
    let nd = st.io.chunk_no as usize;
    let states = sr_chunk_states(sd, st);
    let new_state = if states[BIOC_SDONLINE as usize] == nd {
        BIOC_SVONLINE
    } else {
        BIOC_SVOFFLINE
    };
    let old_state = st.vol_status;
    if old_state != BIOC_SVONLINE {
        kpanic(format_args!(
            "{}: {}: invalid volume state transition {} -> {}",
            sd.sc().xname(),
            Str(&st.io.devname),
            old_state,
            new_state
        ));
    }
    st.vol_status = new_state;
}

/// `sr_block_get`: `length` zeroed bytes a ccb owns (`SR_CCBF_FREEBUF`), not waiting
/// (`None`: no memory); `sr_block_put` is their drop.
pub fn sr_block_get(length: usize) -> Option<MArray<u8>> {
    MArray::new(M_DEVBUF, M_NOWAIT, length, |_| 0u8)
}

/// `sr_checksum_print`: a checksum as hexadecimal digits.
pub fn sr_checksum_print(md5: &[u8; MD5_DIGEST_LENGTH]) {
    for b in md5 {
        printf(format_args!("{b:02x}"));
    }
}

/// `sr_checksum`: the MD5 digest of `src`.
pub(crate) fn sr_checksum(src: &[u8]) -> [u8; MD5_DIGEST_LENGTH] {
    let mut ctx = Md5Ctx::new();
    ctx.update(src);
    let mut digest = [0; MD5_DIGEST_LENGTH];
    ctx.finalize(&mut digest);
    digest
}

/// `sr_uuid_generate`: a random (version 4, RFC 4122 variant) uuid.
pub fn sr_uuid_generate(uuid: &mut SrUuid) {
    arc4random_buf(&mut uuid.sui_id);
    // UUID version 4: random
    uuid.sui_id[6] &= 0x0f;
    uuid.sui_id[6] |= 0x40;
    // RFC4122 variant
    uuid.sui_id[8] &= 0x3f;
    uuid.sui_id[8] |= 0x80;
}

/// `sr_uuid_format`: the uuid as `xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`, NUL-terminated (the
/// C's 37-byte string, here returned by value).
pub fn sr_uuid_format(uuid: &SrUuid) -> [u8; 37] {
    let u = &uuid.sui_id;
    let mut s = [0u8; 37];
    let _ = snprintf(
        &mut s,
        format_args!(
            "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
            u[0],
            u[1],
            u[2],
            u[3],
            u[4],
            u[5],
            u[6],
            u[7],
            u[8],
            u[9],
            u[10],
            u[11],
            u[12],
            u[13],
            u[14],
            u[15]
        ),
    );
    s
}

/// `sr_uuid_print`: the uuid printed, then a newline when `cr`.
pub fn sr_uuid_print(uuid: &SrUuid, cr: bool) {
    let s = sr_uuid_format(uuid);
    printf(format_args!("{}{}", Str(&s), if cr { "\n" } else { "" }));
}

/// `sr_already_assembled`: whether a volume of `ss`'s list has the uuid `uuid` (the C
/// compares the new volume's, which is not in the list yet).
pub fn sr_already_assembled(ss: &ScState, uuid: &SrUuid) -> bool {
    ss.dis_list
        .iter()
        .any(|sd| sd.meta.read().md.ssdi().ssd_uuid == *uuid)
}

/// `sr_validate_stripsize`: the shift of strip size `b`, which must be a power of two
/// multiple of `DEV_BSIZE` (`None`: the C's -1). A zero size is refused: the C's loop looks
/// for its lowest set bit for ever.
pub fn sr_validate_stripsize(b: u32) -> Option<u32> {
    if b == 0 || !b.is_multiple_of(DEV_BSIZE as u32) {
        return None;
    }
    let s = b.trailing_zeros();
    // only multiple of twos
    if b >> s != 1 {
        return None;
    }
    Some(s)
}

/// `sr_quiesce`: every volume of softraid0, the last attached first, stopped and made ready
/// again (`sr_discipline_shutdown(sd, 1, -1)`: its rebuild aborted, its metadata saved, its
/// syncs waited for), on the way down. The list is walked under a read hold of `sc_lock`
/// (the C takes none).
pub fn sr_quiesce<G: ProcGlue>() {
    let Some(dev) = SOFTRAID0.get() else {
        return;
    };
    let sc = sr_softc(dev);

    // Shutdown disciplines in reverse attach order.
    let ss = sc.lock.read();
    for sd in ss.dis_list.iter().rev() {
        sr_discipline_stop::<G>(sd, true).ready = true;
    }
}

/// `sr_shutdown`: softraid0's children told the power is going down (softraid is not under
/// mainbus), then every volume shut down, the last attached first, under `sc_lock` (the C
/// takes none).
pub fn sr_shutdown<G: ProcGlue>(dying: bool) {
    let Some(dev) = SOFTRAID0.get() else {
        return;
    };
    let sc = sr_softc(dev);

    // Since softraid is not under mainbus, we have to explicitly notify its children that
    // the power is going down, so they can execute their shutdown hooks.
    let _ = config_suspend(dev, DVACT_POWERDOWN);

    // Shutdown disciplines in reverse attach order.
    let mut ss = sc.lock.write();
    while let Some(sd) = ss.dis_list.last().cloned() {
        sr_discipline_shutdown::<G>(&sd, &mut ss, true, dying);
    }
}

/// `sr_validate_io`: unit `w`'s transfer checked against the volume (online, a block count,
/// a 6, 10 or 16-byte CDB, within the volume), its block range set; answers the first
/// block in `DEV_BSIZE` units.
///
/// # Errors
///
/// What is wrong ([`Invalid`], reported by the caller once the lock is left); past the
/// volume's end the sense data is set.
pub fn sr_validate_io(
    sd: &Discipline,
    st: &mut SdState,
    w: WuId,
    func: &'static str,
) -> Result<Daddr, Invalid> {
    if st.io.data_blkno == 0 {
        kpanic(format_args!("invalid data blkno"));
    }
    if st.vol_status == BIOC_SVOFFLINE {
        return Err(Invalid::Offline);
    }
    let Some(x) = st.xfer(w) else {
        kpanic(format_args!(
            "{}: {func}: wu {} has no transfer",
            sd.sc().xname(),
            w.0
        ));
    };
    let devname = st.io.devname;
    if x.datalen == 0 {
        return Err(Invalid::BlockCount { func, devname });
    }
    let cdb = bytes_of(slice::from_ref(&x.cmd));
    let lba = match x.cmdlen {
        10 => pod::at::<ScsiRw10>(cdb, 0).map(|c| u64::from(_4btol(&c.addr))),
        16 => pod::at::<ScsiRw16>(cdb, 0).map(|c| _8btol(&c.addr)),
        6 => pod::at::<ScsiRw>(cdb, 0).map(|c| u64::from(_3btol(&c.addr))),
        _ => None,
    };
    let Some(lba) = lba else {
        return Err(Invalid::Cmdlen { func, devname });
    };
    let per = i64::from(st.io.secsize / DEV_BSIZE as u32);
    let count = i64::try_from(x.datalen >> DEV_BSHIFT).unwrap_or(i64::MAX);
    let range = i64::try_from(lba)
        .ok()
        .and_then(|b| b.checked_mul(per))
        .and_then(|b| Some((b, b.checked_add(count)?.checked_sub(1)?)));
    let size = st.io.size;
    match range {
        Some((start, end)) if start >= 0 && end <= size => {
            let u = st.unit(w);
            u.blk_start = start;
            u.blk_end = end;
            Ok(start)
        }
        _ => {
            st.sense.error_code = SSD_ERRCODE_CURRENT | SSD_ERRCODE_VALID;
            st.sense.flags = SKEY_ILLEGAL_REQUEST;
            st.sense.add_sense_code = 0x21;
            st.sense.add_sense_code_qual = 0x00;
            st.sense.extra_len = 4;
            Err(Invalid::Range)
        }
    }
}

/// `sr_rebuild_start` (`kthread_create_deferred`'s function): the rebuild thread of volume
/// `arg`, named after softraid's node (`DEVNAME(sc)`).
fn sr_rebuild_start<G: ProcGlue>(arg: AnyArc) {
    let Some(sd) = arg.clone().downcast_arc::<Discipline>() else {
        kpanic(format_args!("sr_rebuild_start: not a discipline"));
    };
    if thread::create(
        SR_THREAD_NAME,
        thread::Start::Shared(sr_rebuild_thread::<G>, arg),
    )
    .is_err()
    {
        printf(format_args!(
            "{}: unable to start background operation\n",
            sd.sc().xname()
        ));
    }
}

/// `sr_rebuild_thread`: the discipline's rebuild (`sd_rebuild`) of volume `arg`, marked
/// active while it runs; its handle keeps the volume until the thread exits.
#[allow(
    clippy::needless_pass_by_value,
    reason = "the thread owns its handle: dropped here, before the thread exits"
)]
fn sr_rebuild_thread<G: ProcGlue>(arg: AnyArc) {
    let Some(sd) = arg.downcast_arc::<Discipline>() else {
        kpanic(format_args!("sr_rebuild_thread: not a discipline"));
    };
    sd.state.lock().reb_active = true;
    sd.dis.rebuild(&sd, sr_meta_save::<G>);
    sd.state.lock().reb_active = false;
}

/// One of `sr_rebuild`'s transfers (`xs_r`, `xs_w`): a 16-byte `opcode` of `lbasz` sectors
/// at `lba`, its `datalen` bytes at kernel address `data`.
fn sr_rebuild_xfer(
    flags: i32,
    opcode: u8,
    lba: u64,
    lbasz: u32,
    data: usize,
    datalen: usize,
) -> SrXfer {
    let mut c = zeroed::<ScsiRw16>();
    c.opcode = opcode;
    _lto4b(lbasz, &mut c.length);
    _lto8b(lba, &mut c.addr);
    let mut cmd = ScsiGeneric::default();
    let _ = pod::put(bytes_of_mut(slice::from_mut(&mut cmd)), 0, &c);
    SrXfer {
        flags,
        cmd,
        cmdlen: size_of::<ScsiRw16>(),
        data,
        datalen,
        error: XS_NOERROR,
    }
}

/// One step of [`sr_rebuild`]: units `w_r` and `w_w` given the read `xs_r` and the write
/// `xs_w` (`SR_WU_CONSTRUCT`, `SR_WUF_REBUILD`, the write `SR_WUF_WAKEUP`), built by the
/// discipline without being scheduled; then, in one section, the write deferred as the read's
/// collider (the read's completion starts it) and the read scheduled (the C's two `splbio`).
/// When `check_abort` (every step but the first), the abort the C reads after the previous
/// step's save is read in the section that sets the units up.
fn sr_rebuild_io(
    sd: &SdRef,
    w_r: WuId,
    w_w: WuId,
    xs_r: SrXfer,
    xs_w: SrXfer,
    check_abort: bool,
) -> Result<(), RebuildStop> {
    {
        let mut st = sd.state.lock();
        if check_abort && sd.reb_abort() {
            return Err(RebuildStop::Aborted);
        }
        for (w, xs, flags) in [
            (w_r, xs_r, SR_WUF_REBUILD),
            (w_w, xs_w, SR_WUF_REBUILD | SR_WUF_WAKEUP),
        ] {
            let u = st.unit(w);
            u.state = SR_WU_CONSTRUCT;
            u.flags |= flags;
            u.xs = WuXs::Own(xs);
        }
    }
    if sd.dis.scsi_rw(sd, w_r).is_err() {
        return Err(RebuildStop::Failed("could not create read io"));
    }
    if sd.dis.scsi_rw(sd, w_w).is_err() {
        return Err(RebuildStop::Failed("could not create write io"));
    }

    // collide with the read io so that we get automatically started when the read is done
    let mut st = sd.state.lock();
    st.unit(w_w).state = SR_WU_DEFERRED;
    st.unit(w_r).collider = Some(w_w);
    st.wu_enqueue(w_w, WuQueue::Def);
    st.unit(w_r).state = SR_WU_INPROGRESS;
    sr_schedule_wu(sd, st, w_r);
    Ok(())
}

/// `sr_rebuild`: volume `sd` copied onto its rebuilding chunk, `SR_REBUILD_IO_SIZE` blocks
/// at a time from where the metadata says it stopped: each step reads through the
/// discipline and writes the same blocks back (the discipline sends the write to the
/// rebuilding chunk), its write waited for; the metadata, saved through `save` at each new
/// percent, records the progress. Once done the chunk is online. An abort
/// (`sr_discipline_shutdown`) is seen after each step's save.
///
/// The step's buffer is a 64 KB array of `malloc(9)` (the C's `dma_alloc`, as
/// `sr_block_get`'s). A volume whose sector size is under `DEV_BSIZE` is not
/// rebuilt (the C divides by zero), and a unit the volume no longer has (its pool taken by a
/// shutdown the C would race into freed memory) ends the rebuild as a failed step does.
pub fn sr_rebuild(sd: &SdRef, save: SrMetaSaveFn) {
    let sc = sd.sc();
    let (vol_name, sec_size, size, rebuild_at, mut percent) = {
        let m = sd.meta.read();
        (
            m.md.ssd_devname,
            u64::from(m.md.ssdi().ssd_secsize),
            m.md.ssdi().ssd_size as u64,
            m.md.ssd_rebuild as u64,
            sr_rebuild_percent(&m.md),
        )
    };
    let io_size = SR_REBUILD_IO_SIZE as u64;
    let whole_blk = size / io_size;
    let partial_blk = size % io_size;
    let per_sec = sec_size / DEV_BSIZE as u64;
    if per_sec == 0 {
        return;
    }

    let mut restart = rebuild_at / io_size;
    if restart > whole_blk {
        printf(format_args!(
            "{}: bogus rebuild restart offset, starting from 0\n",
            sc.xname()
        ));
        restart = 0;
    }
    if restart != 0 {
        // XXX there is a hole here; there is a possibility that we had a restart however the
        // chunk that was supposed to be rebuilt is no longer valid; we can reach this
        // situation when a rebuild is in progress and the box crashes and on reboot the
        // rebuild chunk is different (like zero'd or replaced). We need to check the uuid of
        // the chunk that is being rebuilt to assert this.
        printf(format_args!(
            "{}: resuming rebuild on {} at {}%\n",
            sc.xname(),
            Str(&vol_name),
            percent
        ));
    }

    // currently this is 64k
    let len = (SR_REBUILD_IO_SIZE as usize) << DEV_BSHIFT;
    let Some(buf) = MArray::new(M_DEVBUF, M_WAITOK, len, |_| 0u8) else {
        return;
    };
    let addr = buf.as_ptr().addr();
    let mut old_percent = -1;
    let mut stop = None;
    let mut stepped = false;
    for blk in restart..=whole_blk {
        let mut sz = io_size;
        if blk == whole_blk {
            if partial_blk == 0 {
                break;
            }
            sz = partial_blk;
        }
        let lba = (blk * io_size) / per_sec;
        let lbasz = ((sz << DEV_BSHIFT) / sec_size) as u32;
        let datalen = (sz << DEV_BSHIFT) as usize;

        // get some wu
        let w_r = sr_scsi_wu_get(sd, 0);
        let w_w = sr_scsi_wu_get(sd, 0);
        let (Some(w_r), Some(w_w)) = (w_r, w_w) else {
            for w in [w_r, w_w].into_iter().flatten() {
                sr_scsi_wu_put(sd, w);
            }
            stop = Some(RebuildStop::Failed(""));
            break;
        };

        // setup read io, then write io
        let xs_r = sr_rebuild_xfer(SCSI_DATA_IN, READ_16, lba, lbasz, addr, datalen);
        let xs_w = sr_rebuild_xfer(SCSI_DATA_OUT, WRITE_16, lba, lbasz, addr, datalen);
        if let Err(why) = sr_rebuild_io(sd, w_r, w_w, xs_r, xs_w, stepped) {
            if let RebuildStop::Failed(what) = why {
                printf(format_args!("{}: {what}\n", sc.xname()));
            }
            sr_scsi_wu_put(sd, w_r);
            sr_scsi_wu_put(sd, w_w);
            stop = Some(why);
            break;
        }
        stepped = true;

        // wait for write completion
        let mut slept = false;
        {
            let mut st = sd.state.lock();
            while st.unit(w_w).flags & SR_WUF_REBUILDIOCOMP == 0 {
                let chan = sr_wu_chan(&mut st, w_w);
                let _ = st.sleep_nsec(chan, PRIBIO, "sr_rebuild", INFSLP);
                slept = true;
            }
        }
        // yield if we didn't sleep
        if !slept {
            let _ = tsleep_nsec(ptr::from_ref::<Device>(sc), PWAIT, "sr_yield", 1_000_000);
        }

        sr_scsi_wu_put(sd, w_r);
        sr_scsi_wu_put(sd, w_w);

        let mut m = sd.meta.write();
        m.md.ssd_rebuild = (lba * per_sec) as i64;

        // XXX - this should be based on size, not percentage.
        // save metadata every percent
        percent = sr_rebuild_percent(&m.md);
        if percent != old_percent && blk != whole_blk {
            if save(sd, &mut m, SR_META_DIRTY).is_err() {
                printf(format_args!(
                    "{}: could not save metadata to {}\n",
                    sc.xname(),
                    Str(&vol_name)
                ));
            }
            old_percent = percent;
        }
        // The abort is read with the next step's units, or below.
    }

    if stop.is_none() {
        // The last step's abort, then all done: the rebuilt chunk online.
        let kicks = {
            let mut st = sd.state.lock();
            if stepped && sd.reb_abort() {
                stop = Some(RebuildStop::Aborted);
            } else {
                let n = st.io.chunk_no as usize;
                if let Some(c) = (0..n).find(|&c| st.io.status(c) == BIOC_SDREBUILD) {
                    sd.dis.set_chunk_state(sd, &mut st, c, BIOC_SDONLINE);
                }
            }
            st.take_kicks()
        };
        sr_kick(sd, kicks);
    }

    if matches!(stop, None | Some(RebuildStop::Aborted)) {
        let mut m = sd.meta.write();
        if stop.is_none() {
            m.md.ssd_rebuild = 0;
        }
        // abort:
        if save(sd, &mut m, SR_META_DIRTY).is_err() {
            printf(format_args!(
                "{}: could not save metadata to {}\n",
                sc.xname(),
                Str(&vol_name)
            ));
        }
    }
    drop(buf);
}

/// `sr_find_discipline`: the volume of `ss`'s list named `devname` (`ssd_devname`).
pub fn sr_find_discipline(ss: &ScState, devname: &[u8]) -> Option<SdRef> {
    ss.dis_list
        .iter()
        .find(|sd| sr_name_eq(&sd.meta.read().md.ssd_devname, devname, 32))
        .cloned()
}

/// `sr_sensors_create`: volume `sd`'s drive sensor, described by its name `devname`,
/// attached to softraid's sensor device, and the refresh task registered with the first
/// sensor (every 10 s). `ss` is the caller's hold of `sc_lock`.
///
/// # Errors
///
/// `EIO` when the refresh task cannot be had (the C's 1); the sensor stays attached.
pub fn sr_sensors_create(sd: &SdRef, ss: &mut ScState, devname: &[u8]) -> Result<(), Errno> {
    let sc = sr_softc(sd.sc());

    sd.sensor.r#type.set(SENSOR_DRIVE);
    sd.sensor.status.set(SENSOR_S_UNKNOWN);
    let mut desc = [0u8; 32];
    strlcpy(&mut desc, devname);
    sd.sensor.desc.set(desc);

    sensor_attach_pin(&sc.sensordev, project(sd.as_pin(), |d| &d.sensor));

    if ss.sensor_task.is_none() {
        ss.sensor_task =
            sensor_task_register_shared(sd.sc().softc().clone(), sr_sensors_refresh, 10);
        if ss.sensor_task.is_none() {
            return Err(Errno::EIO);
        }
    }
    Ok(())
}

/// `sr_sensors_delete`: volume `sd`'s sensor detached, and the refresh task unregistered
/// when no volume of `ss`'s list has one attached any more.
pub fn sr_sensors_delete(sd: &Discipline, ss: &mut ScState) {
    if sd.sensor.is_attached() {
        let sc = sr_softc(sd.sc());
        sensor_detach(&sc.sensordev, &sd.sensor);
    }

    // Unregister the refresh task if we detached our last sensor.
    if ss.dis_list.iter().any(|x| x.sensor.is_attached()) {
        return;
    }
    if let Some(t) = ss.sensor_task.take() {
        sensor_task_unregister(&t);
    }
}

/// The drive sensor's value and status of a volume in state `vol_status` (`BIOC_SV*`).
pub fn sr_sensor_state(vol_status: i32) -> (i64, SensorStatus) {
    match vol_status {
        BIOC_SVOFFLINE => (SENSOR_DRIVE_FAIL, SENSOR_S_CRIT),
        BIOC_SVDEGRADED => (SENSOR_DRIVE_PFAIL, SENSOR_S_WARN),
        BIOC_SVREBUILD => (SENSOR_DRIVE_REBUILD, SENSOR_S_WARN),
        BIOC_SVSCRUB | BIOC_SVONLINE => (SENSOR_DRIVE_ONLINE, SENSOR_S_OK),
        // unknown
        _ => (0, SENSOR_S_UNKNOWN),
    }
}

/// `sr_sensors_refresh` (the sensor task's, every 10 s): each volume's sensor set from its
/// state. The volumes are walked through the target table, not `sc_dis_list`: the task runs
/// inside its own lock, which `sr_sensors_delete` takes to unregister it under `sc_lock`,
/// so the refresh cannot wait for `sc_lock`. The volumes with a sensor are exactly the
/// system disks, which have a target.
fn sr_sensors_refresh(owner: &AnyArc) {
    let Some(sc) = owner.clone().downcast_arc::<SrSoftc>() else {
        kpanic(format_args!("sr_sensors_refresh: not softraid's softc"));
    };
    sr_targets_each(&sc, |sd| {
        let vol_status = sd.state.lock().vol_status;
        let (value, status) = sr_sensor_state(vol_status);
        sd.sensor.value.set(value);
        sd.sensor.status.set(status);
    });
}

/// How many volumes [`sr_targets_each`] takes from one hold of the target table's lock.
const SR_TARGETS_BATCH: usize = 8;

/// Each volume of `sc`'s target table, in target order, handed to `f` with no lock held:
/// the handles are taken [`SR_TARGETS_BATCH`] at a time under one hold of the table's
/// lock, the walk resuming at the target after the last one taken (`docs/IDIOMS.md`, a
/// walk that calls out: a target number is a fixed place, so it needs no insertion
/// number). The C walks `sc_dis_list` at no lock; this takes one section for up to eight
/// volumes, O(`SR_MAX_LD`) for the whole walk.
fn sr_targets_each(sc: &SrSoftc, mut f: impl FnMut(&SdRef)) {
    let mut from = 1;
    loop {
        let mut batch: [Option<SdRef>; SR_TARGETS_BATCH] = [const { None }; SR_TARGETS_BATCH];
        let mut next = None;
        {
            let tg = sc.targets.lock();
            let mut slots = batch.iter_mut();
            for (t, sd) in tg.iter().enumerate().skip(from) {
                let Some(sd) = sd else {
                    continue;
                };
                let Some(slot) = slots.next() else {
                    next = Some(t);
                    break;
                };
                *slot = Some(sd.clone());
            }
        }
        for sd in batch.iter().flatten() {
            f(sd);
        }
        let Some(t) = next else {
            return;
        };
        from = t;
    }
}

/// `sr_bootuuid` and `sr_bootkey` (U212): the volume the machine booted from and its mask
/// key, as efiboot hands them over (`openbsd,sr-bootuuid` and `openbsd,sr-bootkey` in
/// `/chosen`, copied by machdep before autoconfiguration); zero when it did not. The key is
/// wiped once the attach has assembled the volumes.
pub struct SrBoot {
    /// `sr_bootuuid`.
    pub uuid: SrUuid,
    /// `sr_bootkey`.
    pub key: [u8; SR_CRYPTO_MAXKEYBYTES],
}

/// [`SrBoot`]: written by machdep, read by the boot assembly and `BIOCDELETERAID`.
static SR_BOOT: Mutexed<SrBoot> = Mutexed::new(
    IPL_NONE,
    SrBoot {
        uuid: SrUuid {
            sui_id: [0; SR_UUID_MAX],
        },
        key: [0; SR_CRYPTO_MAXKEYBYTES],
    },
);

/// `memcpy(&sr_bootuuid, prop, sizeof(sr_bootuuid))`: machdep's copy of the boot volume's
/// uuid.
pub fn sr_set_bootuuid(uuid: &[u8; SR_UUID_MAX]) {
    SR_BOOT.lock().uuid.sui_id = *uuid;
}

/// `memcpy(&sr_bootkey, prop, sizeof(sr_bootkey))`: machdep's copy of the boot volume's
/// mask key (machdep wipes its own).
pub fn sr_set_bootkey(key: &[u8; SR_CRYPTO_MAXKEYBYTES]) {
    SR_BOOT.lock().key.copy_from_slice(key);
}

/// `sr_bootuuid`, read.
pub fn sr_bootuuid() -> SrUuid {
    SR_BOOT.lock().uuid
}

/// `data = sr_bootkey` (`sr_boot_assembly`): the boot volume's mask key copied into the
/// caller's `out`, which the caller wipes once the volume is assembled.
pub fn sr_bootkey_copy(out: &mut [u8; SR_CRYPTO_MAXKEYBYTES]) {
    out.copy_from_slice(&SR_BOOT.lock().key);
}

/// `explicit_bzero(sr_bootkey, sizeof(sr_bootkey))` (`sr_attach`, after the boot
/// assembly).
pub fn sr_bootkey_wipe() {
    explicit_bzero(&mut SR_BOOT.lock().key);
}

/// [`sr_bio_handler`] of one process glue (`docs/SCAFFOLDING.md`): the function the
/// adapter's ioctl hands a bio command to.
pub type SrBioFn = fn(&DevRef, &SrSoftc, Option<&SdRef>, u64, &mut [u8]) -> Result<(), Errno>;

/// `sr_scsi_ioctl`: a bio(4) command (`IOCGROUP(cmd) == 'B'`) sent to a volume's disk goes
/// to the bio handler with that volume, the three that only read (`BIOCINQ`, `BIOCVOL`,
/// `BIOCDISK`) whatever the disk was opened for, any other only with `FWRITE` in `flag`, the
/// open file's flags (`OPENBSD_BUGS`, 1013); the cache ioctls are not supported.
///
/// # Errors
///
/// `ENODEV` (no volume at the link's target), `EPERM` (a command that needs `FWRITE`),
/// `EOPNOTSUPP` (`DIOCGCACHE`, `DIOCSCACHE`), `ENOTTY` (anything else), or the handler's.
pub fn sr_scsi_ioctl(
    a: &SrAdapter,
    link: &ScsiLink,
    cmd: u64,
    addr: &mut [u8],
    flag: i32,
) -> Result<(), Errno> {
    let Some(sd) = a.sc.target(usize::from(link.target)) else {
        return Err(Errno::ENODEV);
    };

    // Pass bio ioctls through to the bio handler.
    if iocgroup(cmd) == u64::from(b'B') {
        if !matches!(cmd, BIOCINQ | BIOCVOL | BIOCDISK) && flag & FWRITE == 0 {
            return Err(Errno::EPERM);
        }
        return (a.bio)(&a.dev, &a.sc, Some(&sd), cmd, addr);
    }

    match cmd {
        DIOCGCACHE | DIOCSCACHE => Err(Errno::EOPNOTSUPP),
        _ => Err(Errno::ENOTTY),
    }
}

/// `sr_bio_ioctl`: bio(4)'s entry for softraid's node (the function `bio_register` takes).
///
/// # Errors
///
/// As [`sr_bio_handler`].
pub fn sr_bio_ioctl<G: ProcGlue>(dev: &DevRef, cmd: u64, addr: &mut [u8]) -> Result<(), Errno> {
    let sc = sr_softc(dev);
    sr_bio_handler::<G>(dev, &sc, None, cmd, addr)
}

/// `sr_bio_handler`: bio command `cmd` on its argument `addr` (the kernel's copy; every
/// command's structure starts with its `struct bio`), from bio(4) (`sd` `None`) or from a
/// volume's disk ([`sr_scsi_ioctl`]), under `sc_lock`. The softc's status is started
/// afresh, given the command's result (`BIO_STATUS_SUCCESS` or `BIO_STATUS_ERROR`) and
/// copied into the argument's `bio_status`; a command that left a message answers 0
/// whatever it found, bioctl(8) printing the messages. `BIOCALARM` and `BIOCBLINK` do
/// nothing (the C's calls are commented out).
///
/// # Errors
///
/// The command's error when it left no message; `ENOTTY` for a command softraid does not
/// know.
pub fn sr_bio_handler<G: ProcGlue>(
    dev: &DevRef,
    sc: &SrSoftc,
    sd: Option<&SdRef>,
    cmd: u64,
    addr: &mut [u8],
) -> Result<(), Errno> {
    let mut guard = sc.lock.write();
    let ss: &mut ScState = &mut guard;

    bio_status_init(&mut ss.status, dev);

    let rv = match cmd {
        BIOCINQ => sr_bioc(addr, |bi: &mut BiocInq| {
            sr_ioctl_inq(dev, sc, &*ss, bi);
            Ok(())
        }),
        BIOCVOL => sr_bioc(addr, |bv: &mut BiocVol| sr_ioctl_vol(sc, &*ss, bv)),
        BIOCDISK => sr_bioc(addr, |bd: &mut BiocDisk| sr_ioctl_disk(sc, &*ss, bd)),
        // sr_ioctl_alarm, sr_ioctl_blink: not written.
        BIOCALARM | BIOCBLINK => Ok(()),
        BIOCSETSTATE => sr_bioc(addr, |bs: &mut BiocSetstate| {
            sr_ioctl_setstate::<G>(dev, sc, &mut *ss, bs)
        }),
        BIOCCREATERAID => sr_bioc(addr, |bc: &mut BiocCreateraid| {
            sr_ioctl_createraid::<G>(dev, sc, &mut *ss, bc, None)
        }),
        BIOCDELETERAID => sr_bioc(addr, |bd: &mut BiocDeleteraid| {
            sr_ioctl_deleteraid::<G>(&mut *ss, sd, bd)
        }),
        BIOCDISCIPLINE => sr_bioc(addr, |bd: &mut BiocDiscipline| {
            sr_ioctl_discipline(&mut *ss, sd, bd)
        }),
        BIOCINSTALLBOOT => sr_bioc(addr, |bb: &mut BiocInstallboot| {
            sr_ioctl_installboot::<G>(dev, &mut *ss, sd, bb)
        }),
        _ => Err(Errno::ENOTTY),
    };

    ss.status.bs_status = if rv.is_err() {
        BIO_STATUS_ERROR
    } else {
        BIO_STATUS_SUCCESS
    };

    let rv = if ss.status.bs_msg_count > 0 {
        Ok(())
    } else {
        rv
    };

    let _ = pod::put(addr, mem::offset_of!(Bio, bio_status), &ss.status);
    rv
}

/// A bio command on its structure `T` in place in the argument, as the C's: some are over
/// 1 KB, and a volume is created below this call. ioctl(2)'s buffer is aligned for any
/// request; [`sr_bioc_copy`] serves one that is not. `EINVAL` when the argument is too short,
/// which bio(4) and the disk's ioctl never give (they copy in `IOCPARM_LEN(cmd)` bytes).
fn sr_bioc<T: AbiPod>(
    addr: &mut [u8],
    f: impl FnOnce(&mut T) -> Result<(), Errno>,
) -> Result<(), Errno> {
    match pod::view_mut::<T>(addr, 0) {
        Some(t) => f(t),
        None => sr_bioc_copy(addr, f),
    }
}

/// [`sr_bioc`] on a copy of the structure, written back.
///
/// Never inlined: the copy is on the stack only when it is needed.
#[inline(never)]
fn sr_bioc_copy<T: AbiPod>(
    addr: &mut [u8],
    f: impl FnOnce(&mut T) -> Result<(), Errno>,
) -> Result<(), Errno> {
    let mut t = pod::at::<T>(addr, 0).ok_or(Errno::EINVAL)?;
    let rv = f(&mut t);
    let _ = pod::put(addr, 0, &t);
    rv
}

/// `sr_ioctl_inq`: softraid's name and its numbers of volumes and of disks, each hot spare
/// counted as a volume of one disk.
pub fn sr_ioctl_inq(dev: &Device, sc: &SrSoftc, ss: &ScState, bi: &mut BiocInq) {
    let mut vol: i32 = 0;
    let mut disk: i32 = 0;
    for sd in &ss.dis_list {
        vol += 1;
        let chunk_no = sd.meta.read().md.ssdi().ssd_chunk_no;
        disk = disk.wrapping_add(chunk_no.cast_signed());
    }

    strlcpy(&mut bi.bi_dev, dev.xname_bytes());
    let hotspare_no = sc.hs_lock.read().no;
    bi.bi_novol = vol.wrapping_add(hotspare_no);
    bi.bi_nodisk = disk.wrapping_add(hotspare_no);
}

/// `sr_ioctl_vol`: volume `bv_volid`, counting the volumes in list order, then the hot
/// spares, each a volume of level -1 and one disk named after its device.
///
/// # Errors
///
/// `EINVAL`: no such volume.
pub fn sr_ioctl_vol(sc: &SrSoftc, ss: &ScState, bv: &mut BiocVol) -> Result<(), Errno> {
    let Ok(want) = usize::try_from(bv.bv_volid) else {
        return Err(Errno::EINVAL);
    };

    if let Some(sd) = ss.dis_list.get(want) {
        let m = sd.meta.read();
        let i = m.md.ssdi();
        bv.bv_status = sd.state.lock().vol_status;
        bv.bv_size = (i.ssd_size << DEV_BSHIFT).cast_unsigned();
        bv.bv_level = i.ssd_level.cast_signed();
        bv.bv_nodisk = i.ssd_chunk_no.cast_signed();

        // CRYPTO: the key disk counts as a disk of a crypto or RAID 1C volume.
        if sd.dis.key_disk().is_some() {
            bv.bv_nodisk = bv.bv_nodisk.wrapping_add(1);
        }
        if bv.bv_status == BIOC_SVREBUILD {
            bv.bv_percent = sr_rebuild_percent(&m.md) as i16;
        }

        strlcpy(&mut bv.bv_dev, &m.md.ssd_devname);
        strlcpy(&mut bv.bv_vendor, &i.ssd_vendor);
        return Ok(());
    }

    // Check hotspares list.
    let hs = sc.hs_lock.read();
    let Some(hotspare) = hs.list.get(want - ss.dis_list.len()) else {
        return Err(Errno::EINVAL);
    };
    let i = hotspare.meta.scmi();
    bv.bv_status = BIOC_SVONLINE;
    bv.bv_size = (i.scm_size << DEV_BSHIFT).cast_unsigned();
    bv.bv_level = -1; // Hotspare.
    bv.bv_nodisk = 1;
    strlcpy(&mut bv.bv_dev, &i.scm_devname);
    strlcpy(&mut bv.bv_vendor, &i.scm_devname);
    Ok(())
}

/// `sr_ioctl_disk`: disk `bd_diskid` of volume `bd_volid` (as [`sr_ioctl_vol`] counts
/// them): one of its chunks, its key disk right after them, or a hot spare's one disk. A
/// running volume's chunk reports its I/O state's status, the C's chunk status.
///
/// # Errors
///
/// `EINVAL`: no such disk.
pub fn sr_ioctl_disk(sc: &SrSoftc, ss: &ScState, bd: &mut BiocDisk) -> Result<(), Errno> {
    fn fill(bd: &mut BiocDisk, vol: usize, status: i32, size: i64, name: &[u8]) {
        bd.bd_status = status;
        bd.bd_size = (size << DEV_BSHIFT).cast_unsigned();
        bd.bd_channel = vol as u16;
        bd.bd_target = bd.bd_diskid as u16;
        strlcpy(&mut bd.bd_vendor, name);
    }

    let (Ok(diskid), Ok(want)) = (usize::try_from(bd.bd_diskid), usize::try_from(bd.bd_volid))
    else {
        return Err(Errno::EINVAL);
    };

    if let Some(sd) = ss.dis_list.get(want) {
        let m = sd.meta.read();
        let chunk_no = m.md.ssdi().ssd_chunk_no as usize;
        if diskid < chunk_no {
            let Some(src) = m.chunks.get(diskid) else {
                return Err(Errno::EINVAL);
            };
            let status = sd
                .state
                .lock()
                .io
                .chunks
                .get(diskid)
                .map_or(src.meta.scm_status as i32, |c| c.status);
            let i = src.meta.scmi();
            fill(bd, want, status, i.scm_size, &i.scm_devname);
            return Ok(());
        }
        // CRYPTO: the key disk follows the chunks.
        if diskid == chunk_no
            && let Some(k) = sd.dis.key_disk()
        {
            fill(bd, want, k.status, k.size, &k.devname);
            return Ok(());
        }
        return Err(Errno::EINVAL);
    }

    // Check hotspares list.
    let hs = sc.hs_lock.read();
    let Some(hotspare) = hs.list.get(want - ss.dis_list.len()) else {
        return Err(Errno::EINVAL);
    };
    if diskid != 0 {
        return Err(Errno::EINVAL);
    }
    let i = hotspare.meta.scmi();
    fill(
        bd,
        want,
        hotspare.meta.scm_status as i32,
        i.scm_size,
        &i.scm_devname,
    );
    Ok(())
}

/// `sr_ioctl_setstate`: device `bs_other_id` made a hot spare, or a chunk of volume
/// `bs_volid` taken offline (its metadata saved) or rebuilt onto it.
///
/// # Errors
///
/// `EINVAL`, with the error in the softc's status when the C sets one; [`sr_hotspare`]'s
/// and [`sr_rebuild_init`]'s.
pub fn sr_ioctl_setstate<G: ProcGlue>(
    dev: &DevRef,
    sc: &SrSoftc,
    ss: &mut ScState,
    bs: &BiocSetstate,
) -> Result<(), Errno> {
    if bs.bs_other_id_type == BIOC_SSOTHER_UNUSED {
        return Err(Errno::EINVAL);
    }

    if bs.bs_status == BIOC_SSHOTSPARE {
        return sr_hotspare::<G>(dev, sc, ss, bs.bs_other_id);
    }

    let Some(sd) = usize::try_from(bs.bs_volid)
        .ok()
        .and_then(|v| ss.dis_list.get(v))
        .cloned()
    else {
        return Err(Errno::EINVAL);
    };

    match bs.bs_status {
        BIOC_SSOFFLINE => {
            // Take chunk offline
            let kicks = {
                let mut st = sd.state.lock();
                let n = st.io.chunk_no as usize;
                let found = st
                    .io
                    .chunks
                    .iter()
                    .take(n)
                    .position(|c| c.dev == bs.bs_other_id);
                found.map(|c| {
                    // XXX: check current state first
                    sd.dis.set_chunk_state(&sd, &mut st, c, BIOC_SDOFFLINE);
                    st.take_kicks()
                })
            };
            let Some(kicks) = kicks else {
                sr_error(ss, format_args!("chunk not part of array"));
                return Err(Errno::EINVAL);
            };
            sr_kick(&sd, kicks);

            let mut m = sd.meta.write();
            if sr_meta_save::<G>(&sd, &mut m, SR_META_DIRTY).is_err() {
                let devname = m.md.ssd_devname;
                drop(m);
                sr_error(
                    ss,
                    format_args!("could not save metadata for {}", Str(&devname)),
                );
                return Err(Errno::EINVAL);
            }
            Ok(())
        }
        BIOC_SDSCRUB => Err(Errno::EINVAL),
        BIOC_SSREBUILD => sr_rebuild_init::<G>(&sd, ss, &sc.hs_lock.read(), bs.bs_other_id, false),
        _ => {
            sr_error(
                ss,
                format_args!("unsupported state request {}", bs.bs_status),
            );
            Err(Errno::EINVAL)
        }
    }
}

/// The I/O state's copy of volume `sd`'s complete metadata ([`IoGeom`]): the header's words
/// and each chunk's I/O half (the C's `sv_chunks` are the chunks themselves), made once its
/// create or assemble has filled it in. `panic(9)` when the array cannot be had
/// (`M_WAITOK`: the C has nothing to allocate).
pub fn sr_io_init(sd: &Discipline) {
    let m = sd.meta.read();
    let Some(chunks) = MArray::new(M_DEVBUF, M_WAITOK, m.chunks.len(), |i| m.chunks[i].io()) else {
        kpanic(format_args!(
            "{}: sr_io_init: malloc(M_WAITOK) failed",
            sd.sc().xname()
        ));
    };
    let mut st = sd.state.lock();
    st.io.set_from(&m.md);
    st.io.chunks = Slots::of(chunks);
}

/// The I/O state's copies of the volume's name and its chunks' names, from `m` (the
/// caller's hold of `sd`'s metadata) once the attach has renamed them.
fn sr_io_names(sd: &Discipline, m: &SdMeta) {
    let mut st = sd.state.lock();
    st.io.devname = m.md.ssd_devname;
    for (io, ch) in st.io.chunks.iter_mut().zip(&m.chunks) {
        io.devname = ch.meta.scmi().scm_devname;
    }
}

/// `sr_ioctl_createraid`: a volume of level `bc_level` created over the devices of
/// `bc_dev_list` or assembled from their metadata, then brought up
/// ([`sr_createraid_attach`]). `boot` is the boot assembly's call (the C's `user == 0`):
/// its device list, in kernel memory, and its key (`data`); an ioctl's list is copied in.
/// `sc_dev` is softraid's node, `ss` the caller's hold of `sc_lock`.
///
/// # Errors
///
/// The C's `rv`: `EINVAL` for a refusal (most leave a message in the softc's status), a
/// discipline's error from its create or assemble (`EAGAIN` answers 0), or
/// [`sr_createraid_attach`]'s.
pub fn sr_ioctl_createraid<G: ProcGlue>(
    sc_dev: &DevRef,
    sc: &SrSoftc,
    ss: &mut ScState,
    bc: &mut BiocCreateraid,
    boot: Option<(&[Dev], Option<&[u8]>)>,
) -> Result<(), Errno> {
    // user input
    if i32::from(bc.bc_dev_list_len) > BIOC_CRMAXLEN {
        return Err(Errno::EINVAL);
    }
    let len = usize::from(bc.bc_dev_list_len);
    let no_chunk = len / size_of::<Dev>();

    let mut copied = None;
    let (dt, data): (&[Dev], Option<&[u8]>) = if let Some((list, data)) = boot {
        (&list[..no_chunk.min(list.len())], data)
    } else {
        let n = len.div_ceil(size_of::<Dev>());
        let Some(buf) = MArray::<Dev>::new(M_DEVBUF, M_WAITOK, n, |_| 0) else {
            kpanic(format_args!(
                "{}: sr_ioctl_createraid: malloc(M_WAITOK) failed",
                sc_dev.xname()
            ));
        };
        let buf = copied.insert(buf);
        let bytes = &mut bytes_of_mut(&mut buf[..])[..len];
        if UserPtr::<u8>::new(bc.bc_dev_list)
            .copyin_slice(bytes)
            .is_err()
        {
            return Err(Errno::EINVAL);
        }
        (&buf[..no_chunk], None)
    };

    // Initialise discipline.
    let sd = sr_discipline_alloc::<G>(sc_dev, ss, i32::from(bc.bc_level))?;
    sr_discipline_tasks::<G>(&sd);

    let mut rv = Err(Errno::EINVAL);
    'unwind: {
        // Ensure that chunks are not already in use.
        {
            let hs = sc.hs_lock.read();
            let busy = dt
                .iter()
                .copied()
                .find(|&d| sr_chunk_in_use(&*ss, &hs, d) != BIOC_SDINVALID);
            drop(hs);
            if let Some(d) = busy {
                let devname = sr_meta_getdevname(d);
                sr_error(ss, format_args!("chunk {} already in use", Str(&devname)));
                break 'unwind;
            }
        }

        let mut m = sd.meta.write();
        if sr_meta_probe::<G>(ss, &mut m, dt) == SR_META_F_INVALID {
            sr_error(ss, format_args!("invalid metadata format"));
            break 'unwind;
        }

        let force = bc.bc_flags & BIOC_SCFORCE != 0;
        if sr_meta_attach::<G>(sc_dev, ss, &mut m, force).is_err() {
            break 'unwind;
        }

        // force the raid volume by clearing metadata region
        if force {
            // make sure disk isn't up and running
            if sr_meta_read::<G>(sc_dev, ss, &mut m) != 0
                && sr_already_assembled(ss, &m.md.ssdi().ssd_uuid)
            {
                let uuid = sr_uuid_format(&m.md.ssdi().ssd_uuid);
                sr_error(
                    ss,
                    format_args!(
                        "disk {} is currently in use; cannot force create",
                        Str(&uuid)
                    ),
                );
                break 'unwind;
            }

            if sr_meta_clear::<G>(sc_dev, &mut m).is_err() {
                sr_error(ss, format_args!("failed to clear metadata"));
                break 'unwind;
            }
        }

        let no_meta = sr_meta_read::<G>(sc_dev, ss, &mut m);
        if no_meta == -1 {
            // Corrupt metadata on one or more chunks.
            sr_error(
                ss,
                format_args!("one of the chunks has corrupt metadata; aborting assembly"),
            );
            break 'unwind;
        } else if no_meta == 0 {
            // Initialise volume and chunk metadata.
            sr_meta_init(&mut m, u32::from(bc.bc_level), no_chunk as u32);
            m.meta_flags = bc.bc_flags & BIOC_SCNOAUTOASSEMBLE;
            let coerced_size = m.chunk_minsz;
            drop(m);
            sd.state.lock().vol_status = BIOC_SVONLINE;
            // The discipline takes the metadata's lock itself.
            if let Err(e) = sd.dis.create(&sd, ss, bc, no_chunk, coerced_size) {
                rv = Err(e);
                break 'unwind;
            }

            let mut m = sd.meta.write();
            sr_meta_init_complete(&sd, &mut m);

            // Warn if we've wasted chunk space due to coercing.
            if sd.capabilities() & SR_CAP_NON_COERCED == 0 && m.chunk_minsz != m.chunk_maxsz {
                let wasted = (m.chunk_maxsz - m.chunk_minsz).cast_unsigned();
                sr_warn(
                    ss,
                    format_args!(
                        "chunk sizes are not equal; up to {wasted} blocks wasted per chunk"
                    ),
                );
            }
        } else {
            // Ensure we are assembling the correct # of chunks.
            let chunk_no = m.md.ssdi().ssd_chunk_no as usize;
            if bc.bc_level == 0x1C && chunk_no > no_chunk {
                sr_warn(
                    ss,
                    format_args!("trying to bring up {} degraded", Str(&m.md.ssd_devname)),
                );
            } else if chunk_no != no_chunk {
                sr_error(
                    ss,
                    format_args!("volume chunk count does not match metadata chunk count"),
                );
                break 'unwind;
            }

            // Ensure metadata level matches requested assembly level.
            if m.md.ssdi().ssd_level != u32::from(bc.bc_level) {
                sr_error(
                    ss,
                    format_args!("volume level does not match metadata level"),
                );
                break 'unwind;
            }

            if sr_already_assembled(ss, &m.md.ssdi().ssd_uuid) {
                let uuid = sr_uuid_format(&m.md.ssdi().ssd_uuid);
                sr_error(ss, format_args!("disk {} already assembled", Str(&uuid)));
                break 'unwind;
            }

            // `sd_meta_flags` is set only by a create, so this never refuses (the C's).
            if boot.is_some() && m.meta_flags & BIOC_SCNOAUTOASSEMBLE != 0 {
                // disk not auto assembled from metadata
                break 'unwind;
            }

            if no_meta != no_chunk as i32 {
                sr_warn(
                    ss,
                    format_args!("trying to bring up {} degraded", Str(&m.md.ssd_devname)),
                );
            }

            if m.md.ssd_meta_flags & SR_META_DIRTY != 0 {
                sr_warn(
                    ss,
                    format_args!("{} was not shutdown properly", Str(&m.md.ssd_devname)),
                );
            }

            // Each optional item to the discipline's handler, else the core's; the items
            // are lent out of the metadata so that no lock is held across the discipline.
            // An item neither takes refuses the volume (`rv` is `EINVAL`; the C panics).
            let opt = mem::take(&mut m.opt);
            drop(m);
            let handled = opt.iter().try_for_each(|om| {
                if sd.dis.meta_opt_handler(&sd, om) {
                    Ok(())
                } else {
                    sr_meta_opt_handler(om)
                }
            });
            sd.meta.write().opt = opt;
            if handled.is_err() {
                break 'unwind;
            }

            // The discipline takes the metadata's lock itself.
            if let Err(e) = sd.dis.assemble(&sd, ss, bc, no_chunk, data) {
                rv = Err(e);
                break 'unwind;
            }
        }

        // Metadata MUST be fully populated by this point.
        sr_io_init(&sd);
        ss.dis_list.push(sd.clone());

        return sr_createraid_attach::<G>(sc, ss, &sd, bc.bc_flags);
    }

    sr_discipline_shutdown::<G>(&sd, ss, false, false);

    if rv == Err(Errno::EAGAIN) { Ok(()) } else { rv }
}

/// `sr_ioctl_createraid`'s discipline of level `level`, in its block (the C's `malloc` of a
/// `struct sr_discipline`), with its task queue.
///
/// Never inlined: the discipline is built on the stack, and is off it before the volume's
/// chunks are read.
///
/// # Errors
///
/// `EINVAL`, with its message in the softc's status: no task queue, or an unknown level.
#[inline(never)]
fn sr_discipline_alloc<G: ProcGlue>(
    sc_dev: &DevRef,
    ss: &mut ScState,
    level: i32,
) -> Result<SdRef, Errno> {
    let Some(tq) = taskq_create(b"srdis", 1, IPL_BIO, 0) else {
        sr_error(ss, format_args!("could not create discipline taskq"));
        return Err(Errno::EINVAL);
    };
    let Some(kind) = sr_discipline_init::<G>(level) else {
        sr_error(ss, format_args!("could not initialize discipline"));
        taskq_destroy(tq);
        return Err(Errno::EINVAL);
    };
    Ok(sr_discipline_block(Discipline::new(
        sc_dev.clone(),
        tq,
        kind,
    )))
}

/// The C's `malloc` of a `struct sr_discipline`, filled with `sd`.
///
/// Never inlined: the move into the block takes copies of a value of over 1 KB, which are off
/// the stack before the volume's chunks are read.
#[inline(never)]
fn sr_discipline_block(sd: Discipline) -> SdRef {
    match MArc::try_new(M_DEVBUF, M_WAITOK, sd) {
        Ok(sd) => sd,
        Err(sd) => kpanic(format_args!(
            "{}: sr_ioctl_createraid: malloc(M_WAITOK) failed",
            sd.sc().xname()
        )),
    }
}

/// The rest of `sr_ioctl_createraid`, once volume `sd`'s metadata is complete and the
/// volume is listed: its resources made and its auto-assembly flag set; then, as a system
/// disk, its state computed (an offline volume is refused), its pool made, a target given
/// and the scsibus asked to probe it, the volume named after the disk that attached, its
/// chunks' new names and its sensor; otherwise the discipline started. Then its metadata is
/// saved dirty, the volume made ready and a rebuild in progress restarted. The volume is
/// shut down when it cannot be brought up.
///
/// # Errors
///
/// The C's `rv`: the resources' error, `ENXIO` when the volume gets no target, no probe or
/// no disk, or `EPERM` (the C's 1) when its metadata cannot be saved. A volume found offline
/// or whose discipline does not start is shut down and answers 0 (the resources' `rv`, as
/// the C's).
pub fn sr_createraid_attach<G: ProcGlue>(
    sc: &SrSoftc,
    ss: &mut ScState,
    sd: &SdRef,
    bc_flags: u32,
) -> Result<(), Errno> {
    let mut rv;
    'unwind: {
        // Allocate all resources.
        rv = sd.dis.alloc_resources(sd, ss);
        if rv.is_err() {
            break 'unwind;
        }

        // Adjust flags if necessary.
        if sd.capabilities() & SR_CAP_AUTO_ASSEMBLE != 0 {
            let mut m = sd.meta.write();
            let i = m.md.ssdi_mut();
            i.ssd_vol_flags =
                (i.ssd_vol_flags & !BIOC_SCNOAUTOASSEMBLE) | (bc_flags & BIOC_SCNOAUTOASSEMBLE);
        }

        if sd.capabilities() & SR_CAP_SYSTEM_DISK != 0 {
            // Initialise volume state; clear sense data (the C clears it once it has a
            // target, before which nothing reads it).
            let (vol_status, kicks) = {
                let mut st = sd.state.lock();
                sd.dis.set_vol_state(sd, &mut st);
                st.sense = zeroed();
                (st.vol_status, st.take_kicks())
            };
            sr_kick(sd, kicks);
            let devname = sd.meta.read().md.ssd_devname;
            if vol_status == BIOC_SVOFFLINE {
                sr_error(
                    ss,
                    format_args!("{} is offline, will not be brought online", Str(&devname)),
                );
                break 'unwind;
            }

            // Setup SCSI iopool.
            sr_iopool_init(sd);

            // All checks passed - return ENXIO if volume cannot be created.
            rv = Err(Errno::ENXIO);

            // Find a free target.
            //
            // XXX: We reserve sd_target == 0 to indicate the discipline is not linked into
            // sc->sc_targets, so begin the search with target = 1.
            let target = {
                let mut tg = sc.targets.lock();
                let t = (1..SR_MAX_LD).find(|&t| tg[t].is_none());
                if let Some(t) = t {
                    tg[t] = Some(sd.clone());
                }
                t
            };
            let Some(target) = target else {
                sr_error(ss, format_args!("no free target for {}", Str(&devname)));
                break 'unwind;
            };

            // Attach discipline and get midlayer to probe it.
            sd.set_target(target as u16);
            let bus = sc.scsibus();
            if bus
                .as_ref()
                .is_none_or(|bus| scsi_probe_lun(bus, target as i32, 0).is_err())
            {
                sr_error(ss, format_args!("scsi_probe_lun failed"));
                let old = sc.targets.lock()[target].take();
                drop(old);
                sd.set_target(0);
                break 'unwind;
            }

            let Some(dev) = bus
                .and_then(|bus| scsi_get_link(&bus, target as i32, 0))
                .and_then(|link| link.dev())
            else {
                break 'unwind;
            };

            // XXX - Count volumes, not targets.
            let vol = sc.targets.lock()[..=target]
                .iter()
                .filter(|s| s.is_some())
                .count()
                - 1;

            // From here on the volume comes up (the C's `rv = 0`).
            let mut m = sd.meta.write();
            if m.md.ssd_devname[0] != 0 && !sr_name_eq(&m.md.ssd_devname, dev.xname_bytes(), 16) {
                sr_warn(
                    ss,
                    format_args!(
                        "volume {} is roaming, it used to be {}, updating metadata",
                        dev.xname(),
                        Str(&m.md.ssd_devname)
                    ),
                );
            }

            // Populate remaining volume metadata.
            m.md.ssdi_mut().ssd_volid = vol as u32;
            strlcpy(&mut m.md.ssd_devname, dev.xname_bytes());
            let devname = m.md.ssd_devname;

            sr_info(
                ss,
                format_args!("{} volume attached as {}", sd.name(), Str(&devname)),
            );

            // Update device name on any roaming chunks.
            sr_roam_chunks::<G>(sd, &mut m);
            sr_io_names(sd, &m);
            drop(m);

            if sr_sensors_create(sd, ss, &devname).is_err() {
                sr_warn(
                    ss,
                    format_args!("unable to create sensor for {}", dev.xname()),
                );
            }
        } else {
            // This volume does not attach as a system disk.
            {
                let mut m = sd.meta.write();
                // XXX
                if let Some(first) = m.chunks.first().map(|c| c.devname) {
                    strlcpy(&mut m.md.ssd_devname, &first);
                }
                sr_io_names(sd, &m);
            }

            if sd.dis.start_discipline(sd).is_err() {
                break 'unwind;
            }
        }

        // Save current metadata to disk.
        let rv =
            sr_meta_save::<G>(sd, &mut sd.meta.write(), SR_META_DIRTY).map_err(|_| Errno::EPERM);

        let rebuild = {
            let mut st = sd.state.lock();
            st.ready = true;
            st.vol_status == BIOC_SVREBUILD
        };
        if rebuild {
            thread::create_deferred(thread::Start::Shared(
                sr_rebuild_start::<G>,
                MArc::erase(sd.clone()),
            ));
        }
        return rv;
    }

    sr_discipline_shutdown::<G>(sd, ss, false, false);

    if rv == Err(Errno::EAGAIN) { Ok(()) } else { rv }
}

/// `sr_ioctl_deleteraid`: volume `sd` (a volume's disk's ioctl) or the one named `bd_dev`
/// marked deleted and not to be assembled again, then shut down with its metadata saved.
/// The volume the machine booted from is refused.
///
/// # Errors
///
/// `EPERM` (the C's 1), with the error in the softc's status.
pub fn sr_ioctl_deleteraid<G: ProcGlue>(
    ss: &mut ScState,
    sd: Option<&SdRef>,
    bd: &BiocDeleteraid,
) -> Result<(), Errno> {
    let Some(sd) = sd.cloned().or_else(|| sr_find_discipline(ss, &bd.bd_dev)) else {
        sr_error(ss, format_args!("volume {} not found", Str(&bd.bd_dev)));
        return Err(Errno::EPERM);
    };

    // XXX Better check for mounted file systems and refuse to detach any volume that is
    // actively in use.
    if sr_bootuuid() == sd.meta.read().md.ssdi().ssd_uuid {
        sr_error(ss, format_args!("refusing to delete boot volume"));
        return Err(Errno::EPERM);
    }

    sd.state.lock().deleted = true;
    sd.meta.write().md.ssdi_mut().ssd_vol_flags = BIOC_SCNOAUTOASSEMBLE;
    sr_discipline_shutdown::<G>(&sd, ss, true, false);
    Ok(())
}

/// `sr_ioctl_discipline`: a discipline's own command, for volume `sd` or the one named
/// `bd_dev`.
///
/// # Errors
///
/// `EPERM` (the C's 1) when there is no such volume (with the error in the softc's status)
/// or its discipline has no handler; the handler's.
pub fn sr_ioctl_discipline(
    ss: &mut ScState,
    sd: Option<&SdRef>,
    bd: &mut BiocDiscipline,
) -> Result<(), Errno> {
    // Dispatch a discipline specific ioctl.
    let Some(sd) = sd.cloned().or_else(|| sr_find_discipline(ss, &bd.bd_dev)) else {
        sr_error(ss, format_args!("volume {} not found", Str(&bd.bd_dev)));
        return Err(Errno::EPERM);
    };
    sd.dis.ioctl_handler(&sd, ss, bd)
}

/// `sr_ioctl_installboot`: volume `sd` (or the one named `bb_dev`) made bootable
/// ([`sr_installboot`]) with the DUID of its disk, found on the disk list by its name.
/// `sc_dev` is softraid's node.
///
/// # Errors
///
/// `EINVAL`, with the error in the softc's status, when there is no such volume or its disk
/// has no DUID; [`sr_installboot`]'s.
pub fn sr_ioctl_installboot<G: ProcGlue>(
    sc_dev: &DevRef,
    ss: &mut ScState,
    sd: Option<&SdRef>,
    bb: &BiocInstallboot,
) -> Result<(), Errno> {
    let Some(sd) = sd.cloned().or_else(|| sr_find_discipline(ss, &bb.bb_dev)) else {
        sr_error(ss, format_args!("volume {} not found", Str(&bb.bb_dev)));
        return Err(Errno::EINVAL);
    };

    let mut found = None;
    let mut dk = disk_next(None);
    while let Some(d) = dk {
        if sr_name_eq(d.name(), &bb.bb_dev, bb.bb_dev.len()) {
            found = Some(d.uid());
            break;
        }
        dk = disk_next(Some(&d));
    }
    let duid = match found {
        Some(uid) if !duid_iszero(&uid) => uid,
        _ => {
            sr_error(ss, format_args!("failed to get DUID for softraid volume"));
            return Err(Errno::EINVAL);
        }
    };

    sr_installboot::<G>(sc_dev, ss, &sd, bb, duid)
}

/// The rest of `sr_ioctl_installboot`, once the volume's disk's DUID `duid` is known: the
/// boot block and the boot loader written to the boot area of each working chunk of `sd`,
/// the volume's boot optional item made or updated (the DUID, the chunks' DUIDs, the sizes)
/// and its metadata saved bootable.
///
/// # Errors
///
/// `EINVAL`, most with the error in the softc's status; a boot item shorter than the C's
/// `struct sr_meta_boot` (a crafted one: the C writes past it) is refused with no message,
/// as a copy-in that faults is.
pub fn sr_installboot<G: ProcGlue>(
    sc_dev: &DevRef,
    ss: &mut ScState,
    sd: &SdRef,
    bb: &BiocInstallboot,
    duid: [u8; 8],
) -> Result<(), Errno> {
    // Ensure that boot storage area is large enough.
    let (data_blkno, secsize) = {
        let m = sd.meta.read();
        (Daddr::from(m.md.ssd_data_blkno), m.md.ssdi().ssd_secsize)
    };
    if data_blkno < SR_BOOT_OFFSET + SR_BOOT_SIZE as Daddr {
        sr_error(ss, format_args!("insufficient boot storage"));
        return Err(Errno::EINVAL);
    }

    // The C prints the sizes with `%d`.
    let max_blk = SR_BOOT_BLOCKS_SIZE as i64 * (DEV_BSIZE as i64);
    if i64::from(bb.bb_bootblk_size) > max_blk {
        sr_error(
            ss,
            format_args!(
                "boot block too large ({} > {})",
                bb.bb_bootblk_size.cast_signed(),
                max_blk
            ),
        );
        return Err(Errno::EINVAL);
    }

    let max_ldr = SR_BOOT_LOADER_SIZE as i64 * (DEV_BSIZE as i64);
    if i64::from(bb.bb_bootldr_size) > max_ldr {
        sr_error(
            ss,
            format_args!(
                "boot loader too large ({} > {})",
                bb.bb_bootldr_size.cast_signed(),
                max_ldr
            ),
        );
        return Err(Errno::EINVAL);
    }

    // A sector size of 0 (the C divides by it) rounds to the byte.
    let secsize = secsize.max(1) as usize;

    // Copy in boot block, then boot loader: each rounded up to whole sectors, zero filled.
    let copy = |uaddr: usize, size: u32| -> Result<MArray<u8>, Errno> {
        let size = size as usize;
        let rounded = size.div_ceil(secsize) * secsize;
        let Some(mut buf) = MArray::new(M_DEVBUF, M_WAITOK, rounded, |_| 0u8) else {
            kpanic(format_args!(
                "{}: sr_ioctl_installboot: malloc(M_WAITOK) failed",
                sc_dev.xname()
            ));
        };
        UserPtr::<u8>::new(uaddr)
            .copyin_slice(&mut buf[..size])
            .map_err(|_| Errno::EINVAL)?;
        Ok(buf)
    };
    let mut bootblk = copy(bb.bb_bootblk, bb.bb_bootblk_size)?;
    let mut bootldr = copy(bb.bb_bootldr, bb.bb_bootldr_size)?;

    let mut guard = sd.meta.write();
    let m: &mut SdMeta = &mut guard;

    // Create or update optional meta for bootable volumes.
    let boot = m
        .opt
        .iter()
        .position(|om| pod::view::<SrMetaOptHdr>(om, 0).map(|h| h.som_type) == Some(SR_OPT_BOOT));
    let boot = if let Some(i) = boot {
        i
    } else {
        let Some(mut om) = MArray::new(M_DEVBUF, M_WAITOK, size_of::<SrMetaBoot>(), |_| 0u8) else {
            kpanic(format_args!(
                "{}: sr_ioctl_installboot: malloc(M_WAITOK) failed",
                sc_dev.xname()
            ));
        };
        let hdr = SrMetaOptHdr {
            som_type: SR_OPT_BOOT,
            som_length: size_of::<SrMetaBoot>() as u32,
            ..zeroed()
        };
        let _ = pod::put(&mut om, 0, &hdr);
        m.opt.insert(0, om);
        let i = m.md.ssdi_mut();
        i.ssd_opt_no = i.ssd_opt_no.wrapping_add(1);
        0
    };

    // Statuses as the I/O path has them (the C's chunk statuses).
    {
        let st = sd.state.lock();
        for (ch, io) in m.chunks.iter_mut().zip(st.io.chunks.iter()) {
            ch.meta.scm_status = io.status as u32;
        }
    }

    let SdMeta {
        md, opt, chunks, ..
    } = &mut *m;
    let Some(sbm) = pod::view_mut::<SrMetaBoot>(&mut opt[boot], 0) else {
        return Err(Errno::EINVAL);
    };
    sbm.sbm_root_duid = duid;
    sbm.sbm_boot_duid = [[0; 8]; SR_MAX_BOOT_DISKS];
    sbm.sbm_bootblk_size = bootblk.len() as u32;
    sbm.sbm_bootldr_size = bootldr.len() as u32;

    // Save boot block and boot loader to each chunk.
    let chunk_no = md.ssdi().ssd_chunk_no as usize;
    for (i, chunk) in chunks.iter().enumerate().take(chunk_no) {
        let status = chunk.meta.scm_status;
        if status != BIOC_SDONLINE as u32 && status != BIOC_SDREBUILD as u32 {
            continue;
        }

        if let Some(d) = sbm.sbm_boot_duid.get_mut(i) {
            *d = chunk.duid;
        }

        // Save boot blocks.
        if sr_rw::<G>(
            sc_dev,
            chunk.dev,
            &mut bootblk,
            SR_BOOT_BLOCKS_OFFSET,
            B_WRITE,
        )
        .is_err()
        {
            sr_error(ss, format_args!("failed to write boot block"));
            return Err(Errno::EINVAL);
        }

        // Save boot loader.
        if sr_rw::<G>(
            sc_dev,
            chunk.dev,
            &mut bootldr,
            SR_BOOT_LOADER_OFFSET,
            B_WRITE,
        )
        .is_err()
        {
            sr_error(ss, format_args!("failed to write boot loader"));
            return Err(Errno::EINVAL);
        }
    }

    // XXX - Install boot block on disk - MD code.

    // Mark volume as bootable and save metadata.
    md.ssdi_mut().ssd_vol_flags |= BIOC_SCBOOTABLE;
    if sr_meta_save::<G>(sd, m, SR_META_DIRTY).is_err() {
        sr_error(
            ss,
            format_args!("could not save metadata to {}", sc_dev.xname()),
        );
        return Err(Errno::EINVAL);
    }

    Ok(())
}

/// `sr_hotplug_register`: volume `sd`'s discipline told of disks attached and detached from
/// now on ([`sr_disk_attach`]) through its `hotplug` (U213: a flag per volume, where the C
/// keeps one entry per function, so a second crypto volume was never told).
pub(crate) fn sr_hotplug_register(sd: &Discipline) {
    sd.state.lock().hotplug_registered = true;
}

/// `sr_hotplug_unregister`.
pub(crate) fn sr_hotplug_unregister(sd: &Discipline) {
    sd.state.lock().hotplug_registered = false;
}

/// `sr_disk_attach`: disk `dk` attached or detached (`action`), told to each ready volume
/// of softraid0 that registered for it ([`sr_disk_hotplug`]); nothing before softraid0
/// attaches.
pub fn sr_disk_attach(dk: &DiskRef, action: i32) {
    if !SR_DISK_ATTACH.load(Ordering::Relaxed) {
        return;
    }
    if let Some(node) = SOFTRAID0.get() {
        sr_disk_hotplug(&sr_softc(node), dk, action);
    }
}

/// [`sr_disk_attach`]'s walk over softc `sc`: each ready volume that registered gets
/// `dk` and `action` through its discipline's `hotplug`. The volumes are walked through the
/// target table (a registered volume is a system disk, which has a target), holding no lock
/// across a discipline's call: a disk attaches while `BIOCCREATERAID` probes a volume under
/// `sc_lock`, so the walk takes none (the C walks its list unlocked).
pub fn sr_disk_hotplug(sc: &SrSoftc, dk: &DiskRef, action: i32) {
    sr_targets_each(sc, |sd| {
        let registered = {
            let st = sd.state.lock();
            st.ready && st.hotplug_registered
        };
        if registered {
            sd.dis.hotplug(sd, dk, action);
        }
    });
}

/// `sr_match`: softraid attaches at root, always.
pub fn sr_match() -> i32 {
    1
}

/// `sr_attach`: softraid `dev` made `softraid0` if it is the first, registered with bio(4)
/// and the sensors, its scsibus attached over its adapter ([`SrAdapter`]), the disks'
/// attach hook switched on (`softraid_disk_attach = sr_disk_attach`), the volumes on the
/// disks assembled and the boot key wiped.
pub fn sr_attach<G: ProcGlue>(dev: &DevRef) {
    let sc = sr_softc(dev);

    // `if (softraid0 == NULL)`: a second softraid leaves the first's.
    let _ = SOFTRAID0.set(dev.clone());

    // NBIO > 0
    if bio_register(dev, sr_bio_ioctl::<G>).is_err() {
        printf(format_args!(
            "{}: controller registration failed",
            dev.xname()
        ));
    }

    // !SMALL_KERNEL
    sc.sensordev.xname.set(*dev.xname_bytes());
    sensordev_install_pin(project(sc.as_pin(), |s| &s.sensordev));

    printf(format_args!("\n"));

    let saa = ScsibusAttachArgs {
        saa_adapter: LoanSlot::new(Some(Box::new(SrAdapter::new::<G>(dev.clone(), sc.clone())))),
        saa_pool: None,
        saa_wwpn: 0,
        saa_wwnn: 0,
        saa_quirks: 0,
        saa_flags: 0,
        saa_openings: 0,
        saa_adapter_target: SDEV_NO_ADAPTER_TARGET,
        saa_adapter_buswidth: SR_MAX_LD as u16,
        saa_luns: 1,
    };
    sc.set_scsibus(config_found(dev, &Aux::Typed(&saa), Some(&scsiprint)));

    SR_DISK_ATTACH.store(true, Ordering::Relaxed);

    sr_boot_assembly::<G>(dev, &sc);

    sr_bootkey_wipe();
}

/// `sr_detach`: the disks' attach hook cleared, every volume shut down, the sensors
/// removed and the scsibus detached. bio(4)'s registration stays, as the C's (its handle
/// keeps the node: a later command finds no volume).
///
/// # Errors
///
/// The scsibus's `config_detach` error; the bus then stays softraid's.
pub fn sr_detach<G: ProcGlue>(dev: &DevRef, flags: i32) -> Result<(), Errno> {
    let sc = sr_softc(dev);

    SR_DISK_ATTACH.store(false, Ordering::Relaxed);

    sr_shutdown::<G>(false);

    // !SMALL_KERNEL
    let task = sc.lock.write().sensor_task.take();
    if let Some(task) = task {
        sensor_task_unregister(&task);
    }
    sensordev_deinstall(&sc.sensordev);

    if let Some(bus) = sc.scsibus() {
        config_detach(bus, flags)?;
        drop(sc.take_scsibus());
    }

    Ok(())
}

impl<G: ProcGlue> Driver for SoftraidDriver<G> {
    const NAME: &'static [u8] = b"softraid";
    const CLASS: Devclass = DV_DULL;
    const MODE: i32 = CD_COCOVM;
    type Bus = Root;
    type Softc = SrSoftc;

    fn units() -> &'static UnitTable {
        &SR_UNITS
    }

    /// `sizeof(struct sr_softc)`, zeroed: the softc [`sr_attach`] fills.
    fn softc(_id: &Ident<'_>) -> SrSoftc {
        SrSoftc::new()
    }

    /// `sr_match`.
    fn probe(_parent: Option<&DevRef>, _m: &Match, _args: &()) -> i32 {
        sr_match()
    }

    /// `sr_attach`.
    fn attach(_parent: Option<&DevRef>, dev: &DevRef, _sc: &SrSoftc, _args: &()) {
        sr_attach::<G>(dev);
    }

    /// `sr_detach`.
    fn detach(dev: &DevRef, _sc: &SrSoftc, flags: i32) -> Result<(), Errno> {
        sr_detach::<G>(dev, flags)
    }
}

/// What the disciplines' host tests share with the core's: softraid's node and its `srdis`
/// queue, volumes of a discipline over a chunk double, the softc's status and the property
/// tests' generator.
#[cfg(test)]
pub(crate) mod testsr {
    use alloc::boxed::Box;
    use alloc::vec::Vec;
    use std::string::String;
    use std::sync::{Mutex, Once, OnceLock};

    use hal::cpu::intr::IPL_BIO;
    use hal::mem::malloc::{M_WAITOK, MArc, MArray};
    use sysdefs::base::errno::Errno;
    use sysdefs::base::types::{Daddr, Dev};
    use sysdefs::dev::biovar::{BIOC_SDONLINE, BIOC_SVONLINE};

    use super::{M_DEVBUF, sr_ccb_alloc, sr_io_init, sr_wu_alloc, sr_wu_get};
    use crate::base::prf::Str;
    use crate::base::task::{TaskqRef, taskq_create};
    use crate::dev::device::{ConfigRow, DV_DULL, DevRef, Device, DriverOps, Ident};
    use crate::dev::pv::virtio::test_node;
    use crate::dev::scsi::scsi_all::ScsiGeneric;
    use crate::dev::scsi::scsi_disk::{READ_10, WRITE_10};
    use crate::dev::scsi::scsiconf::{SCSI_DATA_IN, SCSI_DATA_OUT};
    use crate::dev::softraidvar::{
        CcbBuf, CcbId, Chunk, Discipline, DisciplineKind, IoChunk, SR_CAP_REDUNDANT, SR_MD_RAID1,
        SR_WU_INPROGRESS, ScState, SdRef, Slots, SrDiscipline, SrSoftc, SrXfer, WuId, WuXs,
    };
    use crate::fs::bio::{BufVnode, VnodeBufs};
    use crate::fs::buf::{B_READ, BUFPL, BufRef};
    use crate::vm::vnode::VType;
    use sysdefs::base::param::NODEV;

    /// A `softraid*` row (its driver is never called).
    pub(crate) struct Row;

    impl ConfigRow for Row {
        fn driver(&'static self) -> &'static dyn DriverOps {
            &crate::dev::scsi::scsiconf::SCSIBUS
        }
        fn parents(&self) -> &'static [i16] {
            &[]
        }
        fn starunit1(&self) -> i16 {
            0
        }
        fn unit(&self) -> i16 {
            0
        }
        fn set_unit(&self, _unit: i16) {}
        fn fstate(&self) -> i16 {
            0
        }
        fn set_fstate(&self, _fstate: i16) {}
    }

    /// The tests' row.
    pub(crate) static ROW: Row = Row;

    /// The doubles, `bufpl` and one `srdis` queue for every test.
    pub(crate) fn taskq() -> TaskqRef {
        static INIT: Once = Once::new();
        static TQ: OnceLock<TaskqRef> = OnceLock::new();
        INIT.call_once(|| {
            crate::testutil::install();
            let _ = BUFPL.init(IPL_BIO, 0, "bufpl");
        });
        TQ.get_or_init(|| taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue"))
            .clone()
    }

    /// A redundant volume of discipline `dis` over `chunks` online chunks (data at block 16,
    /// 100 blocks of 512 bytes, on a vnode never started) with `max_wu` units of `per_wu`
    /// ccbs, its resources made.
    pub(crate) fn volume_of(
        dis: Box<dyn SrDiscipline>,
        max_wu: u32,
        per_wu: u32,
        chunks: usize,
    ) -> SdRef {
        let kind = DisciplineKind {
            dis,
            name: "RAID 1",
            r#type: SR_MD_RAID1,
            capabilities: SR_CAP_REDUNDANT,
            max_wu,
        };
        let tq = taskq();
        volume_on(test_node(&ROW, "softraid0"), tq, kind, per_wu, chunks)
    }

    /// A `softraid0` node whose softc is softraid's own, as `sr_attach` makes it.
    pub(crate) fn sr_node() -> DevRef {
        // The doubles first.
        let _ = taskq();
        let mut xname = [0u8; 16];
        xname[..9].copy_from_slice(b"softraid0");
        let id = Ident {
            class: DV_DULL,
            unit: 0,
            xname: &xname,
            row: &ROW,
            parent: None,
        };
        let sc = MArc::new(M_DEVBUF, M_WAITOK, SrSoftc::new()).expect("memory");
        Device::new(&id, 0, MArc::erase(sc))
    }

    /// [`volume_of`] of discipline `kind` on node `sc` and queue `tq`, its `kind.max_wu`
    /// units of `per_wu` ccbs.
    pub(crate) fn volume_on(
        sc: DevRef,
        tq: TaskqRef,
        kind: DisciplineKind,
        per_wu: u32,
        chunks: usize,
    ) -> SdRef {
        let sd = MArc::new(M_DEVBUF, M_WAITOK, Discipline::new(sc, tq, kind)).expect("memory");
        sd.set_max_ccb_per_wu(per_wu);
        sr_wu_alloc(&sd).expect("units");
        sr_ccb_alloc(&sd).expect("ccbs");
        let vn: &'static VnodeBufs = Box::leak(Box::new(VnodeBufs::new()));
        let mut st = sd.state.lock();
        st.io.data_blkno = 16;
        st.io.size = 100;
        st.io.secsize = 512;
        st.io.chunk_no = u32::try_from(chunks).expect("few");
        st.io.devname[..4].copy_from_slice(b"sd9\0");
        st.io.chunks = Slots::of(
            MArray::new(M_DEVBUF, M_WAITOK, chunks, |i| IoChunk {
                vn: Some(vn),
                dev: i32::try_from(i).expect("few"),
                status: BIOC_SDONLINE,
                coerced_size: 100,
                size: 100,
                devname: [b'c'; 32],
            })
            .expect("memory"),
        );
        st.vol_status = BIOC_SVONLINE;
        drop(st);
        sd
    }

    /// One buffer a chunk was given: its device, block, byte count, data address, whether
    /// it reads, and its token (kept until the test gives it back to its ccb).
    pub(crate) struct Started {
        /// `b_dev`.
        pub dev: Dev,
        /// `b_blkno`.
        pub blkno: Daddr,
        /// `b_bcount`.
        pub bcount: i64,
        /// `b_data`.
        pub addr: usize,
        /// `B_READ`.
        pub read: bool,
        /// The buffer.
        pub tok: BufRef,
    }

    impl Started {
        /// The buffer's words, without the token.
        pub(crate) fn words(&self) -> (Dev, Daddr, i64, usize, bool) {
            (self.dev, self.blkno, self.bcount, self.addr, self.read)
        }
    }

    /// The chunks' block device: `VOP_STRATEGY` records each buffer and keeps its token,
    /// never calling `biodone` (the test parks the token again, [`park`]).
    pub(crate) struct ChunkDouble {
        /// The vnode's buffers, the chunks' `src_vn`.
        pub bufs: VnodeBufs,
        /// The buffers started, in order.
        started: Mutex<Vec<Started>>,
    }

    impl ChunkDouble {
        /// A double of its own, leaked.
        pub(crate) fn new() -> &'static Self {
            let d: &'static Self = Box::leak(Box::new(Self {
                bufs: VnodeBufs::new(),
                started: Mutex::new(Vec::new()),
            }));
            d.bufs.set_owner(d);
            d
        }

        /// The buffers started since the last call.
        pub(crate) fn take(&self) -> Vec<Started> {
            core::mem::take(&mut *self.started.lock().expect("not poisoned"))
        }
    }

    impl BufVnode for ChunkDouble {
        fn vhold(&'static self) {}

        fn vdrop(&'static self) {}

        fn strategy(&'static self, bp: BufRef) -> Result<(), Errno> {
            let b = bp.buf();
            let s = Started {
                dev: b.dev(),
                blkno: b.blkno(),
                bcount: b.bcount(),
                addr: b.data_addr(),
                read: b.isset(B_READ),
                tok: bp,
            };
            self.started.lock().expect("not poisoned").push(s);
            Ok(())
        }

        fn bwrite(&'static self, bp: BufRef) -> Result<(), Errno> {
            crate::fs::bio::bwrite(bp)
        }

        fn bmap(&'static self, bn: Daddr) -> Result<(Daddr, i32), Errno> {
            Ok((bn, 0))
        }

        fn vtype(&self) -> VType {
            VType::VBLK
        }

        fn rdev(&self) -> Dev {
            NODEV
        }

        fn mnt_async(&self) -> bool {
            false
        }

        fn count_io(&self, _write: bool, _async_: bool) {}

        fn charge_io(&self, _output: bool) {}

        fn syncer_add_dirty(&'static self) {}

        fn syncer_remove(&'static self) {}

        fn as_any(&'static self) -> &'static dyn core::any::Any {
            self
        }
    }

    /// A volume of discipline `kind` over `chunks` (each chunk's status and size in blocks,
    /// device `i`, named `sd<i>a`, all on one double), its header set as `createraid` sets
    /// it (the chunk count, 512-byte sectors, data at block 16, named `sd9`); no resources
    /// yet: the discipline's create or assemble comes first, then [`ready`].
    pub(crate) fn disc(
        kind: DisciplineKind,
        chunks: &[(i32, i64)],
    ) -> (SdRef, &'static ChunkDouble) {
        // The doubles first.
        let _ = taskq();
        disc_on(test_node(&ROW, "softraid0"), kind, chunks)
    }

    /// [`disc`] on node `sc` ([`sr_node`] when the discipline reaches softraid's softc).
    pub(crate) fn disc_on(
        sc: DevRef,
        kind: DisciplineKind,
        chunks: &[(i32, i64)],
    ) -> (SdRef, &'static ChunkDouble) {
        let tq = taskq();
        let sd = MArc::new(M_DEVBUF, M_WAITOK, Discipline::new(sc, tq, kind)).expect("memory");
        let dbl = ChunkDouble::new();
        let mut m = sd.meta.write();
        let i = m.md.ssdi_mut();
        i.ssd_chunk_no = u32::try_from(chunks.len()).expect("few");
        i.ssd_secsize = 512;
        m.md.ssd_data_blkno = 16;
        m.md.ssd_devname[..3].copy_from_slice(b"sd9");
        for (n, &(status, size)) in chunks.iter().enumerate() {
            let mut c = Chunk::new(i32::try_from(n).expect("few"));
            c.meta.scm_status = u32::try_from(status).expect("a state");
            let name = std::format!("sd{n}a");
            c.meta.scmi_mut().scm_coerced_size = size;
            c.meta.scmi_mut().scm_devname[..name.len()].copy_from_slice(name.as_bytes());
            c.devname[..name.len()].copy_from_slice(name.as_bytes());
            c.size = size;
            c.vn = Some(&dbl.bufs);
            m.chunks.push(c);
        }
        drop(m);
        (sd, dbl)
    }

    /// The volume made ready for I/O as `createraid` makes it once the discipline's create
    /// or assemble has run: [`prepare`], then the volume's state from its chunks' (the
    /// tasks it asks for forgotten).
    pub(crate) fn ready(sd: &Discipline) {
        prepare(sd);
        let mut st = sd.state.lock();
        sd.dis.set_vol_state(sd, &mut st);
        st.kick = crate::dev::softraidvar::Kicks::default();
    }

    /// The I/O path's copy of the metadata, the units and the ccbs; the volume online.
    pub(crate) fn prepare(sd: &Discipline) {
        sr_io_init(sd);
        sr_wu_alloc(sd).expect("units");
        sr_ccb_alloc(sd).expect("ccbs");
        sd.state.lock().vol_status = BIOC_SVONLINE;
    }

    /// A unit taken from the free queue as `sr_scsi_cmd` sets it up (in progress), serving
    /// softraid's own 10-byte READ (`read`) or WRITE of `datalen` bytes at block `lba` into
    /// or from kernel address `data`.
    pub(crate) fn rw_unit(
        sd: &Discipline,
        read: bool,
        lba: u32,
        data: usize,
        datalen: usize,
    ) -> WuId {
        let w = sr_wu_get(sd).expect("a free unit");
        let mut cmd = ScsiGeneric {
            opcode: if read { READ_10 } else { WRITE_10 },
            ..Default::default()
        };
        cmd.bytes[1..5].copy_from_slice(&lba.to_be_bytes());
        let mut st = sd.state.lock();
        let u = st.unit(w);
        u.xs = WuXs::Own(SrXfer {
            flags: if read { SCSI_DATA_IN } else { SCSI_DATA_OUT },
            cmd,
            cmdlen: 10,
            data,
            datalen,
            error: 0,
        });
        u.state = SR_WU_INPROGRESS;
        w
    }

    /// The tokens of unit `w`'s started ccbs given back to them, in the unit's order, as
    /// `biodone`'s callback parks them, without completing anything.
    pub(crate) fn park(sd: &Discipline, w: WuId, started: Vec<Started>) {
        let mut st = sd.state.lock();
        let s = &mut *st;
        let ccbs: Vec<usize> = s.wu[w.0].ccbs.iter(&s.ccb).collect();
        assert_eq!(ccbs.len(), started.len(), "every ccb of the unit started");
        for (c, x) in ccbs.into_iter().zip(started) {
            s.ccb_mut(CcbId(c)).buf = CcbBuf::Parked(x.tok);
        }
    }

    /// The done queue run as the volume's task runs it.
    pub(crate) fn run_done(sd: &SdRef) {
        super::sr_wu_done_task(&MArc::erase(sd.clone()));
    }

    /// An empty softc status.
    pub(crate) fn status() -> ScState {
        ScState::new()
    }

    /// The status's last message.
    pub(crate) fn last_msg(ss: &ScState) -> String {
        let n = ss.status.bs_msg_count as usize;
        let m = ss.status.bs_msgs[n - 1].bm_msg;
        std::format!("{}", Str(&m))
    }

    /// xorshift64: the property tests' generator.
    pub(crate) struct Rng(pub u64);

    impl Rng {
        /// The next number.
        pub(crate) fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        /// A number below `n`.
        pub(crate) fn below(&mut self, n: u64) -> u64 {
            self.next() % n
        }
    }
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Host tests of the I/O engine over a discipline of a test softc: units and ccbs with
    // real bufpl headers and a chunk vnode that is never started (the tokens are taken by
    // the start and parked again by hand).

    use alloc::boxed::Box;

    use hal::cpu::intr::IPL_BIO;

    use super::testsr::{ROW, Rng, last_msg, sr_node, status, taskq, volume_of, volume_on};
    use super::*;
    use crate::dev::pv::virtio::test_node;
    use crate::dev::softraidvar::{
        SR_MD_CONCAT, SR_MD_CRYPTO, SR_MD_RAID0, SR_MD_RAID1, SR_MD_RAID1C, SR_MD_RAID5,
        SR_MD_RAID6, SR_WUF_FAKE, SrDiscipline, SrXfer,
    };
    use crate::fs::buf::B_DONE;

    /// A discipline whose `scsi_rw` does nothing.
    struct TestDis;

    impl SrDiscipline for TestDis {
        fn scsi_rw(&self, _sd: &SdRef, _wu: WuId) -> Result<(), Errno> {
            Ok(())
        }
    }

    /// A redundant volume of `chunks` online chunks (data at block 16, 100 blocks of 512
    /// bytes) with `max_wu` units of `per_wu` ccbs, its resources made.
    fn volume(max_wu: u32, per_wu: u32, chunks: usize) -> SdRef {
        volume_of(Box::new(TestDis), max_wu, per_wu, chunks)
    }

    /// A unit taken from the free queue, serving softraid's own transfer of `datalen` bytes
    /// with CDB `cdb`.
    fn unit_with(sd: &Discipline, cdb: &[u8], datalen: usize) -> WuId {
        let w = sr_wu_get(sd).expect("a free unit");
        let mut cmd = crate::dev::scsi::scsi_all::ScsiGeneric {
            opcode: cdb[0],
            ..Default::default()
        };
        cmd.bytes[..cdb.len() - 1].copy_from_slice(&cdb[1..]);
        sd.state.lock().unit(w).xs = WuXs::Own(SrXfer {
            flags: SCSI_DATA_IN,
            cmd,
            cmdlen: cdb.len(),
            data: 0x1000,
            datalen,
            error: 0,
        });
        w
    }

    #[test]
    fn units_and_ccbs_go_out_and_come_back() {
        let sd = volume(2, 2, 1);
        assert_eq!(sd.state.lock().wu_pending, 0, "every unit is free");
        let a = sr_wu_get(&sd).expect("one");
        let b = sr_wu_get(&sd).expect("two");
        assert!(sr_wu_get(&sd).is_none(), "two units only");
        assert_eq!(sd.state.lock().wu_pending, 2);
        let mut st = sd.state.lock();
        let mut taken = std::vec::Vec::new();
        while let Some(c) = sr_ccb_get(&mut st) {
            assert_eq!(st.ccb_mut(c).state, SR_CCB_INPROGRESS);
            taken.push(c);
        }
        assert_eq!(taken.len(), 4, "max_wu * max_ccb_per_wu ccbs");
        for (i, c) in taken.into_iter().enumerate() {
            sr_wu_enqueue_ccb(&sd, &mut st, if i < 2 { a } else { b }, c);
        }
        assert_eq!(st.unit(a).io_count, 2);
        sr_wu_release_ccbs(&mut st, a);
        assert_eq!((st.unit(a).io_count, st.ccb_freeq.len()), (0, 2));
        drop(st);
        sr_wu_put(&sd, a);
        sr_wu_put(&sd, b);
        let st = sd.state.lock();
        assert_eq!(
            (st.wu_pending, st.wu_freeq.len(), st.ccb_freeq.len()),
            (0, 2, 4)
        );
        drop(st);
        sr_free_resources(&sd);
        assert!(!sd.state.lock().wu.is_some() && !sd.state.lock().ccb.is_some());
    }

    #[test]
    fn a_ccb_buffer_is_set_up_as_the_c_sets_it() {
        let sd = volume(1, 2, 2);
        let mut st = sd.state.lock();
        let c = sr_ccb_rw(&sd, &mut st, 1, 40, 1024, CcbData::Addr(0x8000), 0, 0).expect("a ccb");
        let x = st.ccb_mut(c);
        assert_eq!(x.target, 1);
        let CcbBuf::Parked(tok) = &x.buf else {
            panic!("parked");
        };
        let bp = tok.buf();
        assert_eq!(bp.flags(), B_PHYS | B_CALL | B_WRITE);
        assert_eq!(bp.blkno(), 56, "the data area's offset added");
        assert_eq!(
            (bp.bcount(), bp.resid(), bp.data_addr()),
            (1024, 1024, 0x8000)
        );
        assert!(bp.vnode_bufs().is_some());
        let r = sr_ccb_rw(&sd, &mut st, 0, 0, 512, CcbData::None, SCSI_DATA_IN, 0).expect("a ccb");
        let CcbBuf::Parked(tok) = &st.ccb_mut(r).buf else {
            panic!("parked");
        };
        assert!(tok.buf().isset(B_READ) && !tok.buf().isset(B_DONE));
        assert!(sr_ccb_get(&mut st).is_none(), "two ccbs only");
        sr_ccb_put(&mut st, c);
        sr_ccb_put(&mut st, r);
        drop(st);
        sr_free_resources(&sd);
    }

    #[test]
    fn a_unit_overlapping_a_pending_one_is_deferred_at_the_end_of_its_chain() {
        let sd = volume(4, 1, 1);
        let mut st = sd.state.lock();
        let units: std::vec::Vec<WuId> = (0..4).map(WuId).collect();
        for &w in &units {
            st.wu_dequeue(w);
        }
        let span = |st: &mut SdState, w: WuId, a: Daddr, b: Daddr| {
            let u = st.unit(w);
            u.state = SR_WU_INPROGRESS;
            u.blk_start = a;
            u.blk_end = b;
        };
        span(&mut st, units[0], 0, 9);
        st.wu_enqueue(units[0], WuQueue::Pend);
        // Disjoint: not deferred.
        span(&mut st, units[1], 10, 19);
        assert!(!sr_wu_collide(&mut st, units[1]));
        // Overlaps unit 0: its collider.
        span(&mut st, units[2], 5, 12);
        assert!(sr_wu_collide(&mut st, units[2]));
        assert_eq!(st.unit(units[0]).collider, Some(units[2]));
        // Overlaps unit 0 again: behind unit 2, the chain's end.
        span(&mut st, units[3], 9, 9);
        assert!(sr_wu_collide(&mut st, units[3]));
        assert_eq!(st.unit(units[2]).collider, Some(units[3]));
        assert_eq!(st.unit(units[3]).state, SR_WU_DEFERRED);
        assert_eq!(
            st.wu_defq.iter(&st.wu).collect::<std::vec::Vec<_>>(),
            [2, 3]
        );
        assert_eq!(st.collisions, 2);
    }

    #[test]
    fn a_requeued_collider_leaves_the_deferred_queue_when_it_starts() {
        // The C's sr_raid_startwu takes a collider off the deferred queue only when it is
        // SR_WU_DEFERRED: one sr_raid_recreate_wu made SR_WU_REQUEUE went on the pending
        // queue still linked on the deferred one.
        let sd = volume(2, 2, 1);
        let w = sr_wu_get(&sd).expect("a unit");
        let mut st = sd.state.lock();
        let c = sr_ccb_rw(
            &sd,
            &mut st,
            0,
            0,
            512,
            CcbData::Addr(0x4000),
            SCSI_DATA_IN,
            0,
        )
        .expect("a ccb");
        sr_wu_enqueue_ccb(&sd, &mut st, w, c);
        st.unit(w).state = SR_WU_REQUEUE;
        st.wu_enqueue(w, WuQueue::Def);
        let mut starts = Starts::new();
        sr_raid_startwu(&sd, &mut st, w, &mut starts);
        assert!(st.wu_defq.is_empty(), "off the deferred queue");
        assert_eq!(
            st.wu_pendq.iter(&st.wu).collect::<std::vec::Vec<_>>(),
            [w.0]
        );
        assert_eq!(st.unit(w).on(), WuQueue::Pend);
        assert!(!st.unit(w).cb_active, "the collection is over");
        assert!(matches!(st.ccb_mut(c).buf, CcbBuf::InFlight));
        let s = starts.at[0].take().expect("its ccb taken");
        assert!(s.c == c && starts.at[1].is_none() && starts.more.is_none());
        // What biodone gives back, by hand.
        st.ccb_mut(c).buf = CcbBuf::Parked(s.tok);
        st.wu_dequeue(w);
        sr_wu_release_ccbs(&mut st, w);
        drop(st);
        sr_wu_put(&sd, w);
        sr_free_resources(&sd);
    }

    #[test]
    fn a_unit_of_many_ccbs_is_taken_sixteen_at_a_time() {
        let sd = volume(1, 20, 1);
        let w = sr_wu_get(&sd).expect("a unit");
        let mut st = sd.state.lock();
        for i in 0..20 {
            let c = sr_ccb_rw(
                &sd,
                &mut st,
                0,
                i,
                512,
                CcbData::Addr(0x4000),
                SCSI_DATA_IN,
                0,
            )
            .expect("a ccb");
            sr_wu_enqueue_ccb(&sd, &mut st, w, c);
        }
        st.unit(w).state = SR_WU_INPROGRESS;
        let mut starts = Starts::new();
        sr_raid_startwu(&sd, &mut st, w, &mut starts);
        assert!(st.unit(w).cb_active, "four ccbs left");
        let (mw, next) = starts.more.expect("more");
        assert_eq!(mw, w);
        let mut back = std::vec::Vec::new();
        for s in &mut starts.at {
            back.push(s.take().expect("sixteen"));
        }
        sr_collect(&sd, &mut st, w, Some(next), &mut starts);
        assert!(!st.unit(w).cb_active && starts.more.is_none());
        back.extend(starts.at.iter_mut().filter_map(Option::take));
        assert_eq!(back.len(), 20);
        for (i, s) in back.into_iter().enumerate() {
            assert_eq!(s.c, CcbId(i), "in the unit's order");
            st.ccb_mut(s.c).buf = CcbBuf::Parked(s.tok);
        }
        st.wu_dequeue(w);
        sr_wu_release_ccbs(&mut st, w);
        drop(st);
        sr_wu_put(&sd, w);
        sr_free_resources(&sd);
    }

    #[test]
    fn a_strip_size_is_a_power_of_two_of_blocks() {
        // The C's vectors (sizes of 512 bytes to 4 GB), and 0, which the C loops on.
        for s in 9..32 {
            assert_eq!(sr_validate_stripsize(1 << s), Some(s));
        }
        for bad in [0, 1, 256, 1000, 3 * 512, 512 + 1, 0xffff_fe00, u32::MAX] {
            assert_eq!(sr_validate_stripsize(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_transfer_is_validated_as_the_c_validates_it() {
        type Case = (&'static [u8], Result<(Daddr, Daddr), Invalid>);
        let sd = volume(1, 1, 1);
        // READ(6) of block 3, READ(10) of block 7, READ(16) of block 9: 2 blocks each.
        let cases: [Case; 3] = [
            (&[0x08, 0, 0, 3, 2, 0], Ok((3, 4))),
            (&[0x28, 0, 0, 0, 0, 7, 0, 0, 2, 0], Ok((7, 8))),
            (
                &[0x88, 0, 0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 2, 0, 0],
                Ok((9, 10)),
            ),
        ];
        for (cdb, want) in cases {
            let w = unit_with(&sd, cdb, 1024);
            let mut st = sd.state.lock();
            let got = sr_validate_io(&sd, &mut st, w, "test").map(|b| {
                let u = st.unit(w);
                assert_eq!(b, u.blk_start);
                (u.blk_start, u.blk_end)
            });
            st.unit(w).xs = WuXs::None;
            drop(st);
            assert_eq!(got, want, "cdb {cdb:02x?}");
            sr_wu_put(&sd, w);
        }
        let devname = {
            let mut d = [0u8; 32];
            d[..3].copy_from_slice(b"sd9");
            d
        };
        let bad: [(&[u8], usize, Invalid); 5] = [
            (
                &[0x08, 0, 0, 3, 2, 0],
                0,
                Invalid::BlockCount {
                    func: "test",
                    devname,
                },
            ),
            (
                &[0xa8, 0, 0, 0, 0, 3, 0, 0, 0, 2, 0, 0],
                1024,
                Invalid::Cmdlen {
                    func: "test",
                    devname,
                },
            ),
            // Block 100 is the C's last allowed end (ssd_size); 101 is past it.
            (&[0x28, 0, 0, 0, 0, 100, 0, 0, 2, 0], 1024, Invalid::Range),
            // An LBA past 2^63 (a negative daddr_t in the C, which let it through).
            (
                &[
                    0x88, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 0, 0,
                ],
                512,
                Invalid::Range,
            ),
            (
                &[
                    0x88, 0, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 1, 0, 0,
                ],
                1024,
                Invalid::Range,
            ),
        ];
        for (cdb, datalen, want) in bad {
            let w = unit_with(&sd, cdb, datalen);
            let mut st = sd.state.lock();
            st.sense = crate::dev::scsi::scsi_all::ScsiSenseData::default();
            let got = sr_validate_io(&sd, &mut st, w, "test");
            assert_eq!(got, Err(want), "cdb {cdb:02x?}");
            if want == Invalid::Range {
                assert_eq!(st.sense.flags, SKEY_ILLEGAL_REQUEST);
                assert_eq!((st.sense.add_sense_code, st.sense.extra_len), (0x21, 4));
            }
            st.unit(w).xs = WuXs::None;
            drop(st);
            sr_wu_put(&sd, w);
        }
        // The last allowed end is ssd_size itself, as the C's `>` test.
        let w = unit_with(&sd, &[0x28, 0, 0, 0, 0, 99, 0, 0, 2, 0], 1024);
        let mut st = sd.state.lock();
        assert_eq!(sr_validate_io(&sd, &mut st, w, "test"), Ok(99));
        st.vol_status = BIOC_SVOFFLINE;
        assert_eq!(
            sr_validate_io(&sd, &mut st, w, "test"),
            Err(Invalid::Offline)
        );
        st.unit(w).xs = WuXs::None;
        drop(st);
        sr_wu_put(&sd, w);
    }

    #[test]
    fn a_failed_chunk_takes_the_volume_offline_and_asks_for_a_save() {
        let sd = volume(1, 1, 2);
        let mut st = sd.state.lock();
        sr_set_chunk_state(&sd, &mut st, 1, BIOC_SDOFFLINE);
        assert_eq!(st.io.status(1), BIOC_SDOFFLINE);
        assert_eq!(st.vol_status, BIOC_SVOFFLINE);
        assert!(st.must_flush && st.take_kicks().meta_save);
        // Another failed I/O on the same chunk: nothing.
        st.must_flush = false;
        sr_set_chunk_state(&sd, &mut st, 1, BIOC_SDOFFLINE);
        assert!(!st.must_flush && !st.take_kicks().any());
    }

    #[test]
    #[should_panic(expected = "invalid chunk state transition 1 -> 0")]
    fn an_offline_chunk_does_not_come_back_online_here() {
        let sd = volume(1, 1, 2);
        let mut st = sd.state.lock();
        sr_set_chunk_state(&sd, &mut st, 0, BIOC_SDOFFLINE);
        st.vol_status = BIOC_SVONLINE;
        sr_set_chunk_state(&sd, &mut st, 0, BIOC_SDONLINE);
    }

    #[test]
    fn test_unit_ready_reports_an_offline_or_invalid_volume_in_the_sense() {
        let sd = volume(1, 1, 1);
        let w = WuId(0);
        assert_eq!(sr_raid_tur(&sd, w), Ok(()));
        sd.state.lock().vol_status = BIOC_SVOFFLINE;
        assert_eq!(sr_raid_tur(&sd, w), Err(Errno::EIO));
        let s = sd.state.lock().sense;
        assert_eq!(
            (s.error_code, s.flags),
            (SSD_ERRCODE_CURRENT, SKEY_NOT_READY)
        );
        assert_eq!(
            (s.add_sense_code, s.add_sense_code_qual, s.extra_len),
            (0x04, 0x11, 4)
        );
        sd.state.lock().vol_status = BIOC_SVINVALID;
        assert_eq!(sr_raid_tur(&sd, w), Err(Errno::EIO));
        let s = sd.state.lock().sense;
        assert_eq!(
            (s.flags, s.add_sense_code, s.add_sense_code_qual),
            (SKEY_HARDWARE_ERROR, 0x05, 0)
        );
    }

    #[test]
    fn a_sync_returns_at_once_when_no_other_unit_is_out() {
        let sd = volume(2, 1, 1);
        assert_eq!(sr_raid_sync(&sd, None), Ok(()), "a fake unit: none out");
        let w = sr_wu_get(&sd).expect("a unit");
        assert_eq!(sr_raid_sync(&sd, Some(w)), Ok(()), "the caller's own unit");
        assert!(!sd.state.lock().sync);
        sr_wu_put(&sd, w);
        let _ = SR_WUF_FAKE;
    }

    // The metadata (B2): areas built and read through the tests' own `smd_read`/`smd_write`
    // over a map of devices to areas, the C's vectors and the bounded views' refusals.

    use std::collections::BTreeMap;
    use std::string::String;
    use std::vec::Vec as StdVec;

    use sysdefs::dev::softraidvar::{
        SR_OLD_META_OPT_SIZE, SR_OPT_CRYPTO, SR_OPT_KEYDISK, SrMetaBoot, SrMetaChunk, SrMetaCrypto,
        SrMetaKeydisk,
    };

    /// The tests' disks: a metadata area per device.
    type Disks = BTreeMap<Dev, StdVec<u8>>;

    /// A chunk of device `dev`, `size` blocks of `secsize` bytes, named `sd<dev>a`.
    fn chunk(dev: Dev, size: i64, secsize: u32) -> Chunk {
        let mut c = Chunk::new(dev);
        c.size = size;
        c.secsize = secsize;
        let name = std::format!("sd{dev}a");
        c.devname[..name.len()].copy_from_slice(name.as_bytes());
        c
    }

    /// A variable-length optional item of type `t`, `len` bytes, its body from `fill`.
    fn var_item(t: u32, len: usize, fill: u8) -> MArray<u8> {
        let mut om = MArray::new(M_DEVBUF, M_WAITOK, len, |_| fill).expect("memory");
        let h = pod::view_mut::<SrMetaOptHdr>(&mut om, 0).expect("a header");
        h.som_type = t;
        h.som_length = len as u32;
        h.som_checksum = [0; MD5_DIGEST_LENGTH];
        om
    }

    /// A new volume's metadata over `chunks` (`sr_meta_init` and `sr_meta_init_complete`),
    /// with the optional items `opt` (in list order).
    fn new_meta(sd: &Discipline, chunks: StdVec<Chunk>, opt: StdVec<MArray<u8>>) -> SdMeta {
        let mut m = SdMeta::new();
        m.chunks.extend(chunks);
        let n = m.chunks.len() as u32;
        sr_meta_init(&mut m, 1, n);
        sr_meta_init_complete(sd, &mut m);
        m.md.ssdi_mut().ssd_opt_no = opt.len() as u32;
        m.opt.extend(opt);
        m
    }

    /// `m` saved onto `disks` through the tests' `smd_write`.
    fn save(sd: &SdRef, m: &mut SdMeta, disks: &mut Disks) -> Result<(), Errno> {
        sr_meta_save_with(sd, m, SR_META_DIRTY, &mut |dev, area| {
            disks.insert(dev, area.to_vec());
            Ok(())
        })
    }

    /// The volume read back from `disks` over chunks of `devs`, in that order.
    fn load(sd: &SdRef, ss: &mut ScState, devs: &[Dev], disks: &Disks) -> (i32, SdMeta) {
        let mut m = SdMeta::new();
        for &d in devs {
            m.chunks.push(Chunk::new(d));
        }
        let n = sr_meta_read_with(
            sd.sc(),
            ss,
            &mut m,
            &mut |dev, area| match disks.get(&dev) {
                Some(a) => {
                    area.copy_from_slice(a);
                    Ok(())
                }
                None => Err(Errno::EIO),
            },
        );
        (n, m)
    }

    /// An area of `chunk_no` chunks and the optional items `items` (their bytes as they lie
    /// on disk), its header sealed for chunk 0.
    fn area_with(chunk_no: u32, items: &[&[u8]]) -> StdVec<u8> {
        let mut a = std::vec![0u8; SR_META_AREA];
        let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
        h.ssdi_mut().ssd_magic = SR_MAGIC;
        h.ssdi_mut().ssd_version = SR_META_VERSION;
        h.ssdi_mut().ssd_chunk_no = chunk_no;
        h.ssdi_mut().ssd_opt_no = items.len() as u32;
        let mut off = size_of::<SrMetadata>() + chunk_no as usize * size_of::<SrMetaChunk>();
        for it in items {
            a[off..off + it.len()].copy_from_slice(it);
            off += it.len();
        }
        sr_meta_seal(&mut a, 0).expect("sealed");
        a
    }

    /// An old fixed-length record of type `t` whose body bytes are `fill`, its checksum
    /// right.
    fn old_record(t: u32, fill: u8) -> StdVec<u8> {
        let mut r = std::vec![fill; SR_OLD_META_OPT_SIZE];
        r[0..4].copy_from_slice(&t.to_ne_bytes());
        r[4..8].copy_from_slice(&0u32.to_ne_bytes());
        let sum = sr_checksum(&r[..SR_OLD_META_OPT_MD5]);
        r[SR_OLD_META_OPT_MD5..].copy_from_slice(&sum);
        r
    }

    #[test]
    fn the_checksum_is_md5() {
        // RFC 1321, appendix A.5.
        let vectors: [(&[u8], &str); 4] = [
            (b"", "d41d8cd98f00b204e9800998ecf8427e"),
            (b"a", "0cc175b9c0f1b6a831c399e269772661"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        ];
        for (input, hex) in vectors {
            let mut s = String::new();
            for b in sr_checksum(input) {
                let _ = core::fmt::Write::write_fmt(&mut s, format_args!("{b:02x}"));
            }
            assert_eq!(s, hex);
        }
    }

    #[test]
    fn a_uuid_is_random_version_4_and_prints_as_the_c() {
        crate::testutil::install();
        let mut u = SrUuid::default();
        sr_uuid_generate(&mut u);
        assert_eq!(u.sui_id[6] & 0xf0, 0x40, "version 4");
        assert_eq!(u.sui_id[8] & 0xc0, 0x80, "RFC 4122 variant");
        let mut k = SrUuid::default();
        for (i, b) in k.sui_id.iter_mut().enumerate() {
            *b = (i as u8) * 0x11;
        }
        let s = sr_uuid_format(&k);
        assert_eq!(&s[..36], b"00112233-4455-6677-8899-aabbccddeeff".as_slice());
        assert_eq!(s[36], 0, "NUL-terminated");
    }

    #[test]
    fn a_new_volume_coerces_its_chunks_to_the_smallest() {
        let sd = volume(1, 1, 3);
        let m = new_meta(
            &sd,
            std::vec![
                chunk(4, 1000, 512),
                chunk(5, 800, 4096),
                chunk(6, 1200, 512)
            ],
            StdVec::new(),
        );
        let i = m.md.ssdi();
        assert_eq!((i.ssd_magic, i.ssd_version), (SR_MAGIC, SR_META_VERSION));
        assert_eq!((i.ssd_chunk_no, i.ssd_level, i.ssd_volid), (3, 1, 0));
        assert_eq!({ i.ssd_secsize }, 4096, "the largest sector");
        assert_eq!(
            (m.md.ssd_data_blkno, m.md.ssd_ondisk),
            (SR_DATA_OFFSET as u32, 0)
        );
        assert_eq!((m.chunk_minsz, m.chunk_maxsz), (800, 1200));
        let uuid = i.ssd_uuid;
        for (cid, c) in m.chunks.iter().enumerate() {
            let s = c.meta.scmi();
            assert_eq!(
                (s.scm_chunk_id, s.scm_size, s.scm_coerced_size),
                (cid as u32, c.size, 800)
            );
            assert_eq!({ c.meta.scm_status }, BIOC_SDONLINE as u32);
            assert_eq!(s.scm_uuid, uuid);
            assert_eq!(s.scm_devname, c.devname);
            // [sic] the first 16 bytes of the chunk's metadata, as the C.
            let sum = sr_checksum(&bytes_of(slice::from_ref(&c.meta))[..MD5_DIGEST_LENGTH]);
            assert_eq!(c.meta.scm_checksum, sum);
        }
        assert_eq!(&i.ssd_vendor[..8], b"OPENBSD\0");
        assert_eq!(&i.ssd_product[..10], b"SR RAID 1\0");
        assert_eq!(&i.ssd_revision, b"006\0");
    }

    #[test]
    fn a_saved_volume_reads_back_as_it_was() {
        crate::testutil::install();
        let sd = volume(1, 1, 3);
        let boot = var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 0x5a);
        let other = var_item(7, 40, 0xa5);
        let mut m = new_meta(
            &sd,
            std::vec![
                chunk(4, 1000, 512),
                chunk(5, 1000, 512),
                chunk(6, 1000, 512)
            ],
            std::vec![boot, other],
        );
        let mut disks = Disks::new();
        save(&sd, &mut m, &mut disks).expect("saved");
        assert_eq!({ m.md.ssd_ondisk }, 1, "the on-disk version bumped");
        assert_eq!({ m.md.ssd_meta_flags }, SR_META_DIRTY);
        for (i, dev) in [4, 5, 6].into_iter().enumerate() {
            let a = SrMetaArea::new(&disks[&dev]).expect("an area");
            assert_eq!(
                { a.header().ssdi().ssd_chunk_id },
                i as u32,
                "each chunk its id"
            );
            let mut h = *a.header();
            assert_eq!(sr_meta_validate(&mut status(), dev, &mut h), Ok(()));
        }

        let mut ss = status();
        let (n, r) = load(&sd, &mut ss, &[4, 5, 6], &disks);
        assert_eq!(n, 3, "three chunks with metadata");
        // The first chunk's header: chunk 0's id and checksum.
        let mut want = m.md;
        want.ssdi_mut().ssd_chunk_id = 0;
        want.ssd_checksum = sr_checksum(bytes_of(slice::from_ref(want.ssdi())));
        assert_eq!(
            bytes_of(slice::from_ref(&r.md)),
            bytes_of(slice::from_ref(&want))
        );
        for (a, b) in r.chunks.iter().zip(&m.chunks) {
            assert_eq!(
                bytes_of(slice::from_ref(&a.meta)),
                bytes_of(slice::from_ref(&b.meta)),
                "each chunk's own entry"
            );
        }
        // The C's list order: each item put at the head, so the saved list reads back
        // reversed.
        assert_eq!(r.opt.len(), 2);
        assert_eq!(&r.opt[0][..], &m.opt[1][..]);
        assert_eq!(&r.opt[1][..], &m.opt[0][..]);
    }

    #[test]
    fn a_chunk_that_cannot_be_written_goes_offline_and_the_save_restarts() {
        let sd = volume(1, 1, 3);
        let mut m = new_meta(
            &sd,
            std::vec![
                chunk(0, 1000, 512),
                chunk(1, 1000, 512),
                chunk(2, 1000, 512)
            ],
            StdVec::new(),
        );
        let mut writes: StdVec<Dev> = StdVec::new();
        let r = sr_meta_save_with(&sd, &mut m, 0, &mut |dev, _area| {
            writes.push(dev);
            if dev == 1 { Err(Errno::EIO) } else { Ok(()) }
        });
        assert_eq!(r, Ok(()));
        assert_eq!(writes, [0, 1, 0, 2], "restarted after chunk 1 failed");
        assert_eq!({ m.md.ssd_ondisk }, 2, "bumped once per pass");
        assert_eq!({ m.chunks[1].meta.scm_status }, BIOC_SDOFFLINE as u32);
        assert_eq!(
            sd.state.lock().io.status(1),
            BIOC_SDOFFLINE,
            "the I/O path's too"
        );
    }

    #[test]
    fn the_save_takes_the_chunk_states_from_the_io_path() {
        let sd = volume(1, 1, 2);
        let mut m = new_meta(
            &sd,
            std::vec![chunk(0, 1000, 512), chunk(1, 1000, 512)],
            StdVec::new(),
        );
        sd.state.lock().io.chunks[0].status = BIOC_SDOFFLINE;
        let mut writes: StdVec<Dev> = StdVec::new();
        save_devs(&sd, &mut m, &mut writes);
        assert_eq!(writes, [1], "an offline chunk is not written");
        assert_eq!({ m.chunks[0].meta.scm_status }, BIOC_SDOFFLINE as u32);
    }

    /// `m` saved, the devices written recorded.
    fn save_devs(sd: &SdRef, m: &mut SdMeta, writes: &mut StdVec<Dev>) {
        let r = sr_meta_save_with(sd, m, 0, &mut |dev, _| {
            writes.push(dev);
            Ok(())
        });
        assert_eq!(r, Ok(()));
    }

    #[test]
    fn old_metadata_versions_are_brought_up_to_date() {
        // (version, ssd_data_blkno, the data block and sector size after it)
        let table: [(u32, u32, u32, u32); 6] = [
            (3, 0, SR_META_V3_DATA_OFFSET as u32, 512),
            (3, 99, 99, 512),
            (4, 0, SR_DATA_OFFSET as u32, 512),
            (4, 99, 99, 512),
            (5, 0, 0, 512),
            (6, 0, 0, 4096),
        ];
        for (version, blkno, want_blkno, want_secsize) in table {
            let mut a = area_with(0, &[]);
            {
                let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
                h.ssdi_mut().ssd_version = version;
                h.ssdi_mut().ssd_secsize = 4096;
                h.ssd_data_blkno = blkno;
            }
            sr_meta_seal(&mut a, 0).expect("sealed");
            let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
            assert_eq!(
                sr_meta_validate(&mut status(), NODEV, h),
                Ok(()),
                "{version}"
            );
            assert_eq!(
                (h.ssd_data_blkno, h.ssdi().ssd_secsize),
                (want_blkno, want_secsize)
            );
            assert_eq!({ h.ssdi().ssd_version }, SR_META_VERSION);
            assert_eq!(&h.ssdi().ssd_revision, b"006\0");
        }
    }

    #[test]
    fn invalid_metadata_is_refused_with_the_c_s_messages() {
        let mut ss = status();
        let mut a = area_with(0, &[]);
        pod::view_mut::<SrMetadata>(&mut a, 0)
            .expect("a header")
            .ssdi_mut()
            .ssd_version = 7;
        sr_meta_seal(&mut a, 0).expect("sealed");
        let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
        assert_eq!(sr_meta_validate(&mut ss, NODEV, h), Err(Errno::EIO));
        assert_eq!(
            last_msg(&ss),
            "cannot read metadata version 7 on , expected version 6 or earlier"
        );

        h.ssd_checksum[0] ^= 1;
        assert_eq!(sr_meta_validate(&mut ss, NODEV, h), Err(Errno::EIO));
        assert_eq!(last_msg(&ss), "invalid metadata checksum");

        h.ssdi_mut().ssd_magic = 0;
        assert_eq!(sr_meta_validate(&mut ss, NODEV, h), Err(Errno::EIO));
        assert_eq!(last_msg(&ss), "not valid softraid metadata");
    }

    #[test]
    fn old_fixed_length_items_are_converted_to_their_type() {
        let sd = volume(1, 1, 1);
        let test = sd.sc();
        for (t, len) in [
            (SR_OPT_CRYPTO, size_of::<SrMetaCrypto>()),
            (SR_OPT_BOOT, size_of::<SrMetaBoot>()),
            (SR_OPT_KEYDISK, size_of::<SrMetaKeydisk>()),
        ] {
            let rec = old_record(t, 0x3c);
            let a = area_with(2, &[&rec]);
            let mut som = alloc::vec::Vec::new();
            assert_eq!(sr_meta_opt_load(test, &a, &mut som), Ok(()));
            assert_eq!(som.len(), 1);
            let om = &som[0];
            assert_eq!(om.len(), len);
            let h = pod::view::<SrMetaOptHdr>(om, 0).expect("a header");
            assert_eq!((h.som_type, h.som_length as usize), (t, len));
            assert_eq!(
                &om[size_of::<SrMetaOptHdr>()..],
                &rec[SR_OLD_META_OPT_OFFSET..SR_OLD_META_OPT_OFFSET + len - 24]
            );
        }
    }

    #[test]
    fn a_bad_optional_item_is_refused_not_a_panic() {
        // The user's answer F2 (2026-12-17): the C panics on these (softraid.c:844, :862,
        // :892).
        let sd = volume(1, 1, 1);
        let test = sd.sc();
        let mut bad_old = old_record(SR_OPT_BOOT, 1);
        bad_old[100] ^= 1;
        let unknown_old = old_record(9, 1);
        let mut bad_var = var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 2);
        sr_meta_opt_seal(&mut bad_var).expect("sealed");
        bad_var[40] ^= 1;
        let mut good = var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 2);
        sr_meta_opt_seal(&mut good).expect("sealed");
        let cases: [(&[u8], SrMetaError); 3] = [
            (&bad_old, SrMetaError::OptChecksum),
            (&unknown_old, SrMetaError::UnknownOldType(9)),
            (&bad_var, SrMetaError::OptChecksum),
        ];
        for (item, err) in cases {
            let a = area_with(1, &[&good, item]);
            let mut som = alloc::vec::Vec::new();
            assert_eq!(sr_meta_opt_load(test, &a, &mut som), Err(err));
            assert!(som.is_empty(), "nothing added unless every item loads");
        }
        let a = area_with(1, &[&good]);
        let mut som = alloc::vec::Vec::new();
        assert_eq!(sr_meta_opt_load(test, &a, &mut som), Ok(()));
        assert_eq!(&som[0][..], &good[..]);
    }

    #[test]
    fn optional_items_are_wiped_in_place_before_they_are_freed() {
        // A key disk's `SR_OPT_KEYDISK` item holds the mask key in the clear
        // (OPENBSD_BUGS): `sr_discipline_free` and `sr_meta_opt_load`'s refusals
        // free the items only after this has zeroed each of them, header and body. The
        // frees themselves cannot be observed; the wipe can.
        crate::testutil::install();
        let mut key = var_item(SR_OPT_KEYDISK, size_of::<SrMetaKeydisk>(), 0x5a);
        sr_meta_opt_seal(&mut key).expect("sealed");
        let mut items = std::vec![key, var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 0xa5)];
        let lens: StdVec<usize> = items.iter().map(|om| om.len()).collect();
        assert!(items.iter().all(|om| om.iter().any(|&b| b != 0)));
        sr_meta_opt_wipe(&mut items);
        assert_eq!(items.iter().map(|om| om.len()).collect::<StdVec<_>>(), lens);
        assert!(
            items.iter().all(|om| om.iter().all(|&b| b == 0)),
            "every byte zeroed"
        );
    }

    #[test]
    fn items_and_tables_past_the_area_are_refused() {
        let sd = volume(1, 1, 1);
        let test = sd.sc();
        // som_length 1..23: shorter than its own header (bug 1).
        for len in 1..24u32 {
            let mut it = std::vec![0u8; 24];
            it[4..8].copy_from_slice(&len.to_ne_bytes());
            let a = area_with(0, &[&it]);
            let mut som = alloc::vec::Vec::new();
            assert_eq!(
                sr_meta_opt_load(test, &a, &mut som),
                Err(SrMetaError::OptTooShort(len))
            );
        }
        // An item running past the area's end, a count past its items, a table past it
        // (bug 2).
        let mut it = std::vec![0u8; 24];
        it[4..8].copy_from_slice(&(SR_META_AREA as u32).to_ne_bytes());
        let a = area_with(0, &[&it]);
        let mut som = alloc::vec::Vec::new();
        assert_eq!(
            sr_meta_opt_load(test, &a, &mut som),
            Err(SrMetaError::OptPastEnd)
        );
        // Header-only items fill the area; the count names one more, which the area's last
        // 8 bytes cannot hold.
        let mut it = var_item(SR_OPT_BOOT, 24, 0);
        sr_meta_opt_seal(&mut it).expect("sealed");
        let fit = (SR_META_AREA - size_of::<SrMetadata>()) / 24;
        let items: StdVec<&[u8]> = (0..fit).map(|_| &it[..]).collect();
        let mut a = area_with(0, &items);
        pod::view_mut::<SrMetadata>(&mut a, 0)
            .expect("a header")
            .ssdi_mut()
            .ssd_opt_no = fit as u32 + 1;
        assert_eq!(
            sr_meta_opt_load(test, &a, &mut som),
            Err(SrMetaError::OptPastEnd)
        );
        let a = area_with(0, &items);
        assert_eq!(sr_meta_opt_load(test, &a, &mut som), Ok(()), "exactly full");
        assert_eq!(som.len(), fit);
        som.clear();
        let mut a = area_with(0, &[]);
        {
            let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
            h.ssdi_mut().ssd_chunk_no = u32::MAX;
            h.ssdi_mut().ssd_opt_no = 1;
        }
        assert_eq!(
            sr_meta_opt_load(test, &a, &mut som),
            Err(SrMetaError::ChunkPastEnd)
        );
        assert!(som.is_empty());
    }

    #[test]
    fn optional_items_that_do_not_fit_fail_the_save() {
        crate::testutil::install();
        let sd = volume(1, 1, 2);
        // Two items, each of half the area: the chunk table leaves no room for both.
        let half = SR_META_AREA / 2;
        let mut m = new_meta(
            &sd,
            std::vec![chunk(4, 1000, 512), chunk(5, 1000, 512)],
            std::vec![var_item(7, half, 1), var_item(8, half, 2)],
        );
        let mut area = std::vec![0u8; SR_META_AREA];
        assert_eq!(
            sr_meta_save_area(&mut m, &mut area),
            Err(SrMetaError::OptPastEnd)
        );
        let mut disks = Disks::new();
        assert_eq!(save(&sd, &mut m, &mut disks), Err(Errno::EIO));
        assert!(disks.is_empty(), "nothing written");
        // One of them fits.
        m.opt.truncate(1);
        m.md.ssdi_mut().ssd_opt_no = 1;
        save(&sd, &mut m, &mut disks).expect("saved");
        assert_eq!(disks.len(), 2);
    }

    #[test]
    fn a_chunk_entry_past_the_table_is_corrupt_metadata() {
        let sd = volume(1, 1, 2);
        let mut m = new_meta(
            &sd,
            std::vec![chunk(4, 1000, 512), chunk(5, 1000, 512)],
            StdVec::new(),
        );
        let mut disks = Disks::new();
        save(&sd, &mut m, &mut disks).expect("saved");
        // A third device with a copy of the second's area: its entry (2) is past the
        // two-chunk table.
        let copy = disks[&5].clone();
        disks.insert(6, copy);
        let (n, _) = load(&sd, &mut status(), &[4, 5, 6], &disks);
        assert_eq!(n, -1);
    }

    #[test]
    fn an_offline_or_unreadable_chunk_keeps_its_place() {
        let sd = volume(1, 1, 3);
        let mut m = new_meta(
            &sd,
            std::vec![
                chunk(4, 1000, 512),
                chunk(5, 1000, 512),
                chunk(6, 1000, 512)
            ],
            StdVec::new(),
        );
        let mut disks = Disks::new();
        save(&sd, &mut m, &mut disks).expect("saved");
        disks.remove(&5);
        let (n, r) = load(&sd, &mut status(), &[4, 5, 6], &disks);
        assert_eq!(n, 2);
        assert_eq!({ r.chunks[1].meta.scm_status }, BIOC_SDOFFLINE as u32);
        assert_eq!(
            { r.chunks[2].meta.scmi().scm_chunk_id },
            2,
            "the third chunk's own entry"
        );
    }

    #[test]
    fn arbitrary_areas_never_panic() {
        // Property: whatever a chunk holds, reading it never panics and never reads outside
        // the area (a slice past it would panic).
        let sd = volume(1, 1, 1);
        let test = sd.sc();
        let mut rng = Rng(0x5eed_50f7_4a1d_0001);
        let interesting = [0u32, 1, 23, 24, 25, 2479, 2480, 32_767, 32_768, u32::MAX];
        for _ in 0..400 {
            let mut items: StdVec<StdVec<u8>> = StdVec::new();
            for _ in 0..rng.below(4) {
                let mut it = std::vec![0u8; 24 + rng.below(64) as usize];
                let t = rng.below(5) as u32;
                let len = if rng.below(2) == 0 {
                    interesting[rng.below(interesting.len() as u64) as usize]
                } else {
                    it.len() as u32
                };
                it[0..4].copy_from_slice(&t.to_ne_bytes());
                it[4..8].copy_from_slice(&len.to_ne_bytes());
                items.push(it);
            }
            let refs: StdVec<&[u8]> = items.iter().map(StdVec::as_slice).collect();
            let chunk_no = [0u32, 1, 2, 300, 355, 356, u32::MAX][rng.below(7) as usize];
            let mut a = area_with(chunk_no.min(300), &refs);
            {
                let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
                h.ssdi_mut().ssd_chunk_no = chunk_no;
                h.ssdi_mut().ssd_opt_no = rng.below(8) as u32;
                h.ssdi_mut().ssd_version = 2 + rng.below(6) as u32;
            }
            for _ in 0..rng.below(16) {
                let i = rng.below(SR_META_AREA as u64) as usize;
                a[i] = rng.next() as u8;
            }
            let mut som = alloc::vec::Vec::new();
            let _ = sr_meta_opt_load(test, &a, &mut som);
            let view = SrMetaArea::new(&a).expect("an area");
            for i in [0, 1, 300, 355, usize::MAX] {
                let _ = view.chunk_at(i);
            }
            let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
            let _ = sr_meta_validate(&mut status(), NODEV, h);
        }
    }

    #[test]
    fn save_then_load_is_the_identity() {
        // Property: any volume saved reads back as itself (the optional items reversed, the
        // C's list order).
        crate::testutil::install();
        let mut rng = Rng(0x0dd_ba11_cafe_f00d);
        for _ in 0..40 {
            let n = 1 + rng.below(8) as usize;
            let sd = volume(1, 1, n);
            let chunks = (0..n)
                .map(|i| chunk(10 + i as Dev, 600 + rng.below(1000) as i64, 512))
                .collect();
            let opt = (0..rng.below(4))
                .map(|_| {
                    var_item(
                        rng.below(16) as u32,
                        24 + rng.below(400) as usize,
                        rng.next() as u8,
                    )
                })
                .collect();
            let mut m = new_meta(&sd, chunks, opt);
            let mut disks = Disks::new();
            save(&sd, &mut m, &mut disks).expect("saved");
            let devs: StdVec<Dev> = (0..n).map(|i| 10 + i as Dev).collect();
            let (got, r) = load(&sd, &mut status(), &devs, &disks);
            assert_eq!(got, n as i32);
            assert_eq!(r.md.ssdi().ssd_uuid, m.md.ssdi().ssd_uuid);
            assert_eq!(
                (r.md.ssdi().ssd_size, r.md.ssd_ondisk),
                (m.md.ssdi().ssd_size, m.md.ssd_ondisk)
            );
            for (a, b) in r.chunks.iter().zip(&m.chunks) {
                assert_eq!(
                    bytes_of(slice::from_ref(&a.meta)),
                    bytes_of(slice::from_ref(&b.meta))
                );
            }
            let back: StdVec<&[u8]> = r.opt.iter().rev().map(|o| &o[..]).collect();
            let sent: StdVec<&[u8]> = m.opt.iter().map(|o| &o[..]).collect();
            assert_eq!(back, sent);
        }
    }

    #[test]
    fn an_unknown_optional_item_no_discipline_takes_refuses_the_volume() {
        // The user's answer F2 (2026-12-17): the C panics (softraid.c:614-619). A boot item
        // is the core's; anything else is the C's text as one line and EINVAL, which
        // `sr_ioctl_createraid` answers after unwinding the volume.
        use crate::testutil::printf_count;
        let line = "unknown optional metadata type\n";
        let before = printf_count(line);
        assert_eq!(
            sr_meta_opt_handler(&var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 0)),
            Ok(())
        );
        assert_eq!(printf_count(line), before);
        assert_eq!(
            sr_meta_opt_handler(&var_item(SR_OPT_KEYDISK, size_of::<SrMetaKeydisk>(), 0)),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sr_meta_opt_handler(&[0u8; 4]),
            Err(Errno::EINVAL),
            "an item shorter than its header"
        );
        assert_eq!(printf_count(line), before + 2);
    }

    #[test]
    fn mixed_versions_pass_over_a_missing_chunk_and_offline_an_unread_one() {
        // The C panics on the missing chunk (softraid.c:1679-1680) and judges the unread
        // one by the chunk before it (:1681-1686).
        let area = |id: u32, ondisk: u64| {
            let mut a = std::vec![0u8; SR_META_AREA];
            let h = pod::view_mut::<SrMetadata>(&mut a, 0).expect("a header");
            h.ssdi_mut().ssd_magic = SR_MAGIC;
            h.ssdi_mut().ssd_uuid.sui_id = [7; SR_UUID_MAX];
            h.ssdi_mut().ssd_chunk_id = id;
            h.ssd_ondisk = ondisk;
            a
        };
        let disks: Disks = [(1, area(0, 5)), (2, area(2, 7)), (3, area(3, 7))].into();
        let attach = |ss: &mut ScState, fail_again: Option<Dev>| {
            let mut m = SdMeta::new();
            for d in [1, NODEV, 2, 3] {
                let mut ch = Chunk::new(d);
                if d == NODEV {
                    // As sr_meta_probe leaves it.
                    ch.meta.scm_status = BIOC_SDOFFLINE as u32;
                    ch.meta.scmi_mut().scm_chunk_id = 1;
                }
                m.chunks.push(ch);
            }
            let mut reads: BTreeMap<Dev, u32> = BTreeMap::new();
            let r = sr_meta_native_attach_with(ss, &mut m, false, &mut |dev, md| {
                let n = reads.entry(dev).or_insert(0);
                *n += 1;
                if *n == 2 && Some(dev) == fail_again {
                    return Err(Errno::EIO);
                }
                md.copy_from_slice(&disks[&dev]);
                Ok(())
            });
            let st: StdVec<(u32, u32)> = m
                .chunks
                .iter()
                .map(|c| (c.meta.scmi().scm_chunk_id, c.meta.scm_status))
                .collect();
            (r, st, reads)
        };
        let (on, off) = (BIOC_SDONLINE as u32, BIOC_SDOFFLINE as u32);

        let mut ss = status();
        let (r, st, reads) = attach(&mut ss, None);
        assert_eq!(r, Ok(()));
        assert_eq!(
            st,
            [(0, off), (1, off), (2, on), (3, on)],
            "the older chunk offline"
        );
        assert_eq!(
            reads,
            [(1, 2), (2, 2), (3, 2)].into(),
            "the missing chunk never read"
        );

        let mut ss = status();
        let (r, st, _) = attach(&mut ss, Some(3));
        assert_eq!(r, Ok(()));
        assert_eq!(
            st,
            [(0, off), (1, off), (2, on), (3, off)],
            "not judged on chunk 2's"
        );
        assert_eq!(last_msg(&ss), "could not read native metadata");
    }
    std::thread_local! {
        /// What the device saw: (block, bytes, a read).
        static SEEN: core::cell::RefCell<StdVec<(Daddr, i64, bool)>> =
            const { core::cell::RefCell::new(StdVec::new()) };
        /// The block whose transfer fails.
        static FAIL_AT: core::cell::Cell<Option<Daddr>> = const { core::cell::Cell::new(None) };
    }

    /// The device's strategy: each transfer recorded, failed at [`FAIL_AT`], done.
    fn rec_strategy(t: BufRef) {
        let b = t.buf();
        SEEN.with(|s| {
            s.borrow_mut()
                .push((b.blkno(), b.bcount(), b.isset(B_READ)));
        });
        if FAIL_AT.with(core::cell::Cell::get) == Some(b.blkno()) {
            b.set_error(Some(Errno::EIO));
            b.set(B_ERROR);
        }
        crate::fs::bio::biodone(t);
    }

    #[test]
    fn a_transfer_goes_to_the_device_maxphys_at_a_time() {
        use crate::fs::testfs::{DISK_DEV, TestGlue, set_bdev_strategy, setup};
        let _g = setup();
        let _ = BUFPL.init(IPL_BIO, 0, "bufpl");
        set_bdev_strategy(Some(rec_strategy));
        let sc = test_node(&ROW, "softraid0");
        let mut buf = std::vec![7u8; 2 * MAXPHYS + 1024];
        let take = || SEEN.with(|s| core::mem::take(&mut *s.borrow_mut()));

        assert_eq!(
            sr_rw::<TestGlue>(&sc, DISK_DEV, &mut buf, 16, B_WRITE),
            Ok(())
        );
        let m = MAXPHYS as i64;
        assert_eq!(
            take(),
            [
                (16, m, false),
                (16 + m / 512, m, false),
                (16 + 2 * m / 512, 1024, false)
            ]
        );

        FAIL_AT.with(|f| f.set(Some(16 + m / 512)));
        assert_eq!(
            sr_rw::<TestGlue>(&sc, DISK_DEV, &mut buf, 16, B_READ),
            Err(Errno::EIO),
            "the first failure ends it"
        );
        assert_eq!(take(), [(16, m, true), (16 + m / 512, m, true)]);
        FAIL_AT.with(|f| f.set(None));

        let mut area = std::vec![0u8; SR_META_AREA];
        assert_eq!(
            sr_meta_native_read::<TestGlue>(&sc, DISK_DEV, &mut area),
            Ok(())
        );
        assert_eq!(take(), [(SR_META_OFFSET, SR_META_AREA as i64, true)]);
        assert_eq!(
            sr_meta_native_write::<TestGlue>(&sc, DISK_DEV, &mut area[..100]),
            Err(Errno::EIO),
            "an area too short is the C's NULL"
        );
        assert_eq!(take().len(), 0);
        set_bdev_strategy(None);
    }

    // The SCSI front (B3): the commands as the midlayer sends them, through the adapter a
    // scsibus holds and the volume's pool of units.

    use core::cell::RefCell;

    use crate::dev::scsi::scsi_base::{scsi_init, scsi_init_inquiry, scsi_xs_get, scsi_xs_put};
    use crate::dev::scsi::scsiconf::{
        BusShared, Done, LinkRef, SCSI_NOSLEEP, SDEV_NO_ADAPTER_TARGET, XsData,
    };

    /// A discipline whose `scsi_rw` fails and which answers its own openings.
    struct FailingDis;

    impl SrDiscipline for FailingDis {
        fn scsi_rw(&self, _sd: &SdRef, _wu: WuId) -> Result<(), Errno> {
            Err(Errno::EIO)
        }

        fn openings(&self, _sd: &SdRef) -> Option<i32> {
            Some(7)
        }
    }

    std::thread_local! {
        /// The transfer the last command completed.
        static DONE: RefCell<Option<XsBox>> = const { RefCell::new(None) };
    }

    /// The `done` of the tests' transfers: the transfer kept for the test.
    fn capture(xs: XsBox) {
        DONE.with(|d| *d.borrow_mut() = Some(xs));
    }

    /// softraid's softc with `sd` at target `t` and its pool made, and a link of that target
    /// on a bus whose adapter is softraid's, as scsibus makes it before `dev_probe`.
    fn front(sd: &SdRef, t: u16) -> (MArc<SrSoftc>, LinkRef) {
        scsi_init();
        let sc = MArc::new(M_DEVBUF, M_WAITOK, SrSoftc::new()).expect("memory");
        sc.targets.lock()[usize::from(t)] = Some(sd.clone());
        sd.set_target(t);
        sr_iopool_init(sd);
        let mut adapter_xname = [0u8; 16];
        adapter_xname[..9].copy_from_slice(b"softraid0");
        let bus = BusShared {
            adapter: Box::new(SrAdapter::new::<crate::fs::testfs::TestGlue>(
                sd.sc().clone(),
                sc.clone(),
            )),
            pool: None,
            adapter_xname,
            quirks: 0,
            flags: 0,
            openings: 0,
            buswidth: SR_MAX_LD as u16,
            adapter_target: SDEV_NO_ADAPTER_TARGET,
            luns: 1,
            bus_unit: 0,
        };
        let bus = MArc::new(M_DEVBUF, M_WAITOK, bus).expect("bus");
        let link = LinkRef::new(ScsiLink::new(bus, t, 0), M_WAITOK).expect("link");
        (sc, link)
    }

    /// A transfer of `link` (its unit from the volume's pool), set by `f` and sent to the
    /// adapter; the transfer it completed.
    fn run(link: &LinkRef, f: impl FnOnce(&mut ScsiXfer)) -> XsBox {
        let mut xs = scsi_xs_get(link, SCSI_NOSLEEP).expect("a unit");
        f(&mut xs);
        xs.done = Done::Call(capture);
        link.bus.adapter.scsi_cmd(xs);
        DONE.with(|d| d.borrow_mut().take()).expect("completed")
    }

    /// The CDB `cdb` into `xs`.
    fn cdb(xs: &mut ScsiXfer, cdb: &[u8]) {
        xs.cmd.opcode = cdb[0];
        xs.cmd.bytes[..cdb.len() - 1].copy_from_slice(&cdb[1..]);
        xs.cmdlen = cdb.len();
    }

    #[test]
    fn a_volume_s_link_takes_its_pool_and_openings() {
        let sd = volume(3, 1, 1);
        let (sc, link) = front(&sd, 1);
        let adapter = SrAdapter::new::<crate::fs::testfs::TestGlue>(sd.sc().clone(), sc.clone());
        assert!(!link.has_pool());
        assert_eq!(adapter.dev_probe(&link), Ok(()));
        assert!(link.has_pool());
        assert!(MArc::ptr_eq(link.pool(), &sd.iopool().expect("a pool")));
        assert_eq!(link.openings.load(Ordering::Relaxed), 3, "sd_max_wu");
        // No volume at target 2.
        let other = LinkRef::new(ScsiLink::new(link.bus.clone(), 2, 0), M_WAITOK).expect("link");
        assert_eq!(adapter.dev_probe(&other), Err(Errno::ENODEV));
        assert!(!other.has_pool());
        // A discipline's own openings.
        let sd7 = volume_of(Box::new(FailingDis), 2, 1, 1);
        let (sc7, link7) = front(&sd7, 3);
        assert_eq!(sr_scsi_probe(&sc7, &link7), Ok(()));
        assert_eq!(link7.openings.load(Ordering::Relaxed), 7);
    }

    #[test]
    fn the_emulated_commands_complete_at_once() {
        let sd = volume(2, 1, 1);
        let (sc, link) = front(&sd, 1);
        sr_scsi_probe(&sc, &link).expect("probed");
        {
            let mut st = sd.state.lock();
            st.io.vendor[..7].copy_from_slice(b"OPENBSD");
            st.io.product[..7].copy_from_slice(b"SR RAID");
            st.io.revision[..3].copy_from_slice(b"006");
        }

        let xs = run(&link, |xs| cdb(xs, &[TEST_UNIT_READY, 0, 0, 0, 0, 0]));
        assert_eq!((xs.error, xs.resid), (XS_NOERROR, 0));
        assert_eq!(sd.state.lock().wu_pending, 1, "the transfer holds its unit");
        scsi_xs_put(xs);
        assert_eq!(sd.state.lock().wu_pending, 0, "the unit is back");

        let xs = run(&link, |xs| {
            let buf = MArray::new(M_DEVBUF, M_WAITOK, size_of::<ScsiInquiryData>(), |_| 0)
                .expect("memory");
            scsi_init_inquiry(xs, 0, 0, buf);
            xs.datalen = size_of::<ScsiInquiryData>();
        });
        assert_eq!(xs.error, XS_NOERROR);
        let XsData::Owned(data) = &xs.data else {
            panic!("the midlayer's buffer");
        };
        let inq: &ScsiInquiryData = pod::view(&data[..], 0).expect("an inquiry");
        assert_eq!(inq.device, T_DIRECT);
        assert_eq!(&inq.vendor[..7], b"OPENBSD");
        assert_eq!(&inq.product[..7], b"SR RAID");
        assert_eq!(&inq.revision[..3], b"006");
        scsi_xs_put(xs);

        let xs = run(&link, |xs| {
            cdb(xs, &[READ_CAPACITY, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
            xs.data = XsData::Owned(MArray::new(M_DEVBUF, M_WAITOK, 8, |_| 0).expect("memory"));
            xs.datalen = 8;
        });
        assert_eq!(xs.error, XS_NOERROR);
        let XsData::Owned(data) = &xs.data else {
            panic!("the midlayer's buffer");
        };
        assert_eq!(_4btol(&data[..4]), 99, "the last block of 100");
        assert_eq!(_4btol(&data[4..8]), 512);
        scsi_xs_put(xs);

        for c in [
            &[START_STOP, 0, 0, 0, 1, 0][..],
            &[SYNCHRONIZE_CACHE, 0, 0, 0, 0, 0, 0, 0, 0, 0][..],
        ] {
            let xs = run(&link, |xs| cdb(xs, c));
            assert_eq!(xs.error, XS_NOERROR, "opcode {:#x}", c[0]);
            scsi_xs_put(xs);
        }
        let st = sd.state.lock();
        assert_eq!((st.wu_pending, st.wu_freeq.len()), (0, 2));
        assert!(!st.sync, "the sync is over");
    }

    #[test]
    fn a_failed_command_completes_with_the_sense_or_a_stuffup() {
        let sd = volume(2, 1, 1);
        let (sc, link) = front(&sd, 1);
        sr_scsi_probe(&sc, &link).expect("probed");

        // TEST UNIT READY of an offline volume: its sense data, then cleared.
        sd.state.lock().vol_status = BIOC_SVOFFLINE;
        let xs = run(&link, |xs| cdb(xs, &[TEST_UNIT_READY, 0, 0, 0, 0, 0]));
        assert_eq!(xs.error, XS_SENSE);
        assert_eq!(
            (xs.sense.error_code, xs.sense.flags, xs.sense.add_sense_code),
            (SSD_ERRCODE_CURRENT, SKEY_NOT_READY, 0x04)
        );
        assert_eq!(sd.state.lock().sense.error_code, 0, "cleared");
        scsi_xs_put(xs);

        // A command the volume does not emulate, with no sense: a stuffup.
        let xs = run(&link, |xs| cdb(xs, &[0x5a, 0, 0, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        scsi_xs_put(xs);

        // A read the discipline refuses.
        let sd2 = volume_of(Box::new(FailingDis), 2, 1, 1);
        let (sc2, link2) = front(&sd2, 4);
        sr_scsi_probe(&sc2, &link2).expect("probed");
        let xs = run(&link2, |xs| cdb(xs, &[READ_10, 0, 0, 0, 0, 1, 0, 0, 1, 0]));
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        assert!(
            sd2.state
                .lock()
                .unit(sr_io_wu(xs.io.expect("its unit")))
                .xs
                .is_none()
        );
        scsi_xs_put(xs);
        assert_eq!(sd2.state.lock().wu_pending, 0);
    }

    #[test]
    fn a_volume_being_deleted_fails_its_io() {
        let sd = volume(1, 1, 1);
        let (sc, link) = front(&sd, 5);
        sr_scsi_probe(&sc, &link).expect("probed");
        let line = "softraid0: sdel42 device is being deleted, failing io\n";
        let before = crate::testutil::printf_count(line);
        {
            let mut st = sd.state.lock();
            st.io.devname = [0; 32];
            st.io.devname[..6].copy_from_slice(b"sdel42");
            st.deleted = true;
        }
        let xs = run(&link, |xs| cdb(xs, &[WRITE_10, 0, 0, 0, 0, 1, 0, 0, 1, 0]));
        assert_eq!(xs.error, XS_DRIVER_STUFFUP);
        assert_eq!(crate::testutil::printf_count(line), before + 1);
        let w = sr_io_wu(xs.io.expect("its unit"));
        assert_eq!(sd.state.lock().unit(w).state, SR_WU_FREE, "never started");
        scsi_xs_put(xs);
        assert_eq!(sd.state.lock().wu_pending, 0);
    }

    #[test]
    fn taking_the_pool_breaks_the_volume_s_cycle() {
        let sd = volume(1, 1, 1);
        let (sc, link) = front(&sd, 6);
        sr_scsi_probe(&sc, &link).expect("probed");
        // The softc's target table, the pool's source: two handles besides the test's.
        assert_eq!(MArc::count(&sd), 3);
        sc.targets.lock()[6] = None;
        drop(link);
        let pool = sd.take_iopool().expect("its pool");
        assert!(sd.iopool().is_none());
        assert_eq!(MArc::count(&sd), 2, "the pool's source still holds it");
        drop(pool);
        assert_eq!(MArc::count(&sd), 1, "the cycle is gone");
        assert!(sd.set_iopool(scsi_iopool_init(None, M_WAITOK).expect("a pool")));
        assert!(!sd.set_iopool(scsi_iopool_init(None, M_WAITOK).expect("a pool")));
    }

    // Volume life, hot spares, rebuild and sensors (B4a).

    /// A discipline whose chunk states go anywhere without a save, for the rebuild.
    struct FreeDis;

    impl SrDiscipline for FreeDis {
        fn scsi_rw(&self, _sd: &SdRef, _wu: WuId) -> Result<(), Errno> {
            Ok(())
        }

        fn set_chunk_state(&self, _sd: &Discipline, st: &mut SdState, c: usize, new_state: i32) {
            st.io.set_status(c, new_state);
        }
    }

    /// A discipline of [`TestDis`] with capabilities `caps`, named `RAID 1`.
    fn kind(caps: u32) -> DisciplineKind {
        DisciplineKind {
            dis: Box::new(TestDis),
            name: "RAID 1",
            r#type: crate::dev::softraidvar::SR_MD_RAID1,
            capabilities: caps,
            max_wu: 2,
        }
    }

    std::thread_local! {
        /// The saves `sr_rebuild` asked for, each with the block the rebuild had reached.
        static SAVES: core::cell::RefCell<std::vec::Vec<i64>> =
            const { core::cell::RefCell::new(std::vec::Vec::new()) };
    }

    /// The rebuild's save, recorded.
    #[allow(clippy::unnecessary_wraps, reason = "an SrMetaSaveFn")]
    fn count_save(_sd: &SdRef, m: &mut SdMeta, flags: u32) -> Result<(), Errno> {
        assert_eq!(flags, SR_META_DIRTY);
        SAVES.with(|s| s.borrow_mut().push(m.md.ssd_rebuild));
        Ok(())
    }

    /// The saves recorded since the last call.
    fn saves() -> std::vec::Vec<i64> {
        SAVES.with(|s| core::mem::take(&mut *s.borrow_mut()))
    }

    /// A volume of [`FreeDis`] whose second chunk is rebuilding: `size` blocks of `secsize`
    /// bytes, its rebuild at block `at`.
    fn rebuilding(size: i64, secsize: u32, at: i64) -> SdRef {
        let sd = volume_of(Box::new(FreeDis), 2, 1, 2);
        sd.state.lock().io.chunks[1].status = BIOC_SDREBUILD;
        let mut m = sd.meta.write();
        m.md.ssdi_mut().ssd_size = size;
        m.md.ssdi_mut().ssd_secsize = secsize;
        m.md.ssd_rebuild = at;
        drop(m);
        sd
    }

    /// Every level of the C's `switch`, `'C'` and `0x1C` (`#ifdef CRYPTO`) among them; any
    /// other is its `goto bad`.
    #[test]
    fn the_disciplines_softraid_knows() {
        use crate::fs::testfs::TestGlue;
        for (level, name, md) in [
            (0, "RAID 0", SR_MD_RAID0),
            (1, "RAID 1", SR_MD_RAID1),
            (5, "RAID 5", SR_MD_RAID5),
            (6, "RAID 6", SR_MD_RAID6),
            (i32::from(b'c'), "CONCAT", SR_MD_CONCAT),
            (i32::from(b'C'), "CRYPTO", SR_MD_CRYPTO),
            (0x1C, "RAID 1C", SR_MD_RAID1C),
        ] {
            let kind = sr_discipline_init::<TestGlue>(level).expect("a discipline");
            assert_eq!((kind.name, kind.r#type), (name, md), "level {level}");
        }
        for level in [2, 4, 7, 0x1B, -1, i32::from(b'x')] {
            assert!(
                sr_discipline_init::<TestGlue>(level).is_none(),
                "level {level}"
            );
        }
    }

    #[test]
    fn names_compare_as_strncmp() {
        assert!(sr_name_eq(b"sd0a\0xx", b"sd0a\0yy", 7));
        assert!(sr_name_eq(b"sd0a", b"sd0a\0\0\0", 32));
        assert!(!sr_name_eq(b"sd0a", b"sd0b", 4));
        assert!(sr_name_eq(b"sd0a", b"sd0b", 3));
        assert!(!sr_name_eq(b"sd0", b"sd0a", 32));
        assert!(sr_name_eq(b"abc", b"xyz", 0));
    }

    #[test]
    fn a_chunk_in_use_is_found_in_a_volume_then_among_the_hot_spares() {
        let sd = volume(1, 1, 3);
        {
            let mut st = sd.state.lock();
            st.io.chunks[1].status = BIOC_SDOFFLINE;
            // The third is past the volume's chunks.
            st.io.chunk_no = 2;
        }
        let mut ss = status();
        ss.dis_list.push(sd.clone());
        let mut spare = Chunk::new(7);
        spare.meta.scm_status = BIOC_SDHOTSPARE as u32;
        let hs = HsState {
            list: std::vec![spare],
            no: 1,
        };
        assert_eq!(sr_chunk_in_use(&ss, &hs, NODEV), BIOC_SDINVALID);
        assert_eq!(sr_chunk_in_use(&ss, &hs, 0), BIOC_SDONLINE);
        assert_eq!(sr_chunk_in_use(&ss, &hs, 1), BIOC_SDOFFLINE);
        assert_eq!(sr_chunk_in_use(&ss, &hs, 2), BIOC_SDINVALID);
        assert_eq!(sr_chunk_in_use(&ss, &hs, 7), BIOC_SDHOTSPARE);
        assert_eq!(sr_chunk_in_use(&ss, &hs, 9), BIOC_SDINVALID);
    }

    #[test]
    fn a_device_in_use_is_no_hot_spare() {
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let sc = sr_softc(&node);
        let sd = volume_on(node.clone(), taskq(), kind(SR_CAP_REDUNDANT), 1, 2);
        let mut ss = status();
        ss.dis_list.push(sd);
        assert_eq!(
            sr_hotspare::<TestGlue>(&node, &sc, &mut ss, 0),
            Err(Errno::EINVAL)
        );
        assert!(last_msg(&ss).ends_with(" is already in use"));
        let mut spare = Chunk::new(7);
        spare.meta.scm_status = BIOC_SDHOTSPARE as u32;
        sc.hs_lock.write().list.push(spare);
        assert_eq!(
            sr_hotspare::<TestGlue>(&node, &sc, &mut ss, 7),
            Err(Errno::EINVAL)
        );
        assert!(last_msg(&ss).ends_with(" is already a hotspare"));
        assert_eq!(sc.hs_lock.read().list.len(), 1);
    }

    #[test]
    fn the_rebuild_percent_is_the_c_s() {
        let pct = |size: i64, rb: i64| {
            let mut m = SdMeta::new();
            m.md.ssdi_mut().ssd_size = size;
            m.md.ssd_rebuild = rb;
            sr_rebuild_percent(&m.md)
        };
        assert_eq!(pct(100, 0), 0);
        assert_eq!(pct(100, 50), 49);
        assert_eq!(pct(100, 100), 99);
        assert_eq!(pct(1000, 1), 0);
        assert_eq!(pct(3, 1), 33);
        assert_eq!(pct(100, -1), 0);
        assert_eq!(pct(0, 5), 0, "the C divides by zero");
    }

    #[test]
    fn a_rebuild_is_refused_before_any_device_is_opened() {
        use crate::fs::testfs::TestGlue;
        let hs = HsState {
            list: std::vec::Vec::new(),
            no: 0,
        };
        let mut ss = status();
        let tq = taskq();
        let node = test_node(&ROW, "softraid0");
        let sd = volume_on(node.clone(), tq, kind(SR_CAP_REDUNDANT), 1, 2);
        assert_eq!(
            sr_rebuild_init::<TestGlue>(&sd, &mut ss, &hs, 5, false),
            Err(Errno::EINVAL)
        );
        assert_eq!(last_msg(&ss), "discipline does not support rebuild");

        let sd = volume_on(node, taskq(), kind(SR_CAP_REBUILD), 1, 2);
        for (vol, chunks, msg) in [
            (
                BIOC_SVREBUILD,
                [BIOC_SDONLINE, BIOC_SDREBUILD],
                "rebuild already in progress",
            ),
            (
                BIOC_SVONLINE,
                [BIOC_SDONLINE, BIOC_SDONLINE],
                "volume not degraded",
            ),
            (
                BIOC_SVDEGRADED,
                [BIOC_SDONLINE, BIOC_SDONLINE],
                "no offline chunks available to rebuild",
            ),
            (
                BIOC_SVDEGRADED,
                [BIOC_SDOFFLINE, BIOC_SDOFFLINE],
                "no online chunks available for rebuild",
            ),
        ] {
            {
                let mut st = sd.state.lock();
                st.vol_status = vol;
                for (c, s) in chunks.into_iter().enumerate() {
                    st.io.chunks[c].status = s;
                }
            }
            assert_eq!(
                sr_rebuild_init::<TestGlue>(&sd, &mut ss, &hs, 5, false),
                Err(Errno::EINVAL),
                "{msg}"
            );
            assert_eq!(last_msg(&ss), msg);
        }
    }

    #[test]
    fn a_hot_spare_rebuild_takes_a_fitting_spare_of_a_listed_volume_only() {
        use crate::fs::testfs::TestGlue;
        use crate::testutil::printf_count;
        let node = sr_node();
        let sc = sr_softc(&node);
        let sd = volume_on(node, taskq(), kind(SR_CAP_REBUILD), 1, 2);
        {
            let mut m = sd.meta.write();
            m.md.ssd_devname[..6].copy_from_slice(b"sdhsr0");
            for dev in 0..2 {
                let mut c = Chunk::new(dev);
                c.size = 1000;
                m.chunks.push(c);
            }
        }
        sd.state.lock().io.chunks[1].status = BIOC_SDOFFLINE;
        let spare = |dev, size, secsize| {
            let mut c = Chunk::new(dev);
            c.size = size;
            c.secsize = secsize;
            c
        };
        {
            let mut hs = sc.hs_lock.write();
            // Too small, then sectors too large.
            hs.list.push(spare(7, 999, 512));
            hs.list.push(spare(8, 1000, 4096));
            hs.no = 2;
        }
        let line = "sdhsr0 volume degraded, will attempt to rebuild on hotspare";
        sr_hotspare_rebuild::<TestGlue>(&sd);
        assert_eq!(printf_count(line), 0, "no spare fits");

        // One fits, but the volume is no longer listed: announced, then left alone.
        {
            let mut hs = sc.hs_lock.write();
            hs.list.push(spare(9, 1200, 512));
            hs.no = 3;
        }
        sr_hotspare_rebuild::<TestGlue>(&sd);
        assert_eq!(printf_count(line), 1);
        {
            let hs = sc.hs_lock.read();
            assert_eq!((hs.no, hs.list.len()), (3, 3), "no spare taken");
        }

        // No offline chunk.
        sd.state.lock().io.chunks[1].status = BIOC_SDONLINE;
        sr_hotspare_rebuild::<TestGlue>(&sd);
        assert_eq!(printf_count("no offline chunk found on sdhsr0!"), 1);
        assert_eq!(printf_count(line), 1);
    }

    #[test]
    fn a_rebuild_transfer_is_a_sixteen_byte_cdb() {
        let xs = sr_rebuild_xfer(
            SCSI_DATA_IN,
            READ_16,
            0x0102_0304_0506_0708,
            0x80,
            0x9000,
            0x1_0000,
        );
        assert_eq!(
            (xs.flags, xs.cmdlen, xs.data, xs.datalen, xs.error),
            (SCSI_DATA_IN, 16, 0x9000, 0x1_0000, XS_NOERROR)
        );
        assert_eq!(xs.cmd.opcode, READ_16);
        assert_eq!(
            xs.cmd.bytes[..15],
            [0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0x80, 0, 0]
        );
        let xs = sr_rebuild_xfer(SCSI_DATA_OUT, WRITE_16, 5, 1, 0, 512);
        assert_eq!((xs.flags, xs.cmd.opcode), (SCSI_DATA_OUT, WRITE_16));
        assert_eq!(
            xs.cmd.bytes[..15],
            [0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1, 0, 0]
        );
    }

    #[test]
    fn a_rebuild_step_defers_its_write_behind_its_read() {
        use std::vec::Vec;

        use hal::user::zeroed;

        use super::testsr::{Started, disc, park, ready};
        use crate::dev::softraid_raid1::sr_raid1_discipline_init;

        let (sd, dbl) = disc(
            sr_raid1_discipline_init(),
            &[(BIOC_SDONLINE, 1000), (BIOC_SDREBUILD, 1000)],
        );
        let mut ss = status();
        sd.dis
            .create(&sd, &mut ss, &mut zeroed(), 2, 1000)
            .expect("created");
        ready(&sd);
        assert_eq!(sd.state.lock().vol_status, BIOC_SVREBUILD);
        let step = |lba| {
            (
                sr_wu_get(&sd).expect("a unit"),
                sr_wu_get(&sd).expect("a unit"),
                sr_rebuild_xfer(SCSI_DATA_IN, READ_16, lba, 2, 0x8000, 1024),
                sr_rebuild_xfer(SCSI_DATA_OUT, WRITE_16, lba, 2, 0x8000, 1024),
            )
        };

        let (w_r, w_w, xs_r, xs_w) = step(40);
        assert!(sr_rebuild_io(&sd, w_r, w_w, xs_r, xs_w, false).is_ok());
        let started = dbl.take();
        let words: Vec<_> = started.iter().map(Started::words).collect();
        assert_eq!(
            words,
            [(0, 56, 1024, 0x8000, true)],
            "the read alone, from the online chunk"
        );
        {
            let mut st = sd.state.lock();
            assert_eq!(st.unit(w_r).collider, Some(w_w));
            assert_eq!(st.unit(w_r).flags & SR_WUF_REBUILD, SR_WUF_REBUILD);
            assert_eq!(st.unit(w_w).state, SR_WU_DEFERRED);
            assert_eq!(
                st.unit(w_w).flags & (SR_WUF_REBUILD | SR_WUF_WAKEUP),
                SR_WUF_REBUILD | SR_WUF_WAKEUP
            );
            let s = &*st;
            assert!(s.wu_defq.iter(&s.wu).any(|w| w == w_w.0));
            // The write goes to every working chunk, the rebuilding one with them.
            let targets: Vec<_> = s.wu[w_w.0]
                .ccbs
                .iter(&s.ccb)
                .map(|c| s.ccb[c].target)
                .collect();
            assert_eq!(targets, [0, 1]);
            // Both chunks have I/O pending; a third would not.
            assert!(sr_hotspare_busy(s, 0));
            assert!(sr_hotspare_busy(s, 1));
            assert!(!sr_hotspare_busy(s, 2));
        }
        park(&sd, w_r, started);

        // An abort is seen as the next step's units are set up: nothing starts.
        let (w_r, w_w, xs_r, xs_w) = step(42);
        sd.set_reb_abort(true);
        assert!(matches!(
            sr_rebuild_io(&sd, w_r, w_w, xs_r, xs_w, true),
            Err(RebuildStop::Aborted)
        ));
        assert!(dbl.take().is_empty());
        let mut st = sd.state.lock();
        assert!(st.unit(w_r).collider.is_none());
        assert_ne!(st.unit(w_w).state, SR_WU_DEFERRED);
    }

    #[test]
    fn a_rebuild_with_nothing_left_to_copy_brings_its_chunk_online() {
        use crate::testutil::printf_count;
        let _ = saves();
        let sd = rebuilding(0, 512, 0);
        sr_rebuild(&sd, count_save);
        assert_eq!(sd.state.lock().io.status(1), BIOC_SDONLINE);
        assert_eq!(saves(), [0], "saved once, at the end");

        // A restart past the volume's end starts from 0.
        let line = "bogus rebuild restart offset, starting from 0";
        let before = printf_count(line);
        let sd = rebuilding(0, 512, 5 * SR_REBUILD_IO_SIZE);
        sr_rebuild(&sd, count_save);
        assert!(printf_count(line) > before);
        assert_eq!(sd.state.lock().io.status(1), BIOC_SDONLINE);
        assert_eq!(saves(), [0]);

        // An abort before any step is not seen (the C reads it after a step's save).
        let sd = rebuilding(0, 512, 0);
        sd.set_reb_abort(true);
        sr_rebuild(&sd, count_save);
        assert_eq!(sd.state.lock().io.status(1), BIOC_SDONLINE);
        assert_eq!(saves(), [0]);

        // Sectors under DEV_BSIZE: no rebuild (the C divides by zero).
        let sd = rebuilding(0, 256, 0);
        sr_rebuild(&sd, count_save);
        assert_eq!(sd.state.lock().io.status(1), BIOC_SDREBUILD);
        assert_eq!(saves(), [] as [i64; 0]);
    }

    #[test]
    fn volumes_are_found_by_uuid_and_by_name() {
        let a = volume(1, 1, 1);
        let b = volume(1, 1, 1);
        let uuid = |n| SrUuid { sui_id: [n; 16] };
        for (sd, n, name) in [(&a, 1, b"sd3"), (&b, 2, b"sd4")] {
            let mut m = sd.meta.write();
            m.md.ssdi_mut().ssd_uuid = uuid(n);
            m.md.ssd_devname[..3].copy_from_slice(name);
        }
        let mut ss = status();
        ss.dis_list.push(a);
        ss.dis_list.push(b.clone());
        assert!(sr_already_assembled(&ss, &uuid(2)));
        assert!(!sr_already_assembled(&ss, &uuid(3)));
        assert!(sr_find_discipline(&ss, b"sd4").is_some_and(|sd| MArc::ptr_eq(&sd, &b)));
        assert!(sr_find_discipline(&ss, b"sd4\0xx").is_some_and(|sd| MArc::ptr_eq(&sd, &b)));
        assert!(sr_find_discipline(&ss, b"sd5").is_none());
        assert!(sr_find_discipline(&ss, b"sd").is_none());
    }

    #[test]
    fn unwinding_drops_every_chunk_and_closes_no_double() {
        use crate::dev::softraid_raid1::sr_raid1_discipline_init;
        use crate::fs::testfs::TestGlue;
        let (sd, _dbl) = super::testsr::disc(sr_raid1_discipline_init(), &[(BIOC_SDONLINE, 10); 2]);
        sr_chunks_unwind::<TestGlue>(&mut sd.meta.write());
        assert!(sd.meta.read().chunks.is_empty());
    }

    #[test]
    fn a_rebuild_retires_the_failed_chunk_s_vnode_and_the_unwind_closes_it() {
        // The C drops the failed chunk's vnode open (softraid.c:3222).
        use crate::fs::testfs::{TestGlue, setup};
        use sysdefs::base::types::makedev;
        let _g = setup();
        let vnode = |minor| {
            bdevvp::<TestGlue>(makedev(2, minor))
                .expect("a vnode")
                .expect("a device")
        };
        let (failed, spare) = (vnode(5), vnode(6));
        let refs = (failed.usecount(), spare.usecount());
        let mut m = SdMeta::new();
        let mut ch = Chunk::new(makedev(2, 5));
        ch.vn = Some(&failed.bufs);
        m.chunks.push(ch);
        m.chunks.push(Chunk::new(NODEV));

        assert!(sr_chunk_set_vn(&mut m, 2, &spare.bufs).is_none());
        let chunk = sr_chunk_set_vn(&mut m, 0, &spare.bufs).expect("chunk 0");
        assert!(
            chunk
                .vn
                .is_some_and(|v| core::ptr::eq(v, core::ptr::from_ref(&spare.bufs)))
        );
        assert_eq!(m.retired.len(), 1);
        assert!(
            core::ptr::eq(m.retired[0], core::ptr::from_ref(&failed.bufs)),
            "kept, not dropped"
        );

        sr_chunks_unwind::<TestGlue>(&mut m);
        assert!(m.chunks.is_empty() && m.retired.is_empty());
        assert_eq!(
            (failed.usecount(), spare.usecount()),
            (refs.0 - 1, refs.1 - 1),
            "each closed and released once"
        );
    }

    #[test]
    fn a_chunk_put_in_rebuild_clears_a_stale_abort_in_the_same_section() {
        use super::testsr::{disc, ready};
        use crate::dev::softraid_raid1::sr_raid1_discipline_init;
        use hal::user::zeroed;
        let (sd, _dbl) = disc(
            sr_raid1_discipline_init(),
            &[(BIOC_SDONLINE, 1000), (BIOC_SDOFFLINE, 1000)],
        );
        let mut ss = status();
        sd.dis
            .create(&sd, &mut ss, &mut zeroed(), 2, 1000)
            .expect("created");
        ready(&sd);
        assert_eq!(sd.state.lock().vol_status, BIOC_SVDEGRADED);
        // A rebuild aborted earlier left its flag set.
        sd.set_reb_abort(true);
        let fresh = IoChunk {
            dev: 77,
            ..sd.state.lock().io.chunks[1]
        };
        let k = sr_rebuild_chunk(&sd, 1, &fresh);
        assert!(k.meta_save);
        assert!(!sd.reb_abort(), "cleared with the state change");
        {
            let st = sd.state.lock();
            assert_eq!(st.io.status(1), BIOC_SDREBUILD);
            assert_eq!(st.vol_status, BIOC_SVREBUILD);
            assert_eq!(st.io.chunks[1].dev, 77, "the new device's half");
        }
        // The new device fails once the chunk is in rebuild: the abort stays asked.
        {
            let mut st = sd.state.lock();
            sd.dis.set_chunk_state(&sd, &mut st, 1, BIOC_SDOFFLINE);
            let _ = st.take_kicks();
        }
        assert!(sd.reb_abort());
    }

    #[test]
    fn a_rebuild_onto_the_same_device_closes_it_once_per_open() {
        // BIOCSETSTATE's rebuild onto the failed chunk's own device: the chunk's open and
        // sr_rebuild_init's are both closed by the unwind, once each.
        use crate::fs::testfs::{TestGlue, setup};
        use sysdefs::base::types::makedev;
        let _g = setup();
        let vnode = || {
            bdevvp::<TestGlue>(makedev(2, 5))
                .expect("a vnode")
                .expect("a device")
        };
        let assembled = vnode();
        let rebuild = vnode();
        assert!(core::ptr::eq(assembled, rebuild), "one vnode per device");
        let refs = rebuild.usecount();
        let mut m = SdMeta::new();
        let mut ch = Chunk::new(makedev(2, 5));
        ch.vn = Some(&assembled.bufs);
        m.chunks.push(ch);

        let chunk = sr_chunk_set_vn(&mut m, 0, &rebuild.bufs).expect("chunk 0");
        assert!(
            chunk
                .vn
                .is_some_and(|v| core::ptr::eq(v, core::ptr::from_ref(&rebuild.bufs)))
        );
        assert_eq!(
            m.retired.len(),
            1,
            "the assembly's open kept until the unwind"
        );
        sr_chunks_unwind::<TestGlue>(&mut m);
        assert!(m.chunks.is_empty() && m.retired.is_empty());
        assert_eq!(rebuild.usecount(), refs - 2, "both opens closed, once each");
    }

    #[test]
    fn a_freed_volume_gives_up_its_target_its_place_and_its_handles() {
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let sc = sr_softc(&node);
        let sd = volume_on(node, taskq(), kind(SR_CAP_REDUNDANT), 1, 2);
        sd.meta.write().chunks.push(Chunk::new(0));
        sr_discipline_tasks::<TestGlue>(&sd);
        sr_iopool_init(&sd);
        sc.targets.lock()[2] = Some(sd.clone());
        sd.set_target(2);
        let mut ss = sc.lock.write();
        ss.dis_list.push(sd.clone());
        assert_eq!(
            MArc::count(&sd),
            7,
            "the list, the target, three tasks, the pool"
        );

        sr_discipline_free(&sd, &mut ss);
        assert!(ss.dis_list.is_empty());
        drop(ss);
        assert!(sc.target(2).is_none());
        assert!(sd.meta.read().chunks.is_empty());
        assert_eq!(sd.state.lock().io.chunks.len(), 0);
        assert!(sd.iopool().is_none());
        assert!(sd.meta_save_task().work().is_none());
        assert!(sd.hotspare_rebuild_task().work().is_none());
        assert!(sd.done_task().work().is_none());
        assert_eq!(MArc::count(&sd), 1, "the test's handle alone");
    }

    #[test]
    fn a_shut_down_volume_is_stopped_unlinked_and_freed() {
        use crate::base::task::taskq_create;
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let sc = sr_softc(&node);
        let tq = taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue");
        let sd = volume_on(node, tq, kind(SR_CAP_REDUNDANT), 1, 1);
        sr_discipline_tasks::<TestGlue>(&sd);
        sd.state.lock().ready = true;
        let mut ss = sc.lock.write();
        ss.dis_list.push(sd.clone());
        sr_discipline_shutdown::<TestGlue>(&sd, &mut ss, false, false);
        assert!(ss.dis_list.is_empty());
        assert!(ss.sensor_task.is_none());
        drop(ss);
        assert!(!sd.state.lock().ready);
        assert_eq!(MArc::count(&sd), 1);

        // A stop alone (the quiesce's) leaves the volume ready again.
        let sd = volume_of(Box::new(TestDis), 1, 1, 1);
        sr_discipline_stop::<TestGlue>(&sd, false).ready = true;
        assert!(sd.state.lock().ready);
    }

    #[test]
    fn the_sensor_follows_the_volume_state() {
        for (vol, value, status) in [
            (BIOC_SVOFFLINE, SENSOR_DRIVE_FAIL, SENSOR_S_CRIT),
            (BIOC_SVDEGRADED, SENSOR_DRIVE_PFAIL, SENSOR_S_WARN),
            (BIOC_SVREBUILD, SENSOR_DRIVE_REBUILD, SENSOR_S_WARN),
            (BIOC_SVSCRUB, SENSOR_DRIVE_ONLINE, SENSOR_S_OK),
            (BIOC_SVONLINE, SENSOR_DRIVE_ONLINE, SENSOR_S_OK),
            (sysdefs::dev::biovar::BIOC_SVBUILDING, 0, SENSOR_S_UNKNOWN),
            (sysdefs::dev::biovar::BIOC_SVINVALID, 0, SENSOR_S_UNKNOWN),
        ] {
            assert_eq!(sr_sensor_state(vol), (value, status), "volume state {vol}");
        }
    }

    #[test]
    fn the_target_walk_takes_eight_volumes_a_hold_and_calls_with_none() {
        let node = sr_node();
        let sc = sr_softc(&node);
        let a = volume_on(node.clone(), taskq(), kind(SR_CAP_REDUNDANT), 1, 1);
        let b = volume_on(node.clone(), taskq(), kind(SR_CAP_REDUNDANT), 1, 1);
        // Ten volumes, past one batch; target 0 is never walked.
        let at = [1, 2, 3, 5, 8, 9, 10, 11, 12, 255];
        {
            let mut tg = sc.targets.lock();
            tg[0] = Some(b.clone());
            for (i, &t) in at.iter().enumerate() {
                tg[t] = Some(if i % 3 == 0 { a.clone() } else { b.clone() });
            }
        }
        let mut seen = StdVec::new();
        sr_targets_each(&sc, |sd| {
            // No lock is held: the table's own can be taken.
            drop(sc.targets.lock());
            seen.push(MArc::ptr_eq(sd, &a));
        });
        let want: StdVec<bool> = (0..at.len()).map(|i| i % 3 == 0).collect();
        assert_eq!(seen, want);
        for t in [0].iter().chain(&at) {
            sc.targets.lock()[*t] = None;
        }
    }

    #[test]
    fn the_refresh_reads_each_target_s_volume_state() {
        let node = sr_node();
        let sc = sr_softc(&node);
        let vol = |state| {
            let sd = volume_on(node.clone(), taskq(), kind(SR_CAP_REDUNDANT), 1, 1);
            sd.state.lock().vol_status = state;
            sd
        };
        let a = vol(BIOC_SVDEGRADED);
        let b = vol(BIOC_SVOFFLINE);
        let c = vol(BIOC_SVONLINE);
        sc.targets.lock()[1] = Some(a.clone());
        sc.targets.lock()[3] = Some(b.clone());
        let mut seen = StdVec::new();
        sr_targets_each(&sc, |sd| seen.push(sd.clone()));
        assert!(seen.len() == 2 && MArc::ptr_eq(&seen[0], &a) && MArc::ptr_eq(&seen[1], &b));
        drop(seen);

        sr_sensors_refresh(node.softc());
        assert_eq!(
            (a.sensor.value.get(), a.sensor.status.get()),
            (SENSOR_DRIVE_PFAIL, SENSOR_S_WARN)
        );
        assert_eq!(
            (b.sensor.value.get(), b.sensor.status.get()),
            (SENSOR_DRIVE_FAIL, SENSOR_S_CRIT)
        );
        assert_eq!(c.sensor.value.get(), 0, "no target: not refreshed");
    }

    #[test]
    fn the_sensor_task_comes_with_the_first_sensor_and_goes_with_the_last() {
        let node = sr_node();
        let sc = sr_softc(&node);
        let a = volume_on(node.clone(), taskq(), kind(SR_CAP_REDUNDANT), 1, 1);
        let b = volume_on(node, taskq(), kind(SR_CAP_REDUNDANT), 1, 1);
        let mut ss = sc.lock.write();
        ss.dis_list.push(a.clone());
        ss.dis_list.push(b.clone());
        assert_eq!(sr_sensors_create(&a, &mut ss, b"sd7"), Ok(()));
        let task = ss.sensor_task.clone().expect("registered");
        assert_eq!(sr_sensors_create(&b, &mut ss, b"sd8"), Ok(()));
        assert!(
            MArc::ptr_eq(ss.sensor_task.as_ref().expect("kept"), &task),
            "registered once"
        );
        assert!(a.sensor.is_attached() && b.sensor.is_attached());
        assert_eq!(a.sensor.desc.get()[..4], *b"sd7\0");
        assert_eq!(a.sensor.r#type.get(), SENSOR_DRIVE);
        assert_eq!(a.sensor.status.get(), SENSOR_S_UNKNOWN);

        sr_sensors_delete(&a, &mut ss);
        assert!(!a.sensor.is_attached());
        assert!(ss.sensor_task.is_some(), "b's sensor is still attached");
        sr_sensors_delete(&b, &mut ss);
        assert!(!b.sensor.is_attached());
        assert!(
            ss.sensor_task.is_none(),
            "the last sensor took the task with it"
        );
    }

    // B4b: the ioctls, over volumes whose metadata names them (no device behind their
    // chunks: a save that reaches one marks it offline, so the tests that save leave the
    // metadata without chunks).

    /// The argument of a bio command: `T` zeroed, then set by `f`, as bytes.
    fn arg<T: AbiPod>(f: impl FnOnce(&mut T)) -> std::vec::Vec<u8> {
        let mut t = zeroed::<T>();
        f(&mut t);
        bytes_of(core::slice::from_ref(&t)).to_vec()
    }

    /// The `T` an argument holds.
    fn back<T: AbiPod>(a: &[u8]) -> T {
        pod::at::<T>(a, 0).expect("the whole structure")
    }

    /// A discipline of `dis` with capabilities `caps`, named `RAID 1`.
    fn kind_of(dis: Box<dyn SrDiscipline>, caps: u32) -> DisciplineKind {
        DisciplineKind {
            dis,
            name: "RAID 1",
            r#type: crate::dev::softraidvar::SR_MD_RAID1,
            capabilities: caps,
            max_wu: 2,
        }
    }

    /// A volume of `kind` on node `node` and queue `tq`, no resources made, whose metadata
    /// names it `name` (and gives it uuid `name[2]` repeated): RAID 1 of 2,000 blocks of
    /// 512 bytes, data at block 600, `chunks` online chunks `wd<c>a` of 1,000 blocks (device
    /// `c`), the I/O state's copy made.
    fn named_volume(
        node: &DevRef,
        tq: crate::base::task::TaskqRef,
        kind: DisciplineKind,
        name: &[u8],
        chunks: usize,
    ) -> SdRef {
        let sd =
            MArc::new(M_DEVBUF, M_WAITOK, Discipline::new(node.clone(), tq, kind)).expect("memory");
        {
            let mut m = sd.meta.write();
            let i = m.md.ssdi_mut();
            i.ssd_chunk_no = chunks as u32;
            i.ssd_level = 1;
            i.ssd_size = 2000;
            i.ssd_secsize = 512;
            i.ssd_vendor[..7].copy_from_slice(b"OPENBSD");
            i.ssd_uuid.sui_id = [name[2]; 16];
            m.md.ssd_data_blkno = 600;
            strlcpy(&mut m.md.ssd_devname, name);
            for c in 0..chunks {
                let mut ch = Chunk::new(c as Dev);
                ch.meta.scm_status = BIOC_SDONLINE as u32;
                let cname = [b'w', b'd', b'0' + c as u8, b'a'];
                strlcpy(&mut ch.devname, &cname);
                let s = ch.meta.scmi_mut();
                s.scm_chunk_id = c as u32;
                s.scm_size = 1000;
                s.scm_coerced_size = 1000;
                strlcpy(&mut s.scm_devname, &cname);
                m.chunks.push(ch);
            }
        }
        sr_io_init(&sd);
        sd
    }

    /// A hot spare of device `dev` named `name`, of 500 blocks.
    fn spare(dev: Dev, name: &[u8]) -> Chunk {
        let mut ch = Chunk::new(dev);
        ch.meta.scm_status = BIOC_SDHOTSPARE as u32;
        let s = ch.meta.scmi_mut();
        s.scm_size = 500;
        strlcpy(&mut s.scm_devname, name);
        ch
    }

    /// The number of messages in the softc's status.
    fn msgs(ss: &ScState) -> i32 {
        ss.status.bs_msg_count
    }

    #[test]
    fn the_bio_handler_counts_the_volumes_and_the_hot_spares() {
        use crate::fs::testfs::TestGlue;
        use sysdefs::dev::biovar::{BIOCPATROL, BiocAlarm, BiocPatrol};
        let node = sr_node();
        let sc = sr_softc(&node);

        let mut a = arg::<BiocInq>(|_| {});
        assert_eq!(
            sr_bio_handler::<TestGlue>(&node, &sc, None, BIOCINQ, &mut a),
            Ok(())
        );
        let bi = back::<BiocInq>(&a);
        assert_eq!(bi.bi_dev[..10], *b"softraid0\0");
        assert_eq!((bi.bi_novol, bi.bi_nodisk), (0, 0));
        assert_eq!(bi.bi_bio.bio_status.bs_status, BIO_STATUS_SUCCESS);
        assert_eq!(bi.bi_bio.bio_status.bs_controller[..10], *b"softraid0\0");

        sc.lock.write().dis_list.push(named_volume(
            &node,
            taskq(),
            kind(SR_CAP_SYSTEM_DISK),
            b"sd5",
            3,
        ));
        {
            let mut hs = sc.hs_lock.write();
            hs.list.push(spare(9, b"wd9a"));
            hs.no = 1;
        }
        let mut a = arg::<BiocInq>(|_| {});
        assert_eq!(
            sr_bio_handler::<TestGlue>(&node, &sc, None, BIOCINQ, &mut a),
            Ok(())
        );
        let bi = back::<BiocInq>(&a);
        assert_eq!((bi.bi_novol, bi.bi_nodisk), (2, 4), "the spare twice");

        let mut a = arg::<BiocAlarm>(|_| {});
        assert_eq!(
            sr_bio_handler::<TestGlue>(&node, &sc, None, BIOCALARM, &mut a),
            Ok(()),
            "not written: nothing to do"
        );
        let mut a = arg::<BiocPatrol>(|_| {});
        assert_eq!(
            sr_bio_handler::<TestGlue>(&node, &sc, None, BIOCPATROL, &mut a),
            Err(Errno::ENOTTY)
        );
        assert_eq!(
            back::<BiocPatrol>(&a).bp_bio.bio_status.bs_status,
            BIO_STATUS_ERROR
        );
    }

    /// A command's structure is the argument's own bytes, and a copy written back when the
    /// argument is not aligned for it; a short one is refused with nothing done.
    #[test]
    fn a_command_works_on_the_argument_aligned_or_not() {
        const LEN: usize = size_of::<BiocInq>();
        let mut words = [0u64; LEN / 8 + 2];
        let bytes = hal::user::bytes_of_mut(&mut words[..]);
        for off in [0, 1] {
            let arg = &mut bytes[off..off + LEN];
            arg.fill(0);
            let own = arg.as_ptr().addr();
            let mut seen = 0;
            let r = sr_bioc(arg, |bi: &mut BiocInq| {
                seen = core::ptr::from_ref(bi).addr();
                bi.bi_novol += 3;
                Err(Errno::EIO)
            });
            assert_eq!(r, Err(Errno::EIO));
            assert_eq!(seen == own, off == 0);
            assert_eq!(back::<BiocInq>(arg).bi_novol, 3, "kept on an error too");
        }
        let short = &mut bytes[..LEN - 1];
        let r = sr_bioc(short, |_: &mut BiocInq| -> Result<(), Errno> {
            panic!("a short argument")
        });
        assert_eq!(r, Err(Errno::EINVAL));
    }

    #[test]
    fn a_command_that_left_a_message_answers_zero() {
        use crate::fs::testfs::TestGlue;
        use sysdefs::dev::biovar::BIOC_SSOTHER_DEVT;
        let node = sr_node();
        let sc = sr_softc(&node);
        sc.lock.write().dis_list.push(named_volume(
            &node,
            taskq(),
            kind(SR_CAP_SYSTEM_DISK),
            b"sd5",
            2,
        ));
        let setstate = |status: i32, volid: i32, other: u16| {
            let mut a = arg::<BiocSetstate>(|bs| {
                bs.bs_other_id_type = other;
                bs.bs_status = status;
                bs.bs_volid = volid;
            });
            let r = sr_bio_handler::<TestGlue>(&node, &sc, None, BIOCSETSTATE, &mut a);
            (r, back::<BiocSetstate>(&a).bs_bio.bio_status)
        };

        let (r, st) = setstate(9, 0, BIOC_SSOTHER_DEVT);
        assert_eq!(r, Ok(()), "a message: 0");
        assert_eq!(st.bs_status, BIO_STATUS_ERROR);
        assert_eq!(st.bs_msg_count, 1);
        assert!(last_msg(&sc.lock.read()).ends_with("unsupported state request 9"));

        for (status, volid, other) in [
            (BIOC_SSOFFLINE, 0, BIOC_SSOTHER_UNUSED),
            (BIOC_SDSCRUB, 0, BIOC_SSOTHER_DEVT),
            (BIOC_SSOFFLINE, 1, BIOC_SSOTHER_DEVT),
            (BIOC_SSOFFLINE, -1, BIOC_SSOTHER_DEVT),
        ] {
            let (r, st) = setstate(status, volid, other);
            assert_eq!(r, Err(Errno::EINVAL), "state {status}, volume {volid}");
            assert_eq!(st.bs_status, BIO_STATUS_ERROR);
            assert_eq!(st.bs_msg_count, 0, "started afresh, no message");
        }
    }

    #[test]
    fn a_volume_and_its_disks_are_reported_as_the_c_reports_them() {
        let node = sr_node();
        let sc = sr_softc(&node);
        let sd = named_volume(&node, taskq(), kind(SR_CAP_SYSTEM_DISK), b"sd5", 2);
        let mut ss = status();
        ss.dis_list.push(sd.clone());
        {
            let mut hs = sc.hs_lock.write();
            hs.list.push(spare(9, b"wd9a"));
            hs.no = 1;
        }

        let vol = |ss: &ScState, id: i32| {
            let mut bv = zeroed::<BiocVol>();
            bv.bv_volid = id;
            sr_ioctl_vol(&sc, ss, &mut bv).map(|()| bv)
        };
        let bv = vol(&ss, 0).expect("the volume");
        assert_eq!(bv.bv_status, BIOC_SVONLINE);
        assert_eq!(bv.bv_size, 2000 << 9);
        assert_eq!((bv.bv_level, bv.bv_nodisk, bv.bv_percent), (1, 2, 0));
        assert_eq!(bv.bv_dev[..4], *b"sd5\0");
        assert_eq!(bv.bv_vendor[..8], *b"OPENBSD\0");

        let hv = vol(&ss, 1).expect("the hot spare");
        assert_eq!(
            (hv.bv_status, hv.bv_level, hv.bv_nodisk),
            (BIOC_SVONLINE, -1, 1)
        );
        assert_eq!(hv.bv_size, 500 << 9);
        assert_eq!(hv.bv_dev[..5], *b"wd9a\0");
        assert_eq!(hv.bv_vendor[..5], *b"wd9a\0");
        assert_eq!(vol(&ss, 2).err(), Some(Errno::EINVAL));
        assert_eq!(vol(&ss, -1).err(), Some(Errno::EINVAL));

        // A rebuild reports how far it is.
        sd.state.lock().vol_status = BIOC_SVREBUILD;
        sd.meta.write().md.ssd_rebuild = 500;
        assert_eq!(vol(&ss, 0).expect("the volume").bv_percent, 24);

        let disk = |ss: &ScState, volid: i32, diskid: i32| {
            let mut bd = zeroed::<BiocDisk>();
            bd.bd_volid = volid;
            bd.bd_diskid = diskid;
            sr_ioctl_disk(&sc, ss, &mut bd).map(|()| bd)
        };
        // The chunk's status is the I/O path's.
        sd.state.lock().io.set_status(1, BIOC_SDOFFLINE);
        let bd = disk(&ss, 0, 1).expect("chunk 1");
        assert_eq!(bd.bd_status, BIOC_SDOFFLINE);
        assert_eq!(bd.bd_size, 1000 << 9);
        assert_eq!((bd.bd_channel, bd.bd_target), (0, 1));
        assert_eq!(bd.bd_vendor[..5], *b"wd1a\0");
        assert_eq!(disk(&ss, 0, 2).err(), Some(Errno::EINVAL), "no key disk");
        assert_eq!(disk(&ss, 0, -1).err(), Some(Errno::EINVAL));

        let bd = disk(&ss, 1, 0).expect("the hot spare's disk");
        assert_eq!(bd.bd_status, BIOC_SDHOTSPARE);
        assert_eq!(bd.bd_size, 500 << 9);
        assert_eq!((bd.bd_channel, bd.bd_target), (1, 0));
        assert_eq!(disk(&ss, 1, 1).err(), Some(Errno::EINVAL));
        assert_eq!(disk(&ss, 2, 0).err(), Some(Errno::EINVAL));
    }

    /// A crypto discipline's double: a key disk.
    struct KeyDis;

    impl SrDiscipline for KeyDis {
        fn scsi_rw(&self, _sd: &SdRef, _wu: WuId) -> Result<(), Errno> {
            Ok(())
        }

        fn key_disk(&self) -> Option<crate::dev::softraidvar::KeyDisk> {
            let mut devname = [0u8; 32];
            devname[..4].copy_from_slice(b"sd8d");
            Some(crate::dev::softraidvar::KeyDisk {
                status: BIOC_SDONLINE,
                size: 64,
                devname,
            })
        }
    }

    #[test]
    fn a_key_disk_follows_the_chunks() {
        let node = sr_node();
        let sc = sr_softc(&node);
        let sd = named_volume(&node, taskq(), kind_of(Box::new(KeyDis), 0), b"sd6", 2);
        let mut ss = status();
        ss.dis_list.push(sd);

        let mut bv = zeroed::<BiocVol>();
        assert_eq!(sr_ioctl_vol(&sc, &ss, &mut bv), Ok(()));
        assert_eq!(bv.bv_nodisk, 3);

        let mut bd = zeroed::<BiocDisk>();
        bd.bd_diskid = 2;
        assert_eq!(sr_ioctl_disk(&sc, &ss, &mut bd), Ok(()));
        assert_eq!((bd.bd_status, bd.bd_size), (BIOC_SDONLINE, 64 << 9));
        assert_eq!(bd.bd_vendor[..5], *b"sd8d\0");
        bd.bd_diskid = 3;
        assert_eq!(sr_ioctl_disk(&sc, &ss, &mut bd), Err(Errno::EINVAL));
    }

    #[test]
    fn a_chunk_is_taken_offline_by_its_device() {
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let sc = sr_softc(&node);
        let sd = named_volume(&node, taskq(), kind_of(Box::new(FreeDis), 0), b"sd5", 2);
        sd.meta.write().chunks.clear();
        let mut ss = status();
        ss.dis_list.push(sd.clone());
        let bs = |other_id: Dev| BiocSetstate {
            bs_other_id_type: sysdefs::dev::biovar::BIOC_SSOTHER_DEVT,
            bs_other_id: other_id,
            bs_status: BIOC_SSOFFLINE,
            ..zeroed()
        };

        assert_eq!(
            sr_ioctl_setstate::<TestGlue>(&node, &sc, &mut ss, &bs(1)),
            Ok(())
        );
        assert_eq!(sd.state.lock().io.status(1), BIOC_SDOFFLINE);
        assert_eq!(sd.state.lock().io.status(0), BIOC_SDONLINE);
        assert_eq!(msgs(&ss), 0);

        assert_eq!(
            sr_ioctl_setstate::<TestGlue>(&node, &sc, &mut ss, &bs(9)),
            Err(Errno::EINVAL)
        );
        assert!(last_msg(&ss).ends_with("chunk not part of array"));
    }

    #[test]
    fn createraid_refuses_before_any_volume_is_listed() {
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let sc = sr_softc(&node);
        let mut ss = status();
        let busy = named_volume(&node, taskq(), kind(SR_CAP_SYSTEM_DISK), b"sd5", 1);
        ss.dis_list.push(busy);
        let bc = |level: u16, len: usize| BiocCreateraid {
            bc_level: level,
            bc_dev_list_len: len as u16,
            ..zeroed()
        };

        // Too long a list, and a list that cannot be copied in: no message.
        assert_eq!(
            sr_ioctl_createraid::<TestGlue>(&node, &sc, &mut ss, &mut bc(1, 1028), None),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            sr_ioctl_createraid::<TestGlue>(&node, &sc, &mut ss, &mut bc(1, 4), None),
            Err(Errno::EINVAL),
            "the list's address is 0"
        );
        assert_eq!(msgs(&ss), 0);

        let boot = |ss: &mut ScState, level: u16, list: &[Dev]| {
            sr_ioctl_createraid::<TestGlue>(
                &node,
                &sc,
                ss,
                &mut bc(level, list.len() * 4),
                Some((list, None)),
            )
        };
        assert_eq!(boot(&mut ss, 7, &[NODEV]), Err(Errno::EINVAL));
        assert!(last_msg(&ss).ends_with("could not initialize discipline"));
        assert_eq!(boot(&mut ss, 1, &[0]), Err(Errno::EINVAL));
        let m = last_msg(&ss);
        assert!(
            m.contains("chunk ") && m.ends_with(" already in use"),
            "{m}"
        );
        assert_eq!(boot(&mut ss, 1, &[]), Err(Errno::EINVAL));
        assert!(last_msg(&ss).ends_with("invalid metadata format"));
        assert_eq!(boot(&mut ss, 1, &[NODEV, NODEV]), Err(Errno::EINVAL));
        assert!(last_msg(&ss).ends_with("invalid metadata format"));

        assert_eq!(ss.dis_list.len(), 1, "the busy volume alone");
        assert!((1..SR_MAX_LD).all(|t| sc.target(t).is_none()));
    }

    #[test]
    fn a_volume_found_offline_is_unwound_and_answers_zero() {
        use crate::base::task::taskq_create;
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let sc = sr_softc(&node);
        let tq = taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue");
        let sd = named_volume(&node, tq, kind(SR_CAP_SYSTEM_DISK), b"sd5", 2);
        sr_discipline_tasks::<TestGlue>(&sd);
        for c in 0..2 {
            sd.state.lock().io.set_status(c, BIOC_SDOFFLINE);
        }
        let mut ss = sc.lock.write();
        ss.dis_list.push(sd.clone());
        assert_eq!(
            sr_createraid_attach::<TestGlue>(&sc, &mut ss, &sd, 0),
            Ok(()),
            "the resources' 0"
        );
        assert!(last_msg(&ss).ends_with("sd5 is offline, will not be brought online"));
        assert!(ss.dis_list.is_empty());
        drop(ss);
        assert!(sd.iopool().is_none(), "no pool was made");
        assert_eq!(MArc::count(&sd), 1, "the test's handle alone");
    }

    #[test]
    fn a_volume_no_bus_probes_gives_its_target_back() {
        use crate::base::task::taskq_create;
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let sc = sr_softc(&node);
        let tq = taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue");
        let sd = named_volume(&node, tq, kind(SR_CAP_SYSTEM_DISK), b"sd5", 2);
        sr_discipline_tasks::<TestGlue>(&sd);
        let mut ss = sc.lock.write();
        ss.dis_list.push(sd.clone());
        assert_eq!(
            sr_createraid_attach::<TestGlue>(&sc, &mut ss, &sd, 0),
            Err(Errno::ENXIO)
        );
        assert!(last_msg(&ss).ends_with("scsi_probe_lun failed"));
        assert!(ss.dis_list.is_empty());
        drop(ss);
        assert!(sc.target(1).is_none());
        assert_eq!(sd.target(), 0);
        assert!(sd.iopool().is_none(), "taken by the free");
        assert_eq!(MArc::count(&sd), 1, "the test's handle alone");
    }

    #[test]
    fn no_free_target_is_enxio() {
        use crate::base::task::taskq_create;
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let sc = sr_softc(&node);
        let other = volume_on(node.clone(), taskq(), kind(SR_CAP_SYSTEM_DISK), 1, 1);
        for t in 1..SR_MAX_LD {
            sc.targets.lock()[t] = Some(other.clone());
        }
        let tq = taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue");
        let sd = named_volume(&node, tq, kind(SR_CAP_SYSTEM_DISK), b"sd5", 2);
        sr_discipline_tasks::<TestGlue>(&sd);
        let mut ss = sc.lock.write();
        ss.dis_list.push(sd.clone());
        assert_eq!(
            sr_createraid_attach::<TestGlue>(&sc, &mut ss, &sd, 0),
            Err(Errno::ENXIO)
        );
        assert!(last_msg(&ss).ends_with("no free target for sd5"));
        drop(ss);
        assert_eq!(sd.target(), 0);
        for t in 1..SR_MAX_LD {
            assert!(MArc::ptr_eq(&sc.target(t).expect("kept"), &other));
            sc.targets.lock()[t] = None;
        }
    }

    /// A discipline that is no system disk: its start answers `start`.
    struct StartDis {
        start: Result<(), Errno>,
    }

    impl SrDiscipline for StartDis {
        fn scsi_rw(&self, _sd: &SdRef, _wu: WuId) -> Result<(), Errno> {
            Ok(())
        }

        fn start_discipline(&self, _sd: &SdRef) -> Result<(), Errno> {
            self.start
        }
    }

    #[test]
    fn a_volume_that_is_no_system_disk_is_named_after_its_first_chunk() {
        use crate::base::task::taskq_create;
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let sc = sr_softc(&node);

        let tq = taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue");
        let dis = Box::new(StartDis { start: Ok(()) });
        let sd = named_volume(&node, tq, kind_of(dis, SR_CAP_AUTO_ASSEMBLE), b"sd5", 2);
        sr_discipline_tasks::<TestGlue>(&sd);
        // No name yet; the chunks offline, so that the save writes to none of them.
        sd.meta.write().md.ssd_devname = [0; 32];
        for c in 0..2 {
            sd.state.lock().io.set_status(c, BIOC_SDOFFLINE);
        }
        let mut ss = sc.lock.write();
        ss.dis_list.push(sd.clone());
        assert_eq!(
            sr_createraid_attach::<TestGlue>(&sc, &mut ss, &sd, BIOC_SCNOAUTOASSEMBLE),
            Ok(())
        );
        assert_eq!(ss.dis_list.len(), 1);
        drop(ss);
        assert_eq!(sd.meta.read().md.ssd_devname[..5], *b"wd0a\0");
        assert_eq!(sd.state.lock().io.devname[..5], *b"wd0a\0");
        assert!(sd.state.lock().ready);
        assert_eq!(sd.target(), 0, "no target");
        assert_eq!(
            sd.meta.read().md.ssdi().ssd_vol_flags & BIOC_SCNOAUTOASSEMBLE,
            BIOC_SCNOAUTOASSEMBLE,
            "the auto-assembly flag follows the request"
        );

        // A discipline that does not start: shut down, and the C's rv, 0, with no message.
        let tq = taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue");
        let dis = Box::new(StartDis {
            start: Err(Errno::EIO),
        });
        let sd = named_volume(&node, tq, kind_of(dis, 0), b"sd6", 2);
        sr_discipline_tasks::<TestGlue>(&sd);
        let mut ss = sc.lock.write();
        let before = msgs(&ss);
        ss.dis_list.push(sd.clone());
        assert_eq!(
            sr_createraid_attach::<TestGlue>(&sc, &mut ss, &sd, 0),
            Ok(())
        );
        assert_eq!(msgs(&ss), before);
        assert_eq!(ss.dis_list.len(), 1, "the first volume alone");
        drop(ss);
        assert_eq!(MArc::count(&sd), 1);
    }

    /// Tests that set the boot volume's uuid, one at a time.
    static BOOT: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn a_volume_is_deleted_by_name_but_never_the_boot_volume() {
        use crate::base::task::taskq_create;
        use crate::fs::testfs::TestGlue;
        let _boot = BOOT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let node = sr_node();
        let sc = sr_softc(&node);
        let mut ss = sc.lock.write();
        let del = |ss: &mut ScState, name: &[u8]| {
            let mut bd = zeroed::<BiocDeleteraid>();
            strlcpy(&mut bd.bd_dev, name);
            sr_ioctl_deleteraid::<TestGlue>(ss, None, &bd)
        };
        assert_eq!(del(&mut ss, b"sd9"), Err(Errno::EPERM));
        assert!(last_msg(&ss).ends_with("volume sd9 not found"));

        let tq = taskq_create(b"srdis", 1, IPL_BIO, 0).expect("a queue");
        let sd = named_volume(&node, tq, kind(SR_CAP_SYSTEM_DISK), b"sd5", 2);
        sr_discipline_tasks::<TestGlue>(&sd);
        sd.meta.write().chunks.clear();
        ss.dis_list.push(sd.clone());

        sr_set_bootuuid(&[b'5'; 16]);
        assert_eq!(del(&mut ss, b"sd5"), Err(Errno::EPERM));
        assert!(last_msg(&ss).ends_with("refusing to delete boot volume"));
        assert_eq!(ss.dis_list.len(), 1);
        sr_set_bootuuid(&[0; 16]);

        assert_eq!(del(&mut ss, b"sd5"), Ok(()));
        assert!(ss.dis_list.is_empty());
        drop(ss);
        assert!(sd.state.lock().deleted);
        assert_eq!(
            { sd.meta.read().md.ssdi().ssd_vol_flags },
            BIOC_SCNOAUTOASSEMBLE
        );
        assert_eq!(MArc::count(&sd), 1);
    }

    #[test]
    fn a_discipline_command_needs_a_volume_and_a_handler() {
        let node = sr_node();
        let mut ss = status();
        let mut bd = zeroed::<BiocDiscipline>();
        strlcpy(&mut bd.bd_dev, b"sd5");
        assert_eq!(
            sr_ioctl_discipline(&mut ss, None, &mut bd),
            Err(Errno::EPERM)
        );
        assert!(last_msg(&ss).ends_with("volume sd5 not found"));

        let sd = named_volume(&node, taskq(), kind(SR_CAP_SYSTEM_DISK), b"sd5", 1);
        ss.dis_list.push(sd.clone());
        let before = msgs(&ss);
        assert_eq!(
            sr_ioctl_discipline(&mut ss, None, &mut bd),
            Err(Errno::EPERM),
            "no handler: the C's 1"
        );
        assert_eq!(msgs(&ss), before);
        assert_eq!(
            sr_ioctl_discipline(&mut ss, Some(&sd), &mut zeroed()),
            Err(Errno::EPERM),
            "the disk's volume, whatever the name"
        );
    }

    #[test]
    fn installboot_checks_the_volume_the_area_and_the_sizes() {
        use crate::fs::testfs::TestGlue;
        let node = sr_node();
        let mut ss = status();
        let mut bb = zeroed::<BiocInstallboot>();
        strlcpy(&mut bb.bb_dev, b"zz9");
        assert_eq!(
            sr_ioctl_installboot::<TestGlue>(&node, &mut ss, None, &bb),
            Err(Errno::EINVAL)
        );
        assert!(last_msg(&ss).ends_with("volume zz9 not found"));

        let sd = named_volume(&node, taskq(), kind(SR_CAP_SYSTEM_DISK), b"zz9", 1);
        sd.meta.write().chunks.clear();
        ss.dis_list.push(sd.clone());
        assert_eq!(
            sr_ioctl_installboot::<TestGlue>(&node, &mut ss, None, &bb),
            Err(Errno::EINVAL),
            "no disk zz9"
        );
        assert!(last_msg(&ss).ends_with("failed to get DUID for softraid volume"));

        let duid = [1, 2, 3, 4, 5, 6, 7, 8];
        let install = |ss: &mut ScState, bb: &BiocInstallboot| {
            sr_installboot::<TestGlue>(&node, ss, &sd, bb, duid)
        };
        // Copies of no bytes, at an address that is mapped.
        let base = crate::testutil::USER_BASE;
        bb.bb_bootblk = base;
        bb.bb_bootldr = base;

        sd.meta.write().md.ssd_data_blkno = (SR_BOOT_OFFSET + SR_BOOT_SIZE as Daddr - 1) as u32;
        assert_eq!(install(&mut ss, &bb), Err(Errno::EINVAL));
        assert!(last_msg(&ss).ends_with("insufficient boot storage"));
        sd.meta.write().md.ssd_data_blkno = (SR_BOOT_OFFSET + SR_BOOT_SIZE as Daddr) as u32;

        for (blk, ldr, msg) in [
            (65_537, 0, "boot block too large (65537 > 65536)"),
            (u32::MAX, 0, "boot block too large (-1 > 65536)"),
            (0, 163_841, "boot loader too large (163841 > 163840)"),
        ] {
            bb.bb_bootblk_size = blk;
            bb.bb_bootldr_size = ldr;
            // A status of BIO_MSG_COUNT messages takes no more: started afresh.
            ss.status = zeroed();
            assert_eq!(install(&mut ss, &bb), Err(Errno::EINVAL), "{msg}");
            assert!(last_msg(&ss).ends_with(msg), "{msg}");
        }

        // A copy-in that faults: no message.
        let before = msgs(&ss);
        bb.bb_bootblk = 0;
        bb.bb_bootblk_size = 1;
        bb.bb_bootldr_size = 0;
        assert_eq!(install(&mut ss, &bb), Err(Errno::EINVAL));
        assert_eq!(msgs(&ss), before);
        bb.bb_bootblk = base;
        bb.bb_bootblk_size = 0;

        // The boot item is made in front, counted, and updated after.
        {
            let mut m = sd.meta.write();
            m.opt.push(var_item(0x40, 40, 0xa5));
            m.md.ssdi_mut().ssd_opt_no = 1;
        }
        assert_eq!(install(&mut ss, &bb), Ok(()));
        assert_eq!(install(&mut ss, &bb), Ok(()));
        let m = sd.meta.read();
        assert_eq!(m.opt.len(), 2);
        assert_eq!({ m.md.ssdi().ssd_opt_no }, 2);
        assert_eq!(
            pod::at::<SrMetaOptHdr>(&m.opt[1], 0).map(|h| h.som_type),
            Some(0x40)
        );
        assert_ne!({ m.md.ssdi().ssd_vol_flags } & BIOC_SCBOOTABLE, 0);
        let sbm = pod::at::<SrMetaBoot>(&m.opt[0], 0).expect("a boot item");
        assert_eq!(
            ({ sbm.sbm_hdr.som_type }, { sbm.sbm_hdr.som_length }),
            (SR_OPT_BOOT, size_of::<SrMetaBoot>() as u32)
        );
        assert_eq!(sbm.sbm_root_duid, duid);
        assert_eq!(({ sbm.sbm_bootblk_size }, { sbm.sbm_bootldr_size }), (0, 0));
        drop(m);

        // A boot item shorter than the C's structure (a crafted one): refused, no message.
        let mut short = MArray::new(M_DEVBUF, M_WAITOK, 24, |_| 0u8).expect("an item");
        let hdr = SrMetaOptHdr {
            som_type: SR_OPT_BOOT,
            som_length: 24,
            ..zeroed()
        };
        assert!(pod::put(&mut short, 0, &hdr));
        sd.meta.write().opt = std::vec![short];
        let before = msgs(&ss);
        assert_eq!(install(&mut ss, &bb), Err(Errno::EINVAL));
        assert_eq!(msgs(&ss), before);
    }

    /// The hot-plug calls a discipline was given: its volume's name and the action.
    struct HotDis;

    std::thread_local! {
        static HOTPLUGS: core::cell::RefCell<std::vec::Vec<(u8, i32)>> =
            const { core::cell::RefCell::new(std::vec::Vec::new()) };
    }

    impl SrDiscipline for HotDis {
        fn scsi_rw(&self, _sd: &SdRef, _wu: WuId) -> Result<(), Errno> {
            Ok(())
        }

        fn hotplug(&self, sd: &SdRef, _dk: &DiskRef, action: i32) {
            let n = sd.meta.read().md.ssd_devname[2];
            HOTPLUGS.with(|h| h.borrow_mut().push((n, action)));
        }
    }

    #[test]
    fn a_disk_is_told_to_each_ready_registered_volume() {
        let node = sr_node();
        let sc = sr_softc(&node);
        let dk = crate::dev::disk::Disk::new(b"sd0", 0);
        for (t, name, ready, registered) in [
            (1, b"sd1", true, true),
            (2, b"sd2", true, false),
            (3, b"sd3", false, true),
            (5, b"sd5", true, true),
        ] {
            let sd = named_volume(&node, taskq(), kind_of(Box::new(HotDis), 0), name, 1);
            if registered {
                sr_hotplug_register(&sd);
            }
            sd.state.lock().ready = ready;
            sc.targets.lock()[t] = Some(sd);
        }
        let sd2 = sc.target(2).expect("volume 2");
        sr_hotplug_register(&sd2);
        sr_hotplug_unregister(&sd2);

        sr_disk_hotplug(&sc, &dk, 1);
        assert_eq!(
            HOTPLUGS.with(|h| h.borrow_mut().split_off(0)),
            [(b'1', 1), (b'5', 1)]
        );
        for t in [1, 2, 3, 5] {
            sc.targets.lock()[t] = None;
        }
    }

    #[test]
    fn a_volume_s_disk_takes_bio_commands_and_refuses_the_cache_ones() {
        use sysdefs::dev::dkio::DIOCGCACHE;
        let sd = volume_of(Box::new(TestDis), 1, 1, 1);
        let (sc, link) = front(&sd, 3);
        sc.lock.write().dis_list.push(sd.clone());
        let adapter = &link.bus.adapter;

        let mut a = arg::<BiocInq>(|_| {});
        assert_eq!(adapter.ioctl(&link, BIOCINQ, &mut a, 0), Ok(()));
        assert_eq!(back::<BiocInq>(&a).bi_novol, 1);
        assert_eq!(
            adapter.ioctl(&link, DIOCGCACHE, &mut [0u8; 4], 0),
            Err(Errno::EOPNOTSUPP)
        );
        assert_eq!(
            adapter.ioctl(&link, DIOCGDINFO, &mut [0u8; 4], 0),
            Err(Errno::ENOTTY)
        );

        sc.targets.lock()[3] = None;
        assert_eq!(
            adapter.ioctl(&link, BIOCINQ, &mut a, 0),
            Err(Errno::ENODEV),
            "no volume at the target"
        );
        sc.lock.write().dis_list.clear();
    }

    #[test]
    fn a_volume_s_disk_open_for_reading_only_changes_nothing() {
        // OPENBSD_BUGS, 1013.
        use sysdefs::base::ioccom::IOCPARM_MAX;
        use sysdefs::dev::biovar::{BIOCPATROL, Bio};
        let sd = volume_of(Box::new(TestDis), 1, 1, 1);
        let (sc, link) = front(&sd, 3);
        sc.lock.write().dis_list.push(sd.clone());
        let adapter = &link.bus.adapter;
        let mut a = std::vec![0u8; IOCPARM_MAX];

        // The commands that only read go to the handler (whose answer is not the point).
        for (name, cmd) in [("inq", BIOCINQ), ("vol", BIOCVOL), ("disk", BIOCDISK)] {
            for flag in [0, FREAD, FREAD | FWRITE] {
                a.fill(0);
                let r = adapter.ioctl(&link, cmd, &mut a, flag);
                assert_ne!(r, Err(Errno::EPERM), "{name} {flag}");
                let st = back::<Bio>(&a).bio_status.bs_status;
                assert_ne!(st, 0, "{name} {flag}: the handler ran");
            }
        }
        for (name, cmd) in [
            ("setstate", BIOCSETSTATE),
            ("createraid", BIOCCREATERAID),
            ("deleteraid", BIOCDELETERAID),
            ("discipline", BIOCDISCIPLINE),
            ("installboot", BIOCINSTALLBOOT),
            ("alarm", BIOCALARM),
            ("blink", BIOCBLINK),
            ("patrol", BIOCPATROL),
        ] {
            for flag in [0, FREAD] {
                a.fill(0);
                let r = adapter.ioctl(&link, cmd, &mut a, flag);
                assert_eq!(r, Err(Errno::EPERM), "{name} {flag}");
                assert!(a.iter().all(|&b| b == 0), "{name}: the handler did not run");
            }
        }
        assert_eq!(
            sc.lock.read().dis_list.len(),
            1,
            "the volume is still there"
        );
        assert!(!sd.state.lock().deleted);

        // Open for writing, a command reaches the handler as before.
        a.fill(0);
        let r = adapter.ioctl(&link, BIOCALARM, &mut a, FREAD | FWRITE);
        assert_eq!(r, Ok(()));
        assert_eq!(
            back::<Bio>(&a).bio_status.bs_status,
            BIO_STATUS_SUCCESS,
            "the handler ran"
        );
        let r = adapter.ioctl(&link, BIOCPATROL, &mut a, FREAD | FWRITE);
        assert_eq!(r, Err(Errno::ENOTTY));

        // No volume comes before the flag, as before.
        sc.targets.lock()[3] = None;
        let r = adapter.ioctl(&link, BIOCDELETERAID, &mut a, FREAD);
        assert_eq!(r, Err(Errno::ENODEV));
        sc.lock.write().dis_list.clear();
    }

    /// A boot chunk of volume `uuid` (every byte of it), level `level`, id `volid`, of
    /// `chunk_no` chunks, this one chunk `id` on device `mm`, written `ondisk` times.
    fn boot_chunk(
        uuid: u8,
        level: u32,
        volid: u32,
        chunk_no: u32,
        id: u32,
        mm: Dev,
        ondisk: u64,
    ) -> SrBootChunk {
        let mut md: SrMetadata = zeroed();
        let i = md.ssdi_mut();
        i.ssd_magic = SR_MAGIC;
        i.ssd_uuid.sui_id = [uuid; SR_UUID_MAX];
        i.ssd_level = level;
        i.ssd_volid = volid;
        i.ssd_chunk_no = chunk_no;
        i.ssd_chunk_id = id;
        i.ssd_size = 1234;
        md.ssd_ondisk = ondisk;
        SrBootChunk {
            md,
            mm,
            chunk_id: id,
        }
    }

    /// A boot volume of `uuid`, level `level`, id `volid`, `chunk_no` chunks, holding
    /// `chunks` (counted found).
    fn boot_volume(
        uuid: u8,
        level: u32,
        volid: u32,
        chunk_no: u32,
        chunks: Vec<SrBootChunk>,
    ) -> SrBootVolume {
        SrBootVolume {
            uuid: SrUuid {
                sui_id: [uuid; SR_UUID_MAX],
            },
            level,
            volid,
            chunk_no,
            flags: 0,
            chunks_found: chunks.len() as u32,
            chunks,
        }
    }

    #[test]
    fn boot_chunks_gather_into_volumes_in_the_c_s_order() {
        let node = sr_node();
        // In the order the probes found them; the C takes the last found first.
        let found = std::vec![
            boot_chunk(b'a', 1, 2, 3, 0, 10, 1),
            boot_chunk(b'b', 1, 1, 2, 1, 11, 1),
            boot_chunk(b'a', 1, 2, 3, 1, 12, 1),
            boot_chunk(b'k', SR_KEYDISK_LEVEL, 9, 1, 0, 13, 1),
            boot_chunk(b'b', 1, 1, 2, 0, 14, 1),
            boot_chunk(b'a', 1, 2, 3, 1, 15, 1),
            boot_chunk(b'c', 1, 1, 1, 0, 16, 1),
            boot_chunk(b'l', SR_KEYDISK_LEVEL, 9, 1, 0, 17, 1),
        ];
        let (bvh, kdh) = sr_boot_volumes(&node, found).expect("memory");

        let vols: Vec<(u8, u32, u32)> = bvh
            .iter()
            .map(|bv| (bv.uuid.sui_id[0], bv.volid, bv.chunks_found))
            .collect();
        assert_eq!(
            vols,
            [(b'c', 1, 1), (b'b', 1, 2), (b'a', 2, 3)],
            "by volume id, a later volume of the same id after the earlier"
        );
        let a: Vec<(u32, Dev)> = bvh[2].chunks.iter().map(|c| (c.chunk_id, c.mm)).collect();
        assert_eq!(
            a,
            [(0, 10), (1, 15), (1, 12)],
            "by chunk id, the one taken first first"
        );
        let b: Vec<Dev> = bvh[1].chunks.iter().map(|c| c.mm).collect();
        assert_eq!(b, [14, 11]);
        assert_eq!((bvh[2].level, bvh[2].chunk_no), (1, 3));
        let keys: Vec<Dev> = kdh.iter().map(|c| c.mm).collect();
        assert_eq!(keys, [17, 13], "the key disks apart, in the order taken");
    }

    #[test]
    fn boot_devices_take_the_newest_copy_and_ignore_a_chunk_past_the_arrays() {
        let node = sr_node();
        let n = BIOC_CRMAXLEN as usize;
        let (mut devs, mut ondisk) = (std::vec![7; n], std::vec![7; n]);
        let mut bv = boot_volume(
            b'n',
            1,
            4242,
            3,
            std::vec![
                boot_chunk(b'n', 1, 4242, 3, 0, 10, 5),
                boot_chunk(b'n', 1, 4242, 3, 1, 11, 7),
                boot_chunk(b'n', 1, 4242, 3, 1, 12, 9),
                boot_chunk(b'n', 1, 4242, 3, 1, 13, 9),
                boot_chunk(b'n', 1, 4242, 3, 5000, 14, 99),
            ],
        );
        let dup = "softraid0: found duplicate chunk 1 for volume 4242 on device ";
        let before = crate::testutil::printf_count(dup);
        let bcr = sr_boot_createraid(
            &node,
            &mut bv,
            &[],
            &SrUuid::default(),
            &mut devs,
            &mut ondisk,
        )
        .expect("assembled");

        assert_eq!(
            &devs[..3],
            [10, 12, NODEV],
            "the newest copy, the first of a tie"
        );
        assert!(devs[3..].iter().all(|&d| d == NODEV));
        assert_eq!(&ondisk[..3], [5, 9, 0]);
        assert_eq!(
            crate::testutil::printf_count(dup),
            before + 2,
            "one line per duplicate"
        );
        assert_eq!(bv.chunks_found, 3, "the duplicates uncounted");
        assert_eq!(
            crate::testutil::printf_count("attempting to bring volume 4242 online"),
            0,
            "three chunks found for three"
        );
        assert_eq!({ bcr.bc_level }, 1);
        assert_eq!({ bcr.bc_dev_list_len }, 12);
        assert_eq!({ bcr.bc_flags }, BIOC_SCDEVT);
        assert_eq!({ bcr.bc_key_disk }, NODEV);
        assert_eq!({ bcr.bc_dev_list }, 0, "the list is passed apart");
    }

    #[test]
    fn a_boot_volume_is_skipped_or_keyed_as_the_c_does() {
        let node = sr_node();
        let n = BIOC_CRMAXLEN as usize;
        let (mut devs, mut ondisk) = (std::vec![NODEV; n], std::vec![0; n]);
        let none = SrUuid::default();

        let mut spare = boot_volume(b's', SR_HOTSPARE_LEVEL, 1, 1, Vec::new());
        assert!(
            sr_boot_createraid(&node, &mut spare, &[], &none, &mut devs, &mut ondisk).is_none()
        );

        let mut noauto = boot_volume(b'm', 1, 2, 1, Vec::new());
        noauto.flags = BIOC_SCNOAUTOASSEMBLE;
        assert!(
            sr_boot_createraid(&node, &mut noauto, &[], &none, &mut devs, &mut ondisk).is_none(),
            "not assembled at boot"
        );
        let booted = noauto.uuid;
        let bcr = sr_boot_createraid(&node, &mut noauto, &[], &booted, &mut devs, &mut ondisk)
            .expect("the volume booted from");
        assert_eq!({ bcr.bc_flags }, BIOC_SCDEVT | BIOC_SCNOAUTOASSEMBLE);

        // A crypto volume's key disk: the C keeps its list's last match, the first taken.
        let kdh = [
            boot_chunk(b'x', SR_KEYDISK_LEVEL, 0, 1, 0, 20, 1),
            boot_chunk(b'v', SR_KEYDISK_LEVEL, 0, 1, 0, 21, 1),
            boot_chunk(b'v', SR_KEYDISK_LEVEL, 0, 1, 0, 22, 1),
        ];
        let lost = u32::MAX - 7;
        let mut crypto = boot_volume(
            b'v',
            u32::from(b'C'),
            lost,
            0x4001,
            std::vec![boot_chunk(b'v', u32::from(b'C'), lost, 0x4001, 0, 30, 1)],
        );
        let line =
            "softraid0: not all chunks were provided; attempting to bring volume -8 online\n";
        let before = crate::testutil::printf_count(line);
        let bcr = sr_boot_createraid(&node, &mut crypto, &kdh, &none, &mut devs, &mut ondisk)
            .expect("assembled");
        assert_eq!({ bcr.bc_key_disk }, 21);
        assert_eq!({ bcr.bc_level }, u16::from(b'C'));
        assert_eq!(
            { bcr.bc_dev_list_len },
            4,
            "the C's u_int16_t of 0x4001 * 4"
        );
        assert_eq!(
            crate::testutil::printf_count(line),
            before + 1,
            "the volume id as the C's %d"
        );

        let mut other = boot_volume(b'w', 0x1C, 3, 1, Vec::new());
        let bcr = sr_boot_createraid(&node, &mut other, &kdh, &none, &mut devs, &mut ondisk)
            .expect("assembled");
        assert_eq!({ bcr.bc_key_disk }, NODEV, "no key disk of its own");
    }

    #[test]
    fn boot_hot_spares_join_the_softc_s_list() {
        let node = sr_node();
        let sc = sr_softc(&node);
        let bvh = [
            boot_volume(
                b'h',
                SR_HOTSPARE_LEVEL,
                SR_HOTSPARE_VOLID,
                1,
                std::vec![boot_chunk(
                    b'h',
                    SR_HOTSPARE_LEVEL,
                    SR_HOTSPARE_VOLID,
                    1,
                    0,
                    30,
                    1
                )],
            ),
            boot_volume(
                b'i',
                SR_HOTSPARE_LEVEL,
                SR_HOTSPARE_VOLID,
                2,
                std::vec![boot_chunk(
                    b'i',
                    SR_HOTSPARE_LEVEL,
                    SR_HOTSPARE_VOLID,
                    2,
                    0,
                    31,
                    1
                )],
            ),
            boot_volume(
                b'r',
                1,
                1,
                1,
                std::vec![boot_chunk(b'r', 1, 1, 1, 0, 32, 1)],
            ),
        ];
        assert_eq!(sr_boot_hotspares(&node, &sc, &bvh), Ok(()));

        let hs = sc.hs_lock.read();
        assert_eq!(
            (hs.list.len(), hs.no),
            (1, 1),
            "one chunk of the hot spare level only"
        );
        let ch = &hs.list[0];
        assert_eq!((ch.dev, ch.size, ch.vn.is_none()), (30, 1234, true));
        let s = ch.meta.scmi();
        assert_eq!(
            ({ s.scm_volid }, { s.scm_chunk_id }, { s.scm_size }, {
                s.scm_coerced_size
            }),
            (SR_HOTSPARE_VOLID, 0, 1234, 1234)
        );
        assert_eq!({ s.scm_uuid }.sui_id, [b'h'; SR_UUID_MAX]);
        assert_eq!({ ch.meta.scm_status }, BIOC_SDHOTSPARE as u32);
        assert_eq!(
            { ch.meta.scm_checksum },
            sr_checksum(bytes_of(slice::from_ref(s)))
        );
    }

    #[test]
    fn the_root_duid_maps_through_a_whole_boot_item_only() {
        let node = sr_node();
        let sc = sr_softc(&node);
        // A boot item shorter than `struct sr_meta_boot` (its DUIDs would be past it), an
        // item of another type, then a whole boot item.
        let short = volume_on(node.clone(), taskq(), kind(0), 1, 1);
        short
            .meta
            .write()
            .opt
            .push(var_item(SR_OPT_BOOT, size_of::<SrMetaOptHdr>() + 16, 0x77));
        let other = volume_on(node.clone(), taskq(), kind(0), 1, 1);
        {
            let mut m = other.meta.write();
            m.opt
                .push(var_item(SR_OPT_BOOT + 1, size_of::<SrMetaBoot>(), 0x77));
            let mut om = var_item(SR_OPT_BOOT, size_of::<SrMetaBoot>(), 0);
            let sbm = pod::view_mut::<SrMetaBoot>(&mut om, 0).expect("a whole item");
            sbm.sbm_root_duid = [2; 8];
            sbm.sbm_boot_duid[3] = [0x77; 8];
            m.opt.push(om);
        }
        sc.lock
            .write()
            .dis_list
            .extend([short.clone(), other.clone()]);

        assert_eq!(sr_root_duid(&sc, &[0x77; 8]), Some([2; 8]));
        assert_eq!(sr_root_duid(&sc, &[0x78; 8]), None);
        sc.lock.write().dis_list.clear();
    }

    #[test]
    fn the_boot_key_is_copied_and_wiped() {
        let _boot = BOOT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        sr_set_bootkey(&[7; SR_CRYPTO_MAXKEYBYTES]);
        let mut key = [0u8; SR_CRYPTO_MAXKEYBYTES];
        sr_bootkey_copy(&mut key);
        assert_eq!(key, [7; SR_CRYPTO_MAXKEYBYTES]);
        sr_bootkey_wipe();
        sr_bootkey_copy(&mut key);
        assert_eq!(key, [0; SR_CRYPTO_MAXKEYBYTES]);
    }

    #[test]
    fn the_scsibus_slot_is_filled_and_emptied() {
        let node = sr_node();
        let bus = sr_node();
        let sc = sr_softc(&node);
        assert_eq!(sr_match(), 1);
        assert!(sc.scsibus().is_none());
        let n = MArc::count(&bus);
        sc.set_scsibus(Some(bus.clone()));
        assert_eq!(MArc::count(&bus), n + 1, "the softc holds the bus");
        assert!(sc.scsibus().is_some_and(|b| MArc::ptr_eq(&b, &bus)));
        assert!(sc.take_scsibus().is_some_and(|b| MArc::ptr_eq(&b, &bus)));
        assert!(sc.scsibus().is_none());
        assert_eq!(MArc::count(&bus), n, "and no longer");
    }
}
/* </TESTS> */
