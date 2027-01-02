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
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
 * Copyright (c) 1991, 1993, The Regents of the University of California.
 *
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * The Mach Operating System project at Carnegie-Mellon University.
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
 *	@(#)vm_kern.c   8.3 (Berkeley) 1/12/94
 * from: Id: uvm_km.c,v 1.1.2.14 1998/02/06 05:19:27 chs Exp
 *
 *
 * Copyright (c) 1987, 1990 Carnegie-Mellon University.
 * All rights reserved.
 *
 * Permission to use, copy, modify and distribute this software and
 * its documentation is hereby granted, provided that both the copyright
 * notice and this permission notice appear in all copies of the
 * software, derivative works or modified versions, and any portions
 * thereof, and that both notices appear in supporting documentation.
 *
 * CARNEGIE MELLON ALLOWS FREE USE OF THIS SOFTWARE IN ITS "AS IS"
 * CONDITION.  CARNEGIE MELLON DISCLAIMS ANY LIABILITY OF ANY KIND
 * FOR ANY DAMAGES WHATSOEVER RESULTING FROM THE USE OF THIS SOFTWARE.
 *
 * Carnegie Mellon requests users of this software to return to
 *
 *  Software Distribution Coordinator  or  Software.Distribution@CS.CMU.EDU
 *  School of Computer Science
 *  Carnegie Mellon University
 *  Pittsburgh PA 15213-3890
 *
 * any improvements or extensions that they make and grant Carnegie the
 * rights to redistribute these changes.
 */

/*
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
 * All rights reserved.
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

/*-
 * Copyright (c) 1991, 1992, 1993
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
 *	@(#)vm_extern.h	8.5 (Berkeley) 5/3/95
 */

/*
 * Copyright (c) 2007 Artur Grabowski <art@openbsd.org>
 * Copyright (c) 2012-2016,2019 Bob Beck <beck@openbsd.org>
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

/*-
 * Copyright (c) 1995 Charles M. Hannum.  All rights reserved.
 * Copyright (c) 1982, 1986 The Regents of the University of California.
 * Copyright (c) 1989, 1990 William Jolitz
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department, and William Jolitz.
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
 *	@(#)vm_machdep.c	7.3 (Berkeley) 5/13/91
 */

/*
 *	Utah $Hdr: vm_machdep.c 1.16.1.1 89/06/23$
 */

/*
 * Copyright (c) 2001-2003 Opsycon AB  (www.opsycon.se / www.opsycon.com)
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

/*
 * Copyright (c) 2003-2004 Opsycon AB  (www.opsycon.se / www.opsycon.com)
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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS
 * OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */
/*-
 * Copyright (c) 1996, 1997, 1998 The NetBSD Foundation, Inc.
 * All rights reserved.
 *
 * This code is derived from software contributed to The NetBSD Foundation
 * by Jason R. Thorpe of the Numerical Aerospace Simulation Facility,
 * NASA Ames Research Center.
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
 * THIS SOFTWARE IS PROVIDED BY THE NETBSD FOUNDATION, INC. AND CONTRIBUTORS
 * ``AS IS'' AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED
 * TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR
 * PURPOSE ARE DISCLAIMED.  IN NO EVENT SHALL THE FOUNDATION OR CONTRIBUTORS
 * BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
 * CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
 * SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
 * INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
 * CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
 * ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
 * POSSIBILITY OF SUCH DAMAGE.
 */
/* </LICENSES> */

/* <CODE> */
//! Kernel memory allocation: `km_alloc(9)` and `km_free(9)` of `uvm/uvm_km.c`, with the
//! allocation modes of `<uvm/uvm_extern.h>`.
//!
//! Upstream: sys/uvm/uvm_km.c @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_extern.h @ 3ce1f3f79392
//! Upstream: sys/kern/vfs_biomem.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/vm_machdep.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/bus_space.c @ 3ce1f3f79392
//! Upstream: sys/arch/arm64/arm64/bus_dma.c @ 3ce1f3f79392
//! LZ: sys/uvm/uvm_km.rs@3c62ede68802
//! LZ: sys/uvm/uvm_extern.rs@3c62ede68802
//! LZ: sys/kern/vfs_biomem.rs@3c62ede68802
//! LZ: sys/arch/arm64/arm64/vm_machdep.rs@3c62ede68802
//! LZ: sys/arch/arm64/arm64/bus_space.rs@e8249449d905
//! LZ: sys/arch/arm64/arm64/bus_dma.rs@e8249449d905
//!
//! A request names three modes: where the virtual space comes from ([`KmemVaMode`]: which
//! kernel map, its alignment, whether to wait for room, the single-page allocator), what backs
//! it ([`KmemPaMode`]: no pages, pageable memory of the kernel object, or wired pages within a
//! physical range, alignment, boundary and segment count, zeroed or not) and how the call may
//! behave ([`KmemDynMode`]: sleep or not, a `PMAP_PREFER` offset, try-lock the map). With a
//! direct map (`__HAVE_PMAP_DIRECT`, both machines) a single page or a single physically
//! contiguous segment is returned through the direct map and touches no map at all; anything
//! else takes virtual space from the map and enters each page.
//!
//! The kernel maps are the kernel's (`super::map`, N3.5): `kernel_map`, set up by
//! [`uvm_km_init`], and the three submaps `kmem_map`, `exec_map` and `phys_map`, which their
//! boot paths install ([`install_submap`]); a mode's virtual space is `uvm_map`/`uvm_unmap`
//! of the map its `kv_map` names ([`map_of`]). The pages are the kernel's own
//! (`super::page`: `uvm_pglistalloc`, `uvm_pglistfree`, `uvm_pagefree`, since N3.3). The kernel pmap
//! changes only through `hal::vm::pmap::KernelMapper`, the token `pmap_bootstrap` hands out once:
//! it is kept here ([`adopt_mapper`]), the owner of the fact it stands for (the caller owns the
//! kernel virtual addresses it maps), and nothing outside `kernel::vm` borrows it.
//!
//! No lock of its own, as the C with `__HAVE_PMAP_DIRECT`: the map's lock is the map's
//! (`super::map::VmMap`), the free pages' inside the page system; the callers raise the interrupt level
//! around `kv_intrsafe` (`pool(9)`). A `kv_wait` mode sleeps on the map's address
//! (`"km_allocva"`, `PVM`) until a [`km_free`] of a `kv_wait` mode wakes it.
//!
//! ## Deviations
//! - On a machine without an MMU (`PMAP_NOMMU`, only the host test double) every page-backed
//!   request is served through the direct map, physically contiguous, and `kp_nomem` or
//!   `kp_pageable` requests fail (`None`), reported once as LZ did (`unported: km_alloc:
//!   kp_nomem/kp_pageable on a machine without an MMU`, through `printf(9)`).
//! - `km_alloc`'s single-page allocator (`uvm_km_pages` and its thread, `!__HAVE_PMAP_DIRECT`)
//!   is not compiled: both machines have a direct map (arm64 by LZ's deviation: OpenBSD's
//!   arm64 has none), so a `kv_singlepage` request that reaches the map path panics as the C
//!   does with a direct map (`km_alloc: DIRECT single page`); `uvm_init` keeps its two
//!   `unported:` lines (`uvm_km_page_init`, `uvm_km_page_lateinit`).
//! - `kd_slowdown` is a value, not a pointer: only the single-page thread writes it.
//! - [`kernel_map_min`] is the first address the kernel map can hand out after the bootstrap
//!   reservation (the selftests probe it), not `vm_map_min(kernel_map)`.
//!
//! ## Redesign
//! - LZ's `uvm_km.rs` is the allocator, the kernel map itself and `uvm_km_init`'s map and
//!   object set-up, all in `bsd`. The allocator moves here (N3.2): `km_alloc`, `km_free`,
//!   `uvm_km_pgremove_intrsafe` and the modes; the map (`kernel_map_store`, `uvm_km_init`,
//!   `uvm_km_suballoc`, `uvm_km_pgremove`) stayed in `bsd`'s `sys/uvm/uvm_km.rs` with `uvm_map`
//!   and the aobj, reached through a bridge (`KmMaps`) until N3.5. A result is a [`Vaddr`],
//!   never dereferenced here; `bsd`'s adapter (`sys/kern/vm_bsd.rs`) turns it into the legacy
//!   `NonNull<u8>` for its callers.
//! - A mode's `kv_map` is a [`KvMap`] name, not a pointer to a map pointer; `kp_object` is a
//!   `bool` that means `&uvm.kernel_object` (`super::aobj::kernel_object`).
//! - N3.3: the page system is the kernel's (`super::page`), so the `KmPages` bridge is gone and
//!   the C's shape is back: `km_alloc` takes the page list first, then the virtual space
//!   (sleeping for it under `kv_wait`, the pages held), then enters each page, or gives the
//!   whole list back (`uvm_pglistfree`) when there is no space; `km_free` collects the pages
//!   of the range on one list, removes the mappings and frees the list. N3.2's per-chunk
//!   frees and its frame-at-a-time callback (two deviations) are gone with it.
//! - The page provider of `hal::mem::kmbuf::KmBuf` ([`page_memory`]) is implemented here and
//!   passed down as a value.
//! - N8's last rows: [`request_pages`], the wired pages where a request's array waits while a lock
//!   is held that a page fault of a process may not meet (`/dev/pf`, `net.key.sadb_dump`).
//! - `pmap_update` is nothing on both machines (every pmap call does its own TLB work), so it
//!   is not called.
//! - N3.5 S1: the C's four map pointers (`kernel_map`, `kmem_map`, `exec_map`, `phys_map`,
//!   assigned once each during boot) are `OnceStatic<&'static VmMap>` slots here, set by
//!   [`install_submap`] and read by [`kernel_map`], [`kmem_map`], [`exec_map`], [`phys_map`]
//!   and [`map_of`] (`KvMap` names the slot); `map == kernel_map` is [`is_kernel_map`], a
//!   pointer compare. [`uvm_km_pgremove`] moved here from `bsd`'s `uvm_km.rs` with the kernel
//!   object (the kernel's since N3.4e); its write witness is the C's `KASSERT(rw_write_held)`.
//! - N3.5 S2 (the flip): the `KmMaps` bridge is gone. [`km_alloc`]'s virtual space is
//!   `uvm_map` of the mode's map with `uvm.kernel_object` for `kp_object` ([`kv_map_alloc`]),
//!   [`km_free`]'s `uvm_unmap` ([`kv_map_free`]), and `"km_allocva"` sleeps on the map's
//!   address, as the C; a direct-map request no longer needs the maps to exist (the C's
//!   `km_alloc` never looks at one on that path), and a map request before its map is set up
//!   panics by name (a broken boot order), where the bridge answered `None` before
//!   `uvm_km_init`. `bsd`'s `uvm_km_init`, `uvm_km_suballoc` and kernel map are gone with
//!   `sys/uvm/`.
//! - N3.5 S1: the windows of `uvm_io` and `sys_kbind` are minted only from the range
//!   `uvm_map_extract` returned: [`uvm_map_extract_window`] wraps that range in an
//!   [`Extracted`] (no other constructor), which [`foreign_window`] consumes into a
//!   [`KernelWindow`]; the window is dropped before the range, and the range's drop unmaps it
//!   from `kernel_map` (`uvm_unmap_remove`, `uvm_unmap_detach(AMAP_REFALL)`). The token's
//!   contract ("a window only over your own extract's range, unmapped only after the window
//!   is gone") is that type. The token stays private here (`token`): the other modules
//!   of `kernel::vm` reach it as a [`VmMapper`] ([`mapper`]: `enter`, `map_direct`,
//!   `map_frames`), which cannot mint a window, so no caller can name another range.
//!   [`dma_memory`] is `KmBuf`'s provider of DMA-reachable wired pages (`uvm_vslock_device`'s
//!   bounce), the virtual space taken first without waiting, then the pages, as the C.
//! - N5.1: two more windows minted here, so no caller names a range of its own. The buffer
//!   cache's kva arena (`vfs_biomem.c`'s `buf_mem_init` and its `buf_kva_start`/
//!   `buf_kva_end`, LZ's atomics in `bsd`) is a [`BufArena`], `kernel_map` space reserved
//!   once and handed out as [`BufSlot`]s of `MAXPHYS` bytes, the only kind of address
//!   [`BufSlot::map`] enters a buffer's pages at (`KernelMapper::kenter_frames`, unmanaged,
//!   as `buf_map`'s `pmap_kenter_pa`); [`BufArena::unmap`] takes a buffer's view back to its
//!   slot (`buf_unmap`). On a machine without an MMU the arena reserves no map space (LZ's
//!   deviation), its slots fake addresses no other arena of the process reuses. physio's
//!   window (`vm_machdep.c`'s `vmapbuf`/`vunmapbuf`, arm64's and amd64's the same algorithm;
//!   LZ: `bsd`'s machine code, `pmap_kenter_pa` through the legacy `unsafe fn`) is a
//!   [`PhysWindow`]: `kv_physwait` space ([`KV_PHYSWAIT`], moved from arm64's
//!   `vm_machdep.rs`), each wired user page found by the user pmap's `extract` and entered
//!   with the token's `kenter`, removed and given back by the drop. It gives the address
//!   only, never a slice (the bytes are shared with user space: the C's semantics), and only
//!   `vm::glue`'s `DeviceLock` makes one, over the range it wired and borrowing it, so the
//!   window is gone before the pages are unwired.
//! - N5.9t1: the token's other maker of a window, an object's own range: tmpfs's
//!   `uvm_map(kernel_map, .., node->tn_uobj, ..)` and `uvm_unmap` around its `uiomove`
//!   (LZ: `bsd`'s `tmpfs_subr.rs`, an `unsafe` slice over the range) is an [`ObjectWindow`],
//!   made only by [`uvm_map_object_window`] (the C's call over an aobj's handle, never the
//!   kernel object, whose pages hold `KmBuf`'s Rust slices; the map entry owning the object
//!   reference it was given) and unmapped by its drop; [`KernelWindow`]'s twin over the
//!   C's other source of a kernel range. Its bytes move only by copies through the window
//!   (`kernel::file::uio::uiomove_window` straight to the uio's iovecs), never through a slice.
//! - N7.0: `bus_space_map`'s and `bus_space_unmap`'s bodies (LZ: arm64's `generic_space_map`
//!   and `generic_space_unmap` in `bsd`, the `vmmap` cursor bumped by hand and every page
//!   entered through the legacy `pmap_kenter_cache` `unsafe fn`) are [`map_device`] and
//!   [`unmap_device`]: the space chosen here, as the token's holder (the device window by
//!   `KernelMapper::device_va`, else `km_alloc(kv_any, kp_none, kd_nowait)`), the pages
//!   entered and the block made by `hal` (`KernelMapper::map_device`, which refuses managed
//!   frames: `sys/hal/dev/mmio.rs`), and the reverse. `bsd`'s `generic_space_map` keeps its name
//!   and signature over [`map_device`] for its drivers (`machine::bus`, 163 modules) and takes
//!   the address out of the block; its `generic_space_unmap` stays its own until they move.
//! - N7.0: `bus_dmamem_alloc_range` of one segment with `bus_dmamem_map`, and
//!   `bus_dmamem_unmap` with `bus_dmamem_free` (LZ: arm64's `_dmamem_*` in `bsd`, a segment
//!   array, a `NonNull<u8>` mapping entered through the legacy `pmap_kenter_cache`, and the two
//!   handed back separately on every exit path) are the provider [`bus_dma_memory`] of
//!   `hal::dev::dma::DmaBuf` for a bus with no IOMMU, a value as [`page_memory`]: the C's order
//!   (the pages within the range, then `kv_any`/`kp_none` space, `kd_trylock` under
//!   `BUS_DMA_NOWAIT`, each page entered write-back or, for `BUS_DMA_COHERENT` on a
//!   non-coherent tag or `BUS_DMA_NOCACHE`, uncached; the reverse on free), one segment, the
//!   buffer owning both halves. `bsd`'s `_dmamem_*` stay for its drivers.
//! - N10.5.4: [`bus_dma_memory_direct`] is the provider of a machine whose `_dmamem_map` lends one
//!   segment the direct map's address, amd64's: no space of the kernel map is taken, so a driver
//!   may ask for it in a soft interrupt (uhci(4)'s descriptors), where `uvm_map` may not run.

use core::marker::PhantomData;
use core::ptr::NonNull;
use core::sync::atomic::{AtomicI32, AtomicUsize, Ordering};

use sysdefs::base::errno::Errno;
use sysdefs::base::param::{PAGE_SHIFT, PAGE_SIZE};
use sysdefs::base::types::{Paddr, Vaddr, Vsize};
use sysdefs::vm::mman::{
    MADV_NORMAL, MADV_RANDOM, MAP_INHERIT_NONE, PROT_NONE, PROT_READ, PROT_WRITE,
};

use hal::dev::dma::{DmaBlock, DmaMemory, DmaReq, DmaSeg};
use hal::dev::mmio::{DevCache, Mmio, RegBlock};
use hal::mem::kmbuf::{KmBuf, PageKind, PageMemory};
use hal::mem::mapped::MappedBytes;
use hal::mem::pool::PoolArc;
use hal::sync::once::OnceStatic;
use hal::sync::rwlock::{Witness, WriteWitness};
use hal::sync::sleep::{INFSLP, PVM, tsleep_nsec, wakeup};
use hal::user::ForeignWindow;
use hal::vm::param::round_page;
/// `PMAP_NOCACHE`, the physical-address flag of an uncached mapping: what a display's `mmap`
/// returns with its frame buffer's pages (simplefb), which the device pager enters.
pub use hal::vm::pmap::PMAP_NOCACHE;
/// `PMAP_WC`, the same for a write combining mapping: what amd64's mem(4) adds.
pub use hal::vm::pmap::PMAP_WC;
use hal::vm::pmap::{HAVE_PMAP_DIRECT, KernelMapper, PA_LIMIT, PMAP_NOMMU, PMAP_WIRED, PmapRef};
use hal::vm::uvmexp::UVMEXP;

use super::amap::AMAP_REFALL;
use super::aobj::{Aobj, UAO_FLAG_KERNOBJ, uao_create, uao_dropswap, uao_init};
use super::map::{
    DeadQueue, VM_MAP_PAGEABLE, VmMap, uvm_map, uvm_map_create, uvm_map_extract, uvm_map_setup,
    uvm_map_submap, uvm_unmap, uvm_unmap_detach, uvm_unmap_remove,
};
use super::object::ObjRef;
use super::page::{
    Owner, PG_BUSY, PG_WANTED, PHYS_TO_VM_PAGE, Pglist, uvm_pagefree, uvm_pagelookup,
    uvm_pglistalloc, uvm_pglistfree,
};
use super::pdaemon::uvm_wait;
use super::types::{
    UVM_FLAG_FIXED, UVM_FLAG_NOMERGE, UVM_FLAG_TRYLOCK, UVM_PLA_NOWAIT, UVM_PLA_TRYCONTIG,
    UVM_PLA_WAITOK, UVM_PLA_ZERO, UVM_UNKNOWN_OFFSET, UvmConstraintRange, VmProt, Voff,
    uvm_mapflag,
};
use crate::assert::{kassert, kpanic};
use crate::base::prf::unported;
use crate::fs::bio::bufpages_inact;
use crate::fs::buf::MAXPHYS;
use crate::time::tc::getnsecuptime;

/// `VM_KERNEL_SPACE_SIZE` (`<uvm/uvm_param.h>`): the size of the kernel's virtual address
/// space (the kernel object's).
pub const VM_KERNEL_SPACE_SIZE: usize = hal::arch::current::vmparam::VM_MAX_KERNEL_ADDRESS
    - hal::arch::current::vmparam::VM_MIN_KERNEL_ADDRESS;

/// Which kernel map a [`KmemVaMode`] allocates from (`kv_map` in C is a pointer to the map
/// pointer; the maps are this module's slots, [`map_of`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KvMap {
    /// `kernel_map`.
    Kernel,
    /// `kmem_map`.
    Kmem,
    /// `exec_map` (`kv_exec`, `kern_exec.c`).
    Exec,
    /// `phys_map` (`kv_physwait`, the machine's `vm_machdep.c`).
    Phys,
    /// No map: the single page allocator (`kv_singlepage`).
    None,
}

/// `struct kmem_va_mode`: allocation mode for virtual space.
#[derive(Clone, Copy)]
pub struct KmemVaMode {
    /// The map we're allocating from.
    pub kv_map: KvMap,
    /// Alignment.
    pub kv_align: usize,
    /// Wait for free space in the map if it's full. The default allocators don't wait since
    /// running out of space in kernel_map and kmem_map is usually fatal. Special maps like
    /// exec_map are specifically limited, so waiting for space in them is necessary.
    pub kv_wait: bool,
    /// Use the single page allocator.
    pub kv_singlepage: bool,
}

/// `struct kmem_pa_mode`: allocation mode for physical pages.
#[derive(Clone, Copy)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "mirrors the C struct kmem_pa_mode, whose flags callers set by field name"
)]
pub struct KmemPaMode {
    /// Allocation constraint for physical pages.
    pub kp_constraint: &'static UvmConstraintRange,
    /// If the pages should be allocated from an object: the kernel object (`kp_pageable`).
    pub kp_object: bool,
    /// Physical alignment of the first page in the allocation.
    pub kp_align: Paddr,
    /// Boundary that the physical addresses can't cross if the allocation is contiguous.
    pub kp_boundary: Paddr,
    /// Maximal amount of contiguous segments.
    pub kp_maxseg: i32,
    /// Don't allocate any backing pages.
    pub kp_nomem: bool,
    /// Zero the returned memory.
    pub kp_zero: bool,
    /// Allocate pageable memory.
    pub kp_pageable: bool,
}

/// `struct kmem_dyn_mode`: dynamic allocation parameters. Stuff that changes too often or too
/// much to create separate va and pa modes for.
#[derive(Clone, Copy)]
pub struct KmemDynMode {
    /// Offset to feed to `PMAP_PREFER`.
    pub kd_prefer: Voff,
    /// Special parameter for the singlepage va allocator that tells the caller to sleep if
    /// possible to let the singlepage allocator catch up (`kd_slowdown` in C is a pointer the
    /// allocator writes through).
    pub kd_slowdown: bool,
    /// Is it ok to sleep?
    pub kd_waitok: bool,
    /// Don't sleep on map locks.
    pub kd_trylock: bool,
}

/// `KMEM_DYN_INITIALIZER`.
pub const KMEM_DYN_INITIALIZER: KmemDynMode = KmemDynMode {
    kd_prefer: UVM_UNKNOWN_OFFSET,
    kd_slowdown: false,
    kd_waitok: false,
    kd_trylock: false,
};

/// `no_constraint`: unconstrained range.
pub static NO_CONSTRAINT: UvmConstraintRange = UvmConstraintRange {
    ucr_low: Paddr::new(0),
    ucr_high: Paddr::new(usize::MAX),
};

/// `kv_any`: any kernel virtual address, from `kernel_map`.
pub static KV_ANY: KmemVaMode = KmemVaMode {
    kv_map: KvMap::Kernel,
    kv_align: 0,
    kv_wait: false,
    kv_singlepage: false,
};

/// `kv_intrsafe`: from `kmem_map`, usable from interrupt handlers.
pub static KV_INTRSAFE: KmemVaMode = KmemVaMode {
    kv_map: KvMap::Kmem,
    kv_align: 0,
    kv_wait: false,
    kv_singlepage: false,
};

/// `kv_page`: the single page allocator.
pub static KV_PAGE: KmemVaMode = KmemVaMode {
    kv_map: KvMap::None,
    kv_align: 0,
    kv_wait: false,
    kv_singlepage: true,
};

/// A physical-page mode within `constraint`, every other field off (the C's designated
/// initialisers leave them zero): the base of the `kp_*` modes, here and in the
/// `kp_dma*` ones.
pub const fn pa_mode(constraint: &'static UvmConstraintRange) -> KmemPaMode {
    KmemPaMode {
        kp_constraint: constraint,
        kp_object: false,
        kp_align: Paddr::new(0),
        kp_boundary: Paddr::new(0),
        kp_maxseg: 0,
        kp_nomem: false,
        kp_zero: false,
        kp_pageable: false,
    }
}

/// `kp_dirty`: any physical pages, not zeroed.
pub static KP_DIRTY: KmemPaMode = pa_mode(&NO_CONSTRAINT);

/// `kp_zero`: any physical pages, zeroed.
pub static KP_ZERO: KmemPaMode = KmemPaMode {
    kp_zero: true,
    ..pa_mode(&NO_CONSTRAINT)
};

/// `kp_mbuf_contig`: one physically contiguous segment.
pub static KP_MBUF_CONTIG: KmemPaMode = KmemPaMode {
    kp_maxseg: 1,
    ..pa_mode(&NO_CONSTRAINT)
};

/// `kp_pageable`: pageable memory from the kernel object. XXX - kp_nomem, maybe, but we'll need
/// to fix km_free.
pub static KP_PAGEABLE: KmemPaMode = KmemPaMode {
    kp_object: true,
    kp_pageable: true,
    ..pa_mode(&NO_CONSTRAINT)
};

/// `kp_none`: virtual space only, no backing pages.
pub static KP_NONE: KmemPaMode = KmemPaMode {
    kp_nomem: true,
    ..pa_mode(&NO_CONSTRAINT)
};

/// `kd_waitok`: may sleep.
pub static KD_WAITOK: KmemDynMode = KmemDynMode {
    kd_waitok: true,
    ..KMEM_DYN_INITIALIZER
};

/// `kd_nowait`: must not sleep.
pub static KD_NOWAIT: KmemDynMode = KMEM_DYN_INITIALIZER;

/// `kd_trylock`: must not sleep on map locks.
pub static KD_TRYLOCK: KmemDynMode = KmemDynMode {
    kd_trylock: true,
    ..KMEM_DYN_INITIALIZER
};

/// `kv_physwait` (the machine's `vm_machdep.c`): physio's kernel windows come from
/// `phys_map`, waiting for space there when it is full.
pub static KV_PHYSWAIT: KmemVaMode = KmemVaMode {
    kv_map: KvMap::Phys,
    kv_align: 0,
    kv_wait: true,
    kv_singlepage: false,
};

/// The kernel map's token, adopted once from `pmap_bootstrap` ([`adopt_mapper`]).
static MAPPER: OnceStatic<KernelMapper> = OnceStatic::new();

/// The first free kernel virtual address after `uvm_km_init`'s reservation (see the module's
/// deviations).
static KERNEL_MAP_MIN: AtomicUsize = AtomicUsize::new(0);
/// `vm_map_max(kernel_map)`, kept for the selftests.
static KERNEL_MAP_MAX: AtomicUsize = AtomicUsize::new(0);

/// `kernel_map`: set once by `uvm_km_init` ([`install_submap`]).
static KERNEL_MAP: OnceStatic<&'static VmMap> = OnceStatic::new();
/// `kmem_map`: set once by `kmeminit`'s `uvm_km_suballoc` ([`install_submap`]).
static KMEM_MAP: OnceStatic<&'static VmMap> = OnceStatic::new();
/// `exec_map`: set once by the machine's `cpu_startup`.
static EXEC_MAP: OnceStatic<&'static VmMap> = OnceStatic::new();
/// `phys_map`: set once by the machine's `cpu_startup`.
static PHYS_MAP: OnceStatic<&'static VmMap> = OnceStatic::new();
/// `kernel_map_store`: the kernel map itself (`uvm_km_init` sets it up before `malloc(9)`
/// exists, so it is a static, not a `uvm_map_create`d map).
static KERNEL_MAP_STORE: VmMap = VmMap::new(0, 0);

/// `uvm_map(*kv->kv_map, &va, sz, uobj, prefer, align, mapflags)` with `va` starting at
/// `vm_map_min(map)`: the address of `sz` bytes of new space in map `which`, carrying
/// `uvm.kernel_object` at offset `UVM_UNKNOWN_OFFSET` for `kernel_object` (which the map turns
/// into `va - vm_map_min(kernel_map)`), or why there was none (`ENOMEM`, or the try-lock's
/// failure under `UVM_FLAG_TRYLOCK`).
///
/// The kernel map's record is the fact the kernel map's token stands for when [`km_alloc`]
/// enters pages there: a range this returns is free kernel virtual space nobody else maps
/// until [`kv_map_free`] gives it back.
fn kv_map_alloc(
    which: KvMap,
    sz: usize,
    kernel_object: bool,
    prefer: Voff,
    align: usize,
    mapflags: u32,
) -> Result<Vaddr, Errno> {
    #[cfg(test)]
    crate::testutil::km_map_called();
    let map = map_for("km_alloc", which);
    let uobj = if kernel_object {
        super::aobj::kernel_object()
    } else {
        None
    };
    let mut va = map.min_offset();
    uvm_map(map, &mut va, sz, uobj, prefer, align, mapflags)?;
    Ok(Vaddr::new(va))
}

/// `uvm_unmap(*kv->kv_map, sva, eva)`: gives `[sva, eva)` back to map `which` (the map's own
/// teardown removes what it entered: the kernel object's pages, an intrsafe map's pages).
fn kv_map_free(which: KvMap, sva: Vaddr, eva: Vaddr) {
    uvm_unmap(map_for("km_free", which), sva.as_usize(), eva.as_usize());
}

/// `*kv->kv_map`, the C's wait channel for `"km_allocva"` (compared, never dereferenced).
fn kv_map_chan(which: KvMap) -> *const () {
    core::ptr::from_ref(map_for("km_allocva", which)).cast::<()>()
}

/// The kernel map's token as [`mapper`] lends it to the rest of `kernel::vm`: the calls the
/// fault and the pager make, and no foreign window (see [`mapper`]).
#[derive(Clone, Copy)]
pub(super) struct VmMapper(&'static KernelMapper);

impl VmMapper {
    /// `pmap_enter(pmap_kernel(), va, pa, prot, flags)` (`KernelMapper::enter`).
    pub(super) fn enter(self, va: Vaddr, pa: Paddr, prot: VmProt, flags: i32) -> Result<(), Errno> {
        self.0.enter(va, pa, prot, flags)
    }

    /// `pmap_remove(pmap_kernel(), sva, eva)` (`KernelMapper::remove`): the map's unmap path.
    pub(super) fn remove(self, sva: Vaddr, eva: Vaddr) {
        self.0.remove(sva, eva);
    }

    /// `pmap_protect(pmap_kernel(), sva, eva, prot)` (`KernelMapper::protect`): the map's
    /// `uvm_map_protect`.
    pub(super) fn protect(self, sva: Vaddr, eva: Vaddr, prot: VmProt) {
        self.0.protect(sva, eva, prot);
    }

    /// The direct map's view of the page at `pa` (`KernelMapper::map_direct`).
    pub(super) fn map_direct(self, pa: Paddr) -> MappedBytes<'static> {
        self.0.map_direct(pa)
    }

    /// The pager's window of `frames` at `va` (`KernelMapper::map_frames`).
    pub(super) fn map_frames(
        self,
        va: Vaddr,
        frames: &[Paddr],
        prot: VmProt,
    ) -> Result<MappedBytes<'static>, Errno> {
        self.0.map_frames(va, frames, prot)
    }
}

/// A range of `kernel_map` that `uvm_map_extract` filled with another map's pages
/// ([`uvm_map_extract_window`] makes the only ones; no other constructor): owned, so it is
/// given back once, by its drop (`uvm_unmap_remove(kernel_map, va, va + len, &dead, FALSE,
/// TRUE, FALSE)` under the map's write lock, then `uvm_unmap_detach(&dead, AMAP_REFALL)`,
/// as `uvm_io` and `sys_kbind` do).
pub struct Extracted {
    va: Vaddr,
    len: usize,
}

impl Extracted {
    /// The range's first kernel address.
    pub fn va(&self) -> Vaddr {
        self.va
    }

    /// The range's length.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the range is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for Extracted {
    fn drop(&mut self) {
        let kmap = kernel_map();
        let mut dead = DeadQueue::new();
        {
            let mut g = kmap.lock();
            let va = self.va.as_usize();
            // uvm_unmap_remove cannot fail on kernel_map (no immutable check): the C ignores
            // its result too. XXX
            let _ = uvm_unmap_remove(&mut g, va, va + self.len, &mut dead, false, true, false);
        }
        uvm_unmap_detach(&mut dead, AMAP_REFALL);
    }
}

/// An extracted range and the one window that copies through it ([`foreign_window`]). The
/// window is dropped before the range (the fields' order), so the range is unmapped only
/// once nothing can copy through it.
pub struct KernelWindow {
    window: ForeignWindow<'static>,
    range: Extracted,
}

impl KernelWindow {
    /// The window: `read_at`/`write_at` within the extracted range.
    pub fn window(&self) -> &ForeignWindow<'static> {
        &self.window
    }

    /// The range it copies through.
    pub fn range(&self) -> &Extracted {
        &self.range
    }
}

/// The buffer cache's kernel virtual arena (`vfs_biomem.c`'s `buf_kva_start`, `buf_kva_end`):
/// `kernel_map` space reserved once ([`BufArena::reserve`], `buf_mem_init`) and handed out in
/// order as [`BufSlot`]s of `MAXPHYS` bytes until it is used up. The only maker of a slot, so
/// [`BufSlot::map`] enters pages only at space this arena owns. The cache keeps it under its
/// lock.
pub struct BufArena {
    /// The arena's first address.
    start: usize,
    /// `buf_kva_start`: the first slot never handed out.
    next: usize,
    /// `buf_kva_end`: the arena's end.
    end: usize,
}

impl BufArena {
    /// `buf_mem_init(size)`'s reservation: `size` bytes (rounded down to whole slots) of
    /// `kernel_map`, `PROT_NONE`, at the first free address (`uvm_map` with
    /// `UVM_MAPFLAG(PROT_NONE, PROT_NONE, MAP_INHERIT_NONE, MADV_NORMAL, 0)`); `panic(9)` when
    /// the map has no room, as the C. On a machine without an MMU (the host double) no map is
    /// touched: the slots are a range of fake addresses no other arena of the process reuses
    /// (a buffer's bytes are read through the direct map there, `hal::mem::mapped`).
    pub fn reserve(size: usize) -> BufArena {
        Self::reserve_in(PMAP_NOMMU, size)
    }

    /// [`BufArena::reserve`] on a machine with (`nommu` false) or without an MMU.
    fn reserve_in(nommu: bool, size: usize) -> BufArena {
        let size = size - size % MAXPHYS;
        let start = if nommu {
            NOMMU_ARENAS.fetch_add(size.max(MAXPHYS), Ordering::Relaxed)
        } else {
            let mut start = kernel_map().min_offset();
            let flags = uvm_mapflag(PROT_NONE, PROT_NONE, MAP_INHERIT_NONE, MADV_NORMAL, 0);
            if uvm_map(
                kernel_map(),
                &mut start,
                size,
                None,
                UVM_UNKNOWN_OFFSET,
                PAGE_SIZE,
                flags,
            )
            .is_err()
            {
                kpanic(format_args!("buf_mem_init: can't reserve VM for buffers"));
            }
            start
        };
        BufArena {
            start,
            next: start,
            end: start + size,
        }
    }

    /// `kvaslots`: the slots the arena holds.
    pub fn slots(&self) -> usize {
        (self.end - self.start) / MAXPHYS
    }

    /// The next fresh slot (`buf_kva_start < buf_kva_end`: `va = buf_kva_start; buf_kva_start
    /// += MAXPHYS`), `None` once every slot was handed out.
    pub fn take(&mut self) -> Option<BufSlot> {
        if self.next >= self.end {
            return None;
        }
        let va = self.next;
        self.next += MAXPHYS;
        Some(BufSlot { va: Vaddr::new(va) })
    }

    /// `buf_unmap`'s `pmap_kremove`: the view a [`BufSlot::map`] of this arena made is dropped
    /// (its frames' claims given up, its entries removed) and its slot given back for the next
    /// buffer. Panics on a view that is not at one of this arena's slots.
    pub fn unmap(&self, v: MappedBytes<'static>) -> BufSlot {
        let va = v.va().as_usize();
        if va < self.start || va >= self.end || !(va - self.start).is_multiple_of(MAXPHYS) {
            kpanic(format_args!(
                "buf_unmap: the window at {va:#x} is not a buffer slot"
            ));
        }
        drop(v);
        BufSlot { va: Vaddr::new(va) }
    }
}

/// One `MAXPHYS` slot of a [`BufArena`]: owned, not `Clone`, so one buffer maps it at a time.
pub struct BufSlot {
    va: Vaddr,
}

impl BufSlot {
    /// The slot's first address.
    pub fn va(&self) -> Vaddr {
        self.va
    }

    /// `buf_map`'s loop: the buffer's busy pages `frames` (at most `MAXPHYS` bytes) entered at
    /// the slot, unmanaged and read-write (`pmap_kenter_pa`: `hal::vm::pmap::KernelMapper::
    /// kenter_frames`, which claims each frame for the view); the view's drop, or
    /// [`BufArena::unmap`], removes them. Panics on more pages than a slot holds.
    pub fn map(self, frames: &[Paddr]) -> MappedBytes<'static> {
        if frames.len() * PAGE_SIZE > MAXPHYS {
            kpanic(format_args!(
                "buf_map: {} pages in a slot of {MAXPHYS:#x} bytes",
                frames.len()
            ));
        }
        token().kenter_frames(self.va, frames)
    }
}

/// physio's window over a user buffer (`vm_machdep.c`'s `vmapbuf`, `vunmapbuf`): the pinned
/// user pages of a range entered in `phys_map`'s space, unmanaged and read-write, so a
/// driver's transfer reaches them by kernel address (`b_data`). It gives the address, never
/// a slice: the bytes are shared with user space, which may write them meanwhile (the C's
/// semantics). The drop removes the entries and gives the space back. Only `vm::glue`'s
/// `DeviceLock` makes one, over the pages it pinned, borrowing it (`'l`), so the window is gone
/// before the pages may be.
pub struct PhysWindow<'l> {
    /// The window's first address (page-aligned).
    va: Vaddr,
    /// Its length (whole pages).
    len: usize,
    /// Whether the window is `phys_map` space this value entered (false without an MMU: the
    /// user address itself, the host's `vmapbuf`).
    mapped: bool,
    /// The mode its space came from (`kv_physwait`), for the drop's `km_free`.
    kv: &'static KmemVaMode,
    _lock: PhantomData<&'l ()>,
}

impl<'l> PhysWindow<'l> {
    /// `vmapbuf`'s work over the user range at `start` (page-aligned), whose pages, `frames`,
    /// the caller pinned: `km_alloc(len, &kv_physwait, &kp_none, &kd_waitok)` for the window
    /// (it waits for `phys_map` space; only a broken map fails, `panic(9)`), then each frame
    /// entered with `pmap_kenter_pa(PROT_READ | PROT_WRITE)`. Without an MMU, the user address
    /// itself (the host's `vmapbuf`).
    pub(super) fn map(start: usize, frames: &[Paddr]) -> PhysWindow<'l> {
        Self::map_in(PMAP_NOMMU, &KV_PHYSWAIT, start, frames)
    }

    /// [`PhysWindow::map`] on a machine with (`nommu` false) or without an MMU, the window's
    /// space from `kv` (`kv_physwait`; the tests' maps).
    fn map_in(
        nommu: bool,
        kv: &'static KmemVaMode,
        start: usize,
        frames: &[Paddr],
    ) -> PhysWindow<'l> {
        kassert!(start.is_multiple_of(PAGE_SIZE) && !frames.is_empty());
        let len = frames.len() * PAGE_SIZE;
        if nommu {
            return PhysWindow {
                va: Vaddr::new(start),
                len,
                mapped: false,
                kv,
                _lock: PhantomData,
            };
        }
        // kv_physwait waits for space and kp_none allocates no pages: only a broken map fails.
        let Ok(va) = map_va(len, kv, &KP_NONE, &KD_WAITOK) else {
            kpanic(format_args!("vmapbuf: no space in phys_map"));
        };
        // Nothing is mapped where the window was just allocated (the TLB is flushed when the
        // mapping is removed).
        for (i, pa) in frames.iter().enumerate() {
            let at = Vaddr::new(va.as_usize() + i * PAGE_SIZE);
            token().kenter(at, *pa, PROT_READ | PROT_WRITE);
        }
        PhysWindow {
            va,
            len,
            mapped: true,
            kv,
            _lock: PhantomData,
        }
    }

    /// The window's first address: the kernel address of the range's first page.
    pub fn va(&self) -> Vaddr {
        self.va
    }

    /// The window's length.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the window is empty (never: a range holds a page at least).
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for PhysWindow<'_> {
    /// `vunmapbuf`: `pmap_kremove` of the window, then `km_free(kv_physwait, kp_none)`, which
    /// wakes a waiter for `phys_map` space.
    fn drop(&mut self) {
        if self.mapped {
            token().kremove(self.va, Vsize::new(self.len));
            free_in(false, self.va, self.len, self.kv, &KP_NONE);
        }
    }
}

/// The next fake address of a [`BufArena`] on a machine without an MMU (the host double): a
/// range below the host's kernel maps that no arena of the process reuses (a test leaks its
/// cache's views when it resets the memory, and their host pmap entries stay).
static NOMMU_ARENAS: AtomicUsize = AtomicUsize::new(0xffff_6000_0000_0000);

/// `uvm_pglistfree` of the pages behind `frames`, panicking with `who`'s message (the C's) at
/// the first frame no page describes, before any page goes back.
fn free_frames(who: &str, frames: impl Iterator<Item = Paddr>) {
    let pgl = Pglist::new();
    for pa in frames {
        match PHYS_TO_VM_PAGE(pa) {
            Some(pg) => pgl.insert_tail(pg),
            None => kpanic(format_args!("{who}: unmanaged page {:#x}", pa.as_usize())),
        }
    }
    uvm_pglistfree(&pgl);
}

/// Adopts the kernel map's token from the boot glue's `pmap_bootstrap` (once, on the boot
/// CPU, before anything maps); a second token is handed back.
pub fn adopt_mapper(m: KernelMapper) -> Result<(), KernelMapper> {
    MAPPER.set(m)
}

/// The kernel map's token (also the pager's, for its window: `vm::pager::uvm_pagermapin`);
/// panics before [`adopt_mapper`]. On the host, where nothing boots,
/// whoever reaches a path that maps (the map path, `km_free`'s wired path,
/// [`uvm_km_pgremove_intrsafe`], the fault handler's
/// `pmap_enter` on `kernel_map`, `kernel::vm::fault`) has bootstrapped the pmap first: the
/// tests in their set-up (`testutil::pmap_boot`).
///
/// The holders keep the token's contract (`hal::mem::mapped`): no live pager window is overlaid.
/// The fault handler enters pages only at addresses of an entry with an amap or an object, and
/// a pager window lies in space `km_alloc` reserved with neither (`kv_any`, `kp_none`: the
/// pager segments), so a fault on a window's address is case 0 and fails with `EFAULT` before
/// any `pmap_enter`.
fn token() -> &'static KernelMapper {
    match MAPPER.get() {
        Some(m) => m,
        None => kpanic(format_args!(
            "pmap: the kernel pmap used before pmap_bootstrap"
        )),
    }
}

/// The kernel map's token as the other modules of `kernel::vm` reach it: the fault's
/// `pmap_enter` on `kernel_map` and the pager's windows (`map_direct`, `map_frames`). Every way
/// in but [`KernelMapper::foreign_window`], which only this module calls, over an
/// [`Extracted`] range ([`foreign_window`]): no other caller can name a window's range.
/// Panics before [`adopt_mapper`].
pub(super) fn mapper() -> VmMapper {
    VmMapper(token())
}

/// The timekeep page's kernel view at `va` (`hal::vm::pmap::KernelMapper::timekeep_view`): for
/// `kernel::time::tc::timekeep_object`, which made `va` the kernel map's wired, never-unmapped
/// mapping of the timekeep object; `hal` checks the page is managed and wired, claims its
/// frame for good and makes the view once per boot (`None` otherwise).
pub(crate) fn timekeep_view(va: Vaddr) -> Option<&'static sysdefs::time::timetc::TimekeepAtomic> {
    token().timekeep_view(va)
}

/// `uvm_km_init`'s bounds of the kernel map: the first address past its bootstrap reservation
/// and its end (see the module's deviations).
pub fn set_bounds(start: Vaddr, end: Vaddr) {
    KERNEL_MAP_MIN.store(start.as_usize(), Ordering::Relaxed);
    KERNEL_MAP_MAX.store(end.as_usize(), Ordering::Relaxed);
}

/// The first kernel virtual address past the bootstrap reservation of `uvm_km_init` (see the
/// module's deviations).
pub fn kernel_map_min() -> Vaddr {
    Vaddr::new(KERNEL_MAP_MIN.load(Ordering::Relaxed))
}

/// `vm_map_max(kernel_map)`: the end of kernel virtual space.
pub fn kernel_map_max() -> Vaddr {
    Vaddr::new(KERNEL_MAP_MAX.load(Ordering::Relaxed))
}

/// The slot of the kernel map `which` names; `None` for the single page mode, which has none.
fn slot_of(which: KvMap) -> Option<&'static OnceStatic<&'static VmMap>> {
    match which {
        KvMap::Kernel => Some(&KERNEL_MAP),
        KvMap::Kmem => Some(&KMEM_MAP),
        KvMap::Exec => Some(&EXEC_MAP),
        KvMap::Phys => Some(&PHYS_MAP),
        KvMap::None => None,
    }
}

/// Sets the kernel map `which` names, once: `kernel_map` (`uvm_km_init`), `kmem_map`
/// (`kmeminit`'s `uvm_km_suballoc`), `exec_map` and `phys_map` (the machine's
/// `cpu_startup`). The C assigns a global pointer; a second set keeps the first and names the
/// map, and `KvMap::None` (the single page mode) has no map to set: both panic, as only a
/// broken boot path can reach them.
pub fn install_submap(which: KvMap, map: &'static VmMap) {
    let Some(slot) = slot_of(which) else {
        kpanic(format_args!(
            "install_submap: the single page mode has no map"
        ));
    };
    if slot.set(map).is_err() {
        kpanic(format_args!("install_submap: {which:?} set twice"));
    }
}

/// The kernel map `which` names, if it is set yet.
pub fn map_of(which: KvMap) -> Option<&'static VmMap> {
    slot_of(which).and_then(|slot| slot.get().copied())
}

/// The kernel map `which` names, for a caller that needs it; panics (with `who`) before it
/// is set, which only a broken boot order can hit.
fn map_for(who: &str, which: KvMap) -> &'static VmMap {
    match map_of(which) {
        Some(map) => map,
        None => kpanic(format_args!(
            "{who}: {which:?} map used before it is set up"
        )),
    }
}

/// `kernel_map`: the kernel's map; panics before `uvm_km_init`.
pub fn kernel_map() -> &'static VmMap {
    map_for("kernel_map", KvMap::Kernel)
}

/// `kmem_map`: the submap `malloc(9)` allocates from; panics before `kmeminit`.
pub fn kmem_map() -> &'static VmMap {
    map_for("kmem_map", KvMap::Kmem)
}

/// `exec_map`: the submap `exec` copies its arguments through; panics before `cpu_startup`.
pub fn exec_map() -> &'static VmMap {
    map_for("exec_map", KvMap::Exec)
}

/// `phys_map`: the submap `vmapbuf` maps physio buffers in; panics before `cpu_startup`.
pub fn phys_map() -> &'static VmMap {
    map_for("phys_map", KvMap::Phys)
}

/// `map == kernel_map`: whether `map` is the kernel map (false before `uvm_km_init`, as the
/// C's null `kernel_map` compares).
pub fn is_kernel_map(map: &VmMap) -> bool {
    map_of(KvMap::Kernel).is_some_and(|k| core::ptr::eq(k, map))
}

/// `uvm_map_extract(src, start, len, &kva, flags)` as a value: the pages of `[start, start +
/// len)` of `src`, mapped in `kernel_map` at the address the extract chose, wrapped in the
/// only window that may copy through them ([`KernelWindow`]); its drop unmaps them. The one
/// way to an [`Extracted`]: the range is the extract's result, never a caller's number.
pub fn uvm_map_extract_window(
    src: &VmMap,
    start: usize,
    len: usize,
    flags: i32,
) -> Result<KernelWindow, Errno> {
    let kva = uvm_map_extract(src, start, len, flags)?;
    Ok(foreign_window(Extracted {
        va: Vaddr::new(kva),
        len,
    }))
}

/// The window onto an extracted range, minted by the kernel map's token: the window
/// consumes the range, so it is the range's only window, and the range is unmapped only
/// after the window is gone (the token's contract, `hal::vm::pmap::KernelMapper::foreign_window`).
pub fn foreign_window(range: Extracted) -> KernelWindow {
    let window = token().foreign_window(range.va, range.len);
    KernelWindow { window, range }
}

/// A range of `kernel_map` that maps a memory object's pages (tmpfs's aobj, `tmpfs_uiomove`'s
/// and `tmpfs_zeropg`'s `uvm_map(kernel_map, &va, len, uobj, off, ..)`), and the one window
/// that copies through it: made only by [`uvm_map_object_window`], given back once, by its
/// drop (`uvm_unmap(kernel_map, va, va + len)`, which detaches the object reference the map
/// entry holds). No slice of the range is ever made: a user mapping of the same object may
/// write its pages meanwhile, and a page faults in on first touch (`uvm_fault(kernel_map)`)
/// or is `EFAULT`; every access is a copy through [`ObjectWindow::window`].
pub struct ObjectWindow {
    window: ForeignWindow<'static>,
    va: Vaddr,
    len: usize,
}

impl ObjectWindow {
    /// The window: `read_at`/`write_at` and the raw legs to a uio's iovecs, within the range.
    pub fn window(&self) -> &ForeignWindow<'static> {
        &self.window
    }

    /// The range's first kernel address.
    pub fn va(&self) -> Vaddr {
        self.va
    }

    /// The range's length.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether the range is empty.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
}

impl Drop for ObjectWindow {
    fn drop(&mut self) {
        // The window cannot be copied through any more (`&mut self`); the range goes.
        let va = self.va.as_usize();
        uvm_unmap(kernel_map(), va, va + self.len);
    }
}

/// `uvm_map(kernel_map, &va, len, uobj, uoffset, 0, UVM_MAPFLAG(PROT_READ | PROT_WRITE,
/// PROT_READ | PROT_WRITE, MAP_INHERIT_NONE, adv, 0))` as a value: `len` bytes (whole pages)
/// of the anonymous object `aobj` from `uoffset`, mapped in `kernel_map` at the address the
/// map chose, wrapped in the only window that may copy through them ([`ObjectWindow`]); its
/// drop unmaps them. The map entry takes the object reference the caller made for it
/// (`uao_reference` before, as the C's tmpfs); on an error none is taken and the caller gives
/// its own back (`uao_detach`). The one way to an object's window: the range is the map's
/// result, never a caller's number.
///
/// The object is a pool item's aobj not marked as viewed by `hal` (`PoolArc<Aobj>`, the C
/// maps only `tn_uobj`, tmpfs_subr.c:1250, :1275), whose pages hold no Rust object: never the
/// kernel object, a `static` (`ObjRef::Kernel`) whose pages back `KmBuf::alloc_pageable`'s
/// slices, which no `PoolArc<Aobj>` names (review 1's B1), and never an aobj marked
/// `UAO_FLAG_HALVIEW` (the timekeep page, `hal`'s `TimekeepAtomic`), which is `panic(9)`: an
/// invariant of the kernel no userland path reaches (the closing review's F1).
pub fn uvm_map_object_window(
    aobj: PoolArc<Aobj>,
    uoffset: Voff,
    len: usize,
    adv: i32,
) -> Result<ObjectWindow, Errno> {
    if aobj.is_hal_viewed() {
        kpanic(format_args!(
            "uvm_map_object_window: an aobj hal views (UAO_FLAG_HALVIEW)"
        ));
    }
    let mut va = 0usize;
    uvm_map(
        kernel_map(),
        &mut va,
        len,
        Some(ObjRef::Aobj(aobj)),
        uoffset,
        0,
        uvm_mapflag(
            PROT_READ | PROT_WRITE,
            PROT_READ | PROT_WRITE,
            MAP_INHERIT_NONE,
            adv,
            0,
        ),
    )?;
    let va = Vaddr::new(va);
    Ok(ObjectWindow {
        window: token().foreign_window(va, len),
        va,
        len,
    })
}

/// `uvm_km_init`: init kernel maps and objects to reflect reality (i.e. KVM already
/// allocated for text, data, bss, and static data structures).
///
/// - KVM is defined by `[base.. base + VM_KERNEL_SPACE_SIZE]`. we assume that
///   `[base -> start]` has already been allocated and that "end" is the end of the kernel
///   image span.
pub fn uvm_km_init(base: Vaddr, start: Vaddr, end: Vaddr) {
    // kernel_object: for pageable anonymous kernel memory (the kernel's aobj keeps it:
    // vm::aobj::kernel_object()).
    if uao_init().is_err()
        || uao_create(Vsize::new(VM_KERNEL_SPACE_SIZE), UAO_FLAG_KERNOBJ).is_none()
    {
        kpanic(format_args!("uvm_km_init: no kernel object"));
    }

    // init the map and reserve already allocated kernel space before installing.
    // KVA_GUARDPAGES is not configured.
    uvm_map_setup(
        &KERNEL_MAP_STORE,
        PmapRef::Kernel,
        base.as_usize(),
        end.as_usize(),
        VM_MAP_PAGEABLE,
    );
    let mut reserve = base.as_usize();
    if base != start
        && uvm_map(
            &KERNEL_MAP_STORE,
            &mut reserve,
            start.as_usize() - base.as_usize(),
            None,
            UVM_UNKNOWN_OFFSET,
            0,
            uvm_mapflag(
                PROT_READ | PROT_WRITE,
                PROT_READ | PROT_WRITE,
                MAP_INHERIT_NONE,
                MADV_RANDOM,
                UVM_FLAG_FIXED,
            ),
        )
        .is_err()
    {
        kpanic(format_args!(
            "uvm_km_init: could not reserve space for kernel"
        ));
    }

    install_submap(KvMap::Kernel, &KERNEL_MAP_STORE);
    set_bounds(start, end);

    // __HAVE_PMAP_DIRECT: no uvm_km_pages.mtx.
}

/// `uvm_km_suballoc`: allocate a submap in the kernel map. once a submap is allocated all
/// references to that area of VM must go through it. this allows the locking of VAs in
/// kernel_map to be broken up into regions.
///
/// - if `fixed` is true, `*min` specifies where the region described by the submap must
///   start
/// - if submap is given we use that as the submap, otherwise we alloc a new map
pub fn uvm_km_suballoc(
    map: &VmMap,
    min: &mut usize,
    max: &mut usize,
    size: usize,
    flags: i32,
    fixed: bool,
    submap: Option<&'static VmMap>,
) -> &'static VmMap {
    let mapflags = UVM_FLAG_NOMERGE | if fixed { UVM_FLAG_FIXED } else { 0 };

    let size = round_page(size); // round up to pagesize

    // first allocate a blank spot in the parent map
    if uvm_map(
        map,
        min,
        size,
        None,
        UVM_UNKNOWN_OFFSET,
        0,
        uvm_mapflag(
            PROT_READ | PROT_WRITE,
            PROT_READ | PROT_WRITE,
            MAP_INHERIT_NONE,
            MADV_RANDOM,
            mapflags,
        ),
    )
    .is_err()
    {
        kpanic(format_args!(
            "uvm_km_suballoc: unable to allocate space in parent map"
        ));
    }

    // set VM bounds (min is filled in by uvm_map)
    *max = *min + size;

    // add references to pmap and create or init the submap
    let pmap = map.pmap().clone();
    let submap = match submap {
        None => uvm_map_create(pmap, *min, *max, flags),
        Some(submap) => {
            uvm_map_setup(submap, pmap, *min, *max, flags);
            submap
        }
    };

    // now let uvm_map_submap plug in it...
    if uvm_map_submap(map, *min, *max, submap).is_err() {
        kpanic(format_args!("uvm_km_suballoc: submap allocation failed"));
    }

    submap
}

/// `uvm_km_pgremove`: remove pages from a kernel uvm_object.
///
/// - when you unmap a part of anonymous kernel memory you want to toss the pages right
///   away. (this gets called from uvm_unmap_...).
///
/// `w` is the write witness of `uobj`'s lock (the C's `KASSERT(rw_write_held(
/// uobj->vmobjlock))` as a parameter: a witness of another lock panics); a busy page is
/// waited for asleep on it with that lock released and taken again (`uvm_pagewait` then
/// `rw_enter(RW_WRITE)`), `"km_pgrm"`, `PVM`.
///
/// The walk is by offset, as the C's: only the kernel chooses the range, exec(2)'s argument
/// buffer (`NCARGS`) and a pipe's buffer (`BIG_PIPE_SIZE` at most) being its pageable memory.
pub fn uvm_km_pgremove(uobj: &ObjRef, w: &mut WriteWitness<'_>, startva: Vaddr, endva: Vaddr) {
    let base = kernel_map().min_offset();
    let start = (startva.as_usize() - base) as Voff;
    let end = (endva.as_usize() - base) as Voff;
    let mut swpgonlydelta = 0;

    let Some(aobj) = uobj.aobj() else {
        kpanic(format_args!("uvm_km_pgremove: not an aobj"));
    };
    if w.lock_id() != uobj.lock().id() {
        kpanic(format_args!("uvm_km_pgremove: a witness of another lock"));
    }

    token().remove(startva, endva);
    let mut curoff = start;
    while curoff < end {
        let pp = uvm_pagelookup(&**uobj, curoff);
        if let Some(pg) = pp.filter(|pg| pg.flags() & PG_BUSY != 0) {
            pg.set_bits(PG_WANTED);
            let _ = w.sleep_nsec(pg.chan(), PVM, "km_pgrm", INFSLP);
            continue; // loop back to us
        }

        // free the swap slot, then the page
        let slot = uao_dropswap(aobj, w, (curoff >> PAGE_SHIFT) as i32);

        match pp {
            Some(pg) => uvm_pagefree(pg, Owner::Object(&**uobj)),
            None if slot != 0 => swpgonlydelta += 1,
            None => {}
        }
        curoff += PAGE_SIZE as Voff;
    }

    if swpgonlydelta > 0 {
        kassert!(UVMEXP.swpgonly.load(Ordering::Relaxed) >= swpgonlydelta);
        UVMEXP.swpgonly.fetch_sub(swpgonlydelta, Ordering::Relaxed);
    }
}

/// `uvm_km_pgremove_intrsafe`: like `uvm_km_pgremove()`, but for "intrsafe" objects.
///
/// - when you unmap a part of anonymous kernel memory you want to toss the pages right
///   away. (this gets called from uvm_unmap_...).
/// - none of the pages will ever be busy, and none of them will ever be on the active or
///   inactive queues (because these objects are never allowed to "page").
///
/// The walk is by page, as the C's: the ranges are the kernel's own, with a page at each.
pub fn uvm_km_pgremove_intrsafe(start: Vaddr, end: Vaddr) {
    let mut va = start.as_usize();
    while va < end.as_usize() {
        if let Some(pa) = hal::vm::pmap::kernel().extract(Vaddr::new(va)) {
            match PHYS_TO_VM_PAGE(pa) {
                Some(pg) => uvm_pagefree(pg, Owner::None),
                None => kpanic(format_args!("uvm_km_pgremove_intrsafe: no page")),
            }
        }
        va += PAGE_SIZE;
    }
    token().kremove(start, Vsize::new(end.as_usize() - start.as_usize()));
}

/// `km_alloc`: allocate `sz` bytes of kernel memory with the given virtual, physical and
/// dynamic modes; its kernel virtual address, `None` when there is none (or before
/// [`install`]).
pub fn km_alloc(sz: usize, kv: &KmemVaMode, kp: &KmemPaMode, kd: &KmemDynMode) -> Option<Vaddr> {
    alloc_in(PMAP_NOMMU, sz, kv, kp, kd)
}

/// [`km_alloc`] on a machine with (`nommu` false) or without an MMU.
fn alloc_in(
    nommu: bool,
    sz: usize,
    kv: &KmemVaMode,
    kp: &KmemPaMode,
    kd: &KmemDynMode,
) -> Option<Vaddr> {
    kassert!(sz == round_page(sz));

    if kp.kp_nomem || kp.kp_pageable {
        if nommu {
            // Kernel virtual space without memory, or pageable memory, means nothing without
            // an MMU (the host double; module deviations).
            let _ = unported!("km_alloc: kp_nomem/kp_pageable on a machine without an MMU");
            return None;
        }
        return map_va(sz, kv, kp, kd).ok();
    }

    let mut pla_flags = if kd.kd_waitok {
        UVM_PLA_WAITOK
    } else {
        UVM_PLA_NOWAIT
    };
    pla_flags |= UVM_PLA_TRYCONTIG;
    if kp.kp_zero {
        pla_flags |= UVM_PLA_ZERO;
    }
    let mut pla_align = kp.kp_align.as_usize();
    if HAVE_PMAP_DIRECT && pla_align < kv.kv_align {
        pla_align = kv.kv_align;
    }
    let mut pla_maxseg = kp.kp_maxseg;
    if pla_maxseg == 0 {
        pla_maxseg = (sz / PAGE_SIZE) as i32;
    }
    if nommu {
        // No MMU (the host double): the direct map must serve, so one segment.
        pla_maxseg = 1;
    }

    let pgl = Pglist::new();
    uvm_pglistalloc(
        sz,
        kp.kp_constraint.ucr_low,
        kp.kp_constraint.ucr_high,
        Paddr::new(pla_align),
        kp.kp_boundary,
        &pgl,
        pla_maxseg,
        pla_flags,
    )
    .ok()?;

    // __HAVE_PMAP_DIRECT: only use direct mappings for single page or single segment
    // allocations.
    if HAVE_PMAP_DIRECT && (kv.kv_singlepage || kp.kp_maxseg == 1 || nommu) {
        let first = pgl
            .first()
            .map(|pg| hal::vm::pmap::direct_map(pg.phys_addr()));
        // The pages are the caller's now: off this function's list.
        while pgl.pop_head().is_some() {}
        return first;
    }

    let Ok(sva) = map_va(sz, kv, kp, kd) else {
        uvm_pglistfree(&pgl);
        return None;
    };
    let prot: VmProt = PROT_READ | PROT_WRITE;
    let mut va = sva;
    while let Some(pg) = pgl.pop_head() {
        let pa = pg.phys_addr();
        if kp.kp_pageable {
            // Never reached: pageable memory takes no pages here (it is faulted in from the
            // kernel object), as in the C.
            let _ = token().enter(va, pa, prot, prot | PMAP_WIRED);
        } else {
            token().kenter(va, pa, prot);
        }
        va = Vaddr::new(va.as_usize() + PAGE_SIZE);
    }
    Some(sva)
}

/// `km_alloc`'s `alloc_va`: virtual space of `sz` bytes in the mode's map, sleeping for it on
/// the map under `kv_wait` with `kd_waitok`.
fn map_va(sz: usize, kv: &KmemVaMode, kp: &KmemPaMode, kd: &KmemDynMode) -> Result<Vaddr, Errno> {
    let prot: VmProt = PROT_READ | PROT_WRITE;

    if kp.kp_pageable {
        kassert!(kp.kp_object);
        kassert!(!kv.kv_singlepage);
    } else {
        kassert!(!kp.kp_object);
    }

    if kv.kv_singlepage {
        kassert!(sz == PAGE_SIZE);
        // __HAVE_PMAP_DIRECT on both machines: the single-page allocator is not compiled
        // (module deviations).
        kpanic(format_args!("km_alloc: DIRECT single page"));
    }

    let mapflags = if kd.kd_trylock { UVM_FLAG_TRYLOCK } else { 0 };
    loop {
        // try_map:
        match kv_map_alloc(
            kv.kv_map,
            sz,
            kp.kp_object,
            kd.kd_prefer,
            kv.kv_align,
            uvm_mapflag(prot, prot, MAP_INHERIT_NONE, MADV_RANDOM, mapflags),
        ) {
            Ok(va) => return Ok(va),
            Err(e) => {
                if !(kv.kv_wait && kd.kd_waitok) {
                    return Err(e);
                }
                let _ = tsleep_nsec(kv_map_chan(kv.kv_map), PVM, "km_allocva", INFSLP);
            }
        }
    }
}

/// `km_free`: returns what [`km_alloc`] gave, with the same modes.
pub fn km_free(va: Vaddr, sz: usize, kv: &KmemVaMode, kp: &KmemPaMode) {
    free_in(PMAP_NOMMU, va, sz, kv, kp);
}

/// [`km_free`] on a machine with (`nommu` false) or without an MMU.
fn free_in(nommu: bool, va: Vaddr, sz: usize, kv: &KmemVaMode, kp: &KmemPaMode) {
    let sva = va.as_usize();
    let eva = sva + sz;

    if !kp.kp_nomem {
        // __HAVE_PMAP_DIRECT
        if HAVE_PMAP_DIRECT && (kv.kv_singlepage || kp.kp_maxseg == 1 || nommu) {
            let frames = (sva..eva)
                .step_by(PAGE_SIZE)
                .map(|va| match hal::vm::pmap::direct_unmap(Vaddr::new(va)) {
                    Some(pa) => pa,
                    None => kpanic(format_args!("km_free: unmanaged page at {va:#x}")),
                });
            free_frames("km_free", frames);
            return;
        }

        if kp.kp_pageable {
            token().remove(Vaddr::new(sva), Vaddr::new(eva));
        } else {
            // The C's order: collect the pages, remove the mappings, then free the list (no
            // page is on a free list while it is still mapped).
            let pgl = Pglist::new();
            for va in (sva..eva).step_by(PAGE_SIZE) {
                if let Some(pa) = hal::vm::pmap::kernel().extract(Vaddr::new(va)) {
                    match PHYS_TO_VM_PAGE(pa) {
                        Some(pg) => pgl.insert_tail(pg),
                        None => {
                            kpanic(format_args!("km_free: unmanaged page {:#x}", pa.as_usize()))
                        }
                    }
                }
            }
            token().kremove(Vaddr::new(sva), Vsize::new(sz));
            uvm_pglistfree(&pgl);
        }
    }
    // free_va:
    kv_map_free(kv.kv_map, Vaddr::new(sva), Vaddr::new(eva));
    if kv.kv_wait {
        wakeup(kv_map_chan(kv.kv_map));
    }
}

/// The C's physical-page mode of a [`KmBuf`](hal::mem::kmbuf::KmBuf)'s kind.
fn kp_of(kind: PageKind) -> &'static KmemPaMode {
    match kind {
        PageKind::Pageable => &KP_PAGEABLE,
        PageKind::Wired => &KP_ZERO,
    }
}

/// `hal::mem::kmbuf::KmBuf`'s pages: `km_alloc`/`km_free` with `&kv_any`.
struct KmPageMemory;

// The provider's contract (`hal::mem::kmbuf::PageMemory`): a block `km_alloc` returns is fresh
// kernel memory of `len` bytes, zeroed (`kp_zero`, or `kp_pageable`'s zero-fill faults),
// page-aligned, which nothing else references until `free` hands it to `km_free` with the
// same modes.
impl PageMemory for KmPageMemory {
    fn alloc(&self, len: usize, kind: PageKind, wait: bool) -> Option<(NonNull<u8>, usize)> {
        let kd = if wait { &KD_WAITOK } else { &KD_NOWAIT };
        let va = km_alloc(len, &KV_ANY, kp_of(kind), kd)?;
        let p = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(va.as_usize()))?;
        Some((p, len))
    }

    fn free(&self, ptr: NonNull<u8>, len: usize, kind: PageKind) {
        km_free(Vaddr::new(ptr.as_ptr().addr()), len, &KV_ANY, kp_of(kind));
    }

    fn page_size(&self) -> usize {
        PAGE_SIZE
    }
}

static KM_PAGE_MEMORY: KmPageMemory = KmPageMemory;

/// `kv_exec` (`kern_exec.c`): exec's argument buffers, from `exec_map`, waiting for space.
static KV_EXEC: KmemVaMode = KmemVaMode {
    kv_map: KvMap::Exec,
    kv_align: 0,
    kv_wait: true,
    kv_singlepage: false,
};

/// `hal::mem::kmbuf::KmBuf`'s pages from `exec_map`: `km_alloc`/`km_free` with `&kv_exec`.
struct KmExecMemory;

// The provider's contract (`hal::mem::kmbuf::PageMemory`), as `KmPageMemory`'s: a block is fresh,
// zeroed, page-aligned kernel memory of a submap nothing else references until `free`.
impl PageMemory for KmExecMemory {
    fn alloc(&self, len: usize, kind: PageKind, wait: bool) -> Option<(NonNull<u8>, usize)> {
        let kd = if wait { &KD_WAITOK } else { &KD_NOWAIT };
        let va = km_alloc(len, &KV_EXEC, kp_of(kind), kd)?;
        let p = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(va.as_usize()))?;
        Some((p, len))
    }

    fn free(&self, ptr: NonNull<u8>, len: usize, kind: PageKind) {
        km_free(Vaddr::new(ptr.as_ptr().addr()), len, &KV_EXEC, kp_of(kind));
    }

    fn page_size(&self) -> usize {
        PAGE_SIZE
    }
}

static KM_EXEC_MEMORY: KmExecMemory = KmExecMemory;

/// `hal::mem::kmbuf::KmBuf`'s wired pages within the machine's DMA range (`dma_constraint`, the
/// `kp_dma_zero` mode): `uvm_vslock_device`'s bounce buffer.
struct KmDmaMemory;

impl KmDmaMemory {
    /// `kp_dma_zero` over the machine's `dma_constraint` (`vm::init::machine()`).
    fn kp() -> KmemPaMode {
        KmemPaMode {
            kp_zero: true,
            ..pa_mode(super::init::machine().dma_constraint)
        }
    }
}

// The provider's contract (`hal::mem::kmbuf::PageMemory`), as `KmPageMemory`'s: a block is fresh,
// zeroed, page-aligned kernel memory nothing else references until `free`. Only wired
// blocks: a pageable one has no physical range to keep to.
impl PageMemory for KmDmaMemory {
    fn alloc(&self, len: usize, kind: PageKind, wait: bool) -> Option<(NonNull<u8>, usize)> {
        if kind != PageKind::Wired {
            return None;
        }
        let va = dma_alloc_in(PMAP_NOMMU, len, &Self::kp(), wait)?;
        let p = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(va.as_usize()))?;
        Some((p, len))
    }

    fn free(&self, ptr: NonNull<u8>, len: usize, _kind: PageKind) {
        km_free(Vaddr::new(ptr.as_ptr().addr()), len, &KV_ANY, &Self::kp());
    }

    fn page_size(&self) -> usize {
        PAGE_SIZE
    }
}

static KM_DMA_MEMORY: KmDmaMemory = KmDmaMemory;

/// `uvm_vslock_device`'s bounce in the C's order: the virtual space first, never waiting for
/// it (`km_alloc(sz, &kv_any, &kp_none, &kd_nowait)`: none is the C's `ENOMEM`), then the
/// pages within `kp`'s constraint (`uvm_pglistalloc(.., UVM_PLA_WAITOK)` with `wait`), each
/// entered (`pmap_kenter_pa`); with the space given back if the pages cannot be had. Zeroed
/// (`kp_zero`, the provider's contract). Without an MMU (the host double) `km_alloc` serves it
/// through the direct map.
fn dma_alloc_in(nommu: bool, sz: usize, kp: &KmemPaMode, wait: bool) -> Option<Vaddr> {
    if nommu {
        let kd = if wait { &KD_WAITOK } else { &KD_NOWAIT };
        return alloc_in(nommu, sz, &KV_ANY, kp, kd);
    }
    let sva = map_va(sz, &KV_ANY, &KP_NONE, &KD_NOWAIT).ok()?;
    let mut pla_flags = if wait { UVM_PLA_WAITOK } else { UVM_PLA_NOWAIT };
    if kp.kp_zero {
        pla_flags |= UVM_PLA_ZERO;
    }
    let pgl = Pglist::new();
    if uvm_pglistalloc(
        sz,
        kp.kp_constraint.ucr_low,
        kp.kp_constraint.ucr_high,
        Paddr::new(0),
        Paddr::new(0),
        &pgl,
        (sz / PAGE_SIZE) as i32,
        pla_flags,
    )
    .is_err()
    {
        free_in(nommu, sva, sz, &KV_ANY, &KP_NONE);
        return None;
    }
    let mut va = sva;
    while let Some(pg) = pgl.pop_head() {
        token().kenter(va, pg.phys_addr(), PROT_READ | PROT_WRITE);
        va = Vaddr::new(va.as_usize() + PAGE_SIZE);
    }
    Some(sva)
}

/// `_rs_clearseed` of both boot seeds (`hal::mem::randomdata`), whose pages the image maps
/// read-only: arm64 zeroes them through the direct map; amd64, whose direct map has them read-only
/// too, through a page of kernel space, as the C.
pub fn clear_boot_seeds() {
    #[cfg(not(all(target_os = "none", target_arch = "x86_64")))]
    hal::mem::randomdata::clear_seeds();
    #[cfg(all(target_os = "none", target_arch = "x86_64"))]
    {
        let Some(va) = km_alloc(PAGE_SIZE, &KV_ANY, &KP_NONE, &KD_WAITOK) else {
            kpanic(format_args!("_rs_clearseed"));
        };
        token().clear_seeds(va);
        km_free(va, PAGE_SIZE, &KV_ANY, &KP_NONE);
    }
}

/// `pmap_prealloc_lowmem_ptps`: the page tables of the first 2 MB, in the three free pages from
/// `pages` on, below 640 KB, and the two after them where the other processors start (`mptramp.S`),
/// which go through those tables. The boot's
/// one caller, amd64's `init_x86_64`, gives nobody else those pages.
#[cfg(all(target_os = "none", target_arch = "x86_64"))]
pub fn prealloc_lowmem_ptps(pages: Paddr) {
    token().prealloc_lowmem_ptps(pages);
}

/// The self-check's window (feature `qemu`, `kernel::dev::arm64::cpu`): a page of
/// `kernel_map` with nothing mapped (`km_alloc(PAGE_SIZE, &kv_any, &kp_none, &kd_waitok)`)
/// that `hal` maps, through the token, to `old`'s page and on `remap` to `new`'s (two pages
/// that live for ever, `KmBuf::leak_slice`); `None` when there is no space or `hal` refuses
/// the pages. The window's space is never given back (a boot-time test, as LZ's).
#[cfg(all(feature = "qemu", target_os = "none"))]
pub fn tlb_window(
    old: &'static [core::sync::atomic::AtomicU32],
    new: &'static [core::sync::atomic::AtomicU32],
) -> Option<hal::cpu::qemu::TlbWindow> {
    let va = km_alloc(PAGE_SIZE, &KV_ANY, &KP_NONE, &KD_WAITOK)?;
    hal::cpu::qemu::TlbWindow::new(token(), va, old, new)
}

/// [`tlb_window`] at the address of `was`, which is unmapped first: a check of many rounds takes one page
/// of space.
#[cfg(all(feature = "qemu", target_os = "none", target_arch = "x86_64"))]
pub fn tlb_window_again(
    was: hal::cpu::qemu::TlbWindow,
    old: &'static [core::sync::atomic::AtomicU32],
    new: &'static [core::sync::atomic::AtomicU32],
) -> Option<hal::cpu::qemu::TlbWindow> {
    let va = was.va();
    drop(was);
    hal::cpu::qemu::TlbWindow::new(token(), va, old, new)
}

/// `bus_space_map`'s body (`generic_space_map`, from `pmap_bootstrap` on: the early console's
/// mapping too, the C's `pmap_bootstrap_bs_map`): the whole pages that hold
/// `[pa, pa + size)` entered as device memory of type `cache` at kernel virtual space of the
/// token's own, and the block as a value. The space is the next of the device window
/// (`KernelMapper::device_va`, LZ's `vmmap`; past it, until uvm takes the kernel's virtual
/// range, space stolen from `virtual_avail` as the C's `pmap_bootstrap_bs_map` steals it for
/// the early console, so a frame buffer larger than the window maps), or when that has no
/// room `km_alloc(kv_any, kp_none, kd_nowait)`, the C's for every mapping: `ENOMEM` when there
/// is none, and when nothing serves before `kernel_map` exists. `EINVAL` when
/// the range wraps, goes past the frames a page table entry can hold (`PA_LIMIT`) or is shorter
/// than `R::SIZE` (refused before any space is taken), or when
/// `hal` refuses the block (a typed one not aligned for a `u64`), the `km_alloc` space then
/// given back. `pmap_update` is nothing on both machines (the module's redesign), so it is
/// not called.
pub fn map_device<R: RegBlock>(pa: Paddr, size: usize, cache: DevCache) -> Result<Mmio<R>, Errno> {
    if size < R::SIZE {
        return Err(Errno::EINVAL);
    }
    let startpa = pa.trunc_page();
    // An empty block still takes the page it starts in (hal's `map_device`), so the space is
    // whole pages, one at least.
    let endpa = pa
        .as_usize()
        .checked_add(size.max(1))
        .and_then(|end| end.checked_next_multiple_of(PAGE_SIZE))
        .filter(|&end| end <= PA_LIMIT)
        .ok_or(Errno::EINVAL)?;
    let len = endpa - startpa.as_usize();
    let off = pa.as_usize() - startpa.as_usize();
    let mapper = token();
    let (va, window) = match mapper.device_va(len) {
        Some(va) => (va, true),
        // Before `kernel_map` exists (the early console, mapped from `pmap_bootstrap` on)
        // only the window and the steal serve: `km_alloc` has no map to take the space from.
        None if map_of(KvMap::Kernel).is_none() => return Err(Errno::ENOMEM),
        None => (
            km_alloc(len, &KV_ANY, &KP_NONE, &KD_NOWAIT).ok_or(Errno::ENOMEM)?,
            false,
        ),
    };
    mapper
        .map_device::<R>(va, startpa, off, size, cache)
        .inspect_err(|_| {
            // The window's space is never given back (it is not an allocator's).
            if !window {
                km_free(va, len, &KV_ANY, &KP_NONE);
            }
        })
}

/// `bus_space_unmap`'s body (`generic_space_unmap`): the mapping removed (`pmap_kremove`) and
/// its space given back (`km_free(kv_any, kp_none)`), unless it is the device window's,
/// which is never reused.
pub fn unmap_device<R: RegBlock>(m: Mmio<R>) {
    let mapper = token();
    let (va, len) = mapper.unmap_device(m);
    if !mapper.in_device_window(va) {
        km_free(va, len, &KV_ANY, &KP_NONE);
    }
}

/// The DMA memory of a bus with no IOMMU, whose bus address is the physical address
/// (`hal::dev::dma::DmaMemory`; arm64's `_dmamem_*` of `bus_dma.c`), for a tag that keeps DMA
/// coherent or not.
struct KmBusDma {
    /// The tag's `BUS_DMA_COHERENT`.
    coherent: bool,
    /// Whether a segment that is cached is reached through the direct map (amd64's
    /// `_bus_dmamem_map`).
    direct: bool,
}

impl KmBusDma {
    /// `_dmamem_alloc_range` of one segment, then `_dmamem_map`, on a machine with (`nommu`
    /// false) or without an MMU: the pages within the request's range or `dma_constraint`
    /// (`uvm_pglistalloc(round_page(size), low, high, align, boundary, 1, flags)`, waiting or
    /// not, zeroed on `BUS_DMA_ZERO`), then `km_alloc(kv_any, kp_none)` space (`kd_trylock`
    /// under `BUS_DMA_NOWAIT`, else `kd_waitok`) with each page entered read and write,
    /// write-back or uncached as the C chooses (`BUS_DMA_COHERENT` on a tag that is not
    /// coherent, or `BUS_DMA_NOCACHE`: `pmap_kenter_pa`'s `PMAP_NOCACHE`), the pages given back
    /// when there is no space (`ENOMEM`). Without an MMU (the host double) the direct map
    /// serves, as `km_alloc`'s; and on a tag that says so, unless the request is for uncached
    /// memory.
    fn alloc_in(&self, nommu: bool, req: &DmaReq) -> Result<DmaBlock, Errno> {
        let size = round_page(req.size);
        let (low, high) = if let Some((low, high)) = req.range {
            (Paddr::new(low as usize), Paddr::new(high as usize))
        } else {
            let c = super::init::machine().dma_constraint;
            (c.ucr_low, c.ucr_high)
        };
        let mut plaflag = if req.nowait {
            UVM_PLA_NOWAIT
        } else {
            UVM_PLA_WAITOK
        };
        if req.zero {
            plaflag |= UVM_PLA_ZERO;
        }
        let pgl = Pglist::new();
        uvm_pglistalloc(
            size,
            low,
            high,
            Paddr::new(req.align),
            Paddr::new(req.boundary),
            &pgl,
            1,
            plaflag,
        )?;
        let Some(first) = pgl.first().map(super::page::VmPage::phys_addr) else {
            kpanic(format_args!("_dmamem_alloc_range: empty page list"));
        };
        let nocache = (!self.coherent && req.coherent) || req.nocache;
        let direct = nommu || (self.direct && !nocache);
        let sva = if direct {
            hal::vm::pmap::direct_map(first)
        } else {
            let kd = if req.nowait { &KD_TRYLOCK } else { &KD_WAITOK };
            let Ok(sva) = map_va(size, &KV_ANY, &KP_NONE, kd) else {
                uvm_pglistfree(&pgl);
                return Err(Errno::ENOMEM);
            };
            sva
        };
        let mut off = 0;
        while let Some(pg) = pgl.pop_head() {
            let pa = pg.phys_addr().as_usize();
            // One segment: the pages are contiguous (`nsegs` 1).
            kassert!(pa == first.as_usize() + off);
            if !direct {
                let pa = if nocache { pa | PMAP_NOCACHE } else { pa };
                token().kenter(
                    Vaddr::new(sva.as_usize() + off),
                    Paddr::new(pa),
                    PROT_READ | PROT_WRITE,
                );
            }
            off += PAGE_SIZE;
        }
        let Some(va) = NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(sva.as_usize()))
        else {
            kpanic(format_args!("_dmamem_map: no address"));
        };
        Ok(DmaBlock {
            va,
            len: size,
            seg: DmaSeg {
                addr: first.as_usize() as u64,
                len: size,
            },
            coherent: self.coherent,
            cookie: 0,
        })
    }

    /// `_dmamem_unmap` (the mappings removed, `pmap_kremove`, then the space given back,
    /// `km_free(kv_any, kp_none)`; nothing for a block of the direct map), then `_dmamem_free`
    /// (the segment's pages back to the page system, `uvm_pglistfree`).
    fn give_back(block: &DmaBlock) {
        let va = Vaddr::new(block.va.as_ptr().addr());
        if va != hal::vm::pmap::direct_map(Paddr::new(block.seg.addr as usize)) {
            token().kremove(va, Vsize::new(block.len));
            km_free(va, block.len, &KV_ANY, &KP_NONE);
        }
        let start = block.seg.addr as usize;
        let frames = (start..start + block.seg.len)
            .step_by(PAGE_SIZE)
            .map(Paddr::new);
        free_frames("_dmamem_free", frames);
    }
}

// The provider's contract (`hal::dev::dma::DmaMemory`): a block is `len` bytes of fresh kernel
// space `alloc_in` mapped onto the segment's frames alone (or their direct map), read and
// write, pages of the page system's that nothing else holds until `free` hands them back.
impl DmaMemory for KmBusDma {
    fn alloc(&self, req: &DmaReq) -> Result<DmaBlock, Errno> {
        self.alloc_in(PMAP_NOMMU, req)
    }

    fn free(&self, block: DmaBlock) {
        Self::give_back(&block);
    }
}

static KM_BUS_DMA_COHERENT: KmBusDma = KmBusDma {
    coherent: true,
    direct: false,
};
static KM_BUS_DMA: KmBusDma = KmBusDma {
    coherent: false,
    direct: false,
};
static KM_BUS_DMA_DIRECT: KmBusDma = KmBusDma {
    coherent: true,
    direct: true,
};

/// The DMA memory of a bus with no IOMMU (the bus address is the physical address), for a tag
/// that keeps DMA coherent (`BUS_DMA_COHERENT` in its `_flags`) or not: what
/// `hal::dev::dma::DmaBuf::alloc` takes, a provider passed as a value.
pub const fn bus_dma_memory(coherent: bool) -> &'static dyn DmaMemory {
    if coherent {
        &KM_BUS_DMA_COHERENT
    } else {
        &KM_BUS_DMA
    }
}

/// [`bus_dma_memory`] for a coherent tag whose cached segments are reached through the direct map
/// (amd64's `_bus_dmamem_map` of one segment): no map of the kernel's is touched, so a request that
/// may not wait can be made in a soft interrupt.
pub const fn bus_dma_memory_direct() -> &'static dyn DmaMemory {
    &KM_BUS_DMA_DIRECT
}

/// The kernel map's DMA-reachable wired pages as `KmBuf` takes them (`uvm_vslock_device`'s
/// bounce), a provider passed as a value.
pub const fn dma_memory() -> &'static dyn PageMemory {
    &KM_DMA_MEMORY
}

/// The kernel map's pages as `hal::mem::kmbuf::KmBuf` takes them: `km_alloc(&kv_any, &kp_pageable
/// or &kp_zero, &kd_waitok or &kd_nowait)`, a provider passed as a value.
pub const fn page_memory() -> &'static dyn PageMemory {
    &KM_PAGE_MEMORY
}

/// Zeroed pages for `len` bytes that a request stages in the kernel, so that no memory of a
/// process is touched while a lock is held (at least one page). `ENOMEM` when they are more than
/// half of the free ones, or there are none: a request may ask for any length, and it does not
/// take what everybody else counts on. Wired memory of the kernel map's, not `malloc(9)`'s: a
/// large one must not fill `kmem_map`.
///
/// It may sleep, but only for as long as the page daemon frees pages for it ([`make_room`]): the
/// caller holds no lock that a write to a file needs (the net lock, a vnode's).
pub(crate) fn request_pages(len: usize) -> Result<KmBuf, Errno> {
    #[cfg(not(test))]
    let (mem, free) = (page_memory(), make_room(len));
    // A test asks for any length too: of a machine with 64 MB free.
    #[cfg(test)]
    let (mem, free) = (crate::testutil::page_memory(), 0x400_0000 >> PAGE_SHIFT);
    let sz = request_size(len, free).ok_or(Errno::ENOMEM)?;
    KmBuf::alloc_wired(mem, sz, false).ok_or(Errno::ENOMEM)
}

/// How long [`make_room`] goes on.
const ROOM_NSEC: u64 = 5_000_000_000;

/// How many rounds of the page daemon that free nothing end [`make_room`].
const ROOM_IDLE: u32 = 4;

/// Has the page daemon free pages until a request for `len` bytes may have its own; how many
/// are free then.
///
/// The memory of a machine that has read files is in their pages, and a request that takes no
/// more than half of what could be free is not refused for that. Each turn is one round of the
/// daemon's, at least a hundred pages when there are any to take, and the wait ends with the
/// request served, after [`ROOM_IDLE`] rounds in a row that freed nothing, or after
/// [`ROOM_NSEC`]. The rounds are counted and not the wake-ups, since any page freed wakes; and
/// what they freed, not what is left of it, since others take pages meanwhile.
fn make_room(len: usize) -> i32 {
    let count = |c: &AtomicI32| c.load(Ordering::Relaxed);
    let mut free = count(&UVMEXP.free);
    let could = free
        .saturating_add(count(&UVMEXP.active))
        .saturating_add(count(&UVMEXP.inactive))
        .saturating_add(i32::try_from(bufpages_inact()).unwrap_or(i32::MAX));
    if request_size(len, could).is_none() {
        return free;
    }
    let end = getnsecuptime().saturating_add(ROOM_NSEC);
    let daemon = || (count(&UVMEXP.pdrevs), count(&UVMEXP.pdfreed));
    let (mut most, mut seen, mut idle) = (free, daemon(), 0);
    while request_size(len, free).is_none() && idle < ROOM_IDLE && getnsecuptime() < end {
        uvm_wait("reqpages");
        free = count(&UVMEXP.free);
        let (rounds, freed) = daemon();
        // More free than ever counts too: the buffer cache's pages, a process that ended.
        if freed != seen.1 || free > most {
            idle = 0;
        } else if rounds != seen.0 {
            idle += 1;
        }
        seen = (rounds, freed);
        most = most.max(free);
    }
    free
}

/// The whole pages for `len` bytes of a request, in bytes, when they are no more than half of the
/// `free` ones.
fn request_size(len: usize, free: i32) -> Option<usize> {
    let pages = len.div_ceil(PAGE_SIZE).max(1);
    (pages <= usize::try_from(free / 2).ok()?).then(|| pages * PAGE_SIZE)
}

/// `exec_map`'s pages as `KmBuf` takes them: `execve(2)`'s argument buffer
/// (`km_alloc(NCARGS, &kv_exec, &kp_pageable, &kd_waitok)`), a provider passed as a value.
pub const fn exec_memory() -> &'static dyn PageMemory {
    &KM_EXEC_MEMORY
}

/// `pmap_extract(pmap_kernel(), va)` for a device service that hands its device the physical
/// address of a table it built (smmu(4)'s levels, N7.11b; hal-check's D2 keeps `kernel::dev`
/// out of `hal::vm`): the frame the kernel pmap maps at `va`, or the direct map's frame on a
/// machine that has one (amd64's `pmap_extract` answers both; arm64 has none; the host tests'
/// pool items live there).
pub fn kernel_frame(va: Vaddr) -> Option<Paddr> {
    hal::vm::pmap::kernel()
        .extract(va)
        .or_else(|| hal::vm::pmap::direct_unmap(va))
}

/// `cpu_dcache_wb_range(va, len)` for a device service whose device reads memory the CPU wrote
/// without snooping the data cache (smmu(4)'s descriptors, N7.11b; D2): the range written
/// back. arm64's alone: nothing on a machine whose devices snoop (amd64), nor on the host.
pub fn dcache_wb_range(va: usize, len: usize) {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    hal::arch::current::cpufunc::cpu_dcache_wb_range(va, len);
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    let _ = (va, len);
    #[cfg(test)]
    DCACHE_WB.with(|wb| wb.borrow_mut().push((va, len)));
}

#[cfg(test)]
std::thread_local! {
    /// The ranges [`dcache_wb_range`] was asked for on this thread, in order (test code).
    static DCACHE_WB: core::cell::RefCell<alloc::vec::Vec<(usize, usize)>> =
        const { core::cell::RefCell::new(alloc::vec::Vec::new()) };
}

/// The ranges [`dcache_wb_range`] was asked for on this thread since the last call, in order
/// (test code: the host has no cache, so the request is what a test can see).
#[cfg(test)]
pub(crate) fn dcache_wb_take() -> alloc::vec::Vec<(usize, usize)> {
    DCACHE_WB.with(|wb| core::mem::take(&mut *wb.borrow_mut()))
}

/// `cpu_dcache_wbinv_range(va, len)` for the kernel's DMA tag (`kernel::dev::arm64::bus_dma`,
/// N7.11c; D2): the range written back and invalidated, `_dmamap_sync`'s `PREREAD` and, with
/// its reason (row 463 of `OPENBSD_BUGS`), its `POSTREAD`. arm64's alone, as
/// [`dcache_wb_range`].
pub fn dcache_wbinv_range(va: usize, len: usize) {
    #[cfg(all(target_os = "none", target_arch = "aarch64"))]
    hal::arch::current::cpufunc::cpu_dcache_wbinv_range(va, len);
    #[cfg(not(all(target_os = "none", target_arch = "aarch64")))]
    let _ = (va, len);
    #[cfg(test)]
    DCACHE_WBINV.with(|wb| wb.borrow_mut().push((va, len)));
}

#[cfg(test)]
std::thread_local! {
    /// The ranges [`dcache_wbinv_range`] was asked for on this thread, in order (test code).
    static DCACHE_WBINV: core::cell::RefCell<alloc::vec::Vec<(usize, usize)>> =
        const { core::cell::RefCell::new(alloc::vec::Vec::new()) };
}

/// The ranges [`dcache_wbinv_range`] was asked for on this thread since the last call, in
/// order (test code, as [`dcache_wb_take`]).
#[cfg(test)]
pub(crate) fn dcache_wbinv_take() -> alloc::vec::Vec<(usize, usize)> {
    DCACHE_WBINV.with(|wb| core::mem::take(&mut *wb.borrow_mut()))
}

/// The host tests' window over the double's foreign memory (`testutil::FOREIGN_BASE`), which no
/// extract filled: the copies of `vm::io` and `vm::mmap` tested without a map (and `uio`'s
/// window leg over kernel-map space no entry holds). Test code only.
#[cfg(test)]
pub(crate) fn test_window(va: Vaddr, len: usize) -> ForeignWindow<'static> {
    token().foreign_window(va, len)
}

/// The device window's next page, taken and never given back: the next device mapping lands
/// on the page after it. Test code only, for a driver's test that checks its registers were
/// unmapped (the window is a cursor, so the mapping's address is known before it is made).
#[cfg(test)]
pub(crate) fn device_window_next() -> Vaddr {
    match token().device_va(PAGE_SIZE) {
        Some(va) => va,
        None => kpanic(format_args!("the device window is full")),
    }
}

/// The frame the kernel pmap maps at `va`, if any: test code only, for a driver's test that
/// checks its registers were mapped and unmapped (`kernel::dev` reaches `hal::vm` only
/// through `vm`, hal-check's D2).
#[cfg(test)]
pub(crate) fn kernel_extract(va: Vaddr) -> Option<Paddr> {
    hal::vm::pmap::kernel().extract(va)
}
/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Over hal's host pmap (no MMU: `PMAP_NOMMU`, the direct map the identity, the kernel
    // pmap a `BTreeMap`), the kernel's own page system over a heap block
    // (`testutil::pages_install`, which holds `testutil::MEMORY`) and the kernel's own maps
    // (`testutil::kernel_maps_install`: `kernel_map`, an intrsafe `kmem_map`, a one-page
    // `exec_map`). The map path, which the host never takes, is exercised through
    // `alloc_in`/`free_in` with `nommu` false: the maps' virtual space, the host pmap's
    // mappings.

    use std::sync::MutexGuard;
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::Duration;

    use super::*;
    use crate::testutil;

    use hal::dev::dma::DmaBuf;
    use hal::dev::mmio::Untyped;
    use hal::mem::kmbuf::KmBuf;
    use hal::vm::uvmexp::UVMEXP;

    /// 16 MiB of pages for each test.
    const BYTES: usize = 16 << 20;

    /// Fresh pages, `MEMORY` held, and the test kernel maps (once per process).
    fn setup() -> MutexGuard<'static, ()> {
        let g = testutil::pages_install(BYTES);
        testutil::kernel_maps_install();
        g
    }

    /// The entry of map `which` that starts at `va`, if one does: whether it carries the
    /// kernel object (`kp_object`).
    fn entry_at(which: KvMap, va: Vaddr) -> Option<bool> {
        let map = map_of(which)?;
        let spl = hal::cpu::intr::splraise(hal::cpu::intr::IPL_VM);
        let g = map.lock_read();
        let r = g
            .lookup(va.as_usize())
            .filter(|e| e.start() == va.as_usize())
            .map(|e| {
                e.handles(g.witness())
                    .uvm_obj()
                    .is_some_and(|o| o.is_kern_object())
            });
        drop(g);
        drop(spl);
        r
    }

    /// The one-page test `exec_map` taken whole (so the next request finds no room), the page
    /// handed back by the caller.
    fn fill_exec_map(kv: &KmemVaMode) -> Vaddr {
        let va = alloc_in(false, PAGE_SIZE, kv, &KP_NONE, &KD_NOWAIT).expect("the one page");
        assert_eq!(va.as_usize(), testutil::KM_EXEC_BASE);
        va
    }

    /// `kv_any`'s twin on the test `exec_map`, never waiting.
    static KV_EXEC: KmemVaMode = KmemVaMode {
        kv_map: KvMap::Exec,
        kv_align: 0,
        kv_wait: false,
        kv_singlepage: false,
    };

    /// The free pages, those in this CPU's page cache (`MULTIPROCESSOR`) included.
    fn avail() -> i64 {
        i64::from(UVMEXP.free.load(Ordering::Relaxed))
            + i64::from(UVMEXP.percpucaches.load(Ordering::Relaxed))
    }

    fn extract(va: usize) -> Option<Paddr> {
        hal::vm::pmap::kernel().extract(Vaddr::new(va))
    }

    #[test]
    fn the_modes_are_the_cs() {
        assert_eq!(NO_CONSTRAINT.ucr_low, Paddr::new(0));
        assert_eq!(NO_CONSTRAINT.ucr_high, Paddr::new(usize::MAX));
        assert_eq!(KV_ANY.kv_map, KvMap::Kernel);
        assert!(!KV_ANY.kv_wait && !KV_ANY.kv_singlepage && KV_ANY.kv_align == 0);
        assert_eq!(KV_INTRSAFE.kv_map, KvMap::Kmem);
        assert!(!KV_INTRSAFE.kv_singlepage);
        assert_eq!(KV_PAGE.kv_map, KvMap::None);
        assert!(KV_PAGE.kv_singlepage);
        for (name, kp, object, maxseg, nomem, zero, pageable) in [
            ("kp_dirty", &KP_DIRTY, false, 0, false, false, false),
            ("kp_zero", &KP_ZERO, false, 0, false, true, false),
            (
                "kp_mbuf_contig",
                &KP_MBUF_CONTIG,
                false,
                1,
                false,
                false,
                false,
            ),
            ("kp_pageable", &KP_PAGEABLE, true, 0, false, false, true),
            ("kp_none", &KP_NONE, false, 0, true, false, false),
        ] {
            assert!(core::ptr::eq(kp.kp_constraint, &NO_CONSTRAINT), "{name}");
            assert_eq!(kp.kp_object, object, "{name}");
            assert_eq!(kp.kp_maxseg, maxseg, "{name}");
            assert_eq!(kp.kp_nomem, nomem, "{name}");
            assert_eq!(kp.kp_zero, zero, "{name}");
            assert_eq!(kp.kp_pageable, pageable, "{name}");
            assert_eq!(kp.kp_align, Paddr::new(0), "{name}");
            assert_eq!(kp.kp_boundary, Paddr::new(0), "{name}");
        }
        for (name, kd, waitok, trylock) in [
            ("kd_waitok", &KD_WAITOK, true, false),
            ("kd_nowait", &KD_NOWAIT, false, false),
            ("kd_trylock", &KD_TRYLOCK, false, true),
        ] {
            assert_eq!(kd.kd_prefer, UVM_UNKNOWN_OFFSET, "{name}");
            assert!(!kd.kd_slowdown, "{name}");
            assert_eq!(kd.kd_waitok, waitok, "{name}");
            assert_eq!(kd.kd_trylock, trylock, "{name}");
        }
    }

    #[test]
    fn without_an_mmu_the_direct_map_serves_and_gives_the_frames_back() {
        let _g = setup();
        let before = avail();
        let va = km_alloc(2 * PAGE_SIZE, &KV_ANY, &KP_ZERO, &KD_NOWAIT).expect("two pages");
        assert_eq!(va.as_usize() % PAGE_SIZE, 0);
        assert_eq!(avail(), before - 2);
        assert_eq!(
            entry_at(KvMap::Kernel, va),
            None,
            "the direct map takes no space"
        );
        // The pages are the page system's, theirs in the direct map, off the free lists.
        let pg = PHYS_TO_VM_PAGE(Paddr::new(va.as_usize())).expect("a managed page");
        assert!(!pg.is_free());
        let free = UVMEXP.free.load(Ordering::Relaxed);
        km_free(va, 2 * PAGE_SIZE, &KV_ANY, &KP_ZERO);
        assert_eq!(avail(), before);
        assert_eq!(
            UVMEXP.free.load(Ordering::Relaxed),
            free + 2,
            "back on the free list (uvm_pglistfree), not uvm_pagefree's per-CPU cache"
        );
    }

    #[test]
    fn km_free_removes_the_mappings_then_frees_the_list() {
        let _g = setup();
        let pages = 40;
        let len = pages * PAGE_SIZE;
        let before = avail();
        let va = alloc_in(false, len, &KV_ANY, &KP_ZERO, &KD_NOWAIT).expect("space");
        assert_eq!(avail(), before - pages as i64);
        let frames: std::vec::Vec<Paddr> = (0..pages)
            .map(|i| extract(va.as_usize() + i * PAGE_SIZE).expect("entered"))
            .collect();
        free_in(false, va, len, &KV_ANY, &KP_ZERO);
        assert_eq!(avail(), before);
        assert!((0..pages).all(|i| extract(va.as_usize() + i * PAGE_SIZE).is_none()));
        assert!(
            frames
                .iter()
                .all(|&pa| PHYS_TO_VM_PAGE(pa).is_some_and(|pg| pg.is_free()))
        );
    }

    /// A map slot is set once and read back; a second set and the single page mode's
    /// (which names no map) panic. `phys_map` only: no other test sets it.
    #[test]
    fn a_submap_is_installed_once() {
        assert!(map_of(KvMap::None).is_none());
        let m: &'static VmMap =
            std::boxed::Box::leak(std::boxed::Box::new(VmMap::new(0x1000_0000, 0x2000_0000)));
        install_submap(KvMap::Phys, m);
        assert!(core::ptr::eq(phys_map(), m));
        assert!(map_of(KvMap::Phys).is_some_and(|p| core::ptr::eq(p, m)));
        assert!(!is_kernel_map(m));
        assert_eq!(phys_map().min_offset(), 0x1000_0000);
        assert_eq!(phys_map().max_offset(), 0x2000_0000);
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| install_submap(
                KvMap::Phys,
                m
            )))
            .is_err()
        );
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| install_submap(
                KvMap::None,
                m
            )))
            .is_err()
        );
    }

    #[test]
    fn the_adopted_token_maps_and_unmaps_a_page() {
        let _g = setup();
        let va = Vaddr::new(testutil::KM_VA_END - PAGE_SIZE);
        let pa = Paddr::new(0x4321_0000);
        token().kenter(va, pa, PROT_READ);
        assert_eq!(extract(va.as_usize()), Some(pa));
        token().kremove(va, Vsize::new(PAGE_SIZE));
        assert_eq!(extract(va.as_usize()), None);
    }

    #[test]
    fn without_an_mmu_no_memory_and_pageable_are_refused() {
        let _g = setup();
        assert_eq!(km_alloc(PAGE_SIZE, &KV_ANY, &KP_NONE, &KD_NOWAIT), None);
        assert_eq!(km_alloc(PAGE_SIZE, &KV_ANY, &KP_PAGEABLE, &KD_WAITOK), None);
    }

    #[test]
    fn the_map_path_enters_each_page_and_km_free_removes_them() {
        let _g = setup();
        let before = avail();
        let va = alloc_in(false, 3 * PAGE_SIZE, &KV_ANY, &KP_ZERO, &KD_NOWAIT).expect("space");
        assert!(va.as_usize() >= testutil::KM_VA_BASE && va.as_usize() < testutil::KM_KMEM_BASE);
        assert_eq!(entry_at(KvMap::Kernel, va), Some(false));
        assert_eq!(avail(), before - 3);
        let frames: std::vec::Vec<Paddr> = (0..3)
            .map(|i| extract(va.as_usize() + i * PAGE_SIZE).expect("entered"))
            .collect();
        assert!(frames.windows(2).all(|w| w[0] != w[1]));
        free_in(false, va, 3 * PAGE_SIZE, &KV_ANY, &KP_ZERO);
        assert_eq!(avail(), before);
        assert!((0..3).all(|i| extract(va.as_usize() + i * PAGE_SIZE).is_none()));
        assert_eq!(entry_at(KvMap::Kernel, va), None);
    }

    #[test]
    fn no_space_gives_every_frame_back() {
        let _g = setup();
        let full = fill_exec_map(&KV_EXEC);
        let before = avail();
        assert_eq!(
            alloc_in(false, 2 * PAGE_SIZE, &KV_EXEC, &KP_ZERO, &KD_NOWAIT),
            None
        );
        assert_eq!(avail(), before);
        free_in(false, full, PAGE_SIZE, &KV_EXEC, &KP_NONE);
        assert_eq!(entry_at(KvMap::Exec, full), None);
    }

    #[test]
    fn virtual_space_only_and_pageable_memory_take_no_frames() {
        let _g = setup();
        let before = avail();
        let va = alloc_in(false, PAGE_SIZE, &KV_ANY, &KP_NONE, &KD_NOWAIT).expect("space");
        assert_eq!(entry_at(KvMap::Kernel, va), Some(false));
        assert_eq!(extract(va.as_usize()), None);
        free_in(false, va, PAGE_SIZE, &KV_ANY, &KP_NONE);
        assert_eq!(entry_at(KvMap::Kernel, va), None);

        let va = alloc_in(false, 2 * PAGE_SIZE, &KV_ANY, &KP_PAGEABLE, &KD_WAITOK).expect("space");
        assert_eq!(
            entry_at(KvMap::Kernel, va),
            Some(true),
            "pageable memory is the kernel object's"
        );
        free_in(false, va, 2 * PAGE_SIZE, &KV_ANY, &KP_PAGEABLE);
        assert_eq!(entry_at(KvMap::Kernel, va), None);
        assert_eq!(avail(), before);
    }

    #[test]
    fn a_waiting_mode_sleeps_on_the_map_until_a_wakeup() {
        let _g = setup();
        static KV_WAITS: KmemVaMode = KmemVaMode {
            kv_map: KvMap::Exec,
            kv_align: 0,
            kv_wait: true,
            kv_singlepage: false,
        };
        static DONE: AtomicBool = AtomicBool::new(false);
        DONE.store(false, Ordering::Release);
        let chan = kv_map_chan(KvMap::Exec).addr();
        assert_eq!(
            chan,
            core::ptr::from_ref(exec_map()).addr(),
            "the map's address"
        );
        // The map's one page is taken: the next request finds no room.
        let full = fill_exec_map(&KV_WAITS);
        // Without kd_waitok the failure returns at once.
        assert_eq!(
            alloc_in(false, PAGE_SIZE, &KV_WAITS, &KP_NONE, &KD_NOWAIT),
            None
        );
        // The waker: a km_free of a kv_wait mode elsewhere (which wakes the map's sleepers),
        // then wakeups as often as needed (a wakeup before the sleep is set up wakes nobody,
        // as in the C).
        let waker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(20));
            free_in(false, full, PAGE_SIZE, &KV_WAITS, &KP_NONE);
            while !DONE.load(Ordering::Acquire) {
                wakeup(core::ptr::without_provenance::<()>(chan));
                thread::sleep(Duration::from_millis(5));
            }
        });
        let calls = testutil::km_map_calls();
        let va = alloc_in(false, PAGE_SIZE, &KV_WAITS, &KP_NONE, &KD_WAITOK);
        DONE.store(true, Ordering::Release);
        waker.join().unwrap();
        let va = va.expect("space after the wakeup");
        assert!(
            testutil::km_map_calls() >= calls + 2,
            "failed at least once, then retried"
        );
        assert_eq!(va, full, "the page the waker gave back");
        assert_eq!(entry_at(KvMap::Exec, va), Some(false));
        free_in(false, va, PAGE_SIZE, &KV_WAITS, &KP_NONE);
        assert_eq!(entry_at(KvMap::Exec, va), None);
    }

    #[test]
    fn pgremove_intrsafe_frees_what_is_mapped() {
        let _g = setup();
        // kv_intrsafe: the callers raise to IPL_VM (pool(9)), as kmem_map's uvm_map asserts.
        let spl = hal::cpu::intr::splraise(hal::cpu::intr::IPL_VM);
        let before = avail();
        let va = alloc_in(false, 2 * PAGE_SIZE, &KV_INTRSAFE, &KP_ZERO, &KD_NOWAIT).expect("space");
        assert!(va.as_usize() >= testutil::KM_KMEM_BASE, "kmem_map's space");
        assert_eq!(avail(), before - 2);
        let end = Vaddr::new(va.as_usize() + 2 * PAGE_SIZE);
        uvm_km_pgremove_intrsafe(va, end);
        assert_eq!(avail(), before);
        assert_eq!(extract(va.as_usize()), None);
        assert_eq!(extract(va.as_usize() + PAGE_SIZE), None);
        // The space itself goes back with the map entry (uvm_unmap's part).
        free_in(false, va, 2 * PAGE_SIZE, &KV_INTRSAFE, &KP_NONE);
        drop(spl);
        assert_eq!(entry_at(KvMap::Kmem, va), None);
    }

    #[test]
    fn the_maps_are_the_installed_ones() {
        let _g = setup();
        assert!(is_kernel_map(kernel_map()));
        assert!(!is_kernel_map(kmem_map()));
        assert_eq!(kernel_map().min_offset(), testutil::KM_VA_BASE);
        assert!(kmem_map().is_intrsafe());
        assert!(map_of(KvMap::Exec).is_some_and(|m| core::ptr::eq(m, exec_map())));
        assert_eq!(
            kv_map_chan(KvMap::Kmem),
            core::ptr::from_ref(kmem_map()).cast::<()>(),
            "km_allocva sleeps on the map's address"
        );
    }

    #[test]
    fn the_bounds_are_kept() {
        set_bounds(Vaddr::new(0x1000_0000), Vaddr::new(0x2000_0000));
        assert_eq!(kernel_map_min(), Vaddr::new(0x1000_0000));
        assert_eq!(kernel_map_max(), Vaddr::new(0x2000_0000));
    }

    #[test]
    fn page_memory_backs_a_kmbuf_and_takes_it_back() {
        let _g = setup();
        let before = avail();
        let mut b = KmBuf::alloc_wired(page_memory(), 2 * PAGE_SIZE, false).expect("wired");
        assert_eq!(avail(), before - 2);
        assert!(b.iter().all(|&x| x == 0));
        b[0] = 1;
        b[2 * PAGE_SIZE - 1] = 2;
        drop(b);
        assert_eq!(avail(), before);
        // Pageable memory needs an MMU (module deviations).
        assert!(KmBuf::alloc_pageable(page_memory(), PAGE_SIZE).is_none());
        assert_eq!(page_memory().page_size(), PAGE_SIZE);
    }

    /// A request's pages are whole, one at least, and never more than half of the free ones: a
    /// table of pf's default limit (200,000 addresses of 52 bytes) fits in a machine with 20 MB
    /// free, its replace by another with 40, and its statistics (160 bytes each) with 62.
    #[test]
    fn a_request_has_no_more_than_half_of_the_free_pages() {
        for (len, free, want) in [
            (0, 2, Some(1)),
            (1, 2, Some(1)),
            (PAGE_SIZE, 2, Some(1)),
            (PAGE_SIZE + 1, 4, Some(2)),
            (PAGE_SIZE + 1, 3, None),
            (0, 1, None),
            (0, 0, None),
            (0, -5, None),
            (usize::MAX, i32::MAX, None),
        ] {
            let pages = want.map(|n: usize| n * PAGE_SIZE);
            assert_eq!(request_size(len, free), pages, "{len} {free}");
        }
        let table = 200_000 * size_of::<sysdefs::net::pfvar::PfrAddr>();
        let stats = 200_000 * size_of::<sysdefs::net::pfvar::PfrAstats>();
        assert_eq!((table, stats), (10_400_000, 32_000_000));
        let pages = |mb: usize| ((mb << 20) / PAGE_SIZE) as i32;
        for (len, mb) in [(table, 20), (2 * table, 40), (stats, 62)] {
            assert!(request_size(len, pages(mb)).is_some(), "{len}");
            assert!(request_size(len, pages(mb - 1)).is_none(), "{len}");
        }
    }

    /// A request that is too large for the pages that are free, and not for those that could be,
    /// waits for the page daemon while it frees some, and no longer; one that could never be
    /// served does not wait.
    #[test]
    fn a_request_has_the_page_daemon_make_room_for_it() {
        use crate::time::tc;
        use crate::vm::page::Pglist;
        use crate::vm::pdaemon::testpd;
        use crate::vm::pmemrange::uvm_pmr_freepageq;
        use std::boxed::Box;
        use std::rc::Rc;
        // The time is the test's: it passes only where the test says so.
        testutil::install();
        let _clock = tc::tests::LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let _g = setup();
        let taken = Rc::new(testpd::take_all_memory());
        let short = UVMEXP.free.load(Ordering::Relaxed);
        let len = 40 * PAGE_SIZE; // of 80 free
        assert!(short < 80);

        // What `turn` does at each wait, the first being 0, and then whoever waits is woken.
        // Whether the request is served, and after how many waits.
        let waits = |len: usize, turn: Box<dyn Fn(u32)>| {
            let n = Rc::new(core::cell::Cell::new(0));
            let at = Rc::clone(&n);
            testutil::on_sleep(Some(Box::new(move || {
                turn(at.replace(at.get() + 1));
                testpd::wake_the_waiters();
            })));
            let free = make_room(len);
            testutil::on_sleep(None);
            (request_size(len, free).is_some(), n.get())
        };

        // Nothing could be free but what is.
        assert_eq!(waits(len, Box::new(|_| {})), (false, 0));

        // A page freed that somebody else takes at once is a wake-up and no round; a round's
        // sixteen pages may be taken too.
        let round = |freed: i32| {
            UVMEXP.pdfreed.fetch_add(freed, Ordering::Relaxed);
            UVMEXP.pdrevs.fetch_add(1, Ordering::Relaxed);
        };
        let give = |from: &Pglist, n: u32| {
            let some = Pglist::new(); // a list: one page alone would stay with the CPU
            for _ in 0..n {
                let pg = from.first().expect("a page");
                from.remove(pg);
                some.insert_tail(pg);
            }
            uvm_pmr_freepageq(&some);
        };
        let from = Rc::clone(&taken);
        let eaten = move |n: u32| match n {
            0..10 => {}
            10..20 => round(16),
            _ => {
                give(&from, 16);
                round(16);
            }
        };
        UVMEXP.inactive.fetch_add(1000, Ordering::Relaxed);
        // The rounds go on for as long as they free pages, whoever has them.
        let lacks = u32::try_from(80 - short).expect("short");
        let turns = 20 + lacks.div_ceil(16);
        assert_eq!(waits(len, Box::new(eaten)), (true, turns));
        // So do rounds that free none while others do, a process that ends.
        let again = Rc::new(testpd::take_all_memory());
        let from = Rc::clone(&again);
        let others = move |_| {
            give(&from, 8);
            round(0);
        };
        assert!(lacks.div_ceil(8) > ROOM_IDLE);
        assert_eq!(waits(len, Box::new(others)), (true, lacks.div_ceil(8)));
        // Nothing to free: four rounds say so.
        let much = 400 * PAGE_SIZE;
        assert_eq!(waits(much, Box::new(move |_| round(0))), (false, ROOM_IDLE));
        // A daemon that is held up ends no round, one whose pages others take ends many: five
        // seconds are the end of both.
        for freed in [None, Some(16)] {
            let slow = move |_| {
                if let Some(n) = freed {
                    round(n);
                }
                tc::tests::pass(1);
            };
            tc::tests::pass(0); // what the clock has counted since its last tick
            assert_eq!(waits(much, Box::new(slow)), (false, 5), "{freed:?}");
        }
        UVMEXP.inactive.fetch_sub(1000, Ordering::Relaxed);
        uvm_pmr_freepageq(&taken);
        uvm_pmr_freepageq(&again);
    }

    /// `n` pages of the buffer cache's for the dummy object `obj` (`buf_alloc_pages`), and
    /// their frames.
    fn buffer_pages(obj: &crate::vm::object::Object, n: usize) -> std::vec::Vec<Paddr> {
        hal::sync::klock::kernel_lock();
        obj.reinit_dummy(1);
        crate::vm::page::uvm_pagealloc_multi(obj, 0, n * PAGE_SIZE, UVM_PLA_NOWAIT)
            .expect("the pages");
        (0..n)
            .map(|i| {
                let pg = uvm_pagelookup(obj, (i * PAGE_SIZE) as Voff).expect("a page");
                assert_eq!(pg.wire_count(), 1);
                assert!(pg.flags() & PG_BUSY != 0);
                pg.phys_addr()
            })
            .collect()
    }

    fn bufcache_object() -> crate::vm::object::Object {
        crate::vm::object::Object::dummy(crate::vm::object::ObjKind::Bufcache, 0)
    }

    #[test]
    fn the_buffer_arena_hands_out_its_slots_in_order() {
        let mut a = BufArena::reserve(4 * MAXPHYS + PAGE_SIZE);
        let b = BufArena::reserve(MAXPHYS);
        assert_eq!((a.slots(), b.slots()), (4, 1));
        let slots: std::vec::Vec<usize> = (0..4)
            .map(|_| a.take().expect("a slot").va().as_usize())
            .collect();
        assert!(slots.windows(2).all(|w| w[1] == w[0] + MAXPHYS));
        assert!(a.take().is_none());
        // Two arenas never share an address (a fake range each without an MMU).
        assert!(b.start >= slots[3] + MAXPHYS || b.end <= slots[0]);
    }

    #[test]
    fn the_buffer_arena_reserves_kernel_map_space() {
        let _g = setup();
        let mut a = BufArena::reserve_in(false, 2 * MAXPHYS);
        let s = a.take().expect("a slot");
        assert!(s.va().as_usize() >= testutil::KM_VA_BASE);
        assert!(s.va().as_usize() < testutil::KM_KMEM_BASE);
        assert_eq!(entry_at(KvMap::Kernel, s.va()), Some(false));
        assert_eq!(
            extract(s.va().as_usize()),
            None,
            "reserved, nothing entered"
        );
    }

    #[test]
    fn a_slot_maps_a_buffers_pages_and_gives_them_back() {
        let _g = setup();
        let obj = bufcache_object();
        let frames = buffer_pages(&obj, 3);
        let mut a = BufArena::reserve(2 * MAXPHYS);
        let s = a.take().expect("a slot");
        let va = s.va();
        let mut v = s.map(&frames);
        assert_eq!((v.va(), v.len()), (va, 3 * PAGE_SIZE));
        assert_eq!(extract(va.as_usize() + PAGE_SIZE), Some(frames[1]));
        v.as_slice_mut()[PAGE_SIZE] = 0x5a;
        // buf_fix_mapping: the tail goes, the head stays.
        v.truncate(PAGE_SIZE);
        assert_eq!(extract(va.as_usize() + PAGE_SIZE), None);
        let s = a.unmap(v);
        assert_eq!(s.va(), va);
        assert_eq!(extract(va.as_usize()), None);
        // The slot maps again (buf_map with a stolen slot), the bytes are the frames'.
        let v = s.map(&frames[1..2]);
        assert_eq!(v.as_slice()[0], 0x5a);
        drop(v);
    }

    #[test]
    #[should_panic(expected = "is not a buffer slot")]
    fn an_arena_refuses_another_arenas_view() {
        let _g = setup();
        let obj = bufcache_object();
        let frames = buffer_pages(&obj, 1);
        let mut a = BufArena::reserve(MAXPHYS);
        let b = BufArena::reserve(MAXPHYS);
        let v = a.take().expect("a slot").map(&frames);
        let _ = b.unmap(v);
    }

    #[test]
    #[should_panic(expected = "pages in a slot")]
    fn a_slot_holds_maxphys_at_most() {
        let _g = setup();
        let obj = bufcache_object();
        let frames = buffer_pages(&obj, MAXPHYS / PAGE_SIZE + 1);
        let mut a = BufArena::reserve(MAXPHYS);
        let _ = a.take().expect("a slot").map(&frames);
    }

    #[test]
    #[should_panic(expected = "uvm_pagerealloc: a page in a byte view")]
    fn a_page_in_a_buffers_window_does_not_change_owner() {
        let _g = setup();
        let obj = bufcache_object();
        let other = bufcache_object();
        other.reinit_dummy(1);
        let frames = buffer_pages(&obj, 2);
        let mut a = BufArena::reserve(MAXPHYS);
        let v = a.take().expect("a slot").map(&frames);
        let pg = uvm_pagelookup(&obj, PAGE_SIZE as Voff).expect("a page");
        crate::vm::page::uvm_pagerealloc(
            pg,
            Owner::Object(&obj),
            Owner::Object(&other),
            PAGE_SIZE as Voff,
        );
        drop(v);
    }

    #[test]
    fn a_physio_window_enters_the_wired_pages_and_gives_its_space_back() {
        let _g = setup();
        let frame = testutil_frame();
        let user = 0x40_0000;
        let w = PhysWindow::map_in(false, &KV_EXEC, user, &[frame]);
        assert_eq!(w.va().as_usize(), testutil::KM_EXEC_BASE);
        assert_eq!(w.len(), PAGE_SIZE);
        assert_eq!(extract(w.va().as_usize()), Some(frame));
        drop(w);
        assert_eq!(extract(testutil::KM_EXEC_BASE), None);
        // The space went back: the one-page exec map is free again.
        let va = fill_exec_map(&KV_EXEC);
        free_in(false, va, PAGE_SIZE, &KV_EXEC, &KP_NONE);
    }

    #[test]
    fn without_an_mmu_a_physio_window_is_the_user_address() {
        let _g = setup();
        let w = PhysWindow::map_in(true, &KV_PHYSWAIT, 0x40_0000, &[Paddr::new(PAGE_SIZE); 2]);
        assert_eq!((w.va().as_usize(), w.len()), (0x40_0000, 2 * PAGE_SIZE));
        drop(w);
    }

    #[test]
    fn an_objects_window_faults_its_pages_in_and_gives_its_range_back() {
        // tmpfs's window (N5.9t1): an aobj of two pages mapped in kernel_map, its pages
        // faulted in by the copies (the host's kdata_abort, uvm_fault(kernel_map)), read back
        // through a second window, and the range gone with each window.
        let _g = setup();
        let Some(ObjRef::Aobj(aobj)) = uao_create(Vsize::new(2 * PAGE_SIZE), 0) else {
            panic!("no aobj");
        };
        let refs = aobj.object().refs();
        super::super::aobj::uao_reference(&aobj);
        let w =
            uvm_map_object_window(aobj.clone(), 0, 2 * PAGE_SIZE, MADV_NORMAL).expect("the window");
        let va = w.va();
        assert_eq!((w.len(), w.is_empty()), (2 * PAGE_SIZE, false));
        assert_eq!(
            entry_at(KvMap::Kernel, va),
            Some(false),
            "an object entry, not the kernel's"
        );
        assert_eq!(aobj.object().refs(), refs + 1, "the entry's reference");
        // Across the page boundary: both pages fault in.
        w.window().write_at(PAGE_SIZE - 3, b"pageSix").unwrap();
        let mut back = [0u8; 7];
        w.window().read_at(PAGE_SIZE - 3, &mut back).unwrap();
        assert_eq!(&back, b"pageSix");
        drop(w);
        assert_eq!(entry_at(KvMap::Kernel, va), None, "the range is gone");
        assert_eq!(aobj.object().refs(), refs, "the entry's reference detached");

        // A second window over the second page alone sees what the first wrote.
        super::super::aobj::uao_reference(&aobj);
        let w2 = uvm_map_object_window(aobj.clone(), PAGE_SIZE as Voff, PAGE_SIZE, MADV_NORMAL)
            .expect("the second window");
        let mut back = [0u8; 4];
        w2.window().read_at(0, &mut back).unwrap();
        assert_eq!(&back, b"eSix");
        drop(w2);
        assert_eq!(aobj.object().refs(), refs);
    }

    #[test]
    fn the_kernel_object_cannot_be_given_a_window() {
        // B1 of N5.9t1's review: uvm_map_object_window takes a pool item's aobj handle; the
        // kernel object, whose pages back KmBuf's slices, is the static ObjRef::Kernel (no
        // PoolArc<Aobj> names it), so no window can be minted over a Rust object's pages.
        let _g = setup();
        assert!(matches!(
            super::super::aobj::kernel_object(),
            Some(ObjRef::Kernel(_))
        ));
        let Some(ObjRef::Aobj(aobj)) = uao_create(Vsize::new(PAGE_SIZE), 0) else {
            panic!("no aobj");
        };
        assert!(
            !aobj.object().is_kern_object(),
            "a created aobj is not the kernel's"
        );
    }

    #[test]
    fn an_aobj_hal_views_is_refused_a_window() {
        // The closing review's F1: an aobj marked UAO_FLAG_HALVIEW (timekeep_object marks its
        // own before hal's view; vm::map's timekeep test checks that one) cannot be mapped
        // through a window; the refusal comes before any map change.
        let _g = setup();
        let Some(ObjRef::Aobj(aobj)) = uao_create(Vsize::new(PAGE_SIZE), 0) else {
            panic!("no aobj");
        };
        assert!(!aobj.is_hal_viewed());
        aobj.mark_hal_viewed();
        let size = kernel_map().size();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            drop(uvm_map_object_window(
                aobj.clone(),
                0,
                PAGE_SIZE,
                MADV_NORMAL,
            ));
        }));
        assert!(r.is_err(), "refused");
        assert_eq!(kernel_map().size(), size, "nothing mapped");
    }

    #[test]
    fn a_copy_through_kernel_map_space_no_entry_holds_is_efault() {
        // The host's data abort finds no entry (a window onto a range that went away): the
        // copy is EFAULT, as pcb_onfault makes it on the machine.
        let _g = setup();
        let w = test_window(Vaddr::new(testutil::KM_VA_BASE + (1 << 38)), PAGE_SIZE);
        let mut buf = [0u8; 8];
        assert_eq!(w.read_at(0, &mut buf), Err(Errno::EFAULT));
        assert_eq!(w.write_at(8, &buf), Err(Errno::EFAULT));
    }

    /// A frame of the page system's, for a test that maps it (given back by the next set-up).
    fn testutil_frame() -> Paddr {
        let va = alloc_in(true, PAGE_SIZE, &KV_ANY, &KP_ZERO, &KD_NOWAIT).expect("a page");
        hal::vm::pmap::direct_unmap(va).expect("its frame")
    }

    /// Two pages of host memory standing for a device's registers: outside the page system,
    /// their address exposed (the host's direct map is the identity), never freed.
    fn device_frame() -> Paddr {
        #[repr(C, align(4096))]
        struct DevPages([u8; 8192]);
        let p = std::boxed::Box::into_raw(std::boxed::Box::new(DevPages([0; 8192])));
        Paddr::new(p.expose_provenance())
    }

    /// A device layout of 0x20 bytes.
    struct DevRegs;

    impl RegBlock for DevRegs {
        const SIZE: usize = 0x20;
    }

    #[test]
    fn a_device_is_mapped_in_the_window_and_unmapping_takes_the_mapping_away() {
        let _g = setup();
        let frame = device_frame();
        // The window's next page, taken: the mapping lands on the page after it.
        let va = Vaddr::new(window_page().as_usize() + PAGE_SIZE);
        let m = map_device::<DevRegs>(
            Paddr::new(frame.as_usize() + 0x40),
            DevRegs::SIZE,
            DevCache::Device,
        )
        .expect("mapped");
        assert_eq!(m.len(), DevRegs::SIZE);
        assert_eq!(
            extract(va.as_usize()),
            Some(frame),
            "the whole page, at the window's"
        );
        m.write_at::<u32>(0x1c, 0x5aa5_0ff0);
        assert_eq!(m.read_at::<u32>(0x1c), 0x5aa5_0ff0);
        unmap_device(m);
        assert_eq!(extract(va.as_usize()), None);
        assert_eq!(
            window_page(),
            Vaddr::new(va.as_usize() + PAGE_SIZE),
            "the window's space is never given back"
        );
    }

    #[test]
    fn an_empty_device_block_takes_its_page() {
        let _g = setup();
        let frame = device_frame();
        let va = Vaddr::new(window_page().as_usize() + PAGE_SIZE);
        let m = map_device::<Untyped>(frame, 0, DevCache::Device).expect("mapped");
        assert!(m.is_empty());
        assert_eq!(extract(va.as_usize()), Some(frame));
        unmap_device(m);
        assert_eq!(extract(va.as_usize()), None);
        assert_eq!(window_page(), Vaddr::new(va.as_usize() + PAGE_SIZE));
    }

    /// The device window's next page, taken (and never given back): the next device mapping
    /// lands on the page after it.
    fn window_page() -> Vaddr {
        token().device_va(PAGE_SIZE).expect("the device window")
    }

    #[test]
    fn the_bus_dma_memory_keeps_the_alignment_and_range_and_gives_the_pages_back() {
        // Without an MMU the direct map serves, so the buffer's bytes are its frames'. The
        // host's `pmap_zero_page` models nothing: `BUS_DMA_ZERO` reaches the page system
        // (`UVM_PLA_ZERO`) and the boot selftest checks it on the machine.
        let _g = setup();
        let mem = bus_dma_memory(true);
        let before = avail();
        let probe = DmaBuf::alloc(
            mem,
            &DmaReq {
                size: PAGE_SIZE,
                ..DmaReq::default()
            },
        )
        .expect("a page");
        let base = probe.seg().addr;
        drop(probe);
        assert_eq!(avail(), before);
        // A range of managed pages beside the probe's, above it if there are some.
        let up = PHYS_TO_VM_PAGE(Paddr::new(base as usize + 64 * PAGE_SIZE)).is_some();
        let (low, high) = if up {
            (
                base + 16 * PAGE_SIZE as u64,
                base + 64 * PAGE_SIZE as u64 - 1,
            )
        } else {
            (
                base - 64 * PAGE_SIZE as u64,
                base - 16 * PAGE_SIZE as u64 - 1,
            )
        };
        let req = DmaReq {
            size: 2 * PAGE_SIZE - 100,
            align: 4 * PAGE_SIZE,
            range: Some((low, high)),
            nowait: true,
            zero: true,
            ..DmaReq::default()
        };
        let mut b = DmaBuf::alloc(mem, &req).expect("two pages in range");
        let seg = b.seg();
        assert_eq!(seg.len, 2 * PAGE_SIZE, "rounded to pages");
        assert_eq!(seg.addr % (4 * PAGE_SIZE) as u64, 0);
        assert!(seg.addr >= low && seg.addr + seg.len as u64 - 1 <= high);
        assert!(b.is_coherent());
        assert_eq!(avail(), before - 2);
        let pg = PHYS_TO_VM_PAGE(Paddr::new(seg.addr as usize)).expect("a managed page");
        assert!(!pg.is_free());
        b.write::<u64>(b.len() - 8, 0x0123_4567_89ab_cdef);
        assert_eq!(b.read::<u64>(b.len() - 8), 0x0123_4567_89ab_cdef);
        drop(b);
        assert_eq!(avail(), before, "_dmamem_free gave both pages back");
        assert_eq!(
            DmaBuf::alloc(bus_dma_memory(false), &DmaReq::default()).err(),
            Some(Errno::EINVAL),
            "no byte"
        );
    }

    #[test]
    fn the_bus_dma_map_path_enters_each_page_and_free_takes_them_back() {
        // The map path, which the host never takes: kernel_map space, the pages entered.
        let _g = setup();
        let before = avail();
        let tag = KmBusDma {
            coherent: false,
            direct: false,
        };
        let req = DmaReq {
            size: 3 * PAGE_SIZE,
            coherent: true,
            ..DmaReq::default()
        };
        let block = tag.alloc_in(false, &req).expect("mapped");
        let va = block.va.as_ptr().addr();
        assert!(va >= testutil::KM_VA_BASE && va < testutil::KM_KMEM_BASE);
        assert_eq!(entry_at(KvMap::Kernel, Vaddr::new(va)), Some(false));
        assert_eq!(
            (block.len, block.seg.len, block.coherent),
            (3 * PAGE_SIZE, 3 * PAGE_SIZE, false)
        );
        for i in 0..3 {
            assert_eq!(
                extract(va + i * PAGE_SIZE),
                Some(Paddr::new(block.seg.addr as usize + i * PAGE_SIZE))
            );
        }
        assert_eq!(avail(), before - 3);
        KmBusDma::give_back(&block);
        assert!((0..3).all(|i| extract(va + i * PAGE_SIZE).is_none()));
        assert_eq!(entry_at(KvMap::Kernel, Vaddr::new(va)), None);
        assert_eq!(avail(), before);
    }

    #[test]
    fn a_direct_tag_takes_no_space_of_the_map_but_for_uncached_memory() {
        let _g = setup();
        let before = avail();
        let req = DmaReq {
            size: 2 * PAGE_SIZE,
            coherent: true,
            nowait: true,
            ..DmaReq::default()
        };
        let block = KM_BUS_DMA_DIRECT.alloc_in(false, &req).expect("memory");
        let va = block.va.as_ptr().addr();
        let first = Paddr::new(block.seg.addr as usize);
        assert_eq!(va, hal::vm::pmap::direct_map(first).as_usize());
        assert_eq!(entry_at(KvMap::Kernel, Vaddr::new(va)), None);
        assert!(block.coherent);
        assert_eq!(avail(), before - 2);
        KmBusDma::give_back(&block);
        assert_eq!(avail(), before);

        let uncached = DmaReq {
            nocache: true,
            ..req
        };
        let block = KM_BUS_DMA_DIRECT
            .alloc_in(false, &uncached)
            .expect("mapped");
        let va = Vaddr::new(block.va.as_ptr().addr());
        assert_eq!(entry_at(KvMap::Kernel, va), Some(false));
        KmBusDma::give_back(&block);
        assert_eq!(entry_at(KvMap::Kernel, va), None);
        assert_eq!(avail(), before);
    }

    #[test]
    fn a_device_range_too_short_or_wrapping_is_refused_before_any_space_is_taken() {
        let _g = setup();
        let before = window_page();
        assert!(matches!(
            map_device::<DevRegs>(device_frame(), DevRegs::SIZE - 1, DevCache::Device),
            Err(Errno::EINVAL)
        ));
        assert!(matches!(
            map_device::<Untyped>(Paddr::new(usize::MAX - 8), 16, DevCache::Device),
            Err(Errno::EINVAL)
        ));
        for (pa, len) in [(PA_LIMIT, 8), (PA_LIMIT - 8, 16)] {
            assert!(matches!(
                map_device::<Untyped>(Paddr::new(pa), len, DevCache::Device),
                Err(Errno::EINVAL)
            ));
        }
        let va = window_page();
        assert_eq!(
            va,
            Vaddr::new(before.as_usize() + PAGE_SIZE),
            "no space taken"
        );
        // A block spanning two pages takes both.
        let frame = device_frame();
        let m = map_device::<Untyped>(
            Paddr::new(frame.as_usize() + PAGE_SIZE - 4),
            8,
            DevCache::Posted,
        )
        .expect("mapped");
        assert_eq!(window_page(), Vaddr::new(va.as_usize() + 3 * PAGE_SIZE));
        unmap_device(m);
    }
}
/* </TESTS> */
