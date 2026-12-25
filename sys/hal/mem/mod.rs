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
//! Kernel memory: allocators, typed pools, owned and mapped byte views (hal's groups, 2026-11-26).

pub mod kmbuf;
// The global allocator over malloc(9): the kernel's, and for its tests.
#[cfg(any(test, target_os = "none"))]
mod galloc;
// malloc(9) itself (N9.3): the buckets and the types behind the typed blocks.
pub mod kmem;
pub mod malloc;
pub mod memhost;
pub mod pool;
// pool(9) itself (N9.2): the pages, the items and their lists behind the typed pools.
#[cfg(feature = "diagnostic")]
mod poison;
pub(crate) mod poolcache;
pub(crate) mod poolcore;
// The byte view of frames mapped for I/O over the pmap (N3.4a): wherever the pmap is.
#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
pub mod mapped;
// Typed memory stolen at boot over the pmap's `steal_memory` (N3.3): wherever the pmap is.
#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
pub mod bootmem;
pub mod explicit_bzero;
// The bootloader's device tree as bytes (N7.2b0): machine-independent, unused on amd64.
pub mod fdtblob;
pub mod overlay;
// A debugger's reads of the types above by address (N9.11).
#[forbid(unsafe_code)]
pub mod peek;
pub mod pod;
// Translation tables a device walks, as pool items (N7.11b, smmu(4)).
pub mod ptpool;
// The boot loader's random data in the image (N7.13): wherever the pmap is.
#[cfg(any(
    not(target_os = "none"),
    target_arch = "x86_64",
    target_arch = "aarch64"
))]
pub mod randomdata;
// The root ramdisk `rdsetroot(8)` fills in the kernel's file (N9.1).
pub mod rdimage;
pub(crate) mod trust;

pub use explicit_bzero::{explicit_bzero, explicit_bzero_pod};
/* </CODE> */
