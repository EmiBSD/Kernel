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
 * Copyright (c) 2016 Patrick Wildt <patrick@blueri.se>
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
//! arm64 `<machine/fdt.h>`: the `fdt_intr_*` names.
//!
//! Upstream: sys/arch/arm64/include/fdt.h @ 3ce1f3f79392
//!
//! Status: `wip`. Milestone M4 ported `struct fdt_attach_args` and the `fdt_intr_*` aliases
//! of the `arm_intr_*_fdt` functions that exist; `stdout_node`, `stdout_speed`,
//! `fdt_cons_bs_tag` and `fdt_find_cons` are `arm64/machdep.rs` (and the `machine::fdt`
//! contract). M12 adds the `imap`/`msi` aliases, with PCI.
//!
//! Since N7.2b1b the root bus and the `simplebus*` row are the kernel's
//! (`kernel::dev::arm64::{mainbus, simplebus}`), which hand their children a typed
//! `kernel::dev::arm64::fdt::FdtArgs`. N7.11b part G deleted, with the last legacy FDT child
//! (N7.11a part D), `struct fdt_attach_args` and the machine's presenter that lent it and the
//! bus-space half of the legacy tags; N7.11c deleted their DMA half (`mainbus_dma_tag`, a
//! native simplebus's legacy tag, the `FdtOffer` bridge's implementation): a node's
//! `fa_dmat` is the kernel's own tag (`kernel::dev::arm64::bus_dma`).

pub use crate::arch::arm64::arm64::intr::{
    arm_intr_disable as fdt_intr_disable, arm_intr_disestablish_fdt as fdt_intr_disestablish,
    arm_intr_enable as fdt_intr_enable, arm_intr_establish_fdt as fdt_intr_establish,
    arm_intr_establish_fdt_cpu as fdt_intr_establish_cpu,
    arm_intr_establish_fdt_idx as fdt_intr_establish_idx,
    arm_intr_establish_fdt_idx_cpu as fdt_intr_establish_idx_cpu,
    arm_intr_establish_fdt_imap as fdt_intr_establish_imap,
    arm_intr_establish_fdt_imap_cpu as fdt_intr_establish_imap_cpu,
    arm_intr_establish_fdt_msi as fdt_intr_establish_msi,
    arm_intr_establish_fdt_msi_cpu as fdt_intr_establish_msi_cpu,
    arm_intr_get_parent as fdt_intr_get_parent,
};
/* </CODE> */
