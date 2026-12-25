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
 * Copyright (c) 1991, 1993 The Regents of the University of California.
 * Copyright (c) 1988 University of Utah.
 *
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 * from: Utah $Hdr: vm_mmap.c 1.6 91/10/21$
 *      @(#)vm_mmap.c   8.5 (Berkeley) 5/19/94
 * from: Id: uvm_mmap.c,v 1.1.2.14 1998/01/05 21:04:26 chuck Exp
 */

/*
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
 * Copyright (c) 1991, 1993 The Regents of the University of California.
 * Copyright (c) 1988 University of Utah.
 *
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 * from: Utah $Hdr: vm_unix.c 1.1 89/11/07$
 *      @(#)vm_unix.c   8.1 (Berkeley) 6/11/93
 * from: Id: uvm_unix.c,v 1.1.2.2 1997/08/25 18:52:30 chuck Exp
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
 *	@(#)vm_glue.c	8.6 (Berkeley) 1/5/94
 * from: Id: uvm_glue.c,v 1.1.2.8 1998/02/07 01:16:54 chs Exp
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
 * Copyright (c) 1982, 1986, 1989, 1993
 *      The Regents of the University of California.
 *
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
 *      @(#)vm_meter.c  8.4 (Berkeley) 1/4/94
 * from: Id: uvm_meter.c,v 1.1.2.1 1997/08/14 19:10:35 chuck Exp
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
 *
 * from: Id: uvm_init.c,v 1.1.2.3 1998/02/06 05:15:27 chs Exp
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
 *	@(#)vm_page.h   7.3 (Berkeley) 4/21/91
 *	@(#)vm_page.c   8.3 (Berkeley) 3/21/94
 * from: Id: uvm_page.h,v 1.1.2.6 1998/02/04 02:31:42 chuck Exp
 * from: Id: uvm_page.c,v 1.1.2.18 1998/02/06 05:24:42 chs Exp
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
 *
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
 * 3. All advertising materials mentioning features or use of this software
 *    must display the following acknowledgement:
 *      This product includes software developed by Charles D. Cranor and
 *      Washington University.
 * 4. The name of the author may not be used to endorse or promote products
 *    derived from this software without specific prior written permission.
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
 *
 * from: Id: uvm_vnode.h,v 1.1.2.4 1997/10/03 21:18:24 chuck Exp
 */
/*
 * Copyright (c) 1997 Charles D. Cranor and Washington University.
 * Copyright (c) 1991, 1993
 *      The Regents of the University of California.
 * Copyright (c) 1990 University of Utah.
 *
 * All rights reserved.
 *
 * This code is derived from software contributed to Berkeley by
 * the Systems Programming Group of the University of Utah Computer
 * Science Department.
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
 *      @(#)vnode_pager.c       8.8 (Berkeley) 2/13/94
 * from: Id: uvm_vnode.c,v 1.1.2.26 1998/02/02 20:38:07 chuck Exp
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
/* </LICENSES> */

/* <CODE> */
//! `bsd`'s side of the kernel's virtual memory system (`kernel::vm`, N3.5): the limits of
//! process 0, and the page and kernel memory allocators with LZ's signatures for the
//! self-test, each a thin call into the kernel.
//!
//! Upstream: sys/uvm/uvm_mmap.c @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_unix.c @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_glue.c @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_meter.c @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_init.c @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_page.h @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_page.c @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_vnode.h @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_vnode.c @ 3ce1f3f79392
//! Upstream: sys/uvm/uvm_km.c @ 3ce1f3f79392
//! LZ: sys/uvm/uvm_mmap.rs@3c62ede68802
//! LZ: sys/uvm/uvm_unix.rs@3c62ede68802
//! LZ: sys/uvm/uvm_glue.rs@3c62ede68802
//! LZ: sys/uvm/uvm_meter.rs@3c62ede68802
//! LZ: sys/uvm/uvm_init.rs@3c62ede68802
//! LZ: sys/uvm/uvm_page.rs@3c62ede68802
//! LZ: sys/uvm/uvm_vnode.rs@3c62ede68802
//! LZ: sys/uvm/uvm_km.rs@3c62ede68802
//!
//! - N5.0: no bridge left here. `BsdVmProc` (`kernel::vm::proc::VmProc`, curproc's facts, one
//!   call of `bsd`'s each, N3.5 S1) is gone: the vm system calls and the fault take the thread
//!   the adapters below pass, and the one call that is still `bsd`'s is the file glue's
//!   (`FileGlue::vnode_ops`; the text vnode's mount is the kernel process's `textvp`'s since
//!   N5.3, `pledge_protexec` the kernel's since N8.9c).
//!   N4.6b: `BsdVmSysctl`
//!   (`kernel::vm::meter::VmSysctl`) is gone: the sysctl helpers, `averunnable` and `allproc`
//!   are the kernel's, `nkmempages` `hal`'s, and `CTL_VM` is dispatched by
//!   `kernel::base::sysctl`.
//! - The fifteen `sysent[]` entries of the vm system calls (`sys_mmap`, ..., `sys_obreak`) are
//!   gone since N9.9: `kernel::api::vm`'s functions call `kernel::vm::mmap`/`unix`.
//! - `uvm_init_limits`, over `struct plimit`. `uvm_init` is the kernel's since N9.12
//!   (`kernel::vm::init`), with the machine's numbers.
//! - What `sys/uvm/`'s adapters kept for `bsd` (N3.3 to N3.4e), now here: `uvm_pagealloc`
//!   with the `(obj, anon)` pair (N5.1: `uvm_pagealloc_multi` is the kernel's `vm::page`'s,
//!   with the buffer cache; N7.boot9: `uvm_shutdown` too, for the kernel's `boot(9)`),
//!   `paddr_is_dma_reachable`, `uvm_pmr_print`); the vnode as the
//!   kernel's pager reaches it (`uvm_vnode.c`: `impl VnodeOps for Vnode`; N5.0: `BsdSysInfo` is
//!   gone, the pager reads `kernel::time::tc` and `kernel::base::reboot` itself) and the
//!   file systems' `uvn_attach`/`uvm_vnp_*` with `bsd`'s signatures; and `uvm_km.c`'s `bsd`
//!   shapes (`km_alloc`/`km_free` with the legacy pointer).
//!
//! ## Deviations
//! - `uvn_attach` of a block device needs the device switch (`bdevsw[].d_type`, `DIOCGPART`
//!   through `d_ioctl`, `conf.c`): reported by the kernel's pager, and the attach fails (NULL)
//!   as for a device that is not a disk (LZ's). `uvm_vnp_sync(NULL)` is `uvm_vnp_sync(None)`;
//!   `UVM_PAGE_OWN` is not configured; the `DEBUG`
//!   printfs are compiled out as in C (LZ's).
//! - `sysctl_proc_args` (`kern_sysctl.rs`) answers `EINVAL` when the victim's vmspace is gone
//!   between its `PS_EXITING` check and the reference (`Process::vmspace_share` is `None`),
//!   where the C would read a freed pointer.
//!
//! ## Redesign
//! - N3.5 S1: written dead (nothing registered the bridges or named these entries until the
//!   flip). N3.5 S2, the flip: `sys/uvm/` is gone; this module is `bsd`'s only file of the
//!   subsystem, `forbid` and with no `unsafe`, every call a safe function of `bsd`, `hal` or
//!   `kernel`.
//! - The process's address space is the kernel's counted handle in the C pointer's slot
//!   (`Process::ps_vmspace`, a `Cell<Option<VmspaceRef>>` of a pointer's size: the
//!   `processpl` item does not grow); `fork1` sets it, `exec`
//!   replaces it (`kernel::proc::exec`), the reaper takes it; the threads' copy
//!   `p_vmspace` is a handle of the thread's own, which the thread alone reads (N9.8a). A reader that keeps the vmspace while it
//!   reads it (`fill_kproc`, `kern.proc_args`) holds a handle of its own
//!   (`Process::vmspace_share`) and a reference (the C's `uvmspace_addref`), given back by
//!   `uvmspace_free`.
//! - `pinsyscalls(2)`'s table is the kernel's `MArray` handed to the process (its
//!   `ps_libcpin`, a `hal::sync::slot::ReadMostly<kernel::proc::PinTable>` since N4.6a):
//!   `pin_check` borrows it, `exit` and `exec` replace it and it goes with its owner (the C's
//!   `free(.., M_PINSYSCALL, ..)`).
//! - `uvmexp` goes out to `vm.uvmexp` as the bytes `UvmexpCopy::to_ne_bytes` lays out (hal),
//!   so `bsd`'s `unsafe impl SysctlPlain for UvmexpCopy` is gone.

use core::ptr::NonNull;

use kernel::kassert;
use kernel::proc::resource::{RLIMIT_DATA, RLIMIT_RSS, RLIMIT_STACK};
use kernel::vm::anon::Anon;
use kernel::vm::km::{KmemDynMode, KmemPaMode, KmemVaMode};
use kernel::vm::map::{Vmspace as KVmspace, VmspaceRef};
use kernel::vm::object::Object;
use kernel::vm::page::{Owner, VmPage};
use kernel::vm::types::Voff;

use crate::sys::resourcevar::Plimit;
use crate::sys::types::{Rlim, Vaddr};

/// `uvm_init_limits`: init per-process VM limits, the kernel's numbers
/// (`kernel::vm::glue::default_limits`) on `limit0`.
pub fn uvm_init_limits(limit0: &mut Plimit) {
    let l = kernel::vm::glue::default_limits();
    let mut set = |which: usize, cur: Rlim, max: Option<Rlim>| {
        let r = &mut limit0.pl_rlimit[which];
        r.rlim_cur = cur;
        if let Some(m) = max {
            r.rlim_max = m;
        }
    };
    set(RLIMIT_STACK, l.stack.0 as Rlim, Some(l.stack.1 as Rlim));
    set(RLIMIT_DATA, l.data.0 as Rlim, Some(l.data.1 as Rlim));
    set(RLIMIT_RSS, l.rss_cur as Rlim, None);
}

/// The C's `(obj, anon)` pair (at most one of them) as the kernel's [`Owner`].
pub fn owner<'a>(obj: Option<&'a Object>, anon: Option<&'a Anon>) -> Owner<'a> {
    kassert!(obj.is_none() || anon.is_none());
    match (obj, anon) {
        (Some(o), _) => Owner::Object(o),
        (None, Some(a)) => Owner::Anon(a),
        (None, None) => Owner::None,
    }
}

/// `uvm_pagealloc`: allocate vm_page from a particular free list. Returns `None` if no pages
/// free; only one of obj or anon can be non-null; caller must activate/deactivate page if it
/// is not wired.
pub fn uvm_pagealloc(
    obj: Option<&Object>,
    off: Voff,
    anon: Option<&Anon>,
    flags: i32,
) -> Option<&'static VmPage> {
    kernel::vm::page::uvm_pagealloc(owner(obj, anon), off, flags)
}

const _: () = {
    // Process::ps_vmspace holds the counted handle where the C has the pointer, in the same
    // word: the processpl item (vmstat -m) does not grow.
    assert!(
        core::mem::size_of::<core::cell::Cell<Option<VmspaceRef>>>()
            == core::mem::size_of::<*const KVmspace>()
    );
};

/// `km_alloc`: allocate `sz` bytes of kernel memory with the given virtual, physical and
/// dynamic modes (`kernel::vm::km::km_alloc`, its address as the legacy pointer).
pub fn km_alloc(
    sz: usize,
    kv: &KmemVaMode,
    kp: &KmemPaMode,
    kd: &KmemDynMode,
) -> Option<NonNull<u8>> {
    let va = kernel::vm::km::km_alloc(sz, kv, kp, kd)?;
    NonNull::new(core::ptr::with_exposed_provenance_mut::<u8>(va.as_usize()))
}

/// `km_free`: returns what `km_alloc` gave, with the same modes (`kernel::vm::km::km_free`).
pub fn km_free(v: NonNull<u8>, sz: usize, kv: &KmemVaMode, kp: &KmemPaMode) {
    kernel::vm::km::km_free(Vaddr::new(v.as_ptr().addr()), sz, kv, kp);
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Over the host's memory (`setup_real_memory`).

    use core::sync::atomic::Ordering;

    use hal::mem::malloc::MArray;
    use hal::vm::uvmexp::UVMEXP;

    use super::*;
    use crate::kern::testmem::setup_real_memory;
    use crate::sys::param::PAGE_SIZE;
    use crate::sys::syscall::{SYS_MAXSYSCALL, SYS_getpid, SYS_getppid};
    use kernel::syscall::pin_check;
    use kernel::vm::km::{KD_NOWAIT, KP_ZERO, KV_ANY, uvm_km_pgremove_intrsafe};
    use sysdefs::base::malloc::{M_PINSYSCALL, M_WAITOK};

    fn free_pages() -> i32 {
        UVMEXP.free.load(Ordering::Relaxed)
    }

    #[test]
    fn km_free_puts_the_pages_back_on_the_free_list() {
        let _g = setup_real_memory();
        let before = free_pages();
        let p = km_alloc(2 * PAGE_SIZE, &KV_ANY, &KP_ZERO, &KD_NOWAIT).expect("two pages");
        assert_eq!(free_pages(), before - 2);
        km_free(p, 2 * PAGE_SIZE, &KV_ANY, &KP_ZERO);
        // uvm_pglistfree's way: counted free at once. On the host (no `multiprocessor`) the
        // per-CPU cache is the free list itself, so this cannot tell the two paths apart; the
        // kernel crate's km tests do (`UVMEXP.free` against the cache's count).
        assert_eq!(free_pages(), before);
    }

    #[test]
    fn pgremove_intrsafe_runs_after_the_test_set_up() {
        let _g = setup_real_memory();
        // The kernel's token is reachable once the set-up ran: an empty range is a
        // kremove of nothing, not a panic.
        let va = Vaddr::new(0xffff_9800_0000_0000);
        uvm_km_pgremove_intrsafe(va, va);
    }

    #[test]
    fn a_pinsyscalls_table_is_honoured_at_syscall_entry() {
        // sys_pinsyscalls builds the table in an MArray and hands it to the process (its
        // ReadMostly ps_libcpin, replaced as below): pin_check, at every system call, reads it.
        let _g = setup_real_memory();
        let pr = crate::kern::testmem::test_process(1);
        let p = crate::kern::testmem::test_thread(pr);
        let mut pins =
            MArray::new(M_PINSYSCALL, M_WAITOK, SYS_MAXSYSCALL, |_| 0u32).expect("the table");
        // The host has no user mode: the system call instruction is at 0 (PROC_PC is 0, no
        // signal trampoline), inside [0, PAGE_SIZE).
        pins[SYS_getpid as usize] = u32::MAX; // "multiple locations"
        pins[SYS_getppid as usize] = 0; // not pinned
        drop(pr.ps_libcpin.replace(kernel::proc::PinTable {
            start: 0,
            end: PAGE_SIZE,
            pins: Some(pins),
        }));
        {
            let t = pr.ps_libcpin.read();
            assert_eq!((t.start, t.end), (0, PAGE_SIZE));
            assert_eq!(t.npins(), SYS_MAXSYSCALL);
        }
        let p = hal::ds::pin::pin_static(p);
        assert_eq!(
            pin_check(p, SYS_getpid as crate::sys::types::Register),
            Ok(())
        );
        // The table goes with its owner (the kernel test double's malloc).
        drop(pr.ps_libcpin.replace(kernel::proc::PinTable::NONE));
    }
}
/* </TESTS> */
