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
//! `bsd`'s side of the kernel's virtual memory system (`kernel::vm`, N3.5): the system call
//! table's adapters (which pass the thread and its address space), `struct process`'s
//! address space hand-overs and the boot order, each a thin call into the kernel or one call
//! of `bsd`'s (since N5.0 nothing of `struct proc` is answered through a bridge here).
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
//!   are the kernel's, `nkmempages` the `Malloc` bridge's, and `CTL_VM` is dispatched by
//!   `kernel::base::sysctl`.
//! - The fifteen `sysent[]` entries of the vm system calls (`sys_mmap`, ..., `sys_obreak`):
//!   the `sysargs` unpacked and handed to `kernel::vm::mmap`/`unix` with the process's
//!   address space; their `Native` entries for the ABI (`native_mmap`, ..., `VM_ENTRIES`
//!   until decision 52) are `kernel::api::vm`'s, which run `mi_syscall` on the same row, so
//!   the prologue (`refreshcreds`, the pinned syscalls, pledge, the kernel lock rule) is the
//!   `Legacy` path's.
//! - `uvm_init` in the C's order around the kernel's two steps, `uvm_purge`, `uvm_exit`,
//!   `uvm_init_limits` and `fork1`'s share-or-copy (operations on `struct proc`, `struct process` and `struct plimit`), the
//!   u-area with the legacy pointer.
//! - What `sys/uvm/`'s adapters kept for `bsd` (N3.3 to N3.4e), now here: the page system's
//!   machine inputs (`uvm_page.c`: the segment policy and `uvm_page_physload`'s lines,
//!   `uvm_page_init` over the machine's constraints, `uvm_pagealloc`
//!   with the `(obj, anon)` pair (N5.1: `uvm_pagealloc_multi` is the kernel's `vm::page`'s,
//!   with the buffer cache; N7.boot9: `uvm_shutdown` too, for the kernel's `boot(9)`),
//!   `paddr_is_dma_reachable`, `uvm_page_physdump`, `uvm_pmr_print`); the vnode as the
//!   kernel's pager reaches it (`uvm_vnode.c`: `impl VnodeOps for Vnode`; N5.0: `BsdSysInfo` is
//!   gone, the pager reads `kernel::time::tc` and `kernel::base::reboot` itself) and the
//!   file systems' `uvn_attach`/`uvm_vnp_*` with `bsd`'s signatures; and `uvm_km.c`'s `bsd`
//!   shapes (`kp_dma*` over the machine's `dma_constraint`, `km_alloc`/`km_free` with the
//!   legacy pointer, `vm_min_kernel_address`).
//!
//! ## Deviations
//! - `uvm_page_physload` after `uvm_init` needs `km_alloc` for the segment's pages: the
//!   segment is ignored, with the C's lines, as the C does when that allocation fails (LZ's
//!   deviation, kept).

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
use core::sync::atomic::{AtomicUsize, Ordering};

use hal::user::UserPtr;
use hal::vm::param::{round_page, trunc_page};
use hal::vm::uvmexp::UVMEXP;
use kernel::vm::anon::Anon;
use kernel::vm::init::VmMachine;
use kernel::vm::km::{KmemDynMode, KmemPaMode, KmemVaMode, pa_mode};
use kernel::vm::map::{Vmspace as KVmspace, VmspaceRef};
use kernel::vm::mmap::MmapArgs;
use kernel::vm::object::Object;
use kernel::vm::page::{
    MAX_SEGS, Owner, PhysloadError, SegPolicy, SegStrat, VmPage, VmPhysseg, boot_segments,
    page_init_done, vm_physmem,
};

use kernel::vm::types::Voff;

use crate::machine::exec::MachineExec;
use crate::machine::param::MachineParam;
use crate::machine::{Machine, Pmap, VmParam};
use crate::sys::errno::Errno;
use crate::sys::param::{USPACE, USPACE_ALIGN};
use crate::sys::proc::Proc;
use crate::sys::proc::ProcExt;
use crate::sys::resourcevar::Plimit;
use crate::sys::syscallargs::{
    SysKbindArgs, SysMadviseArgs, SysMimmutableArgs, SysMinheritArgs, SysMlockArgs,
    SysMlockallArgs, SysMmapArgs, SysMprotectArgs, SysMqueryArgs, SysMsyncArgs, SysMunlockArgs,
    SysMunmapArgs, SysObreakArgs, SysPinsyscallsArgs,
};
use crate::sys::systm::{SysArgs, sysargs};
use crate::sys::types::Vaddr;
use crate::sys::types::{Register, Rlim};
use kernel::assert::kpanic;
use kernel::base::prf::printf;
use kernel::kassert;
use kernel::proc::resource::{RLIMIT_DATA, RLIMIT_RSS, RLIMIT_STACK};

/// The machine's constants `kernel::vm` reads (`kernel::vm::init::VmMachine`), handed down
/// by [`uvm_init`].
pub static VM_MACHINE: VmMachine = VmMachine {
    ldpgsz: <Machine as MachineExec>::LDPGSZ,
    uspace: USPACE,
    uspace_align: USPACE_ALIGN,
    have_uspace_guard: <Machine as MachineParam>::HAVE_USPACE_GUARD,
    dma_constraint: <Machine as Pmap>::DMA_CONSTRAINT,
};

/// `sysent[]`'s `mquery(2)`.
pub fn sys_mquery(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMqueryArgs = sysargs(v);
    let a = MmapArgs {
        addr: uap.addr.get() as usize,
        len: uap.len.get(),
        prot: uap.prot.get(),
        flags: uap.flags.get(),
        fd: uap.fd.get(),
        pos: uap.pos.get(),
    };
    retval[0] = p.with_space(|vm| kernel::vm::mmap::sys_mquery(p, vm, a))? as Register;
    Ok(())
}

/// `sysent[]`'s `mmap(2)`.
pub fn sys_mmap(p: &Proc, v: &SysArgs, retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMmapArgs = sysargs(v);
    let a = MmapArgs {
        addr: uap.addr.get() as usize,
        len: uap.len.get(),
        prot: uap.prot.get(),
        flags: uap.flags.get(),
        fd: uap.fd.get(),
        pos: uap.pos.get(),
    };
    retval[0] = p.with_space(|vm| kernel::vm::mmap::sys_mmap(p, vm, a))? as Register;
    Ok(())
}

/// `sysent[]`'s `msync(2)`.
pub fn sys_msync(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMsyncArgs = sysargs(v);
    p.with_space(|vm| {
        kernel::vm::mmap::sys_msync(vm, uap.addr.get() as usize, uap.len.get(), uap.flags.get())
    })
}

/// `sysent[]`'s `munmap(2)`.
pub fn sys_munmap(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMunmapArgs = sysargs(v);
    p.with_space(|vm| kernel::vm::mmap::sys_munmap(vm, uap.addr.get() as usize, uap.len.get()))
}

/// `sysent[]`'s `mprotect(2)`.
pub fn sys_mprotect(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMprotectArgs = sysargs(v);
    p.with_space(|vm| {
        kernel::vm::mmap::sys_mprotect(
            p,
            vm,
            uap.addr.get() as usize,
            uap.len.get(),
            uap.prot.get(),
        )
    })
}

/// `sysent[]`'s `pinsyscalls(2)`.
pub fn sys_pinsyscalls(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysPinsyscallsArgs = sysargs(v);
    p.with_space(|vm| {
        kernel::vm::mmap::sys_pinsyscalls(
            p,
            vm,
            uap.base.get() as usize,
            uap.len.get(),
            UserPtr::new(uap.pins.get() as usize),
            uap.npins.get(),
        )
    })
}

/// `sysent[]`'s `mimmutable(2)`.
pub fn sys_mimmutable(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMimmutableArgs = sysargs(v);
    p.with_space(|vm| kernel::vm::mmap::sys_mimmutable(vm, uap.addr.get() as usize, uap.len.get()))
}

/// `sysent[]`'s `minherit(2)`.
pub fn sys_minherit(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMinheritArgs = sysargs(v);
    p.with_space(|vm| {
        kernel::vm::mmap::sys_minherit(
            vm,
            uap.addr.get() as usize,
            uap.len.get(),
            uap.inherit.get(),
        )
    })
}

/// `sysent[]`'s `madvise(2)`.
pub fn sys_madvise(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMadviseArgs = sysargs(v);
    p.with_space(|vm| {
        kernel::vm::mmap::sys_madvise(vm, uap.addr.get() as usize, uap.len.get(), uap.behav.get())
    })
}

/// `sysent[]`'s `mlock(2)`.
pub fn sys_mlock(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMlockArgs = sysargs(v);
    p.with_space(|vm| kernel::vm::mmap::sys_mlock(p, vm, uap.addr.get() as usize, uap.len.get()))
}

/// `sysent[]`'s `munlock(2)`.
pub fn sys_munlock(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMunlockArgs = sysargs(v);
    p.with_space(|vm| kernel::vm::mmap::sys_munlock(vm, uap.addr.get() as usize, uap.len.get()))
}

/// `sysent[]`'s `mlockall(2)`.
pub fn sys_mlockall(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysMlockallArgs = sysargs(v);
    p.with_space(|vm| kernel::vm::mmap::sys_mlockall(p, vm, uap.flags.get()))
}

/// `sysent[]`'s `munlockall(2)`.
pub fn sys_munlockall(p: &Proc, _v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    p.with_space(kernel::vm::mmap::sys_munlockall)
}

/// `sysent[]`'s `kbind(2)`.
pub fn sys_kbind(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysKbindArgs = sysargs(v);
    p.with_space(|vm| {
        kernel::vm::mmap::sys_kbind(
            p,
            vm,
            UserPtr::new(uap.param.get() as usize),
            uap.psize.get(),
            uap.proc_cookie.get() as u64,
        )
    })
}

/// `sysent[]`'s `break` (`sys_obreak`).
pub fn sys_obreak(p: &Proc, v: &SysArgs, _retval: &mut [Register; 2]) -> Result<(), Errno> {
    let uap: &SysObreakArgs = sysargs(v);
    p.with_space(|vm| kernel::vm::unix::sys_obreak(p, vm, uap.nsize.get() as usize))
}

/// `uvm_init`: init the VM system. Called from `kern/init_main.c`: the bridges and the
/// machine's constants first, the page system over the machine's constraints, the kernel's
/// first step, `pmap_init`, the kernel memory allocators, the kernel's last step (the C's
/// order).
pub fn uvm_init() {
    // Ensure that the hardware set the page size.
    if UVMEXP.pagesize.load(Ordering::Relaxed) == 0 {
        kpanic(format_args!("uvm_init: page size not set"));
    }

    // averunnable.fscale = FSCALE: M5.

    // The u-areas `fork1` gives its threads (hal::cpu::thread's E4 provider).
    let _ = hal::cpu::thread::register_uarea_memory(&kernel::vm::glue::UAREAS);
    kernel::vm::init::uvm_machine_init(&VM_MACHINE);

    // Init the page sub-system. This includes allocating the vm_page structures, and setting
    // up all the page queues (and locks). Available memory will be put in the "free" queue,
    // kvm_start and kvm_end will be set to the area of kernel virtual memory which is
    // available for general use.
    let mut kvm_start = Vaddr::new(0);
    let mut kvm_end = Vaddr::new(0);
    uvm_page_init(&mut kvm_start, &mut kvm_end);

    // The map sub-system, kernel_map and the kernel object, the fault's tuning.
    let base = VM_MIN_KERNEL_ADDRESS.load(Ordering::Relaxed);
    kernel::vm::init::uvm_init_early(Vaddr::new(base), (kvm_start, kvm_end));

    // Init the pmap module. The pmap module is free to allocate memory for its private use
    // (e.g. pvlists).
    crate::machine::pmap::pmap_init();

    // step 6: init uvm_km_page allocator memory.
    let _ = crate::unported!("uvm_km_page_init");

    // Make kernel memory allocators ready for use. After this call the malloc memory allocator
    // can be used.
    crate::kern::kern_malloc::kmeminit();

    // step 7.5: init the dma allocator, which is backed by pools.
    kernel::base::dma_alloc::dma_alloc_init();

    // The pagers, the amaps, the kernel's swap object, the anons, the best-fit switches.
    kernel::vm::init::uvm_init_late(crate::machine::intr::IPL_MPFLOOR);
}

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

/*
 * The page system's machine inputs (uvm_page.c, uvm_page.h): the kernel's page system
 * (kernel::vm::page) over the machine's segment policy and DMA constraints, and bsd's buffer
 * cache statistics.
 */

// Physical memory segment strategies: how vm_physmem[] is kept.

/// Random: put it at the end (if this is "1" then we revert to a "contig" case).
pub const VM_PSTRAT_RANDOM: i32 = 1;
/// Binary search (sorted by address).
pub const VM_PSTRAT_BSEARCH: i32 = 2;
/// Linear search (sorted by largest segment first).
pub const VM_PSTRAT_BIGFIRST: i32 = 3;

/// `VM_PHYSSEG_MAX` of the selected machine.
pub const VM_PHYSSEG_MAX: usize = <Machine as VmParam>::VM_PHYSSEG_MAX;
/// `VM_PHYSSEG_STRAT` of the selected machine.
pub const VM_PHYSSEG_STRAT: i32 = <Machine as VmParam>::VM_PHYSSEG_STRAT;

/// The machine's segment policy, as the kernel's page system takes it (an unknown strategy,
/// the C's "unknown physseg strategy selected!" panic, fails the build: see the end).
const SEG_POLICY: SegPolicy = SegPolicy {
    max: VM_PHYSSEG_MAX,
    strat: match VM_PHYSSEG_STRAT {
        VM_PSTRAT_BSEARCH => SegStrat::Bsearch,
        VM_PSTRAT_BIGFIRST => SegStrat::Bigfirst,
        _ => SegStrat::Random,
    },
};

/// The C's `(obj, anon)` pair (at most one of them) as the kernel's [`Owner`].
pub fn owner<'a>(obj: Option<&'a Object>, anon: Option<&'a Anon>) -> Owner<'a> {
    kassert!(obj.is_none() || anon.is_none());
    match (obj, anon) {
        (Some(o), _) => Owner::Object(o),
        (None, Some(a)) => Owner::Anon(a),
        (None, None) => Owner::None,
    }
}

/// `uvm_page_init`: init the page system (the kernel's, with the machine's DMA constraints
/// and the buffer cache's statistics). Called from `uvm_init()`. Returns the range of kernel
/// virtual memory left after the boot allocations in `kvm_startp`/`kvm_endp`.
pub fn uvm_page_init(kvm_startp: &mut Vaddr, kvm_endp: &mut Vaddr) {
    // The page system steals its boot memory through the pmap (the host double bootstraps it
    // here, as no boot path does).
    <Machine as Pmap>::pmap_bootstrap_lazy();
    kernel::vm::page::uvm_page_init(<Machine as Pmap>::UVM_MD_CONSTRAINTS);

    // pass up the values of virtual_space_start and virtual_space_end (what the last
    // pmap_steal_memory left) to the upper layers of the VM.
    let (start, end) = <Machine as Pmap>::pmap_steal_bounds();
    *kvm_startp = Vaddr::new(round_page(start.as_usize()));
    *kvm_endp = Vaddr::new(trunc_page(end.as_usize()));
}

/// `uvm_page_physload`: load physical memory into VM system. All args are PFs; all pages in
/// start/end get vm_page structures; areas marked by avail_start/avail_end get added to the
/// free page pool; we are limited to `VM_PHYSSEG_MAX` physical memory segments.
pub fn uvm_page_physload(
    start: usize,
    end: usize,
    avail_start: usize,
    avail_end: usize,
    flags: i32,
) {
    match kernel::vm::page::uvm_page_physload(start, end, avail_start, avail_end, flags, SEG_POLICY)
    {
        Ok(()) => {}
        Err(PhysloadError::Full { max }) => {
            printf(format_args!(
                "uvm_page_physload: unable to load physical memory segment\n"
            ));
            printf(format_args!(
                "\t{} segments allocated, ignoring {:#x} -> {:#x}\n",
                max, start, end
            ));
            printf(format_args!("\tincrease VM_PHYSSEG_MAX\n"));
        }
        Err(PhysloadError::AfterInit) => {
            printf(format_args!(
                "uvm_page_physload: can not malloc vm_page structs for segment\n"
            ));
            printf(format_args!("\tignoring {:#x} -> {:#x}\n", start, end));
        }
    }
}

/// `uvm_page_physdump`: prints the physical memory config (XXXCDC: TMP TMP TMP DEBUG DEBUG
/// DEBUG). Call from DDB.
pub fn uvm_page_physdump() {
    let mut boot = [VmPhysseg::EMPTY; MAX_SEGS];
    let segs: &[VmPhysseg] = if page_init_done() {
        vm_physmem()
    } else {
        let n = boot_segments(&mut boot);
        &boot[..n]
    };
    printf(format_args!(
        "uvm_page_physdump: physical memory config [segs={} of {}]:\n",
        segs.len(),
        VM_PHYSSEG_MAX
    ));
    for seg in segs {
        printf(format_args!(
            "{:#x}->{:#x} [{:#x}->{:#x}]\n",
            seg.start, seg.end, seg.avail_start, seg.avail_end
        ));
    }
    printf(format_args!("STRATEGY = "));
    match VM_PHYSSEG_STRAT {
        VM_PSTRAT_RANDOM => printf(format_args!("RANDOM\n")),
        VM_PSTRAT_BSEARCH => printf(format_args!("BSEARCH\n")),
        VM_PSTRAT_BIGFIRST => printf(format_args!("BIGFIRST\n")),
        _ => printf(format_args!("<<UNKNOWN>>!!!!\n")),
    };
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
    // The kernel's segment table holds the machine's.
    assert!(VM_PHYSSEG_MAX <= MAX_SEGS);
    // uvm_page_physload: unknown physseg strategy selected!
    assert!(matches!(
        VM_PHYSSEG_STRAT,
        VM_PSTRAT_RANDOM | VM_PSTRAT_BSEARCH | VM_PSTRAT_BIGFIRST
    ));
};

/*
 * The file systems' calls into the vnode pager with bsd's signatures (the vnode as the pager
 * reaches it, `VnodeOps`, is the kernel's own since N5.2: `kernel::fs::subr`).
 */

/*
 * Kernel memory with bsd's shapes (uvm_km.c): the DMA modes over the machine's constraint,
 * km_alloc/km_free with the legacy pointer, and the kernel's first virtual address.
 */

/// `vm_min_kernel_address`: base of kernel virtual memory (a runtime value: amd64 shifts the
/// kernel map above its direct map, `init_x86_64`), read by [`uvm_init`].
pub static VM_MIN_KERNEL_ADDRESS: AtomicUsize =
    AtomicUsize::new(<Machine as VmParam>::VM_MIN_KERNEL_ADDRESS);

/// `kp_dma_contig`: one physically contiguous DMA-reachable segment.
pub static KP_DMA_CONTIG: KmemPaMode = KmemPaMode {
    kp_maxseg: 1,
    ..pa_mode(<Machine as Pmap>::DMA_CONSTRAINT)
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

/// The host tests' stand-in for the boot glue's `pmap_bootstrap`, which they never run:
/// bootstraps the host pmap, so the kernel map's token is adopted before any path of the
/// kernel's allocator that maps can run (a machine's boot glue does it before `uvm_init`).
#[cfg(test)]
pub(crate) fn uvm_km_test_init() {
    <Machine as Pmap>::pmap_bootstrap_lazy();
}

/* </CODE> */

/* <TESTS> */
#[cfg(test)]
mod tests {
    // Over the host's memory (`setup_real_memory`, which runs uvm_km_test_init).

    use hal::mem::malloc::MArray;

    use super::*;
    use crate::kern::testmem::setup_real_memory;
    use crate::sys::malloc::{M_PINSYSCALL, M_WAITOK};
    use crate::sys::param::PAGE_SIZE;
    use crate::sys::syscall::{SYS_MAXSYSCALL, SYS_getpid, SYS_getppid};
    use crate::sys::syscall_mi::pin_check;
    use kernel::vm::km::{KD_NOWAIT, KP_ZERO, KV_ANY, uvm_km_pgremove_intrsafe};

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
        // The kernel's token is reachable once uvm_km_test_init ran: an empty range is a
        // kremove of nothing, not a panic.
        let va = Vaddr::new(0xffff_9800_0000_0000);
        uvm_km_pgremove_intrsafe(va, va);
    }

    #[test]
    fn a_pinsyscalls_table_is_honoured_at_syscall_entry() {
        // sys_pinsyscalls builds the table in an MArray and hands it to the process (its
        // ReadMostly ps_libcpin, replaced as below): pin_check, at every system call, reads it.
        let _g = setup_real_memory();
        let pr = crate::kern::proc_glue::test_process(1);
        let p = crate::kern::proc_glue::test_thread(pr);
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
        assert_eq!(pin_check(p, SYS_getpid as Register), Ok(()));
        // The table goes with its owner (the kernel test double's malloc).
        drop(pr.ps_libcpin.replace(kernel::proc::PinTable::NONE));
    }
}
/* </TESTS> */
