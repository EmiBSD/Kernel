# Testing

Four tiers. Every change lands with the tier it belongs to.

1. **Host unit tests**: `just test` (`cargo test -p libkern -p bsd`). Pure logic (libkern, errno,
   page-allocator math, queue adapters, formatting) runs on macOS through `hal`'s host double (`sys/hal/arch/host`).
   Every new `pub fn` with testable logic gets a test in the same file: an inline
   `#[cfg(test)] mod tests` in the `<TESTS>` zone at the end, whatever its length (there is no
   `tests.rs`; `rust-kernel.md`, file layout). `cargo xtask lz check` rejects a `tests.rs`, a
   `mod tests` outside `<TESTS>` and a `<TESTS>` zone without one.
   Table-driven tests for C-compatible behaviour (`strlcpy` return values, `crc32` vectors).
   The host tests share one process, and `setup_real_memory` (under
   `kernel::testutil::MEMORY`, the page system's lock since N3.3) gives each test fresh kernel
   memory, leaking the old one. So a global that test code touches and that holds kernel
   memory or pool items gets a `*_test_reset` called from `setup_real_memory` (or from the
   subsystem's shared setup), which
   forgets the old state without freeing it: freeing into, or growing from, an earlier test's
   memory or a pool initialised again since crashes a later test, and a panic inside
   `config_attach` or under a kernel lock then hangs the rest of the run (rule of
   2026-10-08, after the M16e close found it). Known resets (`rn_test_reset` went with `bsd`'s radix at N6.7b1: the kernel's
   trees keep no global),
   the kernel's `wsmux_test_reset` (the mux table; since N7.9b5, `bsd`'s copy gone, called by
   `setup_real_memory` with the kernel's `wsdisplay_test_reset`, `wskbd_test_reset`,
   `wsmouse_test_reset`, (N7.10b) `ukbd_test_reset` (`kernel::dev::usb::ukbd`: the USB
   console keyboard's slot forgotten, not dropped, and `hidkbd_test_reset`'s console flag
   and bell hook; `bsd`'s `legacy_test_reset` went with the legacy input adapter at
   N7.10b),
   `autoconf_test_reset` (`autoconf_attdet`),
   `pf_osfp_test_reset` (the fingerprint list), (N7.5b) `hal`'s host
   `device_window_test_reset` (`hal::arch::host`: the host pmap's device window, arm64's
   `vmmap` double of 1,024 pages, its cursor back at the start and its kernel mappings
   removed), called by the kernel's `testutil::pages_reset` (so by every `pages_install`
   and `pages_setup`; every test that maps a device holds `MEMORY`): the window is never
   given back by design, and agintc's tests alone take 964 of its pages, so the tests that
   mapped last found it full (`vm::km`'s device tests, ENOMEM, after N7.5b's pci tests);
   (N7.1d) the kernel's `disk_test_reset` (`kernel::dev::disk`: the disk list emptied, its handles forgotten, the counters zeroed; called by the disk tests' setup, the kernel's `hw.disknames` test and `bsd`'s shared VFS test setup, `kern::vfs_subr::tests::setup`, whose drivers' tests attach disks); (N7.7f) `bsd`'s `bio_test_reset` (`dev::bio`: the kernel's `bio_test_reset`, `kernel::dev::bio`'s registry forgotten, the devices' handles not dropped; the legacy controllers' table went with `bsd`'s softraid in N7.7f part D), called by `setup_real_memory`; (N7.5a) the kernel's `pci_vga_test_reset` (`kernel::dev::pci::pci`: `PCI_VGA`'s bus handle forgotten, never dropped, and its tag cleared), called by pci(4)'s attach test before it drives `pciattach`; (N7.11b) the kernel's `ofw_misc_test_reset` (`kernel::dev::ofw::ofw_misc`: the register maps' and the IOMMUs' registries unlinked, their records forgotten, not freed), called by the tree's fixture `testfdt::install` (and `empty`) under the tree's lock, since the records name an earlier tree's nodes and phandles; (N7.1b) the kernel's
   `evcount_test_reset`, `sensors_test_reset` and `wdog_test_reset` (the counters' and
   devices' lists unlinked and the per-CPU slots freed, the watchdog's driver and timeout
   forgotten), called by their own modules' test setups; `sensors_test_reset` keeps the
   `sensors` task queue (`SENSORS_TASKQ`, set once): a queue's threads and its pool item are
   the process's for every test, and no test frees what a later one's tasks run on;
   (N7.9b4a) the kernel's `wskbd_test_reset` (`kernel::dev::wscons::wskbd`: the console
   keyboard's routines, layouts and translation state, `wskbd_cngetc`'s position and the
   bell and key repeat defaults; the console keyboard's handle and its display's forgotten,
   not dropped), called by wskbd's console tests under their own lock; (N7.9a/c) the
   kernel's `wsfont_test_reset` (`kernel::dev::wsfont::wsfont`: the font list unlinked, the
   loaded fonts forgotten, not freed, `wsfont_init`'s flag and `cookiegen` back to 666, the
   built-ins' entries pointed at their statics again with no lock held), called by wsfont's
   tests under their own lock; (N7.9ac2) the kernel's `rasops_test_reset`
   (`kernel::dev::rasops::rasops`: the rotated-font cache and the claimed frame buffers'
   list unlinked, their records forgotten, not freed), called by rasops's tests' `setup`
   after wsfont's, under wsfont's lock (a rotated font's cookie names a font of the list
   that wsfont's reset forgot); (N7.12a) the kernel's `audio_test_reset`
   (`kernel::dev::audio`: the volume keys' table forgotten, its softcs' handles never
   dropped), called by audio(4)'s tests' `machine`, by wskbd(4)'s tests that press a volume
   key (under `testutil::MEMORY`: an unknown cookie falls back to audio unit 0) and by
   `bsd`'s `setup_real_memory`; (N7.11a) the kernel's `aml_test_reset`
   (`kernel::dev::acpi::dsdt`: the AML namespace's slab, its notify list, region handlers
   and last scope forgotten, not freed, and the parser's counters zeroed), called by dsdt's
   tests' `fresh` under their own lock (`NS_LOCK`) with the witness of acpi(4)'s lock;
   since N7.11a part C it also calls the kernel's `acpi_taskq_test_reset`
   (`kernel::dev::acpi::acpi`: the acpi thread's queued tasks, which name the namespace's
   nodes, forgotten, their `acpiwqpl` items never given back);
   (N6.7a1)
   `softnet_test_install` (`kernel::net::if_`, called by every fixture below that has
   interfaces) also forgets the work an earlier test left on the softnets
   (`kernel::base::task::taskq_test_forget`): the nfs tests' `lo0` left its input task and its
   packets there, which the next `with_smr_thread` freed into another memory. What is not
   memory but is counted or registered for the whole process is left as found by the test
   itself: the nfs fixture's `Drop` drains `lo0`, takes its addresses and routes off
   (`in_ifdetach`, `in6_ifdetach`) and runs SMR's releases (the mbuf pools' `nout`, `rttrash`
   and routing table 0 outlive every test), and registers the TCP tests' glue for the
   softnet's `tcp_input_mlist` before its own `tcp_init` (set once, the first glue's); in `setup_net`,
   `pfi_test_reset`, `bpf_test_reset`, `enc_test_reset`, the interface lists and (N6.4) the
   kernel's `igmp_test_reset` and `arp_test_reset`, (N6.5b) `nd6_test_reset` (the neighbor
   cache list, the hold total, ND's timeouts) and `dad_test_reset` (the DAD records' lists),
   (N6.5d) `frag6_test_reset` (IPv6 reassembly), `icmp6_test_reset` (the error rate limiter,
   the path MTU callbacks; the timer queues are left to `icmp6_init`) and `ip6_test_reset`
   (the send queue, `ip6intrq`); the kernel's seven of them (from `igmp_test_reset` on)
   also in the kernel's interface tests' `setup` (`kernel::net::if_`) and in the kernel's
   pcb fixture (`kernel::netinet::in_pcb`'s tests); `frag6_test_reset` also in frag6's
   tests, `icmp6_test_reset` in icmp6's, `ip6_test_reset` in icmp6's and `in6_proto`'s;
   (N7.8d) the kernel's `vlan_test_reset` (vlan(4)'s and svlan(4)'s tag tables: the chains'
   records forgotten, never retired), in `setup_net`, in the kernel's interface tests'
   `setup` and `ioctl_setup` (`kernel::net::if_`) and in vlan's own tests;
   (N8.6c2a) the kernel's `enc_test_reset` (`kernel::net::if_enc`: enc(4)'s tables of
   interfaces by routing domain and by unit forgotten, never freed), in `setup_net` and in
   the kernel's interface tests' `setup` and `ioctl_setup`;
   (N8.5i) the kernel's `pflog_test_reset` (`kernel::net::if_pflog`: the table of units
   emptied, its softcs' handles never dropped), called by pflog(4)'s tests' `setup`, and
   `pflow_test_reset` (`kernel::net::if_pflow`: the list of interfaces forgotten, its records
   never retired), called by pflow(4)'s, both under pf's turn and the network
   fixture's (one lock since N8.7, `testutil::memory()`); pflow's `setup` takes the clock's and the timeout wheel's locks before them
   (`kernel::time::tc::tests::LOCK`, `kernel::time::timeout::tests::LOCK`); only a test that
   failed leaves an interface to forget: the end of any other destroys its own and asserts
   that their mbufs are back, since `net::mbuf`'s tests read the pools' counts of the whole
   process;
   (N7.10a.c2) the kernel's `usb_test_taskq_reset` (`kernel::dev::usb::usb`: the bus and
   explore counts zeroed, the three task queues emptied with their tasks unlinked and their
   devices' handles forgotten, the running slots cleared), called by uhub's `HubBus` fixture
   before its bus attaches; (N7.10e) the kernel's `ucom_test_reset`
   (`kernel::dev::usb::ucom`: the ports table `UCOM_PORTS` forgotten, its softcs' handles
   not dropped), called by ucom's `Port` and uftdi's `Adapter` fixtures before a port attaches;
   (N8.5a) the kernel's `pf_tag_test_reset` (`kernel::net::pf::tag`: the tag and queue-id
   tables' lists forgotten, their `pf_tag_pl` items never given back), called by the tag
   tests' `setup` under their own lock and, since N8.7 made it `bsd`'s table too, by
   `setup_net`; (N8.5a) the kernel's `pf_test_reset`
   (`kernel::net::pf::state`: the purge's cursor `PF_PURGE` forgotten, its state handle
   never dropped; since N8.5g1 also the state ids started as `DIOCSTART` starts them, since a
   state of id 0 and creator 0 is one that has none yet), called by the state tests' `setup`,
   and by the rules' (`rule_eval`'s `testrules::World`), after `pfvar_priv`'s `testpf::setup`
   (which makes pf's pools once for the process under the pf tests' lock, which since N8.7 is
   `testutil::memory()`: a
   later call's `EBUSY` leaves each pool as it is, with its items, so a test counts its own
   items by `nout` before and after, never absolutely); the state tests leave the key tree,
   `tree_id` and the state list empty (the setup asserts all three); after a test that panicked
   while it held `testutil::MEMORY`, one that failed or a `should_panic` one
   (`testutil::a_holder_failed`, set where the lock is found poisoned), the next
   `testpf::setup` ends the states that are left, once, so that one failure is not
   every later pf test's, and says on the run's standard error how many: in a green run that
   line is a leak to look for (N8.7; the one test that leaves a state on purpose counts it in
   `testpf::MEANT_TO_STAY`, which that line leaves out, N9.PRE.7); a test that uses the pf
   tags too takes their lock (`pf_tag_test_setup`) before pf's turn: every test that takes
   more than one of these locks takes them in one order, the clock's
   (`tc::tests::LOCK`), the wheel's (`timeout::tests::LOCK`), the tags', then
   `testutil::memory()` (`testutil::MEMORY`, which is pf's turn too and which the thread that
   holds it may take again: `testpf::setup` and the network fixtures each take it); IPsec has no lock of
   its own since N8.7 (below); (N8.7) the kernel's `pfi_test_reset` (`kernel::net::pf::pf_if`: the
   records of interfaces and groups that an earlier test's memory left on the tree forgotten,
   `all`'s kept and cleared), called by `testpf::setup`, by the
   interface tests' `fresh` and `ioctl_setup` and by `testinet::setup`; what pf sent is in the process's send queues and in the test's own
   memory, so the test that made it send takes it (`testrules::sent`);
   (N8.6b1) the kernel's `tdb_test_reset` (`kernel::netinet::ip_ipsp`: the SA tables' and the
   identities' records unlinked and forgotten, not freed, the counts zeroed and the key events'
   log emptied), called by `testipsec::setup`, which every IPsec test uses, and by its `Turn`'s
   drop. Since N8.7 every packet asks the SA tables and the policies, so an IPsec test's turn is
   the memory's lock, `testutil::MEMORY`, which every fixture that sends or receives a packet
   holds: a policy of one test never refuses another's packet. `testipsec::setup()` takes that
   lock for a test with no other fixture; one with a fixture that holds it (`testinet::setup`,
   `testtcp::setup`, `testudp::setup`, ip_input's) calls `testipsec::setup_held(&guard)` after
   it; and the `Turn` either gives empties the tables, the policies and the protocols' switches
   (`net.inet.esp.enable` and its kin) when it is dropped, a failed test's too, before the lock
   goes. So the order is the clock's, the wheel's, the tags', the memory's (pf's turn too) and, after it,
   `testutil::crypto_serial`; a test that also takes a pf tag takes the tags' turn before
   (`Fix::tagged` of `pfkeyv2`'s tests, or `testipsec::clock()` and then `pf_tag_test_setup`);
   (N8.6b2) the kernel's `spd_test_reset` (`kernel::netinet::ip_spd`: the acquires unlinked, the
   policies' trees and the acquires forgotten, not freed, `ipsec_in_use` zeroed), called by
   `testipsec::setup` before `tdb_test_reset`; ip_spd's tests take the timeouts' lock
   (`timeout::tests::LOCK`) before that setup, since every acquire arms a timeout and other
   tests assert that the wheel is empty;
   (N8.6d) a test of IPsec's whole path (PF_KEY's SA and flow, the packet, the answer) takes
   its memory and its locks once (pfkeyv2_spd's `Proc`) and then calls the `fresh()` of the
   fixtures it needs (`kernel::net::if_::tests`, `kernel::net::route::tests`,
   `kernel::netinet::ip_input::tests`), in that order: their `setup()` without the memory and the locks;
   (N8.5c) the kernel's `pf_osfp_test_reset` (`kernel::net::pf::pf_osfp`: the fingerprints'
   list emptied, its records forgotten, their `pfosfp` and `pfosfpen` items never given back),
   called by the fingerprint tests' `setup` under pf's turn; since N8.5c `testpf::setup` also calls
   `pfi_initialize` (through `pfi_test_reset`), so the kif of `all` is on the tree for every pf test, made once for the
   process and never freed;
   (N8.5h) the kernel's `pf_ioctl_test_reset` (`kernel::net::pf::ioctl_rule`: the transactions
   of `/dev/pf`'s openers forgotten, what they hold never given back, and their counts zeroed),
   called by the rules' and the device's tests' `setup` under the pf tests' lock; the device's
   (`pf_ioctl.rs`) runs `pfattach`, so it holds the timeouts' lock before that one and its end
   puts back pf's settings, timeouts and limits, which are the process's;
   (N9.PRE.6) the kernel's `pdaemon_test_reset` (`kernel::vm::pdaemon`: who the page daemon is
   and the count of who waits for memory, forgotten), called by the page system's reset
   (`uvm_page_test_reset`, so by every `pages_install` and `pages_setup`), which also takes the
   page queues' two markers off after a scan that a panic cut; a test that dirties a file's
   pages ends its object (`uvm_vnp_terminate`), or it stays on the list that later tests flush; since a
   `UVM_PLA_WAITOK` request sleeps when memory is short, a test that uses it all up asks with
   `UVM_PLA_NOWAIT`, or has `vm::pdaemon`'s `testpd::with_a_daemon` give pages back;
   (N9.PRE.7) the kernel's `uvn_test_reset` (`kernel::vm::vnode`: the files on the pager's
   lists of the written and of those being synced taken off them: their dirty pages are of an
   earlier test's memory), called by `testutil::pages_reset_held`, so by every
   `pages_install` and `pages_setup`;
   (N8.7) the system's flow hash key (`kernel::testutil::stoeplitz_key`) has no reset: it is
   drawn once for the process, and before it every hash is 0, so every fixture whose records
   keep a hash (`testpf::setup`, `bsd`'s `setup_net`) draws it first: drawn by another test in
   the middle of `diff_pfsync`, it put the two copies of one state in two slices;
   (N8.5b) the kernel's `pfr_test_reset` (`kernel::net::pf::pf_table_ioctl`: the tables taken
   off `PFR_KTABLES`, their handles never dropped, the count 0), called by the table tests'
   `testtable::setup` after `testpf::setup` under pf's turn;
   (N8.2) the kernel's `crypto_test_reset` (`kernel::crypto::crypto`: the drivers' table and
   the software driver's sessions forgotten, never freed, the `cryptop` pool made once for the
   process), called under `kernel::testutil::crypto_serial` by the kernel's crypto,
   softraid, `ip_esp` and `pfkeyv2` tests, which then hold the kernel lock around `swcr_init` and
   the transforms, as their real callers do;
   (N8.5j) the kernel's `pfsync_test_reset` (`kernel::net::if_pfsync`: `PFSYNCIF`'s record, the
   running interface, forgotten, never freed), called by if_pfsync's test `setup` (which
   if_pfsync_input's tests use) and when that fixture is dropped, under the clock's, the
   wheel's and the memory's locks (pf's turn and the network fixture's), taken in that order (with states or without:
   another test's states would be told to this one's `pfsync0`), and its drop sets
   `PF_STATUS.running` back to 0; pf_test's tests with `defer` (N8.5g2) take
   `if_pfsync::tests::turns` before their own setup and hold its `Deferring`, whose start and
   drop call this reset; the pool `pfdefer` is made once for the process; a test that needs SAs too
   calls `testipsec::clock()` before them (it takes the clock's lock to set the time, once)
   and `testipsec::setup_held` after them;
   (N8.5e) pf's default rule (`kernel::net::pf::rule::PF_DEFAULT_RULE`, set once) is an item
   of those pools and stays the process's: `pf_default_rule_init` makes it at its first call
   and only writes the default timeouts back at a later one, so a test that changes a timeout
   calls it again;
   (N8.5f) the kernel's `pf_norm_test_reset` (`kernel::net::pf::pf_norm`: the datagrams an
   earlier test left in reassembly freed, not forgotten: their lists are pinned to them, and
   their pools are the process's), called by its tests' `setup` under the pf tests' lock;
   (N8.6d) the kernel's `pfkey_test_reset` (`kernel::net::pfkeyv2`: the `PF_KEY` sockets a
   test that panicked left open off the list, forgotten, not freed, and the registered and
   promiscuous counts zeroed; the message number goes on), called by its tests' `Fix::new`
   under `testutil::MEMORY`;
   (N9.0.3) the kernel's `rtsock_test_reset` (`kernel::net::rtsock`: the routing sockets a test
   that panicked left open off the list, forgotten, not freed, and `RTP_COUNT` zeroed), called
   by the routing sockets' tests' `Rtsock::new` under the clock's, the wheel's and the memory's
   locks, taken in that order;
   (N8.4a) WireGuard's pool of rate limiter entries (`kernel::net::wg_cookie::RATELIMIT_POOL`)
   has no reset: it is made once for the process (`cookie_init`, whose later calls answer
   `EBUSY` and leave it as it is), each entry is owned by its `CookieChecker`, which gives it
   back when it is dropped or by `cookie_checker_deinit`, and a test counts its own by `nout`
   before and after;
   (N8.4b) the kernel's `wg_test_reset` (`kernel::net::if_wg`: the count of wg(4)'s interfaces
   zeroed and its two task queues forgotten, never destroyed, with the last underload's time),
   called by its tests' `setup`; the pools and the cloner are made once for the process
   (`wgattach`), and each test's end checks that every item it took is back (`nout`), since a
   destroyed interface leaves none; the `wg_crypt` queue has four threads there, not `ncpus`
   (64 on the host: a barrier over them starves the other tests);
   (N6.5e: the interface address and multicast records are counted handles freed at their
   last, so `in_var_test_reset` and `in6_var_test_reset`, which forgot their free lists, are
   gone);
   in `ip_input`'s test setup, `ipq_test_reset` (reassembly) and
   `icmp_test_reset`; (N8.5g2) `ipq_test_reset` also in `bsd`'s `setup_net` (what pf's tests leave on
   IPv4's send queue); (N6.6b1) `ipq_test_reset` also in the kernel's pcb fixture
   (`testinet::setup`: an earlier test's packets left on IPv4's send queue were freed into
   another test's memory by a UDP test's `ip_send_test_take`); (N6.6a2) `kernel::netinet::tcp_subr::tcp_test_reset` (the SYN cache's
   sets forgotten, the debug ring zeroed), called by the kernel's TCP fixture (`testtcp::setup`)
   before `tcp_init`, and (N6.6a5, `bsd`'s tests run the kernel's TCP over their glue) by
   `bsd`'s `setup_net` (`pub` under the `doubles` feature, as `igmp_test_reset`); the server cache by `nfsrv_initcache` in the nfs tests' setup; (N6.7a2) the kernel's `nfs_test_reset` (the nfs client's queues and kq list; the node hash's chains are fixed and not reset), called by `vfs_test_reset`; (N6.7b2) the kernel's nfs server tables by `kernel::fs::nfs::nfssvc::nfsrv_test_reset` (its sockets and nfsds unlinked and forgotten, the flags and counts, and the duplicate request cache's `nfsrv_cache_test_reset`), called by `vfs_test_reset` under `nfsserver`; (N6.7b4) the kernel's `nfs_init` makes the server's tables (`nfsrv_init(0)`, `nfsrv_initcache`), so a fixture that calls it without `vfs_test_reset` (the nfs client's mount fixture in `kernel::fs::nfs::nfs_socket`'s tests) calls `nfsrv_test_reset` first: otherwise the new tables would drop an earlier test's records and hash table into that test's memory.
   (N9.6) A test that attaches a time-of-day chip takes `kernel::time::tests::LOCK` first, then
   the clock's (`tc::tests::LOCK`), and calls `todr_test_reset` before it attaches the chip and
   when it ends. (N9.8) `kernel::Kern`'s process, scheduler and open file tables are each host
   thread's own under `doubles`; `bsd`'s tests make fresh ones with `testmem::procinit()`
   (`kernel::kern::proc_test_reset`) and `filedesc_init()` (`kernel::kern::file_test_reset`),
   which forget the old ones and never free them.
   Process 0 is recorded once per test thread for a test glue that needs it (`set_process0`
   behind a `thread_local!` flag: a `test_proc_glue!` glue's process tables are the
   thread's; the diskless boot's `testkrpc` for `TestGlue`, `testnfs` for its own glue): the
   thread recorded is a pool item of that test's memory, leaked with it, which is harmless as
   a test global because leaked memory is never freed or reused and `proc0` is only read (its
   credential for `suser`), never freed through or grown from.
2. **Reference-backed tests**: `just test-ref`. Marked `#[ignore]`; they read `$OPENBSD_SRC`
   (set by the recipe to `reference/openbsd-src`) and cross-check constants against the C headers
   (`errno.h`, `param.h`, syscall numbers). They parse simple `#define` lines, nothing more.
   Beside them (N9.0.6), a C compiler holds every module of `sysdefs` to the headers of the pin:
   a changed or new public item there needs its row in the module's `c_abi!` block and
   `just abi-headers`; `just check-headers`, part of `just check`, says whether they agree.
3. **QEMU smoke tests**: `just smoke`. Boot the archs of `EMIBSD_ARCHS` headless (arm64 only
   until N10, decision 44), assert serial lines and the exit
   code (amd64 `isa-debug-exit`, arm64 semihosting). Every change to boot, console, traps or
   scheduling adds or updates an expectation in `tools/xtask`; a redesign that changes a serial
   line the smokes assert updates the expectation in the same commit; a line userland prints
   never changes.
   Every smoke and smoke2 run boots the `multiprocessor` kernel: since decision 40 (the
   user, 2026-10-17) it is the only kernel built: `multiprocessor` is a default feature of
   `bsd`, which refuses to compile without it, and `hal` and `kernel` are MP code only, with
   no such option (recipes build with `--features qemu`; the host tests and the images are
   MP too).
   Since the user's decision of 2026-10-07 (replacing the
   `-smp 4` everywhere of 2026-10-03) the CPU count is the justfile's `smp` variable,
   `-smp 2` by default (`ncpu`, from `EMIBSD_NCPU`, 2 or 4): every MP bug found so far needs
   only two CPUs. An expectation that names the count (`bsd: N processors`, `hw.ncpu=`,
   `cpuN at mainbus0`, `N of N application processors`, ...) follows `ncpu` through the
   justfile's derived variables (`aps`), so the recipe passes on 2 and on 4. A fixed group
   stays on `-smp 4` (`smp4`) to stress MP whatever `ncpu` says, with literal 4-CPU
   expectations: `smoke-mp` (mpstress, the kthread ping-pong), the multi-queue network
   smokes (`smoke-vmx`, `smoke-net-mp`, whose `-smp 8` boot stays as is) and
   `smoke-softraid` (the disk smoke under load) and `smoke-pfstress` (pf and IPsec reloaded under
   load; decision 71). `smoke-up` is the one single-processor boot
   per arch, kept to catch a dependency on a second CPU: since decision 40 it boots that same
   MP kernel with `--smp 1` (no longer a kernel built without the feature), and its
   expectations are the uniprocessor boot's, except any that names the CPU count. New smokes
   follow suit: MP, `{{smp}}`, both archs in their expectations, run on arm64 until N10;
   `{{smp4}}` only by the user's decision.
   `just ci-full` is `ci` with every `{{smp}}` recipe on four CPUs (`EMIBSD_NCPU=4`), then
   the installer end to end on the archs of `EMIBSD_ARCHS` (amd64's recipes wait for N10), also
   on four CPUs (the user's decision of
   2026-10-07): `smoke-install-amd64`, `smoke-install-arm64` (with `smoke-install-arm64-acpi`)
   and `smoke-install-boot-amd64`, `-arm64`, `-arm64-acpi`, which make the install media
   afresh from the tree, install to a fresh disk and boot the installed system, and (M16g)
   `smoke-install80-amd64`, `-arm64`, the same from `install80.img` as a USB stick with the
   installer answered over the console and no HTTP server; so it needs
   `just userland` and `just comp`. Two CPUs make the races rarer and nothing else checks the
   installer, so `ci-full` is mandatory before a milestone is marked met (N2 excepted:
   decision 24 runs it once at the N3 close for both), and its result (rc and wall time) goes
   in the milestone's closing commit. A milestone split into lettered
   sub-milestones (M16a..M16g, the user's decision of 2026-10-08) runs it once, at the
   whole milestone's close; each sub-milestone closes with `just ci`.
   `just smoke` runs the recipes of the justfile's `smokes` list in parallel, `JOBS` at a time
   (default 4; `cargo xtask smoke-all`, docs/ARCHITECTURE.md "Parallel smokes"). So a smoke
   recipe: is added to `smokes`; builds nothing in its body (what it boots is built by its
   dependencies and by `smoke-build`, which runs alone first); writes per-run files only
   through xtask (`EMIBSD_RUN_DIR` puts them in `target/smoke/<recipe>/`), never a shared
   path under `target/`; and depends on no other recipe's disks or order. A recipe that
   needs a fixed host port has it to itself; a time limit is not tightened to fit a quiet
   machine (`EMIBSD_TIMEOUT_SCALE` scales them under parallel load). `smoke-all` also
   watches each recipe from outside (the user's decision of 2026-10-09, after a recipe's
   xtask hung in macOS's dynamic loader for 2 h 30 min, past every limit, since those live
   inside it): a recipe over the sum of its boots' limits times the scale plus five minutes,
   or whose log has not grown for ten minutes, has its whole process tree killed and is
   reported `TIMEOUT`, a failure; the others go on and `smoke-all` exits non-zero. So a
   waiting boot prints a line a minute (`boot::Heartbeat`), and a recipe step that runs for
   minutes without output (none does yet) must print as it goes or it is taken for hung.
   One retry, and only one, for a firmware bug that is not ours (the user's decision of
   2026-10-09): a smoke boot that fails with a line of `boot::FIRMWARE_FLAKES` on its console
   and no kernel line yet (EDK2's UhciDxe ASSERT on arm64, EXT-1 in LZ's external bugs log;
   native keeps none, `subagents.md`) is booted once more, says so in its log, and `smoke-all`
   counts it; anything else, or a second failure, fails as before. A new entry there needs the
   user.
4. **Differential tests** (M12+): `just diff-openbsd`, beside `ci`, not in it. The same
   scenarios on EmiBSD and on the OpenBSD snapshot of `tools/xtask/openbsd-snapshot.toml`
   (docs/ARCHITECTURE.md "diff-openbsd"). Run it before closing a milestone and after any
   change to system calls, VFS or a file system. A new difference is a bug to fix in its own
   commit, or, only when EmiBSD must differ (an unported part with its visible stub, the
   branding, the snapshot's gap to the pin), an entry in `tools/xtask/diff-openbsd/
   expected.toml` with its reason, kept alone in its own step. An unported part that gets
   ported removes its entry. Scenario steps print only what is deterministic, or normalize it.
   Run it also before any commit in a security-sensitive area (`security-review.md`) and at
   every `N` milestone close.
   `just interop-openbsd` (N8.7; decided 2026-12-23, D5 of the brief of N8.7's tests) puts an
   EmiBSD VM and the installed OpenBSD snapshot on smoke2's private link: `interop-pfsync`,
   `interop-esp` and `interop-wg`. It neither fetches nor installs, so it needs `just userland`
   and one earlier `just diff-openbsd`. It stays beside `ci`, outside `smokes`: run it where
   `diff-openbsd` runs, at each milestone close and before a commit in pfsync, IPsec or
   WireGuard. A whole pass takes about four minutes.
5. **Lineage and budget checks**, part of `just ci`: `cargo xtask lz check` (`lineage.md`),
   `cargo xtask lz drift --strict` (no untriaged LZ commit, `lz-sync.md`) and
   `cargo xtask unsafe-report --check` (`unsafe-budget.md`). A milestone close is `just ci`,
   `just ci-full`, `just diff-openbsd` equal, `cargo xtask lz drift --security` empty, the
   numbers in the closing commit, and the annotated tag `n<N>-<name>` on that `docs:` commit,
   created and pushed by the main session with the user's OK (`git-commits.md`, Tags; the
   user's decision of 2026-10-22).

Always:

- `just clippy` runs clippy for arm64 AND host with `-D warnings` (amd64 at N10, decision 44).
  Both must pass.
- `just fmt` is `cargo fmt --all -- --check`.
- Develop first, compile later (the user's decision of 2026-10-16, docs/ZERO_UNSAFE.md decision
  23): no build, clippy or test runs per commit or per slice. The pre-commit hook keeps only
  `cargo fmt --check` and `cargo xtask lz check` (seconds). `just check` (build on arm64,
  clippy, fmt, `lz check`, `unsafe-report --check`, `just test`; no QEMU) runs at the milestone
  close, first, in a compile-and-fix pass; then the QEMU tiers below.
- The one bounded exception, decision 43 (the user, 2026-10-18): a slice that touches a hot
  path (the page fault, fork, exec, mmap/munmap, the scheduler, and what N4 adds) runs the
  host microbenchmarks of `sys/kernel/benches/vm.rs` (and the benches added for N4), debug
  (`--profile dev`) and release, before its commit, and the commit carries the result as
  `Bench:` lines (before -> after). An op that rises more than 10 % without a reason written
  in the commit body stops the agent, who asks the user. Host only: no QEMU per slice; the
  QEMU `just bench` stays at the close. Since decision 50 (the user, 2026-11-12) the host
  benches run once per milestone, at its close, against the milestone's start (all its
  slices together), not per slice and not after a review's fixes; a rise is bisected over
  the slices' commits, and a slice that changes a hot path says "measured at the close".
- Decision 50: a slice ends with `just build` and `cargo check -p bsd --tests` (plus `cargo
  check -p kernel --benches --features doubles` when it touches the benches); `just test`
  and `just clippy` run once per milestone, in the close's compile-and-fix pass.
  One amendment, decision 59's 5a-D7 (the user, 2026-12-20): a slice whose code is built but
  not wired into the booting kernel (N8's pf and IPsec before N8.7's flip) runs its own crates'
  host tests (`just cargo test -p <crate> <module>`) at its end, since no smoke reaches it.
- Decision 44 (the user, 2026-10-18): from N4 to N9 only arm64 is built, booted and measured.
  xtask's `smoke`, `smoke2`, `smoke-all`, `diff-openbsd` and `bench` and the justfile's `build`,
  `clippy` and `ci-full` read `EMIBSD_ARCHS` (default `arm64`; N4.0 lands the switch); an amd64
  boot is logged `SKIPPED (decision 44)`, counted apart by `smoke-all` and never green; the
  recipes and their amd64 expectations stay as they are for N10 (`EMIBSD_ARCHS=amd64,arm64`).
  Nothing of amd64 is written or fixed before N10; its tree is frozen at N9 and homologated at
  N10 (docs/ROADMAP.md). `userland` and `comp` follow `EMIBSD_ARCHS` since the user's decision
  of 2026-11-07, and so do the smokes' own preconditions (an amd64 file is checked only when
  amd64 is on).
- Decision 31 (the user, 2026-10-16) cuts the repetitions: the host checks (`lz check`,
  `unsafe-report --check`, `hal-check`, `abi-check`, fmt, `cargo test -p xtask`) run once per
  branch, by the integrator on `main` after the merge; a branch is merged into `main` once per
  milestone, at the close, unless a real dependency between branches exists, which is resolved
  by merging one branch into the other; every merge into `main` is followed by `just build` and
  `cargo check -p bsd --tests` (the lesson of `types.rs`); docs, STATUS and the session memory
  take one `docs:` commit at the close and one update at the end of the session, not per slice.
- `just ci` runs everything and is the definition of green **for a milestone**: the smokes,
  `lz drift --strict` and `just diff-openbsd` run once, at the milestone close, with `ci-full`
  (the user's decision of 2026-10-16: tests at the end of the milestone, not of each slice; the
  QEMU runs were costing each slice three times over). A failing close is bisected over the
  milestone's slices, which is why each slice is one commit series with its own hashes.
  No exception runs QEMU per commit since decision 23: a `security-review.md` area carries its
  `Security-Review:` trailer on every commit (written by the reviewer) and its smokes and
  `diff-openbsd` run at the milestone close with the rest. `ci-full`: N2's close runs without
  it, N3's runs it for both (decision 24), every later close runs it.
- Test code may use `unwrap`/`expect`/`panic!` (allowed via `clippy.toml`); kernel code may not.
- A test that needs `alloc` enables the `alloc` feature explicitly until M3 makes it default.
- Never weaken or delete a failing test to get green. Fix the code or tell the user.
