# Review of security-sensitive changes

OpenBSD's security properties are inherited through LZ and must survive the redesign. These
areas are security-sensitive, by where they are since N8: the primitives (`sys/lib/crypto/`),
crypto(9) (`sys/kernel/crypto/`), pf with pflog, pfsync and pflow (`sys/kernel/net/pf/`,
`sys/kernel/net/if_pf*`), WireGuard (`sys/kernel/net/if_wg*`, `wg_*`), IPsec
(`sys/kernel/netinet/ip_ipsp*`, `ip_spd`, `ip_esp`, `ip_ah`, `ip_ipcomp`, `ipsec_input`,
`ipsec_output`, `sys/kernel/net/pfkeyv2*`, `if_enc`), softraid's CRYPTO
(`sys/kernel/dev/softraid_crypto*`), pledge, unveil, `exec_*` and the ELF loader
(`sys/kernel/proc/`, `sys/kernel/fs/`), the page fault (`sys/kernel/vm/fault.rs`) and the pmaps,
copyin/copyout, the trap and system call entry and pointer authentication (`sys/hal/`,
`sys/entry/`), and `sys/kernel/dev/rnd.rs`.

- They are redesigned last within their subsystem, and crypto, IPsec, WireGuard and softraid
  CRYPTO last of all (N8, done), only with extra tests: the C's test vectors as table-driven tests,
  property tests for parsers and bounds, and constant-time behaviour kept where the C has it
  (`timingsafe_*`, no data-dependent branches or indexing).
- A commit that touches one of these areas carries `Security-Review: <what was checked>`: the
  invariant reviewed (bounds, lifetime, constant time, privilege boundary), the tests run, and
  the `diff-openbsd` scenarios that cover it. The review is written before the commit, by the
  agent that did not write the change when one is available (`large-changes.md`).
- At the milestone close (decision 23: nothing runs per commit): `just diff-openbsd` and every
  smoke of the area (`smoke-pf`, `smoke-wg`, `smoke-esp`, `smoke-ipcomp`, `smoke-softraid`,
  `smoke-login`, ... as the justfile names them) pass, and `cargo xtask lz drift --security` is
  empty for the area; the `Security-Review:` trailer is written per commit all the same.
- No new dependency and no new algorithm in `sys/lib/crypto/` or `sys/kernel/crypto/` without the
  user's decision; a primitive is re-expressed, never replaced.
- A redesign may not relax a check the C makes (a pledge, an unveil path, a bounds check, a
  privilege test); it may only make it a type. When a check becomes a type, the commit body
  says which check and which type.
- An LZ security fix (`lz-sync.md`) in one of these areas is applied, or its
  `covered-by-redesign` reason names the test or the type that makes the bug impossible.
