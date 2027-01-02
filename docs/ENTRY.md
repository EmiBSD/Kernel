# The one door above `hal`: `sys/entry` (decisions 56, 58 and 75)

`entry` is the one door by which `hal`'s assembly enters Rust above it: `entry_user_trap` for a
trap from userland, `kernel_start` for the boot (decision 75, N9.14b). Both are symbols the linker
resolves. The crate is also the kernel's binary, `/bsd`: nothing is above it. Most of this document
is about the trap, which has the rules and the history; the boot is the second part of section 3.

**Status: decision 56 as amended by decision 58, which the user signed on 2026-11-27. E0
(coverage, the bench row) and E1 (the way out) are built and on `main` (`8b030374`,
`c46ea94e`); the register round trip is too (`15fc387b`, syscalls/entry#4); E2 (the crate) is
built and merged (`52d5216b`), E3 (the documents) too (`e2adb8d4`), and the close is done
(the bench pair of section 8: no row over +10 %).** E2 was built once under decision 56's first shape, on a branch
that was never merged (tip `400c1071`); on 2026-11-27 the user changed its design (section
10) and it was built again on a fresh branch. Decision 20 is not amended. Sections 1 and 6
describe the tree before E2 (`c46ea94e`), the problem and what moved; the rest describes the
tree as built.
Nothing here changes what userland sees. arm64 only (decision 44). Decision 75 (2026-12-26) put the
boot's function and the image's link in the same crate and changed no line of the trap's code
(section 10).

## 1. The problem

Before E2 a user program entered the kernel image through `hal`, and `hal` called upward through
pointers registered at boot:

```mermaid
flowchart LR
    U["userland"] -->|"trap"| HAL["hal"]
    HAL -.->|"registered pointer: the system call"| ABI["abi"]
    HAL -.->|"registered trait, 7 methods, installed by bsd"| K["kernel"]
    HAL -.->|"registered hooks: branch predictor flush, interrupt dispatch"| B["bsd"]
    ABI --> K
    K -.->|"every system call's row, the glue"| B
    K -->|"hardware services"| HAL
```

`hal` is meant to be the bottom layer. On `main` at `c46ea94e` (E0 and E1 built, before E2) the
first instruction a user program's trap ran was `hal`'s (`sys/hal/arch/arm64/trampoline.S:134`),
`hal` decided what the trap meant (`do_el0_sync`, `trap.rs:620` at that commit), and from
there it called upward:

- `abi`'s system call handler, a pointer in a `hal` static (`sys/hal/syscall.rs:206-210`,
  called from `enter`, `:234`), which `abi` registers at boot (`sys/abi/lib.rs:107-108`);
- the seven methods of `TrapHandler` (`sys/hal/cpu/trap.rs:91-111`), which are the kernel's
  but were installed by `bsd`; the kernel itself calls one
  of them through `hal` to reach its own code (`sys/kernel/syscall.rs:474-479`);
- `bsd`'s interrupt dispatch and debugger (`CpuHooks` gone at N7.2c c2); the kernel's thread start; the symbol
  `pmap_setttb` of `bsd` (`sys/hal/arch/arm64/cpuswitch.S:74`; gone at N9.10).

E1 removed two of the plan's fifteen upward entry points (the child's `ChildFn` and
`TrapHandler::child_return`); E2 removed the registrations that reach `abi` and the kernel's
seven trap methods (Gap 6). `bsd` was in the path in one more way until N9.9: every system
call, translated or not, ended in a row of `bsd`'s table.

What was wrong was the registered pointers and the dispatch going up. Which crate held the
first instruction was not.

The user's two rules (2026-11-27; they replace the two of 2026-11-26):

1. "todo trap desde userland lo clasifica y lo despacha solo `entry`, con llamadas directas
   hacia abajo; nada se registra en runtime". Every trap from userland is classified and
   dispatched by `entry` alone, with direct calls downward; nothing is registered at run
   time.
2. "`kernel` nunca llama a `entry`; `hal` lo alcanza solo por un único símbolo resuelto al
   enlazar, desde su assembly, y no guarda ningún puntero". `kernel` never calls `entry`;
   `hal` reaches it only through one symbol resolved at link time, from its assembly, and
   stores no pointer.

The rules they replace, for the record: "userland never enters `hal` directly" and "neither
`kernel` nor `hal` calls `entry`". The user's reason for the change: "Mover los vectores y el
guardado EL0 a `entry` parte en dos crates el par guardar/restaurar, hace que la prueba de
solidez de `hal` dependa de assembly ajeno, obliga a enmendar la decisión 20 y no se sostiene
en amd64. Lo que me importa es eliminar los punteros registrados y que el despacho baje, no
de qué crate es la primera instrucción."

## 2. Background: what a trap is

A user program runs with the CPU unprivileged (EL0 on arm64). Three things take the CPU away
from it:

- it asks for a service: the `svc` instruction, a **system call**;
- it does something the CPU refuses: touches memory that is not mapped (a **page fault**),
  runs an illegal instruction, uses the FPU before its state is loaded;
- a device wants attention: an **interrupt**.

In all three the CPU does the same thing by itself: it becomes privileged (EL1) and jumps to
an address it reads from one of its own registers (`VBAR_EL1`). That address is the **vector
table**: a small table of code, one slot per kind of event. Nothing has been saved yet: the
program's registers are still in the CPU. So the first code that runs must store them in
memory before any ordinary function can be called. The stored copy is the **trap frame**
(31 general registers, the program counter, the stack pointer and the flags). Going back is
the reverse: load the registers from the trap frame and execute `eret`.

That first code is assembly by necessity, and no compiler can check it. It is `hal`'s, with
the code that undoes it. Everything after it can be ordinary safe Rust.

## 3. What `entry` is

`entry` is what `hal`'s assembly calls: with every trap from userland, and once with the boot. It is
safe Rust with no assembly, and each of the two has a file of its own.

### The trap

`sys/entry/arch/trap.rs` holds the function `hal`'s assembly calls, one for every machine, whose body
is one call: the machine's own `trap.rs` (`arch/arm64`, `arch/amd64`), which decides where a trap from
userland goes. It does two things and nothing else (arm64's, below; amd64's has a vector for each way
in and no class, section 9, Gap 4):

1. **Classifies the event.** `hal`'s assembly calls it with the `Arrival` (the trap frame, in
   a type nothing else can make) and the vector slot the CPU took. `entry` matches on the
   slot and, for a synchronous trap, on the exception class `hal` read from the CPU.
2. **Hands the event to its owner** with ordinary calls, downward: `abi` for a system call,
   `kernel` for everything else a program can cause, `hal` for a device interrupt and an
   SError. It ends by asking the kernel for the work before the return and gives `hal`'s
   assembly the exit token the kernel got from `hal`'s gate.

It does not receive the CPU, save or restore a register, or touch the frame. It decides
nothing about the operating system, keeps no state, and no Rust code can call it.

```mermaid
flowchart LR
    U["userland"] -->|"trap"| HAL["hal<br/>vectors, register save, restore, eret"]
    HAL -.->|"one call from assembly:<br/>a symbol the linker resolves, no pointer"| E["entry"]
    E -->|"system call"| ABI["abi"]
    E -->|"fault, signal, FPU, ID registers,<br/>the work before the return"| K["kernel"]
    E -->|"device interrupt, SError"| HAL
    ABI --> K
    K -->|"hardware services"| HAL
    HAL -->|"eret: back to the program"| U
```

Every arrow between crates points down but one: the call `hal`'s assembly makes into `entry`.
It is a `bl` to a symbol, resolved when the image is linked. Nothing is registered for it and
no address of `entry` is stored anywhere.

### The boot

`sys/entry/boot.rs` is one function (decisions 74 and 75). `hal`'s `_start` ends with
`bl kernel_start`, with what the boot loader left as a `LoaderArgs` that only `hal` can make.
`kernel_start` calls the kernel's start with that and with what `kernel` cannot name, the facts of
the ABI's table:

```mermaid
flowchart LR
    B["boot(8)"] --> HAL["hal<br/>_start: the MMU, the boot stack, the device tree"]
    HAL -.->|"bl kernel_start, once"| E["entry<br/>boot.rs"]
    E -->|"start(args, the ABI's facts)"| K["kernel<br/>base::init, then main()"]
    E -->|"names two constants"| ABI["abi"]
```

Why here. The first function above `hal` is called by name, because nothing can be registered before
it, and the attribute that exports a name is an `unsafe` one. `kernel` forbids even that, and cannot
name `abi`, which depends on it. `entry` already was the crate above every other, with one export
for `hal`'s assembly. From N9.14 to N9.14b a crate of its own, `sys/stand/`, held this function and
linked the image: a second crate for the same job.

`sys/entry/main.rs` is the root of the binary `bsd`: `deny(unsafe_code)`, the two modules, and a
`main` for the host that says what the file is. `sys/entry/build.rs` gives the linker `hal`'s
script, and `sys/entry/Cargo.toml` has the kernel's options.

### Inside the trap's half

```mermaid
flowchart TB
    T["the CPU traps from userland"] --> V["hal · assembly: vector table,<br/>Spectre mitigation, switch to the kernel's page tables"]
    V --> S["hal · assembly: save the registers in the trap frame"]
    S --> C["bl entry_user_trap: the Arrival and the vector slot"]
    C --> W{"which slot?<br/>entry · safe Rust"}
    W -->|"IRQ, FIQ"| I["hal: interrupt dispatch"]
    W -->|"SError"| P2["hal: report, panic"]
    W -->|"synchronous"| B["kernel: the prologue<br/>(hal reads the cause, records the frame)"]
    B --> D{"which exception class?<br/>a closed match"}
    D -->|"svc"| A["abi: the system call"]
    D -->|"page fault"| F["kernel: resolve it, or SIGSEGV / SIGBUS"]
    D -->|"udf, alignment, brk, single step,<br/>BTI, FPAC"| G["kernel: SIGILL / SIGBUS / SIGTRAP"]
    D -->|"FPU, SVE"| FP["kernel, then hal: load the state"]
    D -->|"mrs of an ID register"| ID["kernel: the list and the value;<br/>hal: decode, write the register"]
    D -->|"any other class"| X["kernel: trap.c's default, the process killed"]
    A --> L["kernel: pending signals? reschedule?<br/>It returns hal's exit token"]
    F --> L
    G --> L
    FP --> L
    ID --> L
    I --> L
    L --> R["entry returns the token to hal's assembly"]
    R --> H2["hal · assembly: restore the registers, eret"]
```

### What it handles, and what it does not

| `entry` handles | How |
|---|---|
| Which vector slot the CPU took (synchronous, IRQ, FIQ, SError) | A `match` with four arms on the slot `hal`'s assembly passes |
| Which exception class a synchronous trap is | A closed `match` on the class, fixed when the kernel is built (the lock, section 5) |
| The hand-over | Direct calls down: `abi`, `kernel::trap` or `hal`; one event, one owner |
| The token for the return | Returned to `hal`'s assembly as the function's result |

| `entry` does not handle | Who does |
|---|---|
| The vector tables, the Spectre-BHB sequences, the page-table switch, the arrival stubs | `hal`'s assembly, as today |
| Saving and restoring the program's registers, `eret` | `hal`'s assembly, both halves in one file, as in the C |
| Reading the CPU's cause registers, enabling interrupts, recording the frame, the barrier skip of a system call | `hal`, callable only with the `Arrival` |
| Which register holds the system call number, the arguments, the result, the error flag | `abi` (OpenBSD's convention, `sys/abi/arch/arm64.rs`) |
| What a system call does | `kernel` |
| Which signal a fault becomes, whether a page fault can be resolved, what a class means inside (an alignment fault among the data aborts, an ID register among the `mrs` traps) | `kernel` (`kernel::trap`) |
| Which identification registers a program may read, and their values | `kernel` (the list and the values); `hal` decodes the instruction and writes the register |
| The loop before the return (signals, rescheduling) | `kernel`, over a gate of `hal`'s that closes the race with an interrupt |
| Reading and writing the program's memory (`copyin`, `copyout`) | `hal`, called by `kernel` |
| Page tables, the FPU state, the interrupt controller | `hal` |
| Building a signal's frame on the user stack, `sigreturn`, `ptrace`'s registers, `exec`'s first registers | `hal`, called by `kernel` |
| A trap taken while the kernel itself runs | `hal`'s own handlers, as today: `entry` takes no part |
| Any state (a static, a lock, a counter) | Nobody: `entry` has none |

### Which addresses are involved

Three at run time and one at link time; none of them is an address of `abi`, and none of
`entry` is ever stored.

1. **The vector table's address.** It lives in the CPU register `VBAR_EL1`. The tables are
   `hal`'s: `hal` loads the address of its own table, by its own label, on the way back to
   the program (`sys/hal/arch/arm64/exception.S:213-224`).
2. **The trap frame's address.** Where `hal`'s assembly saved the registers, on the thread's
   kernel stack. `hal` records it in the thread's control block so that `kernel` and `hal`
   can read and change the program's registers (a system call's result, a signal, `ptrace`,
   `fork`). `entry` carries it as the `Arrival`, opaque, and passes it on.
3. **The program's own addresses** inside the frame (its program counter and stack pointer)
   and in a system call's arguments (the buffer of a `write`). `entry` never sees them;
   `abi` wraps the arguments in typed user pointers and `kernel` asks `hal` to copy.

For a trap `hal`'s assembly names one symbol of `entry`, the function it calls after the
save. The linker writes the call's offset into the `bl` instruction. `entry` names `abi`,
`kernel` and `hal` the way any Rust function names another: direct calls the linker resolves.
No pointer to `abi`, `kernel` or `entry` is stored anywhere. That is the change: `hal` used to
keep `abi`'s dispatcher in a static that `abi` filled at boot (`set_handler`), and the
kernel's trap functions in another that `bsd` filled.

## 4. The flows

### A system call

```mermaid
sequenceDiagram
    participant P as user program
    participant H as hal
    participant E as entry
    participant A as abi
    participant K as kernel
    P->>H: svc (the CPU jumps to hal's vector table)
    Note over H: assembly: Spectre mitigation, kernel page tables,<br/>save the registers in the trap frame
    H->>E: bl: the Arrival, slot = synchronous
    E->>K: kernel::trap::begin(the Arrival)
    K->>H: the prologue: read the cause, enable interrupts, record the frame
    H-->>K: the trap's token and the cause
    K-->>E: the token and the cause (credentials refreshed)
    Note over E: the class is svc
    E->>K: kernel::trap::svc(the token)
    K->>H: the machine half: the counter, the barrier skip
    H-->>K: a view of the saved registers
    K-->>E: the view
    E->>A: abi's handler(the view)
    Note over A: number in x8, arguments in x0..x5
    A->>K: kernel::api::write(fd, buf, len)
    K->>H: copy from the program's memory, drive the device
    K-->>A: Ok(n)
    Note over A: n into the saved x0, the carry flag cleared
    A-->>E: return
    E->>K: kernel::trap::leave(): pending signals? reschedule?
    K->>H: the exit gate: interrupts off, no work pending
    H-->>K: the exit token
    K-->>E: the exit token
    E-->>H: return (the token)
    Note over H: assembly: restore the registers,<br/>user page tables, eret
    H->>P: the program continues after svc
```

`kernel::api::write` runs `mi_syscall` around the kernel's own `write` (since N9.9; the
call's row in `bsd`'s table before). `kernel::trap` calls the kernel's own functions
directly (since N9.9; section 9, Gap 6).

### The other arrivals

Every path starts `userland -> hal (vectors, save) -> entry` and ends `-> kernel (the loop
before the return) -> hal (restore, eret)`. Between them:

| Event | Path |
|---|---|
| Page fault in the program | `entry -> kernel (kernel::trap, uvm_fault) -> hal (page tables)` |
| Illegal instruction, alignment, breakpoint, single step, BTI, FPAC | `entry -> kernel (the signal)` |
| First use of the FPU, SVE | `entry -> kernel -> hal (load the state)` |
| A read of an identification register | `entry -> kernel (is it on the list, its value) -> hal (decode, write the register, advance the pc)` |
| Any class the list does not name | `entry -> kernel (trap.c's default: the process killed with SIGILL)` |
| Device interrupt while the program runs | `entry -> hal (dispatch) -> the drivers' handlers` |
| SError while the program runs | `entry -> hal (report, panic)`: no return |
| Fault or interrupt while the kernel runs | `CPU -> hal -> kernel`, as today: `entry` takes no part |

### A new thread's first run

A child of `fork` (or a new thread, or process 1 after its first `exec`) has never trapped,
so it does not come through `entry`. It starts in the kernel and leaves through `hal`:

```mermaid
flowchart LR
    S["the scheduler switches to the new thread · hal"] --> K["its start function, the same loop before the return · kernel"]
    K --> H["restore the registers, eret · hal"]
    H --> U["userland: the child returns 0 from fork"]
```

The child's return value (0, error flag clear) is OpenBSD's convention, so `abi` owns it, as
a constant (`CHILD_RETURN`: which register, which value, the flag). `entry`'s boot file
hands it to the kernel once; at each fork of a child that returns to userland the kernel
passes it to `hal`, which writes it into the child's saved registers while it builds them.
No call goes upward. Built so in E1 and unchanged by decision 58:
`abi::arch::arm64::CHILD_RETURN` (`sys/abi/arch/arm64.rs:132`), handed to
`kernel::proc::fork::init` (`kernel::base::init::register_late`); `cpu_fork` passes it in a
`hal::cpu::thread::UserStart` (with the user stack and TCB) to `thread_setup`, whose
`build_frames` writes it; the kernel's `child_return` unlocks and calls `mi_child_return`;
`thread_start` (`sys/kernel/proc/fork.rs:359`) runs `kernel::trap::user_exit` and returns its
`UserExit` to `hal_proc_trampoline` (`sys/hal/arch/arm64/cpuswitch.S:101-105`), which
branches to `hal_user_first_return` (`sys/hal/arch/arm64/exception.S:279-281`).

## 5. The rules, and what enforces them

`entry_user_trap`, `UserVector` and `UserTrapFn` are the names E2 built (`sys/entry/arch/trap.rs`,
`sys/hal/arch/<machine>/usertrap.rs`).

R1 to R8 are the trap's. `entry-check` applies them to every file of the crate but the three with
rules of their own, below: a file added to `sys/entry/` is held to the trap's.

| Rule | Enforced by |
|---|---|
| R1 (the user's rule 1). Every trap from userland is classified and dispatched by `entry` alone | `hal`'s four EL0 handlers do nothing between the save and the restore but call `entry`'s symbol. `hal-check` H8 (new): each `handle_el0_*` holds exactly one `bl entry_user_trap`; no function `do_el0_sync`, `do_el0_error`, `arm_cpu_irq_el0` or `arm_cpu_fiq_el0` and no macro `do_ast` is defined under `sys/hal/`. amd64's stubs serve both rings, so H8 holds them to four arms in `vector.S` (`alltraps_user`, `intr_user`, `hal_syscall`, `alltraps_special`), each with exactly one `call entry_user_trap` and no other call but the special arm's of the kernel's side, each reached only past its own test of the saved `%cs` (or, `hal_syscall`, by the `syscall` instruction), each passing its own vectors (N10.4.11). H7 (new): `Arrival`, `SyncTrap` and `IdRead` are named outside `sys/hal/` only under `sys/entry/` and in `sys/kernel/trap/<machine>.rs` |
| R2 (rule 1, second half). The calls go down and nothing is registered for them | `set_handler`, `SyscallFn`, `HandlerInfo`, `abi_init` and `TrapHandler` are deleted and `hal-check` refuses their return anywhere under `sys/`. `entry-check` L3: no `static`, no function pointer type, no `dyn`, no registration under `sys/entry/` |
| R3 (the user's rule 2). `kernel` never calls `entry`; `hal` reaches it through one symbol resolved at link time, from its assembly, and stores no pointer | Cargo: `entry` is a binary, and nothing depends on it. `entry-check` E2: no `pub` item, no path `entry::` and no dependency on it anywhere, under any name, without exception; its own are `abi`, `hal` and `kernel`. `hal-check` H8: the symbol appears under `sys/` only at its definition and as the operand of `bl` in `hal`'s `.S` files (amd64's `bl` is `call`); never in an `adr`, `adrp` or `ldr`, a Rust `extern` block, a `link_name`, a string or a linker script. The external symbols `hal`'s assembly may reference are a list (`HAL_EXTERNALS`), each only a `bl` operand: this one and, since N9.10, `kernel_start`, which `_start` calls once at boot (section 9, Gap 6). Each is defined in its own file of `entry` and named in Rust nowhere else |
| R4. The only `unsafe` in the trap's file is the attribute that exports that symbol | The compiler: `#![deny(unsafe_code)]` at the root, one `#[allow(unsafe_code)]` on the exported item of each of the two files. `entry-check` E1: no `.S` file, no `global_asm!`, no `asm!` under `sys/entry/`. E3: one `allow(unsafe_code)` in the file, two in the crate; the item is `#[unsafe(no_mangle)] extern "C" fn entry_user_trap(Arrival, UserVector) -> UserExit`; no other `unsafe` token, no `extern` block, no `export_name`, `link_section`, `link_name`, `naked` or `used`. `unsafe-report --check`: `entry` `unsafe` at most 2, `asm` 0 |
| R5. `entry` decides nothing and remembers nothing | `entry-check` E4: no `static`, no lock, no cell, no `loop`, `while` or `for`. E5: it names `abi` only as `abi::arch::current::svc`, `kernel` only as `kernel::trap`, `hal` only as its machine's `Arrival` with its destinations (arm64's `irq`, `fiq` and `serror`; amd64's `intr`), `UserVector`, `UserExit`, and arm64's exception class constants. L1: the exported function's body is the one call of the machine's `user_trap` |
| R6. The lock (the user, 2026-11-27). The `match` on the exception class is closed and fixed when the kernel is built. `svc` goes to `abi`'s one entry function; a fault, `udf`, `brk`, a single step, an alignment fault, an identification register's read, the FPU and SVE traps, BTI and FPAC go to `kernel::trap`'s function of that class; an IRQ, an FIQ and an SError go to `hal`. On amd64 the vectors are six: the system call goes to `svc`, an exception to `kernel::trap::usertrap`, an interrupt to `hal`, and a non-maskable interrupt, a double fault and a machine check to `kernel::trap`'s function of that event. A class the list does not name takes `trap.c`'s `default:` through `kernel::trap`. No table, no function pointer, no registration: a new system call or identification register changes `abi` or `kernel`, never `entry` | `entry-check`, one failing fixture per rule: (a) L1, the door of E5; (b) L2, the `_` arm of the class match is `kernel::trap::unknown` and nothing else, and the slot match has one arm for each vector of its machine, each with exactly the calls of the lock's table, and no `_` arm; (c) L3, as R2 |
| R7. The save and the restore of the program's registers agree | They are in one file of one crate, as in the C. Measured, not scanned: the register round trip of `diff-openbsd` (section 8), equal to OpenBSD before anything moves and at the close. It replaces the first design's `entry-check` E8 |
| R8. On a trap from userland `hal` calls upward only what is listed | Deleted: the registrations that reach `abi` and the kernel's seven trap methods. Left: `entry_user_trap` (permanent, a link-time call; `bsd`'s branch predictor hook and interrupt dispatch went at N7); the registered interrupt handlers, the kernel-mode fault handler and the thread start (permanent) |

The other three files have rules of their own in `entry-check`. S1 to S3 were the crate `stand`'s from
N9.14 to N9.14b (decisions 74 and 75); its S4, the dependencies, is E2's now:

| Rule | What it holds |
|---|---|
| S1, `boot.rs` | One `allow(unsafe_code)`, on `#[unsafe(no_mangle)] extern "C" fn kernel_start(LoaderArgs) -> !`, whose type `const _: KernelStartFn = kernel_start;` pins; no other `unsafe`, no assembly, no `extern` block, no `pub` item |
| S2, `boot.rs` | Of `abi` it names only `sysent::INFO` and `arch::current::CHILD_RETURN`; of `kernel`, `base::init`'s `start` and `AbiInfo`; of `hal`, `boot`'s `LoaderArgs` and `KernelStartFn`. No glob import, no `extern crate`, no `mod`, no other path; a path means the same with a `::` before it, here and in E5 |
| S3, `boot.rs` | No state and no logic: its one static is the `AbiInfo` it gives; no loop, no `if`, `match` or `else`, no macro, no `#[path]` |
| M1, `main.rs` | Its modules are `arch` and `boot`, and the trap's rules hold for the rest; the host's `main` is its one function, and is in no kernel image |
| `build.rs` | No assembly, no `unsafe`, no `include!` |

What `entry-check` no longer has: E6 (the symbols `entry`'s assembly may reference), E7 (the
order of `entry`'s tables against `hal`'s `BhbMitigation`) and E8. `entry` has no assembly, so
there is nothing for them to read.

## 6. What moves

No assembly changes crate. Against `main` before E2 (`c46ea94e`), what E2 did:

| Before (`sys/hal/arch/arm64/`) | As built |
|---|---|
| `trampoline.S` whole: the Spectre-BHB sequences, the nine tables, `tramp_return`, the arrival stubs (`:47-236`) | stays in `hal`, unchanged |
| `exception.S`: `save_registers`, `restore_registers`, `disable_ss`, `allow_ss`, `return`, the kernel's own table and `handle_el1h_*` (`:41-120`, `:148-224`, `:296-315`) | stays in `hal`, unchanged |
| `exception.S`: the `bl` of each `handle_el0_*` to a `hal` handler (`:232`, `:244`, `:256`, `:268`) | `mov x1, #slot` and `bl entry_user_trap`: the one symbol, four call sites |
| `exception.S`: the AST loop (`do_ast`, `:122-146`, used at `:233`, `:245`, `:257`) | no assembly: the masked test is `hal`'s exit gate (built in E1), the loop is the kernel's, run inside the call |
| `exception.S`: `hal_user_first_return` (`:279-281`) | stays, as E1 built it |
| `trap.rs`: `do_el0_sync`'s `switch` (`:620`), `do_el0_error` (`:691`), the IRQ and FIQ entries from EL0 (`:763`, `:768`) | `entry`: the slot match and the class match, calling down |
| `trap.rs`: the prologue of `do_el0_sync` (the cause registers, the interrupts, the counter, the frame), the interrupt dispatch from userland, the SError report | stays in `hal`, behind `Arrival` (`begin`, `irq`, `fiq`, `serror`) |
| `trap.rs`: what each class does (`udata_abort` at `:388`, the signals, the `default:`), `ast` (`:718`) | `kernel` (`kernel::trap`), on the trap's token |
| `trap.rs`: `emulate_msr` (`:472`) | three pieces (section 9, Gap 5) |
| `syscall.rs`: `svc_handler`'s machine half | stays in `hal`, behind the trap's token (`SyncTrap::svc`) |
| `hal::syscall`: `SyscallFn`, `HandlerInfo`, the static, `set_handler` and `enter` (`sys/hal/syscall.rs:167`, `:191-234`) | deleted; `ChildReturn` (`:176`) stays |
| `cpu/trap.rs`: `TrapHandler`'s six methods for a trap from userland and `syscall_return` (`sys/hal/cpu/trap.rs:91-111`) | become `kernel::trap`, the kernel's own door, reached through a table that `bsd` filled until N9.9; the kernel-mode page fault stays in `hal`'s trait, renamed `KernelFault` |

`sys/abi/lib.rs` lost `abi_init`; its handler is a function `entry` calls.
`sys/kernel/trap/` is the door: `mi.rs` what every machine asks, `<machine>.rs` its classes. The linker script is not touched. The crate as
it is since N9.14b (until then a library, `lib.rs`, with neither `boot.rs` nor `build.rs`):

```
sys/entry/
  Cargo.toml        the binary `bsd`; depends on abi, kernel, hal; nothing names it
  build.rs          gives the linker hal's script
  main.rs           the root: #![no_std], #![deny(unsafe_code)]; no pub item
  boot.rs           kernel_start, the other allowed item: one call of the kernel's start
  arch/
    trap.rs         the exported function (the one allowed item): one call of user_trap
    arm64/trap.rs   user_trap: the slot match, the class match: abi, kernel::trap or hal;
                    then the kernel's exit loop
    amd64/trap.rs   user_trap: the vector match: abi, kernel::trap or hal; then the kernel's
                    exit loop, or for the three special events the way back as they came
```

The shape of the export, in `entry` and in `hal`:

```rust
// hal, sys/hal/arch/arm64/usertrap.rs
#[repr(u64)] pub enum UserVector { Sync = 0, Irq = 1, Fiq = 2, SError = 3 }
// entry, sys/entry/arch/trap.rs
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn entry_user_trap(a: Arrival, v: UserVector) -> UserExit {
    user_trap(a, v)
}
// entry, sys/entry/arch/arm64/trap.rs
pub(crate) fn user_trap(a: Arrival, v: UserVector) -> UserExit {
    match v {
        UserVector::Sync => sync(a),                              // the class match, then leave()
        UserVector::Irq => { a.irq(); kernel::trap::exit() }
        UserVector::Fiq => { a.fiq(); kernel::trap::exit() }
        UserVector::SError => a.serror(),                         // never returns
    }
}
```

The slot is an enum of `hal`'s, so the match has four arms and no default. The values are
`const` operands of `hal`'s own assembly; that the assembly passes one of the four is part of
its contract, as "x0 is the frame" is. The function is not `pub`: rustc gives a `no_mangle`
function external linkage whatever its visibility, so no Rust code can call it and the linker
still finds it.

## 7. What does not change

- What userland sees: nothing. The same system calls, signals and register contents.
- Every instruction of the arrival and of the return but two per trap: `mov x1, #slot` is
  added, and `do_ast`'s inline loop becomes the kernel's loop over `hal`'s gate. A third
  only if the user takes Gap 2's proposal (`hal`'s exit masks the interrupts itself).
- The trap frame's layout, the Spectre-BHB mitigations, the page-table switch on every
  crossing, the trampoline's pages and how `hal` maps them, the linker script.
- Decision 20: `hal` is the only crate with assembly and with `unsafe` blocks. `kernel` and
  `abi` stay `#![forbid(unsafe_code)]`. `entry` is `deny` with one allowed attribute (two since
  decision 75) and no `unsafe` block, function, impl or assembly.
- `Arrival`, the exit gate and `UserExit`, `kernel::trap`, the child's return as data: as
  decision 56 designed them, and as E1 and the E2 branch built them.
- The bench criterion (+10 %, decision 43) and the coverage criterion (the new steps equal to
  OpenBSD before anything moves).

## 8. Cost, risk and how it is measured

- `unsafe`: `entry` `unsafe 1` at E2 (the `no_mangle` attribute, counted as kind Other; 2 since
  N9.14b, the second moved from `stand`) and `asm 0`, held by `unsafe-report --check`;
  `kernel` 0, `abi` 0. `hal` 236, the same before and after E2, under its ceiling of 600:
  the export adds nothing to `hal`. Bridges open: 38.
- Rules: `.claude/rules/abi.md` (the registration goes), a new `entry-check`, two new rules of
  `hal-check` (H7, H8), `unsafe-report`'s line for `entry`. No amendment of decision 20.
- Size of what was left at decision 58 (an estimate, from `docs/ZERO_UNSAFE.md` 0.5's measured pace): the
  round trip 1.5 to 2.5 h and 0.4 to 0.6 M subagent tokens; the E2 rework, with the same
  redesigner resumed and one review, 2 to 4 h and 0.9 to 1.5 M; the documents 1 h and 0.3 to
  0.4 M; the close 1.5 to 2.5 h and 0.2 M. In all 6 to 10 h and 1.8 to 2.7 M.
- Risk: the hottest path of the kernel, and every boot crosses it. A mistake stops every
  smoke at once; a slowdown does not show by itself, so it is measured:

| Per ordinary system call | The C | `main` (E0, E1 built) | After E2 |
|---|---|---|---|
| Indirect calls besides the row (translated / legacy) | 0 | 6 / 5 | 5 / 4 |
| Borrows of the trap frame | - | 4 | 4 |
| Tests of the vector slot | 0 (four handlers) | 0 | 1 (`mov x1` in assembly, one `match` in `entry`) |
| `daif` writes | 3 | 3 | 4: the exit's own `msr daifset, #3` (`sys/hal/arch/arm64/exception.S`, first instruction of `hal_user_return` and `hal_user_first_return`), which decision 58 keeps so `hal`'s exit proof is local (the gate's token no longer has to mean "masked"); measured by `nullsys` at the close |
| Exit of an interrupt from userland, no work pending | inline | inline | one direct call, the gate inlined |
| One AST | 3 direct calls | 1 indirect | 1 indirect |
| A child's first exit | 2 direct calls | 0 indirect | 0 indirect |

  The gain per system call is one indirect call (`abi`'s handler); the five or four left
  went at N9.9, with `bsd`'s rows and the door's table. No lock and no
  interrupt-level transition is added or removed against the C: the interrupts are enabled in
  the prologue and for the system call as in `trap.c` and `syscall.c`, and the kernel lock is
  taken only before `sigexit` in the default arm
  (`reference/openbsd-src/sys/arch/arm64/arm64/trap.c:453-454`). The slice walks no list or
  tree. No host benchmark crosses the trap (there is none on the host), so the measure is the
  QEMU bench before and after, debug and release, three runs on AC: `nullsys` (built in E0),
  `pipe`, `pagefault`, `forkexit`, `forkexec`. Before is `main` when the rework starts. A row
  over +10 % without a measured cause stops the work (decision 43).

The bench pair as measured (2026-11-27, AC power, under the machine lock, `-smp 4`,
`cortex-a72`): before is `2d3f7a10` (`main` before E1), after is `e2adb8d4`; three debug pairs
(`just bench`) and three release pairs (`just bench-release --no-tcpbench`), before and after
interleaved, 10 boots each. A cell is the median of the three runs' EmiBSD medians; "pairs"
is each run's own change.

| Row | Debug | pairs | Release | pairs |
|---|---|---|---|---|
| `nullsys` (ns) | 14060 -> 14767 (+5.0 %) | +3.3, +12.0, +5.1 | 11686 -> 12589 (+7.7 %) | +8.5, -1.3, +7.7 |
| `pipe` (ns) | 248932 -> 242692 (-2.5 %) | -1.8, -2.5, -1.0 | 208647 -> 213598 (+2.4 %) | +4.0, +2.0, +0.5 |
| `pagefault` (ns) | 133559 -> 131954 (-1.2 %) | -1.1, -1.0, -1.2 | 118926 -> 117980 (-0.8 %) | -1.3, -0.2, -0.2 |
| `forkexit` (ns) | 4592398 -> 4620769 (+0.6 %) | +0.6, +2.6, -1.3 | 2737608 -> 2712095 (-0.9 %) | -0.0, -2.5, -1.0 |
| `forkexec` (ns) | 12230798 -> 12364187 (+1.1 %) | +1.1, +2.8, -0.7 | 8129843 -> 8144145 (+0.2 %) | +0.2, -3.6, +0.2 |
| `fileread` (ns) | 1126256 -> 1123880 (-0.2 %) | -0.1, +0.4, -1.4 | 968478 -> 958582 (-1.0 %) | -1.0, -0.9, -1.0 |
| `filecreate` (ns) | 1404264 -> 1393129 (-0.8 %) | -1.0, +1.9, -2.9 | 1211406 -> 1208993 (-0.2 %) | -0.1, -0.1, -0.2 |
| `boot` (s) | 9.01 -> 9.00 (-0.2 %) | -0.3, +0.6, -0.2 | 8.69 -> 8.68 (-0.1 %) | -0.0, -0.1, -0.1 |
| `tcpbench` (Mbps) | 88.8 -> 87.5 (-1.5 %) | -1.9, -0.1, -2.3 | not run | |

No row is over +10 %. `bench compare` reported two rows outside their run's spread: `nullsys`
in debug pair 2 (14060 -> 15743 ns) and `tcpbench` in debug pair 3 (89.6 -> 87.5 Mbps).
OpenBSD's own `nullsys` on the same boots did not move (10581 -> 10577 ns debug, 10612 ->
10614 release), so the machine was the same on both sides.

What `nullsys` shows, read from the raw samples (30 boots a side per profile):

- EmiBSD's `nullsys` has two values a boot lands on, about 1200 ns apart, before and after
  (their medians before: 14011 and 15156 in debug, 11686 and 12925 in release). OpenBSD's has
  one. The cause of the two values is not known; it is older than `entry`.
- Debug: both values rose by about 640 ns (14011 -> 14652, +4.6 %; 15156 -> 15794, +4.2 %),
  and the boots split the same way (17 of 30 on the low value before, 16 of 30 after). So the
  debug kernel pays about +4.4 % per system call, a real cost. Its cause was not measured: the
  fourth `daif` write of the exit and the call from `hal`'s assembly into `entry` are the
  candidates, neither verified.
- Release: neither value rose (11686 -> 11464, -1.9 %; 12925 -> 12652, -2.1 %; the mean of
  the 30 boots 12155 -> 12290, +1.1 %). The median moved
  because fewer boots landed on the low value (19 of 30 before, 10 of 30 after). Whether that
  split is chance or the kernel's is not established by 30 boots a side. Debug pair 2's
  +12.0 % is the same effect (5 of 10 low before, 3 of 10 after).

The reports are not in the tree (twelve files); N7's close keeps its own in `docs/bench/`.
Open for N12: what makes a boot land on the slow value, and the debug kernel's 640 ns.

Coverage of what moves:

| What | Covered by | State |
|---|---|---|
| A signal's handler and `sigreturn` | `smoke-boot`, `diff-openbsd` (signals) | covered |
| `fork`, `wait`, SIGSEGV on a fault | `smoke-boot`, `diff-openbsd` (procs) | covered |
| `__tfork` | `smoke-thrsleep` | covered, smoke only |
| SIGBUS for a file-backed fault | `diff-openbsd` (mmapfile) | covered |
| SIGILL (`udf`), SIGTRAP (`brk`), SIGBUS for a misaligned `sp`, an FP instruction | `diff-openbsd` syscalls/entry#2 (E0) | covered |
| The sixteen identification register reads, two refused ones, the carry kept | `diff-openbsd` syscalls/entry#3 (E0), on `neoverse-n2,sve=off` | covered |
| The registers a program gets back after a trap | the register round trip, syscalls/entry#4 | built (`15fc387b`), the first step of the rework |
| amd64: every register of a program after each end of a system call, by `sysretq` and by `iretq`, each trap a handler survives, the clock, a switch, another processor, signals, `fork` and its kin, `execve` | `smoke-regs` (N10.5.5), the same step syscalls/entry#4 on amd64, `tools/difftest/regs_amd64.c` | built |
| The pointer authentication keys per process and a failed authentication | `diff-openbsd` syscalls/entry#5 on `neoverse-n2,sve=off`, `smoke-pauth` | covered |
| Single step, BTI, SError from userland; the two firmware Spectre-BHB tables | none | gap, kept and named |

### The register round trip

One more step of `difftest`'s `entry` scenario, `difftest syscalls regs`, a set of its own
after `idregs` so no step id moves. Four cases, each in a child. An assembly routine fills
the registers with a pattern, lets the event happen, stores every register and compares.
Printed per case: its name and `ok`, or the first register that differs; never a value. It runs on EmiBSD and on OpenBSD, on both CPU models E0 uses (`cortex-a72`, whose
table is `loop_8`, and `neoverse-n2,sve=off`, whose table is `loop_32`).

| Case | The event | Left out of the pattern, and why |
|---|---|---|
| (a) a system call | `getppid` from an `svc` the test pins in its own `.openbsd.syscalls` table, as libc pins its stubs (an unpinned site is SIGABRT, `sys/sys/syscall_mi.h:55`; `getpid` is libc's and a second entry would unpin it) | nothing: `x0` is compared with the parent's pid and the carry is expected clear (`reference/openbsd-src/sys/arch/arm64/arm64/syscall.c:60-61`); `x1`, `x8` and every other register must be unchanged |
| (b) a resolved page fault | a load from one untouched anonymous page and a store to another | nothing: the base register holds their address and the stored word is checked |
| (c) an interrupt during a loop | a loop of 2^27 steps that leaves the flags alone | nothing: the loop's counter is expected to be 0. That an interrupt landed cannot be seen in the registers: the loop's length makes it certain |
| (d) a signal handler with `sigreturn` | `brk #2`, caught on an alternate `MAP_STACK` stack; the handler steps over the `brk` and overwrites `x0`-`x18`, NZCV, `V0`-`V31`, FPSR and FPCR | nothing: `sigreturn` restores `x0`-`x30`, `sp`, the pc and NZCV, and the signal trampoline `V0`-`V31`; FPSR and FPCR are expected to hold the handler's values, because OpenBSD's trampoline reads them back with `mrs` where `msr` was meant (`reference/openbsd-src/sys/arch/arm64/arm64/locore.S:390-392`). The step pins that behaviour, which is OpenBSD's |

Three things hold for every case, on OpenBSD as here:

- `sp` is a known address inside a `MAP_STACK` mapping, not a free pattern: the kernel checks
  it at every system call and fault (`difftest`'s `stackpivot` case).
- TPIDR_EL0's pattern is installed with `__set_tcb(2)`. The C reloads TPIDR_EL0 from the
  thread's `pcb_tcb` at every context switch and never saves it
  (`reference/openbsd-src/sys/arch/arm64/arm64/cpuswitch.S:62`), so a value a program writes
  with `msr` does not survive a switch on OpenBSD itself.
- FPCR and FPSR take a pattern of bits a program can write (the rounding mode, FZ and DN; the
  cumulative flags and QC).

It ran first, on `main`, before the rework's branch existed. A difference it found on `main`
would have been a bug that existed then (E1's way out was in it) and fixed first, in its own
commit; it found none: equal to OpenBSD on both CPU models.

### amd64's (N10.5.5)

amd64's `difftest syscalls regs` is a file of its own, `tools/difftest/regs_amd64.c`, whose head
says what each event may change and where the C does it. Two things are amd64's alone:

- A thread leaves the kernel by `sysretq` or by `iretq`. `sysretq` takes the program's address in
  `%rcx` and its flags in `%r11`, so only `iretq` can give a program those two. Each case says which
  one it came back by: after a system call that changes the carry, `%r11` is the flags as they are
  now (`sysretq`) or as they were at the call (`iretq`); after a trap, `%rcx` and `%r11` whole are
  `iretq`. A last line says that both were seen after a system call, or `NEVER`.
- What a register holds when it is wrong is printed, since it may be the kernel's. A handler's first
  registers, a child's, and a new program's are compared too: with zero, or with what the program
  had.

`difftest regs-load`, in `smoke-regs` alone, makes all of it in more processes than processors with a
timer's signals on top, and fails when few switches were forced or few threads changed their
processor.
Not in it: ptrace(2), which LZ has not ported, and the upper halves of `%ymm` while the kernel
leaves AVX off (the program says `ymm: off`; N10.7.2). On OpenBSD with `EMIBSD_CPU=max` the same
program compares them too and says `ymm: whole`.

That it can fail was seen on 2027-01-02, with one loss at a time put in `hal`'s `vector.S` and taken
out again: `%r12` on the way out by `sysretq` (14 cases wrong), `%r11` by `iretq` (29), a stack pointer
8 too high in the frame of a protection fault (5), `%r14` in an interrupt's way alone (5), the load each
time, and the line named the register and its value.

## 9. The seven gaps the user asked to close

| Gap | State | How | The two rules of 2026-11-27, to the letter |
|---|---|---|---|
| 1. The way in and the way out are mixed | resolved differently | nothing is cut: both halves stay in `hal`'s one file; one symbol crosses, `hal -> entry` | kept |
| 2. The exit | resolved (E1, built) | `entry`'s function returns to `hal`'s assembly; the kernel runs the loop over `hal`'s gate | kept; no stack frame is abandoned |
| 3. The child's return value | resolved (E1, built) | `abi`'s constant, written while the child's registers are built | kept |
| 4. amd64 | simpler; two events left to N10 | every stub stays in `hal`; the user arm calls `entry` | kept as written; the first design's caveat is gone |
| 5. The identification registers | resolved (E2, built, under the lock) | `entry` classifies, `kernel` holds the list and the values, `hal` decodes and writes | kept |
| 6. `bsd` in the path | resolved: `bsd` is out of it since N9.9, and gone since N9.15 | `kernel::trap`, a door that is not generic | rule 1 holds for `entry`'s own calls; what is registered below it is the kernel's own (Gap 6) |
| 7. Measurement | resolved, with the coverage gaps named | section 8 | not applicable |

### Gap 1: nothing is cut

The first design cut `hal`'s two assembly files by block and gave `entry` the way in. The cut
left the EL0 register save in one crate and its restore in another, with a scan
(`entry-check` E8) to hold them together. Decision 58 removes the cut: `save_registers` and
`restore_registers` stay side by side in `sys/hal/arch/arm64/exception.S` (`:41-73`,
`:75-120`), as in the C's `exception.S`, and the round trip measures the pair on the machine.

What crosses between crates is one symbol, `hal -> entry`: the function `hal`'s four EL0
handlers call. `entry -> hal` in assembly: none (`entry` has none). `kernel -> entry`: none.

`hal`'s frame premise (`sys/hal/arch/arm64/trap.rs:99-111`) keeps its owner. Today it reads
"every handler here is reached only from the assembly of `exception.S`, with `x0` the trap
frame it just saved". After E2 the handler of an entry from userland is `entry`'s function,
and the premise reads: an `Arrival` exists only as the first argument of the one call
`hal`'s EL0 handlers make, with the frame they just saved. The assembly that establishes it
is `hal`'s own. What the proof takes from `entry` is one fact: the function behind the symbol
has the signature the assembly assumes (the `Arrival` first, the slot second). Safe Rust in
`entry` could write another signature under the same name, and the linker would not object.
Decided with decision 58 (the planner's addition, which the user accepted): `hal`
publishes the type, `pub type UserTrapFn = extern "C" fn(Arrival, UserVector) -> UserExit`,
and `entry` pins its function to it with `const _: UserTrapFn = entry_user_trap;`. The
compiler then refuses a wrong signature, and `entry-check` E3 holds the line's presence. It
is a compile-time coercion, not a stored pointer; L3 allows that one line.

Rejected: the vectors in `entry` (the first design: section 10); a macro of `hal`'s that
expands to the exported function inside `entry` (the signature would be `hal`'s text and
`entry` would count 0, but the `unsafe` item would still exist in `entry`'s expansion and
the count would hide it); four exported symbols, one per slot (the user's rule 2 says one).

### Gap 2: the exit

`entry`'s function returns normally to `hal`'s assembly, which restores the registers: every
Rust frame has unwound, and no path that does not return is added (`kill` and `serror`
diverge today, into `exit1` and `panic`). The race with an interrupt (a signal posted after
the check and before the `eret`) is closed by `hal`'s exit gate
(`sys/hal/cpu/usertrap.rs:72-95`): interrupts off, the pending-work flag tested, and off
until the `eret`. The loop around the gate is the kernel's, for a trap and for a new thread
alike: one mechanism, and `hal` calls nobody for it. Verified by reading the path from the
gate to the `eret` as built (four function returns, then `hal`'s `allow_ss`, restore,
`return` and `tramp_return`): no instruction unmasks IRQ or FIQ.

Stated plainly: that is a reading, not a type. The token is a value; it does not hold the
interrupts masked. `hal`'s restore is unsound if an interrupt is taken between its writes of
`ELR_EL1`/`SPSR_EL1` (`sys/hal/arch/arm64/exception.S:88-89`) and the `eret`
(`sys/hal/arch/arm64/trampoline.S:196`), so `hal`'s exit trusts the kernel functions and
`entry`'s function that carry the token to return at once. This is so since E1, for a new
thread's first return (`sys/hal/arch/arm64/exception.S:272-281`). Decided with decision
58 (the planner's addition, which the user accepted): `hal`'s exit masks IRQ and FIQ itself (`msr daifset, #3`, one instruction, first
in the exit), so its proof is local; the token then only means "the check was made". Cost: a
fourth `daif` write per return where the C has three, measured by `nullsys`.

Rejected: a `hal` function that never returns, called from Rust (no safe signature can
require that the discarded frames hold no guard); the loop in assembly (a new thread's first
exit would then need `hal` to call the kernel).

### Gap 3: the child's return value

Built in E1; decision 58 changes nothing here. Nothing userland can see reads a forked
child's registers before it has run. Checked in the C: `ptrace` reads a thread's registers
only once the thread stopped itself (`reference/openbsd-src/sys/kern/sys_process.c:866-868`);
a core dump reads them only after every thread suspended itself
(`reference/openbsd-src/sys/kern/kern_sig.c:1832`, `:2337`); no sysctl reads them; `ddb`'s
`show registers` is the debugger's own frame
(`reference/openbsd-src/sys/arch/arm64/arm64/db_interface.c:60-94`). Here `ptrace` and core
dumps are not ported; when they are, the invariant is: another thread's registers are read
only once it stopped itself, and `hal`'s accessor refuses a thread that has not run.

### Gap 4: amd64 (N10)

Settled: N10.4.1 has amd64's match, `sys/entry/arch/amd64/trap.rs`, six vectors and no exception to
rule 1; N10.4.11 has the four arms of `hal`'s stubs that call it (`sys/hal/arch/amd64/vector.S`)
and the rule that holds them (H8, section 5). The rest of this section is how it was put.

Facts, in the C and in LZ's ports of it: one interrupt table
serves both rings. Every exception stub goes through `alltraps`, which tests the ring the CPU
came from (`reference/openbsd-src/sys/arch/amd64/amd64/vector.S:478-479`) and whose user arm
calls `usertrap` and leaves through `intr_user_exit` (`:489-499`). Every interrupt stub
starts with `INTRENTRY`, which makes the same test
(`reference/openbsd-src/sys/arch/amd64/include/frameasm.h:67`). The system call's entry is
userland's alone (`Xsyscall`, `reference/openbsd-src/sys/arch/amd64/amd64/locore.S:543`,
`call syscall` at `:554`). The exits are `sysretq` (`:652`, `:663`) and `iretq`
(`intr_user_exit`, `:747`).

Under the first design the shared stubs would have been `entry`'s, so every kernel-mode
interrupt and fault would have run `entry`'s ring test: rule 2 held only as "no call". Under
decision 58 the stubs are `hal`'s and that problem is gone: the ring test stays in `hal`, and
only its user arm calls `entry`. The two rules for amd64:

1. Every trap the CPU takes at CPL 3 (an exception whose stub's ring test finds the user
   selector, an interrupt whose `INTRENTRY` finds the same, and `Xsyscall`) is classified and
   dispatched only by `entry`, with direct calls downward: `hal`'s stub saves the frame and
   calls `entry`'s one symbol; `entry` calls `abi` (the system call), `kernel::trap` (the
   trap's function) or `hal` (the interrupt's dispatch). Nothing is registered at run time.
2. `kernel` never calls `entry`. `hal` reaches it through one symbol resolved at link time,
   named only in the user arm of its stubs and in `Xsyscall`, and stores no pointer to it:
   the IDT's gates and `LSTAR` hold `hal`'s stubs, never an address of `entry`.

Asked of the user at N10, who answered with N10 itself that no trap from userland is an exception
to rule 1: the non-maskable interrupt and the double fault. The C serves both
on a path of their own, on dedicated stacks, with no ring test and `kerntrap` for either ring
(`vector.S:122-149`, `:288-289`). Either they stay outside rule 1 (the C's model: a
non-maskable or abort event is not a trap from userland), or their stubs gain a ring test and
a user arm that calls `entry` (a difference from the C on its most delicate path).
Recommended: outside rule 1. The machine check is not a third case: its stub goes through
`alltraps` (`vector.S:369`, the `ZTRAP` of `:104-105`), so it has a user arm in the C and
follows rule 1 as written.

What the arm64 types leave open for amd64. `Arrival` is "the frame of a trap from user mode",
made on the user arm only. `UserVector` is per machine: arm64's four slots; amd64's stubs
already store the trap number in the frame, so its second argument may be only "system call,
trap or interrupt". `UserExit` and the gate never name the returning instruction: `sysretq`
or `iretq` is `hal`'s choice in its tail (`locore.S:573-575`). An interrupt's dispatch is a
function (`Arrival::irq`), so amd64's `Xintr_*` bodies, shared today with kernel-mode
recursion, are split at their user path: an N10 design item, not a blocker. The symbol's
name is the same on both machines.

### Gap 5: the identification registers

Today `emulate_msr` (`sys/hal/arch/arm64/trap.rs:472`; the C's
`reference/openbsd-src/sys/arch/arm64/arm64/trap.c:220-310`, called at `:407-408`) answers
sixteen reads: the CPU's model, a fixed value that hides the topology, the feature registers
the kernel computed, and zeros. Anything else, and every write, is SIGILL.

As built in E2, under the lock (which sends the class to `kernel::trap` and so
amended decision 56's U7, where `abi` held the list): `entry`'s match has one arm,
`EXCP_MSR => kernel::trap::msr`. `kernel` holds what is announced, the list and the values
in one `match (crm, op2)`, as `trap.c`'s `switch` (`kernel::trap::id_value`, `None` for a read
not answered; the five computed values are the kernel's statics, which its CPU code fills,
`bsd`'s until N7; `MIDR_EL1` is read live through the closure `msr` passes). `hal` holds the
instruction: the decode of the trapped `mrs` (`SyncTrap::id_read`), the write of its
destination register and the pc's advance (`id_answer`, which consumes the trap's token), and
the live read of the CPU's model (`midr`). A read that is not on the list falls to the FPAC
arm's SIGILL, as the C's fall-through does. `abi` takes no part: a new identification
register changes the kernel's match, never `entry` and never `abi`.

Proof that userland sees the same: E0's step reads each of the sixteen registers and two that
are refused, against OpenBSD. As built, `diff-openbsd` is equal on both CPU models (159 steps,
156 equal, 3 expected, 0 unexpected).

### Gap 6: `bsd` in the path

`entry` could not name `bsd`'s glue, and the kernel's functions were generic over it (they still
are over a glue, the kernel's own). So the kernel has a door that is not generic, `kernel::trap`, as `kernel::api` is for `abi`: plain
functions, which since N9.9 call the kernel's code over its own glue directly (a table the
kernel owned and `bsd` filled before, `UserTraps`; `KernelFault` stays, registered by the
kernel's own boot since N9.14). What becomes of each upward entry point:

| Registration | With decision 58 | Until |
|---|---|---|
| `SyscallFn` (to `abi`) | deleted: `entry` calls `abi` | gone at once |
| `TrapHandler`: the user page fault, the signal, the exit, the credentials, the return work, the AST, the system call return | `kernel::trap`, called down by `entry` or by the kernel's own loop | done: the table `bsd` filled went at N9.9 |
| `TrapHandler`: the kernel-mode page fault | stays in `hal`, as `KernelFault` (a kernel-mode trap) | permanent |
| `CpuHooks` (branch predictor flush, SError) | gone (N7.2c c2): the flush is the kernel `cpu(4)`'s direct call, `entry -> kernel` | N7 (paid) |
| The interrupt dispatch | stays: `entry -> hal ->` the kernel's registered handlers on an interrupt from userland (`bsd`'s until N7.2a3) | the drivers' handlers are permanent |
| The debugger, the thread start | unchanged: not the way in from userland | N9, permanent |
| `pmap_setttb` (a symbol of `bsd` that `hal`'s context switch called) | gone (N9.10): the thread's slot keeps its pmap (`hal::cpu::thread::set_space`), which `hal`'s `switch_pmap` loads | N9.10 (paid) |
| new: `entry_user_trap` | a link-time call from `hal`'s assembly; no registration | permanent |

Stated plainly, as built. Rule 1's "nothing is registered at run
time" holds for what `entry` calls: three direct calls. Below them, on a trap from userland,
`hal` calls up to one kind of thing, the interrupt handlers the kernel's drivers registered,
for ever. `kernel::trap`'s functions call the kernel's own code, and a system call is `abi ->
kernel`; while `bsd` lived (deleted at N9.15) a table of its own stood in both ways, until N9.9.
None of these calls `entry` or `abi`. Rule 2's "one symbol" holds for `entry`. Since
N9.10 `hal`'s assembly names one more above it, `kernel_start`, which `_start` calls once at boot
(decision 74): no trap reaches it. It is `entry`'s too since N9.14b (decision 75), so what `hal`'s
assembly calls above it is one crate.

### Other points

- The pages mapped while a user program runs are `hal`'s, as today: the tables and
  `tramp_return`, between `hal`'s own labels (`sys/hal/arch/arm64/exception.rs:158-186`).
  `entry` contributes nothing to them, and its code is not mapped while a program runs.
- `entry` is the image, so both symbols are the binary's own and no crate has to name it (until
  N9.14b the crate above it did, with an `extern crate`). No `EXTERN` and no `KEEP` in the linker
  script: `hal`'s object holds the undefined references.
- The trap has no host form: off the machine `arch` is not compiled and the binary is a `main` that
  says what it is. `hal`'s references exist only in arm64 assembly, so the host builds see no
  undefined symbol. The kernel's half is tested on the host; the classification is tested on
  the machine by `diff-openbsd`.
- Checked with DevTools' rustc while building E2: `extern "C" fn(Arrival) -> UserExit` compiles
  under `deny(warnings)` with `hal`'s `UserFrame` `#[repr(transparent)]`; built at E2 with the
  second parameter, `#[repr(u64)]` `UserVector`, and the item-level `#[allow(unsafe_code)]` over
  `#[unsafe(no_mangle)]` under the root's `deny(unsafe_code)`: no warning, no other allow.

## 10. What the user decided

On 2026-11-26 the user took decision 56 and the plan's ten points as recommended ("dale con
las recomendaciones para u1 a u10"). On 2026-11-27 the user decided twice more.

**The lock (2026-11-27, inside E2; option 1).** A closed, compile-time list of EL0 exception
classes in `entry`'s match, each with one destination; no table, function pointer or
registration; three `entry-check` rules. It is R6 of section 5. It moved the identification
registers' list from `abi` to `kernel` (Gap 5). It applies unchanged under decision 58.

**Decision 58 (2026-11-27, signed by the user the same day).** The two rules of section 1
and the design of this document: all the assembly stays in `hal`; `entry` is safe Rust behind
one exported symbol; decision 20 is not amended; the register round trip replaces
`entry-check` E8. The user's words: "Cambio de rumbo para E2 de docs/ENTRY.md. E0 y E1 quedan
como están construidos." The full row is `docs/PHASE2.md`'s.

**Decision 75 (2026-12-26).** The user: "sí, mueve kernel_start a entry y borra stand". It widens the
lock by this and nothing else: `entry` exports two symbols, each in its own file, and its boot file
names the two facts of the ABI's table. The trap's file, its rules and R6 are as they were. The
build's strings went to `kernel` (`kernel::base::vers`). The full row is `docs/PHASE2.md`'s.

What became of the ten points:

| | Decision of 2026-11-26 | After decision 58 |
|---|---|---|
| U1 | Decision 56: the crate `entry`, amending decision 20; `hal`'s proof cites `entry`'s assembly; `hal` writes the address of `entry`'s tables to `VBAR_EL1` | Amended: `entry` exists; decision 20 is not amended; `hal`'s proof cites `hal`'s assembly; the tables are `hal`'s. Of U1's three consequences only the `deny` root is left |
| U2 | `abi` registers nothing | Stands: `set_handler`, `SyscallFn`, `HandlerInfo`, `abi_init` go (`ChildFn` went in E1) |
| U3 | A separate `asm` number per crate; `entry` `unsafe 0, asm 1` | The `asm` column stands. `entry` is `unsafe 1, asm 0` (the user, 2026-11-27) |
| U4 | Coverage before the move | Stands, built (E0); the register round trip joins it |
| U5 | The forked child's return value is `abi`'s constant | Stands, built (E1) |
| U6 | `bridges.toml` rows for the two tables `bsd` filled | Stands (`UserTraps`, paid at N9.9; `KernelFault`, paid at N9.14: the kernel registers it, `kernel::base::init`) |
| U7 | The identification registers: the list in `abi` | Amended by the lock: the list is the kernel's |
| U8 | `bsd`'s raw write of `exec`'s registers fixed | Stands, built (E1) |
| U9 | The benches run at this work's own close | Stands |
| U10 | amd64 left to N10, option A recorded with a caveat on rule 2 | Replaced: no option A or B; the stubs are `hal`'s; the caveat is gone; NMI and the double fault are N10's question |

The first design, for the record. Decision 56 as signed put the vector tables, the arrival
stubs and the EL0 register save in `entry`, in one `global_asm!`, with a linker section for
the pages userland runs with. It was built on a branch (six commits, tip `400c1071`), booted
and passed the smokes and `diff-openbsd`, and was never merged. Why it was withdrawn is the
user's reason in section 1. Three of its commits are reused as they are (section 11).

## 11. Steps

1. Survey: done. 2. Plan: done. 3. The decisions of 2026-11-26: taken.
4. E0 (coverage, the `nullsys` row) and E1 (the way out): built, on `main`. E1 as built:
   `hal::cpu::usertrap::{ExitGate, UserExit, AstPending}` (the gate reads the running
   thread's slot with one `unsafe`, `hal::cpu::thread::with_current_slot`);
   `kernel::trap::{ast, user_exit}`, generic over the glue; a trap's return still runs
   `exception.S`'s `do_ast`, whose `ast()` asks the kernel once; `ChildFn` is gone;
   `SyscallFn`, `HandlerInfo` and `abi_init` stay until E2; `setregs` writes the frame
   through `hal::cpu::trap::set_exec_regs`.
5. Decision 58: signed on 2026-11-27, with the planner's points taken as recommended
   (the count, the two symbols of `hal-check`, the registrations that stay with their
   dates, `UserTrapFn`, the exit's own mask, the round trip as OpenBSD's rules allow it, row 56 appended).
6. The register round trip, before anything moves: built (`ea6469cb`, syscalls/entry#4).
   Equal to OpenBSD on both CPU models: 159 steps, 156 equal, 3 expected, 0 unexpected.
7. The E2 rework, on a fresh branch from `main`; the first branch was its source and is not
   merged. Built and merged as `52d5216b` (one redesigner, one review with nothing blocking,
   its fixes by the same redesigner). In order, each commit building:

| Commit | What it did |
|---|---|
| `1e563570` `hal: the user trap behind Arrival` | `Arrival`, `SyncTrap`, `Syndrome`, `UserFrame` `repr(transparent)`; `UserVector`, `UserTrapFn`; the tables stay `hal`'s |
| `01c27fb5` `kern: kernel::trap` | the door a trap from user mode calls down: one function per exception class; `UserTraps` for what is still `bsd`'s (`bridges.toml`, N9) |
| `15bdc036` `xtask: the crate entry in unsafe-report and lz check` | `entry`: `unsafe` at most 1, `asm` 0 |
| `4ee00401` `entry: the classification behind one exported symbol` | `entry_user_trap` under a `deny(unsafe_code)` root, the slot match and the closed class match; `hal`'s four EL0 handlers `bl` it and leave through `hal_user_return`; `do_ast`, `ast()` and `hal`'s EL0 Rust handlers gone |
| `4f2665ca` `hal: KernelFault` | the trap handler of kernel mode alone |
| `c18ade59` `abi: nothing is registered` | `set_handler`, `SyscallFn`, `HandlerInfo`, `abi_init` gone |
| `2f9ebd80` `xtask: entry-check and hal-check` | `entry-check` E1-E5 and L1-L3; `hal-check` H7, H8 |
| `5414ec69`, `09f1e561`, `df1a1507` | the review's fixes: the identification registers as one match in the kernel, `entry-check` closes five holes, stale texts |

   Checked at the merge: `just build` and `cargo check -p bsd --tests`; a release (LTO) build
   with `llvm-nm` shows `entry_user_trap` defined once, by `entry`'s object; `smoke-boot`,
   `smoke-abi`, `smoke-thrsleep`, `smoke-mp`, `smoke-up`; `diff-openbsd` on `cortex-a72` and
   on `neoverse-n2,sve=off`: 159 steps, 156 equal, 3 expected, 0 unexpected. `entry`'s
   `trap.rs` is listed in `unsafe-core.toml`, because `lz check` refuses a redesigned module
   that is neither `forbid` nor core and this one holds the one allowed item; no ratchet moves.
8. E3, the documents: this file as built, `docs/ZERO_UNSAFE.md` 0.1, `README.md`'s diagram,
   `docs/ARCHITECTURE.md`, `docs/IDIOMS.md`, `docs/SCAFFOLDING.md` and N9's, N10's and N12's
   rows of `docs/ROADMAP.md` (this commit). `docs/PHASE2.md`'s rows 56 and 58 keep what was
   decided on their dates. `.claude/rules/` (`abi.md`, `xtask.md`) is the main session's.
9. The close, done on 2026-11-27: every smoke (67 of 87, 20 skipped by decision 44) and
   `diff-openbsd` on both CPU models (159 steps, 156 equal, 3 expected, 0 unexpected) at
   `52d5216b`, the last commit that changed code; the bench pair (section 8: no row over
   +10 %; the fourth `daif` write was not measured apart); the release kernel of `e2adb8d4`
   with `llvm-nm`: `entry_user_trap` defined once (`T`).

## Words

| Word | Meaning |
|---|---|
| trap | The CPU leaving a user program for the kernel: a system call, a fault or an interrupt |
| vector table | The table of code the CPU jumps to on a trap; its address is in `VBAR_EL1`. `hal`'s |
| vector slot | Which of the table's entries the CPU took: synchronous, IRQ, FIQ or SError. `hal`'s assembly passes it to `entry` |
| trap frame | The saved copy of the interrupted program's registers, on the thread's kernel stack |
| `Arrival` | The value `hal`'s assembly passes to `entry` with a trap from userland: the trap frame, in a type nothing else can make |
| the one symbol | `entry_user_trap`, the exported function of `entry` that `hal`'s assembly calls on a trap. The linker resolves it; no pointer to it exists. `kernel_start` is the boot's (section 3) |
| the lock | The closed `match` on the exception class in `entry`: every class has one destination, fixed when the kernel is built |
| exit gate | `hal`'s check, with interrupts off, that no work is pending before the return to a program |
| exit token | What the gate returns when it is clear; `entry` returns it to `hal`'s assembly |
| `eret` | The instruction that goes back to the interrupted program |
| AST | "Asynchronous system trap": work the kernel does just before going back to a program (deliver a signal, give the CPU to another thread) |
| EL0, EL1 | arm64's unprivileged and privileged levels: userland and the kernel |
| Spectre-BHB mitigation | A short sequence run on every arrival from userland so a program cannot steer the kernel's branch predictor; which sequence depends on the CPU model, hence nine tables |
| register round trip | The `diff-openbsd` step that fills a program's registers with a pattern and compares them after a trap, here and on OpenBSD |
