# BUILD 2 (`kstuff2.c`) — full inventory and timing

**BUILD 2** is the full Ghidra export of **`kstuff-0.1.1-1423.elf`**.
The `001*.c` files in this folder are single-function exports from the same ELF.
**BUILD 1** is `kstuff.c` (183,880 lines; the first `.c` file: the decrypted or
analyzed `kstuff.elf`). Its inventory is in `kstuff_FULL_NOTES.md`.
Do not mix addresses between the two files.

| Item | Value |
|---|---|
| File | `kstuff2.c` (177,946 lines + 8-line footer label) |
| Source ELF | `kstuff-0.1.1-1423.elf` |
| Function count | 1,255 definitions, of which **265** are payload functions |
| Loaders | 72 per-firmware loaders (86 lines each) + switch = 73 |
| Payload range | L3,378–L25,592 (`FUN_00100000` … `FUN_0014ba9c`) |
| Main | `FUN_00100000` (L3378, 965 lines) |
| Core | `FUN_001349c0` (L14588, 783 lines) |
| Setup (r0gdb init) | `FUN_00131c60` (L13362, 36 lines) |
| Firmware switch | `FUN_0012ef20` (L12094, 439 lines, 72 cases) |
| Kernel read / write | `FUN_001304b0` (L12588) / `FUN_001305a0` (L12615) |
| KB pool | `FUN_0013b610` (L16408) |
| ShellCore patch table | `FUN_001388e0` (L15380, 1,028 lines) — moved out of the core |
| libc glue tail | L25,596–L25,640 (`FUN_0014c230`, `FUN_0014c310`) |
| SQLite start | `FUN_0014c600` (L25743, `SQLITE_TMPDIR`) |
| Lines 1–3,377 | types, strings, globals (no payload code) |

**Method.** Each row comes from the decompiled body: strings it uses, functions
it calls, callers, and libc/syscall names in the body. 64 rows have an exact
string match to a BUILD 1 function; those reuse the BUILD 1 role. Sizes are
source lines. Rows marked *helper* are small glue routines.

---

## 1. Main, logging, app.db, ShellUI (L3,378–L5,828)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_00100000` | 3378 | **965** | **MAIN**: reads payload args, FPKG check (`0013fd9b`), FPKG prepare (`00140ba3`), calls core `001349c0`, patches app.db (`00105090`), starts ShellUI thread (`001023a0`), FPKG power monitor (`00140d74`), then runs the FPKG monitor (`0013fee3`). After that it creates the P3 log thread (`00101dfd`) and relay thread (`00102071`), and runs the P2/P3 GP-hook heartbeat loop (`usleep` at L4334). |
| `FUN_00101dfd` | 4343 | 74 | **P3 log file thread**: 100 ms loop, writes status lines to `/data/kstuff_p3.log`, `fsync`, logs slow fsync. (BUILD 1: `FUN_0012b101`) |
| `FUN_00102071` | 4417 | 48 | **Log relay thread**: 20 ms loop, drains the log ring buffer and sends each line through `FUN_00236070`. (BUILD 1: `FUN_0012b375`) |
| `FUN_001021c0` | 4465 | 72 | Formats a log line (vsnprintf, timestamp) and queues it. (BUILD 1: `FUN_0012b4ca`) |
| `FUN_00102320` | 4537 | 29 | Appends bytes to the P3 ring buffer (memcpy, trylock). (BUILD 1: `FUN_001292ff`) |
| `FUN_001023a0` | 4566 | 43 | Starts the ShellUI patch thread (`pthread_create` + `pthread_detach`). (BUILD 1: `FUN_00127618`) |
| `FUN_0010248d` | 4609 | 119 | Finds the ShellUI process id via `sysctl` (with retries). (BUILD 1: `FUN_00127705`) |
| `FUN_0010275c` | 4728 | 465 | **ShellUI patch routine**: patches one ShellUI instance; messages `Patching shellui instance`, `Successfully patched SceShellUI`. (BUILD 1: `FUN_001279d4`) |
| `FUN_0010345d` | 5193 | 221 | **ShellUI patch thread**: kqueue/kevent loop, waits for `SceShellUI`, calls `0010275c`, `sleep(1)` on waiting/error (L5253, L5271, L5310). (BUILD 1: `FUN_0012862b`) |
| `FUN_00103a23` | 5414 | 244 | Userland copyin helper: kernel get_vmem, mlock, mprotect (`userland_copyin__*`). (BUILD 1: `FUN_00128c0b`) |
| `FUN_00104006` | 5658 | 27 | Helper for `0010275c`: calls `001040a0` and `001346f0`. |
| `FUN_001040a0` | 5685 | 22 | `dup`/`syscall` helper used by the ShellUI path. |
| `FUN_00104180` | 5707 | 9 | Raw `syscall` thunk. |
| `FUN_001041a0` | 5716 | 9 | Raw `syscall` thunk (no callers in payload). |
| `FUN_00104240` | 5725 | 9 | Raw `syscall` thunk (no callers in payload). |
| `FUN_00104980` | 5734 | 11 | `syscall(0x1b0)` thunk (thread id). |
| `FUN_00104f30` | 5745 | 84 | Log/stop helper: formats and prints, sends `sceKernelSendNotificationRequest`. |
| `FUN_00105090` | 5829 | 73 | **Patches `/system_data/priv/mms/app.db`** with the embedded SQLite (begin immediate, trigger, commit). (BUILD 1: `FUN_001272c4`) |

---

## 2. Per-firmware loaders and version switch (L5,902–L12,532)

All 72 loaders are 86 lines each and are called only from the version switch
`FUN_0012ef20`. Each loader fills the global kernel symbol pointers for one
firmware from a table of offsets. For the first 68 loaders, no other function
is called (the table is inline). The last 4 call `FUN_001a6f80` or
`FUN_001b6e50` (not in payload range; helper inside the image).

`FUN_0012ef20` (L12094, 439 lines) reads the firmware with `FUN_001308c0`
(`fw >> 16`) and calls the loader for that case. It has **72 cases**, from
`0x100` to `0x1423`. Two cases use other shapes: `0x320` is written `uVar1 == 800`
(L12156, Ghidra prints it in decimal), and `0x1423` is a nested
`if (uVar1 != 0x1423)` check (L12316). It does **not** have `0x1440` or
`0x1442`. After the switch it checks a list of globals and returns 0 or -1.

| Firmware | Loader | Firmware | Loader | Firmware | Loader |
|---|---|---|---|---|---|
| 0x100 | `FUN_00105640` | 0x500 | `FUN_00113c60` | 0x1100 | `FUN_00123620` |
| 0x101 | `FUN_00105f60` | 0x502 | `FUN_001145a0` | 0x1120 | `FUN_00123f60` |
| 0x102 | `FUN_00106880` | 0x510 | `FUN_00114ee0` | 0x1140 | `FUN_001248a0` |
| 0x105 | `FUN_001071a0` | 0x550 | `FUN_00115820` | 0x1160 | `FUN_001251e0` |
| 0x110 | `FUN_00107ac0` | 0x600 | `FUN_00116160` | 0x1200 | `FUN_00125b20` |
| 0x111 | `FUN_001083e0` | 0x602 | `FUN_00116aa0` | 0x1202 | `FUN_00126460` |
| 0x112 | `FUN_00108d00` | 0x650 | `FUN_001173e0` | 0x1220 | `FUN_00126da0` |
| 0x113 | `FUN_00109620` | 0x700 | `FUN_00117d20` | 0x1240 | `FUN_001276e0` |
| 0x114 | `FUN_00109f40` | 0x701 | `FUN_00118660` | 0x1260 | `FUN_00128020` |
| 0x200 | `FUN_0010a860` | 0x720 | `FUN_00118fa0` | 0x1270 | `FUN_00128960` |
| 0x220 | `FUN_0010b1a0` | 0x740 | `FUN_001198e0` | 0x1300 | `FUN_001292a0` |
| 0x225 | `FUN_0010bae0` | 0x760 | `FUN_0011a220` | 0x1320 | `FUN_00129be0` |
| 0x226 | `FUN_0010c420` | 0x761 | `FUN_0011ab60` | 0x1340 | `FUN_0012a520` |
| 0x230 | `FUN_0010cd60` | 0x800 | `FUN_0011b4a0` | 0x1342 | `FUN_0012ae60` |
| 0x250 | `FUN_0010d6a0` | 0x820 | `FUN_0011bde0` | 0x1360 | `FUN_0012b7a0` |
| 0x270 | `FUN_0010dfe0` | 0x840 | `FUN_0011c720` | 0x1400 | `FUN_0012c0e0` |
| 0x300 | `FUN_0010e920` | 0x860 | `FUN_0011d060` | 0x1410 | `FUN_0012ca20` |
| 0x310 | `FUN_0010f260` | 0x900 | `FUN_0011d9a0` | 0x1420 | `FUN_0012d360` |
| 0x320 | `FUN_0010fba0` | 0x905 | `FUN_0011e2e0` | 0x1422 | `FUN_0012dca0` |
| 0x321 | `FUN_001104e0` | 0x920 | `FUN_0011ec20` | 0x1423 | `FUN_0012e5e0` |
| 0x400 | `FUN_00110e20` | 0x940 | `FUN_0011f560` | | |
| 0x402 | `FUN_00111760` | 0x960 | `FUN_0011fea0` | | |
| 0x403 | `FUN_001120a0` | 0x1000 | `FUN_001207e0` | | |
| 0x450 | `FUN_001129e0` | 0x1001 | `FUN_00121120` | | |
| 0x451 | `FUN_00113320` | 0x1020 | `FUN_00121a60` | | |
| | | 0x1040 | `FUN_001223a0` | | |
| | | 0x1060 | `FUN_00122ce0` | | |

(Counts verified: 70 `uVar1 == 0xNNN` cases + `800` (= 0x320) + nested
`0x1423` = 72 loaders, and 72 loader functions exist at L5902–L12008.)

---

## 3. Kernel read/write ABI (L12,533–L13,118)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_00130330` | 12533 | 11 | Sets 3 global helper pointers (`DAT_0030d5a0/d5a8/d5b0`). |
| `FUN_00130370` | 12544 | 44 | **Socket read helper**: builds a 20-byte request (setsockopt 0x29/0x2e), getsockopt, returns 8 bytes; handles page boundary (reads at `addr - offset`). |
| `FUN_001304b0` | 12588 | 27 | **Kernel read primitive**: two `001305a0` requests (0x40/0x40…), `getpid()`, `read(pipe fd, buf, size)`, clears request; `ud2` on failure. (BUILD 1: `FUN_001177d3`) |
| `FUN_001305a0` | 12615 | 27 | **Kernel write primitive**: two 20-byte `setsockopt` requests. (BUILD 1: `FUN_0011789c`) |
| `FUN_00130630` | 12642 | 26 | Creates a kernel object of size `n` (max 0x800, min 0x20): writes request to `DAT_0030d5c8+0x70/+0x78`, calls `00130710`, returns id via `00130370`. |
| `FUN_00130710` | 12668 | 24 | `setsockopt(0x29, 0x33)` with an 0x800-byte buffer (object create request). |
| `FUN_001307f0` | 12692 | 24 | **Kernel write via pipe**: two `001305a0` requests, then `write(pipe fd, buf, size)`. (BUILD 1: `FUN_00117a76`) |
| `FUN_00130880` | 12716 | 14 | Cached firmware check: returns 1 when `fw >> 16 > 0x13ff` (caches in `DAT_002a4028`). |
| `FUN_001308c0` | 12730 | 16 | **Reads the firmware version** via `sysctl`. (BUILD 1: `FUN_00109e8b`) |
| `FUN_00130910` | 12746 | 19 | Sets MSR `0xc0000084` bit 8: read via `001309f0`, write `| 0x100` via `00130960`, then `00130a70`. |
| `FUN_00130960` | 12765 | 27 | Writes an MSR through the kernel call `0014b8b0` (cmd 0x102). |
| `FUN_001309f0` | 12792 | 23 | Reads an MSR through `0014b8b0` (cmd 0x102). |
| `FUN_00130a70` | 12815 | 26 | Writes 16 per-core 0x68-byte blocks (kread, patch fields, kwrite) and 3 pointer slots. |
| `FUN_00130ba0` | 12841 | 40 | Gets the own kernel context: `00130880` branch, `0014b8b0` value, `00130630(0x200)` slot, `00130cb0`. |
| `FUN_00130cb0` | 12881 | 58 | Attaches to the current core: `00131f40`, `00132420` (core id), `00131b00` (setcontext), kread of object at `DAT_0030d348 + core*0x68 + 4`. |
| `FUN_00130e40` | 12939 | 98 | Variadic kernel-ABI call thunk (calls `00131f40`, `usleep(150ms)` at L13007). (BUILD 1: `FUN_00118146`) |
| `FUN_00131090` | 13037 | 35 | Sets TRC up once (`00132890`) and installs `sigaction(5)`. |
| `FUN_00131130` | 13072 | 26 | Exception context fixup: compares context words (`DAT_0030d3b8`, `d640`, `d418`, …), rewrites fields, calls `00132c80`. |
| `FUN_00131250` | 13098 | 12 | Flush/resume via `swi` call `0014ba9c(DAT_0030d688, &DAT_0030d8f0, 0x28)`. |
| `FUN_001312c0` | 13110 | 9 | Wrapper: `00130e40(DAT_0030d420, param_1, DAT_0030d428, 1)`. |
| `FUN_00131300` | 13119 | 135 | Installs the kernel-side hook/handler: copies code, patches pointers, sets callback `00131880` and `DAT_0030d650`. |

---

## 4. Setup, r0gdb, TRC and pipe helpers (L13,254–L13,939)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_00131880` | 13254 | 62 | Kernel handler body (set by `00131300`): compares fault context words, clears page bit, returns. |
| `FUN_00131b00` | 13316 | 27 | `getcontext`/`setcontext` helper: runs one exception trigger on the per-core buffer. |
| `FUN_00131bb0` | 13343 | 19 | `memcmp`-style compare of `n` bytes. |
| `FUN_00131c60` | 13362 | 36 | **r0gdb init**: stores config magic `0x5230474442504950`, pipe/context fds, kernel base; adjusts base for `fw < 0x271` (L13383); calls firmware switch `0012ef20`; then `00131da0`. (BUILD 1: `FUN_00118b36`) |
| `FUN_00131da0` | 13398 | 44 | Post-setup init: `00132d30` (pipe + process object), kread chain to find the own process object. |
| `FUN_00131f40` | 13442 | 121 | Kernel-debug state setup (`DIAG_SET_OK`), mlock, `usleep(150ms)` at L13547, calls `00130cb0`/`00132420`. (BUILD 1: `FUN_00118e5d`) |
| `FUN_00132420` | 13563 | 28 | Finds the current core index: matches per-cpu slot value with `00130370`; stride 0x900 or 0x980 by firmware. |
| `FUN_001324e0` | 13591 | 23 | Builds a request (sets `DAT_0030d688`, +0xf0) and calls `0014b8b0` (kernel call, code 2). |
| `FUN_00132570` | 13614 | 51 | CPU affinity helper: `cpuset_getaffinity`/`cpuset_setaffinity`, picks a free CPU. |
| `FUN_00132720` | 13665 | 13 | Fills request struct fields (`+0x1a0/+0x1b0/+0x408/+0x500/+0x510`) for the kernel call. |
| `FUN_001327e0` | 13678 | 11 | Returns the thread id via `syscall(0x1b0)` (`00104980`). |
| `FUN_00132800` | 13689 | 24 | Walks the process list (`DAT_0030d670+0x10`) and finds the entry with own tid at `+0x9c`. |
| `FUN_00132890` | 13713 | 97 | **TRC setup**: mmap + mlock trigger page, write debug MSR `0xc0000084`, `usleep(150ms)` ×2 (L13730, L13734), `DIAG_TRC_SETUP_OK`, `DIAG_TRC_MSR_OK`. (BUILD 1: `FUN_001182b7`) |
| `FUN_00132c80` | 13810 | 30 | Kernel call via `swi` (`0014ba9c`): builds 0x30 request, clears bit 8 of flags. |
| `FUN_00132d30` | 13840 | 100 | Creates the pipe and finds the own process object (walks process list with `getpid` via `00130370`). |

---

## 5. Core, KB pool and core helpers (L13,940–L16,600)

`FUN_001349c0` (L14588, 783 lines) is the core. Same chain as BUILD 1
`FUN_0010a18e`: `core_main_entry`, r0gdb setup `00131c60`, core patch
(case table now in `001388e0`), TSS loop, IDT gates, firmware get, devkit
check, kmalloc spray, KB pool `0013b610`, PML4 slot, kelf build (`001331c0`,
`00133ff0`), hook install, `sigaction(5)`, `swi(3)`. The core sleep total is
**2.58 s** (see section 9).

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_00133084` | 13940 | 11 | Indirect call trampoline. |
| `FUN_00133090` | 13951 | 15 | **Core panic**: logs `DIAG_die() at core_main`, prints the problem, resets. (BUILD 1: `FUN_001090ab`) |
| `FUN_001330e0` | 13966 | 21 | Small encode helper called by `001331c0`. |
| `FUN_001331c0` | 13987 | 166 | **Builds the kernel code blob (kelf) in the KB pool**: walks segment entries (type 1 = BSS/size, type 2 = data), allocates KB block (`00133940`), copies (`00133aa0`), writes (`00133b20`), `strcmp`. |
| `FUN_00133940` | 14153 | 43 | KB pool allocate: align (`0013be20`), up to 32 adds (`0013b610`), checks bounds table `DAT_0030d9f0`; panic 0xbc on fail. |
| `FUN_00133aa0` | 14196 | 23 | Copies `n` bytes to the fixed trigger block (`0013be50`) in 0x10000 chunks via `swi`. |
| `FUN_00133b20` | 14219 | 14 | Writes 8 bytes to kernel via `swi` (`0014ba9c`). |
| `FUN_00133b50` | 14233 | 12 | Address helper: reads 0x10 at `DAT_0030d518+0x20`, returns it minus param. |
| `FUN_00133b90` | 14245 | 49 | Kernel write chunk helper: picks base (`00133b50`) and size (`00130ba0`), writes via `001304b0`; returns -1 on fail. |
| `FUN_00133f30` | 14294 | 29 | Finds a free slot in a kernel 0x1000 table (read with `001304b0`), index 0x100–0x1ff. |
| `FUN_00133ff0` | 14323 | 79 | Copies a code page block into kernel memory: checks alignment/range, uses `001304b0`, `00134340`, `001343a0`, `001343f0`, `001344b0`. |
| `FUN_00134340` | 14402 | 18 | Maps one chunk (`00133b90`); panic 0x173 on -1. |
| `FUN_001343a0` | 14420 | 18 | Writes 0x1000 bytes to kernel (`001307f0`); panic 0x68 on fail. |
| `FUN_001343f0` | 14438 | 34 | Builds a page list: one `00134340` per 0x1000 page, stores `addr | 7`. |
| `FUN_001344b0` | 14472 | 24 | Validates and maps a 0x4000 block (panic 0x1e9), calls `00134340`. |
| `FUN_001346f0` | 14496 | 55 | **DIAG_MP** process list helper. (BUILD 1: `FUN_00109f69`) |
| `FUN_001348d0` | 14551 | 37 | Devkit/testkit check by `stat` of `/system/priv/lib/libSceDeci5Ttyp` and `libSceDeci5Dtra`. (BUILD 1: `FUN_0010a0ca`) |
| `FUN_001349c0` | 14588 | **783** | **CORE** (see above). |
| `FUN_001388c0` | 15371 | 9 | Calls `0013bef0(getpid)` (address check/align). |
| `FUN_001388e0` | 15380 | **1028** | **Per-firmware ShellCore patch case table**: returns `(size, table pointer)` by firmware and device type (0 normal, 1 devkit, 2 testkit). Relocates table with `0013bf40`. This table was inline in BUILD 1's core. |
| `FUN_0013b610` | 16408 | 66 | **KB pool**: finds a free slot, requests a kernel allocation (`001312c0`), retries up to 32× with 1 ms sleep, uses 60 ms sleeps (L16443, L16468); `DIAG_KB_pool_exhausted`. (BUILD 1: `FUN_0010e749`) |
| `FUN_0013b820` | 16474 | 37 | Writes zero/pattern blocks to kernel via `001307f0`; panic on fail. |
| `FUN_0013bdc0` | 16511 | 24 | Device type: `sceKernelIsDevKit`/`sceKernelIsTestKit` → 0, 1, or 2. |
| `FUN_0013be20` | 16535 | 8 | Align-up: `(a + b - 1) & ~(b - 1)`. |
| `FUN_0013be50` | 16543 | 27 | Maps the 0x10000 trigger page (mmap + mlock; panic 0x41). |
| `FUN_0013bef0` | 16570 | 16 | Validates/aligns a user address (0x10000 … 0x7ffffffffff0), returns `addr+7` or 0. |
| `FUN_0013bf40` | 16586 | 15 | Relocates a table: adds the delta to each function pointer. |

---

## 6. FPKG helpers, monitor and callbacks (L16,601–L19,121)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_0013ebe4` | 16601 | 10 | Clears globals `DAT_00311b10/14` (FPKG context reset). |
| `FUN_0013ebf3` | 16611 | 10 | Sets `DAT_00311b10/14` from the args. |
| `FUN_0013ec00` | 16621 | 16 | Gets `DAT_00311b10/14` into out params (returns 1/0). |
| `FUN_0013ec26` | 16637 | 13 | Builds an FPKG header: magic `0x4a464b4750` (“PGKFJ”) + copies 0x4a0-byte struct. |
| `FUN_0013ec4c` | 16650 | 30 | Validates/decodes an FPKG request block with signature `0xc0de0000`. |
| `FUN_0013ecb6` | 16680 | 16 | Fills a request struct from input (checks `-0x3f21ffff`). |
| `FUN_0013ecf0` | 16696 | 41 | Parses/validates a 0x4a-entry FPKG table. |
| `FUN_0013ed77` | 16737 | 17 | Checks header fields (0x4a magic, version), returns bool. |
| `FUN_0013edc1` | 16754 | 26 | Searches an array for the pair `(param6, param7)`. |
| `FUN_0013ee35` | 16780 | 18 | Validates address mapping range (0x100000 base), returns bool. |
| `FUN_0013eec0` | 16798 | 24 | Registers the FPKG handler struct with callback `0013ef0a`. |
| `FUN_0013ef0a` | 16822 | 474 | **FPKG worker check driver**: GET_BACKTRACE, `sleep(2)` retry (L17045), status messages. (BUILD 1: `FUN_001203c2`) |
| `FUN_0013fc43` | 17296 | 53 | A53 dispatch. (BUILD 1: `FUN_001210e7`) |
| `FUN_0013fd64` | 17349 | 18 | Table lookup of `(param1, param2)` in the 0x880-byte table `DAT_00290920`. |
| `FUN_0013fd90` | 17367 | 11 | Indirect call trampoline (`(*DAT_00311b18)()`). |
| `FUN_0013fd9b` | 17378 | 51 | FPKG feature gate: reads version (`FUN_00237d30`), binary-searches a 0x46-entry table; used by main at L3632. |
| `FUN_0013fe3c` | 17429 | 36 | Devkit/testkit probe with FPKG messages. (BUILD 1: `FUN_0012473e`) |
| `FUN_0013fee3` | 17465 | 13 | Starts the FPKG monitor (`0013fef5`) and does not return (main L3672). |
| `FUN_0013fef5` | 17478 | 471 | **FPKG resume monitor main loop**: 100 ms poll (L17943), event flag, validation begin, install, status. (BUILD 1: `FUN_001247e1`) |
| `FUN_00140ba3` | 17949 | 82 | FPKG prepare before the core (gate checks, event). (BUILD 1: `FUN_00125470`) |
| `FUN_00140d74` | 18031 | 60 | Starts the FPKG power monitor thread. (BUILD 1: `FUN_00125632`) |
| `FUN_00140ef9` | 18091 | 23 | Reads `SceSystemStateMgrInfo`. (BUILD 1: `FUN_001257b7`) |
| `FUN_00140f5f` | 18114 | 24 | Gate check: sets ready flags (`00141450` lock). |
| `FUN_00140fc2` | 18138 | 14 | Calls `0013fd90(0x505052504c41494e, 0xd, 8, 0, …)` (RAPP plain/ready helper). |
| `FUN_00141062` | 18152 | 36 | `stat` helper: returns 1 (exists), 0 (not found), -1 (error). |
| `FUN_001410a3` | 18188 | 122 | Resume callback dispatch (`confirmed` / `denied`). (BUILD 1: `FUN_00125951`) |
| `FUN_00141450` | 18310 | 17 | State lock helper (mutex lock/unlock around `00140fc2`). (BUILD 1: `FUN_00125d1b`) |
| `FUN_0014149b` | 18327 | 48 | Result report helper. (BUILD 1: `FUN_00125d66`) |
| `FUN_001415a3` | 18375 | 49 | Queue / early-resume check. (BUILD 1: `FUN_00125e6b`) |
| `FUN_0014169e` | 18424 | 40 | Security context helper. (BUILD 1: `FUN_00125f6e`) |
| `FUN_00141765` | 18464 | 57 | Walks callback list at `+0x2820` (entries of 0x28 bytes, count from `+0x2820`). |
| `FUN_001418c8` | 18521 | 39 | Security context helper (second copy). (BUILD 1: `FUN_001261a4`) |
| `FUN_00141963` | 18560 | 24 | Calls `0013fd90(0x505052504c41494e, 0xe, 8, 0, …)`, returns handle. |
| `FUN_00141a16` | 18584 | 153 | Original callback save/restore. (BUILD 1: `FUN_001262e4`) |
| `FUN_00141d26` | 18737 | 153 | Callback / `system_resume_phase` handler. (BUILD 1: `FUN_00126531`) |
| `FUN_0014229d` | 18890 | 215 | Resume phase calculation (walks `+0x28/+0x30` ranges). (BUILD 1: `FUN_00126a7a`) |
| `FUN_001426d0` | 19105 | 9 | Clears FPKG state flag `DAT_00311b40`. (BUILD 1: `FUN_0011a3d0`) |
| `FUN_001426d8` | 19114 | 8 | Reads FPKG state flag `DAT_00311b40`. (BUILD 1: `FUN_0011a3d8`) |

---

## 7. FPKG mailbox, A53 worker and patch engine (L19,122–L25,256)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_001426e0` | 19122 | 55 | FPKG message formatter (`kstuff-ng: fpkg: %s`). (BUILD 1: `FUN_0011a3e0`) |
| `FUN_001427b3` | 19177 | 30 | Closes FPKG device fds / resets the process state (`getpid`, `close`). |
| `FUN_0014284d` | 19207 | 311 | **MP4 dump device reader** (`/dev/mp4_dump`, kqueue, ioctl, mailbox). (BUILD 1: `FUN_0011a54d`) |
| `FUN_00143008` | 19518 | 125 | GET_CONFIG response handler. (BUILD 1: `FUN_0011ad28`) |
| `FUN_0014326c` | 19643 | 276 | **DECI5 Sbl mailbox worker** (kqueue, ioctl, reads response). (BUILD 1: `FUN_0011af8e`) |
| `FUN_0014396e` | 19919 | 80 | Validates the DECI5/MP4 packet header (“PD5s” `0x73354450`, field offsets). |
| `FUN_00143aa8` | 19999 | 29 | Parses `releases_…` strings (`sscanf`, `strstr`). (BUILD 1: `FUN_0011b79d`) |
| `FUN_00143b50` | 20028 | 11 | Clears globals `DAT_00311b48/50/58`. |
| `FUN_00143b68` | 20039 | 59 | Core publication helper (`cross_core_p…`). (BUILD 1: `FUN_0011b877`) |
| `FUN_0014400f` | 20098 | 28 | Checks the published record against the table `DAT_00292e40`. |
| `FUN_001440b1` | 20126 | 32 | Phase publish helper. (BUILD 1: `FUN_0011bdbb`) |
| `FUN_001441a0` | 20158 | 18 | Installs callback `001441de` into a struct (`+0x20`, `+0x80`). |
| `FUN_001441de` | 20176 | 231 | A53 grouped write/readback worker. (BUILD 1: `FUN_0011beea`) |
| `FUN_001446da` | 20407 | 82 | A53 write-group buffer builder (calls `001475c2`). |
| `FUN_001448fa` | 20489 | 121 | **MDSR change wait loop**: 1 s `usleep` (L20554), `MDSR changed`, `Waiting for`. (BUILD 1: `FUN_0011c631`) |
| `FUN_00144be6` | 20610 | 229 | GET_MSGBUF read loop. (BUILD 1: `FUN_0011c911`) |
| `FUN_001452a9` | 20839 | 143 | GET_MSGBUF main request path. (BUILD 1: `FUN_0011d025`) |
| `FUN_00145693` | 20982 | 26 | Reads and validates a 0x20-byte mailbox record. |
| `FUN_00145734` | 21008 | 44 | Reads 8-byte fields from the mailbox block. |
| `FUN_0014581c` | 21052 | 41 | Reads 3 fields from the mailbox block. |
| `FUN_0014590b` | 21093 | 127 | GET_BACKTRACE request. (BUILD 1: `FUN_0011d6d4`) |
| `FUN_00145ca1` | 21220 | 10 | Wrapper for `00145cbb`. |
| `FUN_00145cbb` | 21230 | 29 | GET_BACKTRACE send helper (`001481d3`). (BUILD 1: `FUN_0011dad0`) |
| `FUN_00145d5a` | 21259 | 14 | Backtrace request with 0x4b0 size check. |
| `FUN_00145d9d` | 21273 | 22 | Reads auxiliary memory through the mailbox (`00238f30`). |
| `FUN_00145e3d` | 21295 | 24 | Writes auxiliary memory through the mailbox (`00238d40`). |
| `FUN_00145edd` | 21319 | 147 | Mailbox transfer loop (kqueue, ioctl, `sceKernelReadTsc` timing). |
| `FUN_00146320` | 21466 | 62 | kqueue open/revoke helper for `/dev/mp4_dump`. (BUILD 1: `FUN_0011e16e`) |
| `FUN_0014647c` | 21528 | 21 | Time helper: `clock_gettime` in ms. |
| `FUN_001464c0` | 21549 | 107 | `kevent` wait helper. (BUILD 1: `FUN_0011e30e`) |
| `FUN_0014667b` | 21656 | 102 | alia1423 mailbox sequence. (BUILD 1: `FUN_0011e4f0`) |
| `FUN_001468dd` | 21758 | 61 | Mailbox read helper (fields at `DAT_00311b70 + 0x180`). |
| `FUN_00146a49` | 21819 | 83 | alia1423 read/write response handler. (BUILD 1: `FUN_0011e8c6`) |
| `FUN_00146c67` | 21902 | 70 | alia1423 write-response helper. (BUILD 1: `FUN_0011eae3`) |
| `FUN_00146e10` | 21972 | 50 | A53 transfer helper. (BUILD 1: `FUN_0011ec6e`) |
| `FUN_00146f7f` | 22022 | 174 | A53 READ_MEMORY request. (BUILD 1: `FUN_0011eddd`) |
| `FUN_001473ba` | 22196 | 72 | A53 request pack (type `0x2040021`), calls `0014396e`. |
| `FUN_001474de` | 22268 | 63 | A53 request pack (type `0x2040032`). |
| `FUN_001475c2` | 22331 | 439 | **A53 worker main** (ioctl FINISH, READ/WRITE memory, response buffer). (BUILD 1: `FUN_0011f422`) |
| `FUN_001481d3` | 22770 | 112 | GET_BACKTRACE response parser. (BUILD 1: `FUN_0011fffe`) |
| `FUN_001484e4` | 22882 | 23 | Registers the FPKG handler with callback `00148559`. |
| `FUN_00148559` | 22905 | 125 | A53 worker with `sleep(2)` retry (L22965). (BUILD 1: `FUN_00121297`) |
| `FUN_001488f8` | 23030 | 11 | Firmware lookup helper (`0014890f(param1, 0) != 0`). |
| `FUN_0014890f` | 23041 | 52 | Finds a firmware entry in the table at `DAT_00294b58` (index < 4). |
| `FUN_0014899e` | 23093 | 11 | Firmware lookup helper (`0014890f() != 0`). |
| `FUN_001489b3` | 23104 | 36 | Builds revision strings (`cex`, `devkit`, `testkit`). (BUILD 1: `FUN_001216ea`) |
| `FUN_00148a65` | 23140 | 14 | Returns the `invalid` string. (BUILD 1: `FUN_0012179c`) |
| `FUN_00148a80` | 23154 | 433 | **FPKG patch validation engine, part 1**: action check, stage resolve, layout record check; messages `invalid FPKG patch action`, `unsupported FPKG A53 firmware`. (BUILD 1: `FUN_001217b7` part) |
| `FUN_0014960a` | 23587 | 60 | FPKG log helper (`vsnprintf`). |
| `FUN_001496f5` | 23647 | 452 | **FPKG layout calculation**: layout header/record mismatch, exact runtime layout. (BUILD 1: `FUN_001217b7` part) |
| `FUN_0014a180` | 24099 | 91 | Layout helper: copies runtime layout fields. |
| `FUN_0014a2eb` | 24190 | 38 | FAST stat/transaction helper. (BUILD 1: `FUN_00122ed9`) |
| `FUN_0014a371` | 24228 | 123 | Reads the runtime header through the API callbacks. |
| `FUN_0014a571` | 24351 | 130 | Reads runtime records through the API callbacks. |
| `FUN_0014a7fb` | 24481 | 59 | Classification: exact/known mix, patch, unknown. (BUILD 1: `FUN_001233e4`) |
| `FUN_0014a95a` | 24540 | 100 | Paired write/readback verifier. (BUILD 1: `FUN_00123543`) |
| `FUN_0014ab8e` | 24640 | 28 | Cache publication check. (BUILD 1: `FUN_00123777`) |
| `FUN_0014abf9` | 24668 | 230 | Site planner (“unknown FPKG site”). (BUILD 1: `FUN_001237e2`) |
| `FUN_0014b093` | 24898 | 55 | FPKG log helper (`vsnprintf`). |
| `FUN_0014b14b` | 24953 | 22 | Buffer range/split helper (called by `001496f5`). |
| `FUN_0014b188` | 24975 | 12 | Layout log helper. (BUILD 1: `FUN_00123d77`) |
| `FUN_0014b1d1` | 24987 | 14 | Compares two 0x4c/0xa0 blocks (`memcmp`) for verification. |
| `FUN_0014b22f` | 25001 | 83 | Sets/checks verification flags in the layout result. |
| `FUN_0014b39d` | 25084 | 38 | Builds the verification summary flags. |
| `FUN_0014b42b` | 25122 | 18 | Checks the “site ready” fields (`+0x70/74/78/20/80`). |
| `FUN_0014b45d` | 25140 | 80 | Grouped write/readback verifier. (BUILD 1: `FUN_00124045`) |
| `FUN_0014b5e2` | 25220 | 36 | Reconciliation handler for unconfirmed writes. (BUILD 1: `FUN_001241b9`) |
| `FUN_0014b692` | 25256 | 97 | Exact verification mismatch handler. (BUILD 1: `FUN_00124269`) |

---

## 8. Payload tail helpers (L25,353–L25,592)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_0014b894` | 25353 | 9 | `pthread_mutex_lock` on `DAT_00311bb0` (shared state lock). |
| `FUN_0014b8a1` | 25362 | 9 | `pthread_mutex_unlock` on `DAT_00311bb0`. |
| `FUN_0014b8b0` | 25371 | 169 | **Kernel SVC call helper**: builds a 0x28-byte request (0x10202, 0x43, 0x14b954) and writes it via `001307f0`; used for MSR read/write and `00131300`. |
| `FUN_0014b9de` | 25540 | 44 | Kernel call helper with a 0xa8 buffer via `0014ba9c` (TRC path). |
| `FUN_0014ba9c` | 25584 | 12 | Raw `swi(0xb3)` call trampoline (kernel syscall vector). |

**After this:** `FUN_0014c230` (L25596) and `FUN_0014c310` (L25640) are libc/SQLite
helpers with no payload callers. **SQLite starts at `FUN_0014c600` (L25743)**
(`SQLITE_TMPDIR`), followed by statically linked SQLite + libc + libstdc++.

---

## 9. Where the time goes (BUILD 2)

| Area | Wait | Lines |
|---|---|---|
| Core `FUN_001349c0` | 18× `usleep(120ms)`, 3× `150ms`, 1× `20ms` = **2.63 s** | 14882–15353 |
| Main loop `FUN_00100000` | `usleep(10ms)` or `(100ms)` per iteration | 4334 |
| KB pool `FUN_0013b610` | 2× `60ms` + up to 32× `1ms` per pool add | 16443, 16454, 16468 |
| P3 log thread `FUN_00101dfd` | `100ms` poll + `write` + `fsync` on `/data/kstuff_p3.log` | 4361, 4401 |
| Relay thread `FUN_00102071` | `20ms` poll | 4430 |
| FPKG monitor `FUN_0013fef5` | `100ms` poll | 17943 |
| FPKG mailbox | `1 s` wait; `sleep(2)` retry | 20554, 17045, 22965 |
| ShellUI thread `FUN_0010345d` | `sleep(1)` on wait/error; `kevent` block | 5253, 5271, 5310 |
| Kernel ABI / setup / TRC | `150ms` ×2 in TRC, `150ms` in ABI thunk and setup state | 13007, 13547, 13730, 13734 |

Fixed sleep on the critical path: about **3.1 s** (same as BUILD 1).
Kernel reads are two `setsockopt` + one `read` each.

---

## 10. BUILD 2 ↔ BUILD 1 (key roles)

| Job | BUILD 2 (`kstuff2.c`) | BUILD 1 (`kstuff.c`) |
|---|---|---|
| Main | `FUN_00100000` (L3378) | `FUN_0012937c` (L34594) |
| Core | `FUN_001349c0` (L14588) | `FUN_0010a18e` (L12334) |
| Setup / r0gdb init | `FUN_00131c60` (L13362) | `FUN_00118b36` (L24365) |
| Firmware version | `FUN_001308c0` (L12730) | `FUN_00109e8b` (L12174) |
| Per-firmware switch | `FUN_0012ef20` (L12094, 72 cases) | `FUN_00116eb8` (L22982, 73 cases) |
| Kernel read (pipe) | `FUN_001304b0` (L12588) | `FUN_001177d3` (L23545) |
| Kernel write | `FUN_001305a0` (L12615) | `FUN_0011789c` (L23572) |
| KB pool | `FUN_0013b610` (L16408) | `FUN_0010e749` (L14566) |
| ShellCore case table | `FUN_001388e0` (L15380) | inline in core |
| TRC setup | `FUN_00132890` (L13713) | `FUN_001182b7` (L24079) |
| App.db patch | `FUN_00105090` (L5829) | `FUN_001272c4` (L33250) |
| ShellUI patch thread | `FUN_0010345d` (L5193) | `FUN_0012862b` (L34034) |
| Log buffer writer | `FUN_00102320` (L4537) | `FUN_001292ff` (L34565) |
| P3 log thread | `FUN_00101dfd` (L4343) | `FUN_0012b101` (L35600) |
| Relay thread | `FUN_00102071` (L4417) | `FUN_0012b375` (L35674) |
| FPKG monitor | `FUN_0013fef5` (L17478) | `FUN_001247e1` (L31645) |
| FPKG worker driver | `FUN_0013ef0a` (L16822) | `FUN_001203c2` (L28543) |
| A53 worker main | `FUN_001475c2` (L22331) | `FUN_0011f422` (L27953) |
| FPKG validation engine | `FUN_00148a80` + `FUN_001496f5` | `FUN_001217b7` (one function) |
| FPKG log helper | `FUN_0014960a` / `FUN_0014b093` | `FUN_00122c73` / `FUN_00123cbf` |

---

## 11. Notes and limits

- Roles were read from the decompiled body, the strings it uses, its callees
  and callers. I did not step through each of the 265 functions line by line.
- BUILD 2's dump has fewer inline string names for the small helpers than
  BUILD 1's dump. Some small rows are marked helper and inferred from their
  calls and constants.
- BUILD 2 has 72 firmware cases; BUILD 1 has 73. BUILD 2 does **not** contain
  `0x1440` or `0x1442`. Both have `0x320` and `0x1423`.
- BUILD 2 moved the ShellCore per-firmware case table out of the core into
  `FUN_001388e0`, and added the P2/P3 GP-hook loop in `FUN_00100000`.
- The `001*.c` exports come from `kstuff-0.1.1-1423.elf` = BUILD 2.
  Do not mix addresses between BUILD 1 and BUILD 2.
