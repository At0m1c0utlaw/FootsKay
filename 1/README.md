# Build 1 and Build 2 — labels, and BUILD 1 (`kstuff.c`) full inventory

There are two ELF dumps in this folder:

| Label | File | Lines | Source ELF | Matches the `001*.c` exports? |
|---|---|---|---|---|
| **BUILD 1** | `kstuff.c` | 183,880 | `kstuff.elf` (decrypted/analyzed copy; first `.c` file in the folder) | No |
| **BUILD 2** | `kstuff2.c` (current Ghidra dump) | 177,946 | `kstuff-0.1.1-1423.elf` | **Yes** |

- **BUILD 1** (`kstuff.c`): core `FUN_0010a18e` (L12334), r0gdb setup
  `FUN_00118b36` (L24365), main `FUN_0012937c` (L34594), firmware switch
  `FUN_00116eb8` (L22982). Payload: 330 functions in lines 7,078–36,250;
  SQLite/libc starts at `FUN_0012c390` (L36168).
- **BUILD 2** (`kstuff2.c`): core `FUN_001349c0` (L14588), r0gdb setup
  `FUN_00131c60` (L13362), main `FUN_00100000` (L3378), firmware switch
  `FUN_0012ef20` (L12094). Payload: 264 functions in lines 3,378–25,742;
  SQLite/libc starts at `FUN_0014c600` (L25743). All `001*.c` export files come
  from this build.

The inventory in sections 1–7 below is for **BUILD 1** (`kstuff.c`).
Section 8 maps the jobs to BUILD 2 and gives the BUILD 2 addresses.
The full BUILD 2 inventory (all 265 payload functions) is in
`kstuff2_FULL_NOTES.md`.

## How to read this file

- The file has 1,135 `FUN_*` definitions. **330 of them** lie between line 7,078
and line 36,250 (`FUN_00100050` to `FUN_0012c390`). That is the payload code.
This count includes both signature styles (type on the same line as the name,
and type on the line above).
- From line ~36,168 (`FUN_0012c390`, the SQLite temp-dir code) onward the file
  is statically linked **SQLite + libc + libstdc++**. Those functions are not
  documented here one by one.
- Lines 1–7,060 are types, strings, globals and extern declarations.

**Method.** Each row comes from the decompiled body: the strings it uses, the
functions it calls, the functions that call it, and the libc/syscall names in
the body. Rows marked *helper* are small glue routines whose exact job is not
fully expanded. Sizes are source lines.

---

## 1. Startup, syscall glue and userland library (L7,078–L12,309)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_00100050` | 7078 | 10 | Returns `DAT_002d6280` (the payload context pointer). Called by main. |
| `FUN_00100060` | 7088 | 134 | Payload startup init: zeroes the 0x1d670-byte context block, stores the context, resolves syscalls, loads payload args, runs patch init and rtld init, aborts with a message on failure. |
| `FUN_001003b0` | 7222 | 10 | Generic syscall thunk. Calls the resolved syscall pointer `DAT_002d6390` (found in `FUN_001003d0` as `getpid + 10`). |
| `FUN_001003d0` | 7232 | 35 | Resolves `sceKernelDlsym` and `getpid`; sets `DAT_002d6390` to the syscall instruction vector. Returns -1 if missing. |
| `FUN_00100470` | 7267 | 96 | Message logger for userland text (vsnprintf then indirect print via `DAT_002d6398`/`DAT_002d63a0`). |
| `FUN_00100650` | 7363 | 22 | Fatal error helper: print message and stop. |
| `FUN_00100710` | 7385 | 28 | Second fatal/cleanup helper (calls syscall thunk). |
| `FUN_001007e0` | 7413 | 25 | snprintf-based helper used by startup init. |
| `FUN_001008b0` | 7438 | 191 | SHA-1 hash (init constants `0xc3d2e1f0`), called by symbol lookup. |
| `FUN_00100cc0` | 7629 | 430 | SHA-1 block transform (called by `FUN_001008b0`). |
| `FUN_00102080` | 8059 | 18 | Checks/opens `SceSystemStateMgrInfo` helper; used by FPKG code. |
| `FUN_001020d0` | 8077 | 474 | Parses payload arguments: two socket fds, kernel base pointer, context pointer, firmware version, and sets the global read/write descriptors. Returns error codes. |
| `FUN_00102cc0` | 8551 | 12 | Symbol lookup by name (hashes name, calls `FUN_00103c40`). Used, for example, for `__isthreaded`. |
| `FUN_00102d00` | 8563 | 70 | **Kernel write primitive** through the socket ABI (two 20-byte `setsockopt` packets, then syscall write). |
| `FUN_00102ee0` | 8633 | 75 | **Kernel read primitive** through the socket ABI (two 20-byte `setsockopt` packets, then syscall read). |
| `FUN_00103190` | 8708 | 12 | Kernel read of 8 bytes (wrapper around `FUN_00102ee0`). |
| `FUN_001032f0` | 8720 | 9 | Kernel write of 4 bytes (wrapper around `FUN_00102ee0(DAT_002d63f0,...)`). |
| `FUN_00103310` | 8729 | 21 | Writes a 4-byte value through syscall 0x289 (sysctl) with fallback to the write primitive. |
| `FUN_00103510` | 8750 | 71 | Per-descriptor socket primitive setup (loops over descriptor table at `0x2d6438`). Used by all read/write wrappers. |
| `FUN_00103750` | 8821 | 40 | Socket ABI helper: builds/sends request fields (read side). |
| `FUN_00103950` | 8861 | 83 | Socket ABI helper: builds/sends request fields (write side). |
| `FUN_00103c40` | 8944 | 63 | Module export resolver: matches hashed name in module table, returns address. |
| `FUN_00103e10` | 9007 | 20 | Kernel read helper (via primitive). |
| `FUN_00103f00` | 9027 | 24 | Kernel read/write helper. |
| `FUN_00103f70` | 9051 | 22 | Kernel read helper. |
| `FUN_00103fe0` | 9073 | 22 | Kernel read/write helper. |
| `FUN_00104050` | 9095 | 22 | Kernel read helper. |
| `FUN_001040c0` | 9117 | 22 | Kernel read/write helper. |
| `FUN_001041a0` | 9139 | 24 | Kernel write helper. |
| `FUN_00104280` | 9163 | 24 | Kernel write helper. |
| `FUN_00104360` | 9187 | 24 | Kernel write helper. |
| `FUN_00104440` | 9211 | 24 | Kernel write helper. |
| `FUN_00104520` | 9235 | 24 | Kernel write helper. |
| `FUN_001045e0` | 9259 | 49 | Reads a kernel pointer/process helper (kernel read + `FUN_00103510`); used to get the process list object. |
| `FUN_001046f0` | 9308 | 57 | Process helper used by the shellcore/userland-copyin path. |
| `FUN_00104820` | 9365 | 98 | Process/module helper (used by rtld loader and RIF helper). |
| `FUN_00104d60` | 9463 | 161 | Loader/rtld setup: calls module-init helpers (`00105120`, `001052b0`, `00105990`, `001068b0`). |
| `FUN_001052b0` | 9624 | 29 | Module helper (called by `00104d60`). |
| `FUN_001053d0` | 9653 | 22 | Module/rtld helper (called by init and loader). |
| `FUN_00105400` | 9675 | 29 | Module/rtld helper. |
| `FUN_001054f0` | 9704 | 28 | Module/rtld helper. |
| `FUN_00105590` | 9732 | 28 | Module/rtld helper. |
| `FUN_00105680` | 9760 | 16 | Module/rtld helper. |
| `FUN_001056c0` | 9776 | 29 | Module/rtld helper. |
| `FUN_00105710` | 9805 | 58 | Module/rtld helper. |
| `FUN_001057e0` | 9863 | 14 | Module/rtld helper. |
| `FUN_001057f0` | 9877 | 74 | Init rtld: resolves imports and initializes module structures (`init rtld` message). |
| `FUN_00105a30` | 9951 | 400 | Big loader routine (ELF/module load; allocates with malloc, uses lseek; calls many init helpers). |
| `FUN_001063f0` | 10351 | 26 | rtld helper (no callers in payload set). |
| `FUN_001065c0` | 10377 | 18 | rtld helper. |
| `FUN_00106640` | 10395 | 21 | rtld helper. |
| `FUN_001066c0` | 10416 | 28 | rtld string/name copy helper (malloc, memcpy, strcpy). |
| `FUN_001067b0` | 10444 | 71 | rtld helper (calls `00100470`, `00105590`, `00105680`, `001068b0`). |
| `FUN_00106950` | 10515 | 85 | rtld init helper with `sceKernel`/`sceSys` calls and malloc. |
| `FUN_00106dd0` | 10600 | 25 | rtld helper. |
| `FUN_00106e60` | 10625 | 30 | rtld helper. |
| `FUN_00106f00` | 10655 | 65 | rtld helper with `sceKernel`/`sceSys`, malloc, strcpy; calls `001070d0`. |
| `FUN_001071c0` | 10720 | 236 | rtld/module teardown or list helper (calls many small rtld helpers). |
| `FUN_001076f0` | 10956 | 11 | rtld helper. |
| `FUN_001078c0` | 10967 | 10 | rtld helper. |
| `FUN_00107940` | 10977 | 27 | rtld string copy helper. |
| `FUN_00107c50` | 11004 | 11 | rtld helper. |
| `FUN_00107c60` | 11015 | 32 | rtld helper. |
| `FUN_00107dd0` | 11047 | 20 | Wrapper around `FUN_00107e10`, used by the ShellUI patch path. |
| `FUN_00107e10` | 11067 | 50 | Process memory helper (calls read/write wrappers `00103e10`, `00103f00`, `00103f70`, `00103fe0`). |
| `FUN_001081d0` | 11117 | 47 | Init patches (startup: "Unable to initialize patches"). |
| `FUN_001082e0` | 11164 | 49 | Helper for `FUN_00108b30` (read/write wrappers). |
| `FUN_00108b30` | 11213 | 130 | Syscall/read fallback path used by `FUN_00103310` and `FUN_00108f20`. |
| `FUN_00108df0` | 11343 | 36 | Helper for `FUN_00108b30`. |
| `FUN_00108f20` | 11379 | 12 | Helper (calls `FUN_00108b30`). |
| `FUN_00108fd8` | 11391 | 60 | **DIAG logger**: formats with vsnprintf and sends to `FUN_00100470` and the log queue (`FUN_00129234`). Called from almost everywhere. |
| `FUN_001090a0` | 11451 | 11 | Indirect call trampoline through `DAT_002d6bc0`. |
| `FUN_001090ab` | 11462 | 15 | **Core panic**: logs `DIAG_die() at core_main`, prints the problem message, resets (no return). |
| `FUN_001090df` | 11477 | 23 | Range lookup: finds an entry in a table where `start <= addr < start+len`, returns mapped address or -1. |
| `FUN_00109122` | 11500 | 206 | ELF/symbol resolver: walks name/offset tables and builds the kernel call target (`FUN_00109122` is the builder called from the core). |
| `FUN_0010954d` | 11706 | 105 | Allocator: requests pages from the KB pool (`FUN_0010e749`), aborts on failure. |
| `FUN_001096f5` | 11811 | 45 | Maps and locks a user page block (mmap + mlock) and fills the protection request. |
| `FUN_001097af` | 11856 | 12 | Kernel read wrapper. |
| `FUN_001097ea` | 11868 | 47 | Kernel write/copy helper (kread + `FUN_00117ea1`). |
| `FUN_00109902` | 11915 | 37 | Setup helper (checks version, writes via `FUN_001176f8`/`FUN_001177d3`). |
| `FUN_001099a4` | 11952 | 39 | Writes a kernel code/user blob (called by `FUN_0010e9fd`, `FUN_0010f109`). |
| `FUN_00109a38` | 11991 | 23 | Reads a PML4 slot (free-slot lookup 0/1); used by the core. |
| `FUN_00109ad0` | 12014 | 142 | Runs/sets up a prepared kernel blob for one call (called by the core). |
| `FUN_00109e66` | 12156 | 18 | Tiny write wrapper (`FUN_00117a76`). |
| `FUN_00109e8b` | 12174 | 41 | **Reads the firmware version** via `sysctl` (same role as `FUN_001308c0` in the 14.23 build). |
| `FUN_00109f69` | 12215 | 59 | Process-list helper ("DIAG_MP"): walks processes with the read primitive, compares start/time, and sets flag bits in the process field at `+0x66`. |
| `FUN_0010a0ca` | 12274 | 36 | Devkit/testkit check by `stat` of `/system/priv/lib/libSceDeci5Ttyp` and `libSceDeci5Dtra`. |
| `FUN_0010a141` | 12310 | 24 | Timing calibration: `rdtsc` around 1,000,000 `getpid()` calls, returns the elapsed cycles. Used to size delays. |

---

## 2. Core and core helpers (L14,566–L16,092)

`FUN_0010a18e` (line 12334, 2,232 lines) is the same chain as `FUN_001349c0` in
your export, but inline:
`core_main_entry` log, r0gdb setup, core patch (per-firmware ShellCore case table),
TSS read loop, IDT gates read, firmware get, testkit/devkit, kmalloc spray
(`FUN_00118622(0x100)` ×384), KB pool (`FUN_0010e749`), 64 KB comparison table,
PML4 slot read, 16-core kelf/uelf build loop, hook install, `sigaction(5)`, `swi(3)`.

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_0010a18e` | 12334 | **2232** | **CORE** (see above and the timing table). Called by main as `FUN_0010a18e(args, rw0, rw1, &config, ctx)`. |
| `FUN_0010e749` | 14566 | 67 | **KB pool**: finds a free slot in the pool table, requests a kernel allocation (`FUN_00118622`), retries up to 32× with 1 ms sleep, uses 60 ms sleeps around the add. Aborts 0x86 / 0x9c / 0xa3. |
| `FUN_0010e86f` | 14633 | 30 | Writes the 64 KB comparison table into the mapped kernel page. |
| `FUN_0010e8e2` | 14663 | 20 | Devkit/testkit stat check (same as `FUN_0010a0ca`). |
| `FUN_0010e92c` | 14683 | 37 | MP remote mprotect helper (logs `DIAG_MP_remote_mprotect`, calls `FUN_00109f69`). |
| `FUN_0010e9fd` | 14720 | 133 | RIF expiry bypass setup (calls `FUN_0010ecd5`, `FUN_0010f109`, `FUN_001108a2`). |
| `FUN_0010ecd5` | 14853 | 180 | RIF expiry bypass body (`DIAG_RIF_expiry_bypass`); mmap/munmap and the write helper. |
| `FUN_0010f109` | 15033 | 66 | FPKG scope helper entry: calls the API GOT installer (`FUN_0010f201`) and RIF helpers. |
| `FUN_0010f201` | 15099 | 373 | FPKG scope engine: API GOT install/rollback, import match, helper import checks (`fpkg_scope__API_GOT_*`). |
| `FUN_0010fcdb` | 15472 | 430 | FPKG power/resume installer: event-flag import, RX mapping verification, forceResumeAllApp, power callsites. |
| `FUN_001108a2` | 15902 | 40 | RIF bypass helper (mmap/munmap/syscall; used by `FUN_0010e9fd` and `FUN_0010f201`). |
| `FUN_00110936` | 15942 | 43 | Helper shared by `FUN_0010f109` and `FUN_001108a2`. |
| `FUN_00110a5a` | 15985 | 108 | RIF bypass mmap/syscall worker (called by `FUN_001108a2`). |

---

## 3. Per-firmware table loaders and version switch (L16,093–L23,497)

Every loader `FUN_0011xxxx` has the same shape (93–94 lines): it uses the
kernel base `DAT_002dafa0` plus a per-firmware table of offsets to fill the
global kernel symbol pointers (`DAT_002dacf0` … `DAT_002dae80`+). These are the
addresses the exploit needs for that firmware (same role as the table in
`00131c60_NOTES.md`).

`FUN_00116eb8` (L22982, 516 lines) is the **firmware switch**: it calls the
right loader for the version returned by `FUN_00109e8b` (or `FUN_00117b53`).
It also has extra cases not present in the 14.23 export: **0x1440** and **0x1442**.

| Firmware | Loader | Firmware | Loader | Firmware | Loader |
|---|---|---|---|---|---|
| 0x100 | `FUN_00110c94` | 0x500 | `FUN_00112da4` | 0x1100 | `FUN_00115180` |
| 0x101 | `FUN_00110de4` | 0x502 | `FUN_00112ef8` | 0x1120 | `FUN_001152d4` |
| 0x102 | `FUN_00110f34` | 0x510 | `FUN_0011304c` | 0x1140 | `FUN_00115428` |
| 0x105 | `FUN_00111084` | 0x550 | `FUN_001131a0` | 0x1160 | `FUN_0011557c` |
| 0x110 | `FUN_001111d4` | 0x600 | `FUN_001132f4` | 0x1200 | `FUN_001156d0` |
| 0x111 | `FUN_00111324` | 0x602 | `FUN_00113448` | 0x1202 | `FUN_00115824` |
| 0x112 | `FUN_00111474` | 0x650 | `FUN_0011359c` | 0x1220 | `FUN_00115978` |
| 0x113 | `FUN_001115c4` | 0x700 | `FUN_001136f0` | 0x1240 | `FUN_00115acc` |
| 0x114 | `FUN_00111714` | 0x701 | `FUN_00113844` | 0x1260 | `FUN_00115c20` |
| 0x200 | `FUN_00111864` | 0x720 | `FUN_00113998` | 0x1270 | `FUN_00115d74` |
| 0x220 | `FUN_001119b8` | 0x740 | `FUN_00113aec` | 0x1300 | `FUN_00115ec8` |
| 0x225 | `FUN_00111b0c` | 0x760 | `FUN_00113c40` | 0x1320 | `FUN_0011601c` |
| 0x226 | `FUN_00111c60` | 0x761 | `FUN_00113d94` | 0x1340 | `FUN_00116170` |
| 0x230 | `FUN_00111db4` | 0x800 | `FUN_00113ee8` | 0x1342 | `FUN_001162c4` |
| 0x250 | `FUN_00111f08` | 0x820 | `FUN_0011403c` | 0x1360 | `FUN_00116418` |
| 0x270 | `FUN_0011205c` | 0x840 | `FUN_00114190` | 0x1400 | `FUN_0011656c` |
| 0x300 | `FUN_001121b0` | 0x860 | `FUN_001142e4` | 0x1410 | `FUN_001166c0` |
| 0x310 | `FUN_00112304` | 0x900 | `FUN_00114438` | 0x1420 | `FUN_00116814` |
| 0x320 | `FUN_00112458` | 0x905 | `FUN_0011458c` | 0x1422 | `FUN_00116968` |
| 0x321 | `FUN_001125ac` | 0x920 | `FUN_001146e0` | 0x1423 | `FUN_00116abc` |
| 0x400 | `FUN_00112700` | 0x940 | `FUN_00114834` | 0x1440 | `FUN_00116c10` |
| 0x402 | `FUN_00112854` | 0x960 | `FUN_00114988` | 0x1442 | `FUN_00116d64` |
| 0x403 | `FUN_001129a8` | 0x1000 | `FUN_00114adc` | | |
| 0x450 | `FUN_00112afc` | 0x1001 | `FUN_00114c30` | | |
| 0x451 | `FUN_00112c50` | 0x1020 | `FUN_00114d84` | | |
| | | 0x1040 | `FUN_00114ed8` | | |
| | | 0x1060 | `FUN_0011502c` | | |

All loaders are 93–94 lines; they are called only from `FUN_00116eb8`.

---

## 4. Kernel read/write ABI and r0gdb / TRC setup (L23,498–L24,955)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_001176f8` | 23498 | 47 | Kernel read of 8 bytes via `setsockopt`/`getsockopt` on the socket pair `DAT_002daf64`/`DAT_002daf68`; handles page boundary by reading at `addr - offset`. |
| `FUN_001177d3` | 23545 | 27 | **Kernel read primitive**: send 20-byte request (twice), `read(DAT_002daf80, dst, size)`, clear request; `ud2` on failure. Same as `FUN_001304b0` in the other build. |
| `FUN_0011789c` | 23572 | 20 | Sends one 20-byte ABI request through two `setsockopt` calls. |
| `FUN_0011792c` | 23592 | 36 | Kernel read helper using `FUN_001176f8`/`FUN_0011789c`. |
| `FUN_00117a3f` | 23628 | 10 | `setsockopt` request helper. |
| `FUN_00117a76` | 23638 | 21 | Kernel write of 16 bytes? (write() after sending request). |
| `FUN_00117aed` | 23659 | 21 | `sysctl` helper used by TRC setup. |
| `FUN_00117b53` | 23680 | 17 | Reads the firmware version via `sysctl` (second copy). |
| `FUN_00117b9f` | 23697 | 99 | Panic helper: writes DIAG, then triggers the reset path via `FUN_0012b630`. |
| `FUN_00117d91` | 23796 | 30 | Write MSR (via `FUN_0012b630`). |
| `FUN_00117e13` | 23826 | 26 | Read MSR (via `FUN_0012b630`). |
| `FUN_00117ea1` | 23852 | 64 | Kernel read/setup helper used by `FUN_001097ea`, `FUN_00109a38`, core. |
| `FUN_00117fc9` | 23916 | 68 | r0gdb KF instruction-hook setup (`DIAG_KF_INSTR_OK`). |
| `FUN_00118146` | 23984 | 95 | Variadic kernel-ABI call thunk (same family as `FUN_001003b0`, for the kernel call table). |
| `FUN_001182b7` | 24079 | 113 | TRC setup (`DIAG_TRC_SETUP_OK`, `DIAG_TRC_MSR_OK`): mmap+mlock trigger page, write debug MSR, install signal handler. |
| `FUN_001185dd` | 24192 | 17 | Writes hook slot via `FUN_0012b81c`. |
| `FUN_00118622` | 24209 | 9 | **Kernel kmalloc wrapper**: calls the per-firmware kernel function `DAT_002dade0` via `FUN_00118146` with size 0x100; used by the core spray and the KB pool (`FUN_0010e749` passes other sizes). |
| `FUN_00118646` | 24218 | 119 | Gets own process info and allocates (called by core). |
| `FUN_00118b36` | 24365 | 93 | **r0gdb init** (same role as `FUN_00131c60` in the 14.23 export): stores the config magic `0x5230474442504950`, pipe/context fds, kernel base `DAT_002dafa0`, then calls the firmware switch and related setup. Called by the core. |
| `FUN_00118aca` | 24337 | 28 | Small helper that calls `FUN_00118b36` and prints. |
| `FUN_00118e5d` | 24458 | 141 | r0gdb set-up state (`DIAG_SET_OK`), mlock and messages. |
| `FUN_001192cc` | 24599 | 47 | Creates the read pipe/thread helper (dup/syscall). |
| `FUN_00119470` | 24646 | 22 | Raw `syscall()` thunk.
| `FUN_00119550` | 24668 | 9 | Tiny syscall thunk. |
| `FUN_00119570` | 24677 | 9 | Tiny syscall thunk. |
| `FUN_00119610` | 24686 | 9 | Tiny syscall thunk. |
| `FUN_00119d50` | 24695 | 9 | Tiny syscall thunk. |
| `FUN_0011a300` | 24704 | 13 | Small helper called by the core. |
| `FUN_0011a334` | 24717 | 51 | Small helper (no callers in payload set). |

---

## 5. FPKG resume / mailbox / device machinery (L24,785–L33,249)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_0011a3d0` | 24768 | 9 | Setter helper used by the FPKG monitor. |
| `FUN_0011a3d8` | 24777 | 8 | Getter helper used by the FPKG monitor. |
| `FUN_0011a3e0` | 24785 | 55 | FPKG message formatter (`kstuff-ng: fpkg: ...`). |
| `FUN_0011a4b3` | 24840 | 30 | FPKG process/close helper. |
| `FUN_0011a54d` | 24870 | 305 | MP4 dump device reader (`/dev/mp4_dump`, kqueue, ioctl, DECI5 Sbl mailbox). |
| `FUN_0011ad28` | 25175 | 122 | GET_CONFIG response handler. |
| `FUN_0011af8e` | 25297 | 270 | DECI5 Sbl mailbox worker (kqueue, ioctl FINISH, reads response). |
| `FUN_0011b65a` | 25567 | 76 | Shared helper for the MSGBUF / response parsers (`FUN_0011ad28`, `FUN_0011f21d`, `FUN_0011f33c`, `FUN_0011fffe`). |
| `FUN_0011b79d` | 25643 | 29 | FPKG helper ("release"). |
| `FUN_0011b85f` | 25672 | 11 | FPKG helper. |
| `FUN_0011b877` | 25683 | 60 | Core publication helper (`kstuff-ng: fpkg: croscore p...`). |
| `FUN_0011bd2b` | 25743 | 23 | Helper for `FUN_0011b877`. |
| `FUN_0011bdbb` | 25766 | 32 | Phase publish helper. |
| `FUN_0011beac` | 25798 | 18 | Calls the A53 grouped worker. |
| `FUN_0011beea` | 25816 | 210 | A53 grouped write/readback worker. |
| `FUN_0011c40c` | 26026 | 79 | A53 mailbox send. |
| `FUN_0011c631` | 26105 | 116 | MDSR change wait loop (1 s sleep, sleep(2) on retry, "Waiting for ..."). |
| `FUN_0011c911` | 26221 | 231 | GET_MSGBUF read loop (1 s sleeps, retries). |
| `FUN_0011d025` | 26452 | 149 | GET_MSGBUF main request path. |
| `FUN_0011d455` | 26601 | 26 | GET_MSGBUF record helper. |
| `FUN_0011d4fd` | 26627 | 44 | GET_MSGBUF record helper. |
| `FUN_0011d5e5` | 26671 | 41 | GET_MSGBUF record helper. |
| `FUN_0011d6d4` | 26712 | 134 | Sends GET_BACKTRACE request. |
| `FUN_0011dab6` | 26846 | 10 | Wrapper for `FUN_0011dad0`. |
| `FUN_0011dad0` | 26856 | 26 | GET_BACKTRACE send helper (called by `FUN_0011dab6`, `FUN_0011db7d`). |
| `FUN_0011db7d` | 26882 | 14 | Request pack helper.
| `FUN_0011dbc6` | 26896 | 24 | Helper. |
| `FUN_0011dc7b` | 26920 | 26 | Helper. |
| `FUN_0011dd30` | 26946 | 144 | DECI5 device ioctl worker. |
| `FUN_0011e16e` | 27090 | 62 | kqueue open/revoke helper (`/dev/mp4_dump`). |
| `FUN_0011e2ca` | 27152 | 21 | Time helper (clock_gettime). |
| `FUN_0011e30e` | 27173 | 105 | kevent wait helper. |
| `FUN_0011e4f0` | 27278 | 108 | alia1423 mailbox sequence. |
| `FUN_0011e75d` | 27386 | 59 | Helper for the alia1423 sequence. |
| `FUN_0011e8c6` | 27445 | 80 | alia1423 read/write response handler. |
| `FUN_0011eae3` | 27525 | 66 | alia1423 write-response helper (called by `FUN_001203c2`). |
| `FUN_0011ec6e` | 27591 | 50 | A53 transfer helper. |
| `FUN_0011eddd` | 27641 | 177 | A53 READ_MEMORY request. |
| `FUN_0011f21d` | 27818 | 72 | memcpy helper for A53. |
| `FUN_0011f33c` | 27890 | 63 | A53 helper. |
| `FUN_0011f422` | 27953 | 432 | A53 worker main (ioctl FINISH, READ/WRITE memory, response buffer). |
| `FUN_0011fffe` | 28385 | 115 | GET_BACKTRACE response parser (calls `FUN_0011dad0`). |
| `FUN_00120344` | 28500 | 18 | Completion helper. |
| `FUN_00120370` | 28518 | 25 | Calls `FUN_00120344`; used by the FPKG monitor. |
| `FUN_001203c2` | 28543 | 468 | Worker check driver: GET_BACKTRACE, sleep(2) retries, status messages. |
| `FUN_001210e7` | 29011 | 56 | A53 dispatch. |
| `FUN_0012121c` | 29067 | 23 | Helper (calls `FUN_00124590`). |
| `FUN_00121297` | 29090 | 121 | A53 worker (sleep(2) retry). |
| `FUN_0012162c` | 29211 | 65 | Detection helper. |
| `FUN_001216d5` | 29276 | 11 | Detection helper. |
| `FUN_001216ea` | 29287 | 36 | Builds revision strings (`build_rev_cex`, `build_rev_devkit`, `build_rev_testkit`). |
| `FUN_0012179c` | 29323 | 14 | Returns "invalid" string. |
| `FUN_001217b7` | 29337 | 763 | FPKG patch validation engine: layout calculation, patch state, write-readback; many messages. |
| `FUN_00122c73` | 30100 | 57 | Log helper. |
| `FUN_00122d52` | 30157 | 94 | Validation helper. |
| `FUN_00122ed9` | 30251 | 38 | FAST stat/transaction helper. |
| `FUN_00122f5f` | 30289 | 119 | Layout calculation. |
| `FUN_00123150` | 30408 | 130 | Layout calculation. |
| `FUN_001233e4` | 30538 | 59 | Classification: `EXACT_OLD_STOCK_MIX`, `KNOWN_MIX`, `PATCH`, `UNKNOWN`. |
| `FUN_00123543` | 30597 | 100 | Paired write/readback verifier. |
| `FUN_00123777` | 30697 | 28 | Cache publication check. |
| `FUN_001237e2` | 30725 | 221 | Site planner ("unknown FPKG site"). |
| `FUN_00123cbf` | 30946 | 55 | Log helper. |
| `FUN_00123d77` | 31001 | 12 | Layout log helper. |
| `FUN_00123dc0` | 31013 | 14 | Write-group helper. |
| `FUN_00123e1e` | 31027 | 84 | Write-group helper. |
| `FUN_00123f8a` | 31111 | 37 | Write-group helper. |
| `FUN_00124013` | 31148 | 18 | Exact-verification helper. |
| `FUN_00124045` | 31166 | 85 | Grouped write/readback verifier. |
| `FUN_001241b9` | 31251 | 36 | Reconciliation handler for unconfirmed writes (used by `FUN_00123543`, `FUN_001237e2`). |
| `FUN_00124269` | 31287 | 69 | Exact verification mismatch handler. |
| `FUN_001243cc` | 31356 | 10 | A53 message helper. |
| `FUN_001243db` | 31366 | 10 | A53 message helper. |
| `FUN_001243e8` | 31376 | 16 | A53 message helper. |
| `FUN_0012440e` | 31392 | 13 | memcpy helper. |
| `FUN_00124434` | 31405 | 25 | A53 helper. |
| `FUN_0012448c` | 31430 | 16 | A53 helper. |
| `FUN_001244c6` | 31446 | 38 | A53 helper. |
| `FUN_0012453e` | 31484 | 17 | A53 helper. |
| `FUN_00124590` | 31501 | 26 | A53 helper. |
| `FUN_001245fe` | 31527 | 18 | A53 helper. |
| `FUN_00124690` | 31545 | 11 | Kernel object getter helper. |
| `FUN_0012469b` | 31556 | 51 | Decides if FPKG resume is enabled (called by main). |
| `FUN_0012473e` | 31607 | 25 | Devkit/testkit probe with FPKG messages. |
| `FUN_001247cf` | 31632 | 13 | Launches the FPKG monitor thread (does not return here). |
| `FUN_001247e1` | 31645 | 474 | **FPKG resume monitor main loop**: 100 ms poll, event flag 500/1000, validation begin, install, status. |
| `FUN_00125470` | 32119 | 82 | FPKG prepare step before the core runs (gate checks, `KstuffFpkgResume` event). |
| `FUN_00125632` | 32201 | 60 | Starts the FPKG power monitor thread. |
| `FUN_001257b7` | 32261 | 23 | Reads `SceSystemStateMgrInfo`. |
| `FUN_0012581d` | 32284 | 26 | Resets monitor state. |
| `FUN_00125880` | 32310 | 14 | Checks installed state. |
| `FUN_00125910` | 32324 | 36 | stat helper for probe. |
| `FUN_00125951` | 32360 | 121 | Resume callback dispatch (`confirmed` / `denied`). |
| `FUN_00125d1b` | 32481 | 17 | State lock helper. |
| `FUN_00125d66` | 32498 | 53 | Result report helper. |
| `FUN_00125e6b` | 32551 | 51 | Queue/early-resume check. |
| `FUN_00125f6e` | 32602 | 40 | Security context helper. |
| `FUN_00126035` | 32642 | 60 | Read/write helpers for the security path. |
| `FUN_001261a4` | 32702 | 39 | Security context helper. |
| `FUN_0012623f` | 32741 | 22 | Helper (calls `FUN_00124690`). |
| `FUN_001262e4` | 32763 | 106 | Original callback save/restore. |
| `FUN_00126531` | 32869 | 152 | Callback / `system_resume_phase` handler. |
| `FUN_00126a7a` | 33021 | 209 | Phase calculation. |
| `FUN_00126ed8` | 33230 | 9 | Mutex lock helper (sequencer). |
| `FUN_00126ee5` | 33239 | 11 | Mutex unlock helper. |

---

## 6. app.db patch, ShellUI patch, main and logging threads (L33,250–L36,250)

| Function | Line | Size | What it does |
|---|---|---|---|
| `FUN_001272c4` | 33250 | 75 | Patches `/system_data/priv/mms/app.db` with the embedded SQLite (begin/commit, trigger, sqlite_master lookup). Called by main. |
| `FUN_001274b8` | 33325 | 84 | Fatal/exit message helper (`sceKernel` stop). |
| `FUN_00127618` | 33409 | 43 | Starts the ShellUI patch thread (`pthread_create` + `SceShellUI` handling). Called by main. |
| `FUN_00127705` | 33452 | 119 | Finds the ShellUI process id via sysctl (retries, logs). |
| `FUN_001279d4` | 33571 | 463 | **ShellUI patch routine**: patches one ShellUI instance; messages `Patching shellui instance`, `ShellUI pid %d patch pending`, `Successfully patched SceShellUI`. |
| `FUN_0012862b` | 34034 | 228 | **ShellUI patch thread**: kqueue/kevent loop; waits for `SceShellUI` process; calls `FUN_001279d4`; sleep(1) on errors. |
| `FUN_00128c0b` | 34262 | 248 | Userland copyin helper: kernel get_proc/get_vmem, mlock, mprotect (log strings `userland_copyin__*`). Called by `FUN_001279d4`. |
| `FUN_001291c6` | 34510 | 26 | Helper (calls `FUN_00109f69`, `FUN_00119470`). |
| `FUN_00129234` | 34536 | 29 | Adds timestamp and queues a log line. |
| `FUN_001292ff` | 34565 | 29 | Appends bytes to the P3 ring buffer (memcpy). |
| `FUN_0012937c` | 34594 | **1006** | **MAIN**: reads payload args, FPKG check/prepare, calls core `FUN_0010a18e` (this build: `FUN_0010a141`), patches app.db, starts ShellUI thread, FPKG monitor, P3 log thread and relay thread, then the P3 heartbeat loop. |
| `FUN_0012b101` | 35600 | 74 | **P3 log file thread**: 100 ms loop, formats P3 status line, writes `/data/kstuff_p3.log`, `fsync`, logs slow fsync (>999 ms). |
| `FUN_0012b375` | 35674 | 48 | **Log relay thread**: 20 ms loop, drains the log ring buffer, sends each line to `FUN_00108fd8`. |
| `FUN_0012b4ca` | 35722 | 72 | Format a log line (vsnprintf), queue it, and on slow conditions send it to the relay. |
| `FUN_0012b630` | 35794 | 169 | Kernel-side call helper based on `swi(3)` (used by rdmsr/wrmsr and core). |
| `FUN_0012b75e` | 35963 | 44 | `swi`-based trampoline used by the TRC page. |
| `FUN_0012b81c` | 36007 | 12 | Writes 8 bytes through the `swi` helper (hook-slot writer). |

**Boundary after this:** `FUN_0012bfd0` (L36019), `FUN_0012c0b0` (L36063) and
`FUN_0012c390` (L36168, `SQLITE_TMPDIR`) are the start of the statically linked
SQLite + libc code. `FUN_001272c4` calls into it (`FUN_0012d5b0`, `FUN_00131870`,
`FUN_00134f70`, `FUN_0013e710`, `FUN_0013f0f0`, `FUN_0013f5d0`, ...).

---

## 7. Where the time goes (whole file)

| Area | Wait | Lines |
|---|---|---|
| Core `FUN_0010a18e` | 16× `usleep(120ms)`, 3× `150ms`, 12× `20ms` = **2.61 s** | 13788–14554 |
| Core tail loop | `usleep(10ms)` or `(100ms)` per iteration | 35591 |
| KB pool `FUN_0010e749` | 2× `60ms` + up to 32× `1ms` per pool add; ~3 adds | 14593, 14607, 14620 |
| P3 log thread | `100ms` poll + `write` + `fsync` on `/data/kstuff_p3.log` | 35618, 35658 |
| Relay thread | `20ms` poll | 35687 |
| FPKG monitor | `100ms` poll | 32113 |
| FPKG mailbox | `1 s` poll; `sleep(2)` retry | 26168, 28673, 29147 |
| ShellUI thread | `sleep(1)` on waiting/error; `kevent` block | 34092, 34110, 34152 |
| Core error paths | `120ms`, `60ms` | 14165–14199 |

Fixed sleep on the critical path: about **3.1 s**. Kernel reads are two
`setsockopt` + one `read` each; the core does them one field at a time.

## 8. Build 1 ↔ Build 2 map (by role)

| Job | BUILD 1 (`kstuff.c`) | BUILD 2 (`kstuff2.c`; the `001*.c` exports) |
|---|---|---|
| Main | `FUN_0012937c` (L34594) | `FUN_00100000` (L3378) |
| Core | `FUN_0010a18e` (L12334) | `FUN_001349c0` (L14588) |
| Setup / r0gdb init | `FUN_00118b36` (L24365) | `FUN_00131c60` (L13362) |
| Firmware version | `FUN_00109e8b` (L12174) | `FUN_001308c0` (L12730) |
| Per-firmware switch | `FUN_00116eb8` (L22982) | `FUN_0012ef20` (L12094) |
| Kernel read (pipe) | `FUN_001177d3` (L23545) | `FUN_001304b0` (L12588) |
| Kernel write (request) | `FUN_0011789c` (L23572) | `FUN_001305a0` (L12615) |
| KB pool | `FUN_0010e749` (L14566) | `FUN_0013b610` (L16408) |
| Log buffer writer | `FUN_001292ff` (L34565) | `FUN_00102320` (L4537) |
| P3 log thread | `FUN_0012b101` (L35600) | `FUN_00101dfd` (L4343) |
| Relay thread | `FUN_0012b375` (L35674) | `FUN_00102071` (L4417) |
| ShellUI patch thread | `FUN_0012862b` (L34034) | `FUN_001023a0` (L4566) chain |
| App.db patch | `FUN_001272c4` (L33250) | `FUN_00105090` (L5829) |
| ShellCore case table | inline in core | `FUN_001388e0` (L15380) |
| FPKG validation engine | `FUN_001217b7` (L29337) | `FUN_00148a80` (L23154) + `FUN_001496f5` (L23647) |

BUILD 2 has 72 firmware cases; BUILD 1 has 73. BUILD 2 does not have `0x1440`,
`0x1442`; both have `0x320`, `0x1423`, `0x321`.

## 9. Notes and limits

- Roles were read from the decompiled body, the strings it uses, its callees
  and callers. I did not step through each of the 315 functions line by line.
- Rows marked *helper* are small glue routines that call the syscall layer; their
  input/output details are not expanded yet.
- The 330 entries include the 15 functions that use the two-line signature
  style (type on its own line): `FUN_0010a18e`, `FUN_0010ecd5`, `FUN_0010f201`,
  `FUN_0010fcdb`, `FUN_00110936`, `FUN_00110a5a`, `FUN_00118146`, `FUN_00118b36`,
  `FUN_00119470`, `FUN_0011b65a`, `FUN_0011beea`, `FUN_0011dad0`, `FUN_0011eae3`,
  `FUN_0011fffe`, `FUN_001241b9`. `FUN_0010a18e` is the real core; the small
  `FUN_0010a141` above it is only a timing calibration.
- The `001*.c` exports match **BUILD 2** (`kstuff2.c`). Do not mix addresses
  between BUILD 1 and BUILD 2.
