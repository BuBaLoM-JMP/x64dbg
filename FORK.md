# x64dbg fork: analysis, database and GUI improvements

This repository is a personal fork of [x64dbg](https://github.com/x64dbg/x64dbg). It keeps the
upstream tree and adds a set of changes on top of the `development` branch. It is not an official
x64dbg build and is not endorsed by the x64dbg project; report problems with the changes described
here in this fork, not upstream.

Everything below is contained in the `improvements` branch (30 commits on top of upstream
`development`, currently `e77968e`, plus a direct big-table database commit). The branch is split
into these areas:

| Area | Commits |
| --- | --- |
| Analysis engine + database layer | `analysis:`, `database:` |
| Script engine, masked search, script editor, Search-for | `dbg:`, `gui:` |
| Assembler: multi-line dialog, PE filter, `xasm` engine | `gui:`, `dbg:`, `tests:` |
| Value Scan | `gui:` |
| Vendored Zydis 5 | `third-party:` |
| Documentation (this file, `FORK_RU.md`, README link) | `docs:` |

At the time of the current release the branch has 31 commits (the table above does not pin a
release-time count; use `git log` on the branch for the exact list).

## Analysis and database

- **Analysis profiler.** A header-only profiler records per-phase timings (QPC), counters and the
  slowest entries into `analysis_profile.log` when `X64DBG_ANALYSIS_PROFILE=1` is set. It was used
  to find the hotspots that the following commits remove.
- **Control-flow analysis.** `cfanal` on kernelbase.dll (4.07 MB) plus ntdll.dll (2.60 MB) drops
  from 1141 / 546 ms to 385 / 175 ms; the whole analysis sequence is about 3.0x faster, and an
  end-to-end run (`init`, `run`, four analysis commands, database save) goes from 6086 ms to
  2173 ms. Basic-block sweep 672 / 328 ms to 121 / 38 ms, `Functions()` 219 / 62 ms to 44 / 17 ms.
- **Function-list parity.** `X64DBG_ANALYSIS_VERIFY_FUNCS=1` runs the old and the new `Functions()`
  implementation in the same process and compares the result: 11668 functions for kernelbase.dll,
  10557 for ntdll.dll, 0 differences in functions or block composition.
- **Function brackets (disassembly markup).** Three defects made the left function bracket start
  mid-function or vanish: (1) functions referenced only by `.rdata`/`.data` pointer tables
  (initializers, callbacks) are now seeded by `cfanal` after validation (aligned pointer into an
  executable section, decodable boundary preceded by INT3/NOP filling); (2) function ranges are
  computed only from blocks in executable sections - garbage blocks decoded from data no longer
  stretch a range across the whole module; (3) overlapping ranges are added to the database in a
  deterministic priority (data-pointer seeds first, then ascending length) instead of hash-map
  order, so a spurious mid-function start can no longer win over the real function start.
  Boundary heuristics in the sweep seed function starts after RET+INT3/NOP padding runs and at padding-preceded unconditional-JMP targets (tail calls), and function ranges are clipped at the next function start. Trusted-start claiming (BFS over jump/fallthrough edges without entering another trusted function, like Ghidra's FollowFlow), clip only by real neighbours and degenerate-range filtering keep `.pdata` recall/end accuracy at 100% on Fallout4Launcher.exe, Fallout4.exe and x64dbg.exe. Verified on Fallout4Launcher.exe: the function at RVA `0x211E8` (reachable only via a `.rdata`
  pointer) now gets range `[0x211E8, 0x212AF]` and its bracket; the block walk itself was verified
  clean (`X64DBG_ANALYSIS_VERIFY_WALK=1`, 0 cache mismatches).
- **Heuristic dead-code / obfuscation engine.** The new `heur [module|address] [-dbfuncs]
  [-nopointers] [-nomark]` command (aliases `heuranal`, `heuranalyse`, `heuranalyze`) walks the
  image from the entry point, exports, `.pdata`, TLS callbacks, user database functions, pointer
  anchors and resolved jump tables, scores unreachable islands and reports opaque predicates,
  jump-over-junk, call/pop, push/ret, dead stores, useless identity instructions and overlapping
  instructions. Register switch tables (`movsxd reg,[table+idx*4]; add reg,base; jmp reg`, qword
  absolute tables and `mov reg,[rip+ptr]; jmp reg`) are resolved as anchors only when the base
  interpretation is consistent or unique, so their case blocks are not misclassified as dead code.
  On kernel32.dll (x64 Release) it reports 126871 reachable instructions, 2 dead regions (78 bytes),
  12 findings and 2491 anchors.
- **Database save/load.** For a 4.9 MB `.dd64` (238 647 xrefs, 10 624 functions): `save`
  1047 ms to 532 ms (2.0x), `load` 2172 ms to 641 ms (3.4x); the parse phase of a load
  1256.6 ms to 271.6 ms; the JSON written next to the database shrinks from 44.1 MB to 29.3 MB.
- **Very large databases.** For a 91 MB `.dd64` (2 885 994 xrefs, 360 029 functions): `load`
  28 484 ms to 7203 ms (4.0x), `save` 11 234 ms to 5750 ms (2.0x), peak memory 9359 MB to
  2560 MB, full save+load cycle about 134 s to about 53 s. Streaming writer/reader, parallel LZ4
  compression and a switchable jansson allocator (`X64DBG_JSON_HEAP`) are responsible.
- **Direct big-table load/save.** The two largest tables (functions and xrefs) bypass the generic
  JSON object graph: the writer streams them into a single contiguous JSON array and the parser
  consumes that array in one pass instead of building millions of temporary objects. This is the
  commit `902b39e` on top of the releases below; it optimizes any `\*.dd64` with those tables, and
  the written format remains readable by upstream.
- **Database compatibility.** Upstream x64dbg opens and re-saves the fork's `.dd64` with all tables
  byte-identical apart from the `hash` field, which `DbCheckHash` rewrites. All numbers above are
  alternating A/B medians measured on one machine that was also running interactive applications,
  so run-to-run spread was up to 2x; treat them as ratios, not as absolute timings.

## PE structures tab

A new `PE structures` tab in the dump panel parses the memory at an address as a mapped PE image
(PE32 and PE32+). The parser is Qt-free and reads through a callback, so the same code runs against
live debuggee memory and against a file in a test harness.

- `From dump` parses the address the dump currently shows; a `Parse as PE structures` entry in the
  dump context menu does the same from the selection; `Refresh` re-reads after an edit. The address
  field also accepts debugger expressions (`kernel32:EntryPoint`).
- Fields are shown as a tree with offset, address, size, value and decoded meaning (machine,
  subsystem, file/DLL characteristics, section flags, timestamp), sections list their memory and
  file ranges, and the 16 data directories are named individually.
- Memory that is not a PE image is rejected with a message (`no 'MZ' signature`, `no 'PE\0\0'`
  signature at ...) instead of a half-filled tree.
- Double clicking a field edits it in debuggee memory. The dialog shows the field, its address, its
  offset in the image, its size and the accepted format, the value is read back after the write and
  the image is re-parsed.
- `Copy PE report` / `Save PE report...` export the whole tree as text (206 lines for notepad.exe).
- If a memory region created with Alt+Left click starts with `MZ`/`PE\0\0`, the tab follows it
  automatically unless `Auto-parse selected dump region` is unchecked.
- The tree has a filter row: `Ctrl+F` focuses it, typing keeps only fields whose name or comment
  contains every word of the query, `values && addresses` extends the search to the Value, Offset,
  Address and Size columns, and a status label reports how many fields match. `Esc` or the clear
  button restores the whole structure, `Filter by this field` in the context menu fills the query
  from the selected row. Matching fields reveal their parents so the structure stays readable.
- `From dump` also works when the dump is scrolled into the middle of an image: if the address is
  not a PE header, the base of the module that contains it is parsed and the status bar says so.
- Adding the tab does not change the initially visible dump page.

## Value Scan

- `View > Value Scan` adds a Cheat-Engine-inspired first/next scan workflow to the GUI. It searches
  Byte, 2/4/8-byte integer, Float and Double values, then refines candidates by exact value, changed,
  unchanged, increased or decreased comparisons; double-clicking a match navigates to its address.
- The scan does not implement a second memory-search algorithm: the initial pass calls x64dbg's own
  `findallmem` command, backed by `MemFindInMap` and `patternfindAll`, including its memory-scope
  argument (`user`/`system`/`module`). Candidate refinement reads only the previous matches through
  `DbgMemRead`. Scans require a paused debuggee; results are limited to x64dbg's configured
  pattern-search cap (5000 by default), and the status line reports the engine's true match count
  from `$result` when the list is capped.
- Options on top of the basic workflow: signed interpretation (parsing, comparisons and display,
  including negative values), `Greater than`/`Less than` refinements against an entered value, an
  aligned-addresses filter, a Refresh button that re-reads the listed values without filtering,
  Enter in the value field to continue/start the scan, and a result context menu with Go to
  address, Copy address/value and Edit value (written with `DbgMemWrite`).
- Validation: the x64 GUI was built and staged as `dist_20261206_062301_logged_x64` (build plus the
  headless test suite pass), then driven by the UI acceptance test `asm-ui-test\test_value_scan_ui.ps1`
  against `asm-ui-test\valuescan\valuescan.exe`, whose data holds one dword, qword, float and double
  of known value. The last run reports 0 failures / 82 passes: the tab opens from the tab bar, every
  control is reachable through UI Automation, the first-scan result count equals what `findallmem`
  reports for the same byte pattern (dword, qword, float and double), `Unchanged` keeps all
  candidates while `Changed` drops them all on a frozen process, switching the value type or the
  signed interpretation after a scan is refused with a message, `New Scan` clears the table and
  disables `Next Scan`, a running debuggee cannot be scanned, double-clicking a result opens the
  dump at the scanned bytes, the signed scan of `-559038737` finds the same dword as `0xDEADBEEF`,
  the User-modules scope finds it while System-modules does not, the aligned filter drops the
  unaligned qword, Refresh re-reads the values, Enter starts the scan, and Edit value writes
  `0x11223344` into the debuggee. Log: `asm-ui-test\valuescan\acceptance_run16.txt`.
- Live validation (`asm-ui-test\test_value_scan_live_ui.ps1`) runs against
  `asm-ui-test\valuescan\valuescan_live.exe`, whose counters change every 20 ms (`0x0BADF00D` +3,
  `0x0BADF00E` -5). x64dbg suspends every debuggee thread while paused, so the test uses the real
  Cheat Engine loop: scan the initial value, `run` for 1.5 s, `pause`, refine. Result: 0 failures /
  67 passes - `Unchanged` keeps the candidate on a frozen process, `Changed` and `Increased` keep
  exactly the one growing counter at the same address, `Decreased` drops it while keeping the
  shrinking counter, `Greater than`/`Less than` filter against an entered value, a repeated exact
  scan for the old value finds nothing, Edit value writes the initial value back (verified by
  reading the counter from the debugger), and double-clicking the candidate shows the *current*
  bytes in the dump. Log: `asm-ui-test\valuescan\live_run10.txt`.
- Not covered yet: refining a long candidate list (thousands of hits) and the x86 build (the
  scenarios are architecture independent, only the distribution directory differs).

## Memory regions

- Alt+Left click in the dump selects the first byte, a second Alt+Left click closes the region;
  in the disassembly the selection snaps to whole instructions. Direction does not matter, `Esc`
  cancels a pending selection.
- Pending ranges are highlighted in orange, stored regions in light blue, in both the hex dump and
  the disassembly. Regions are numbered `#1`, `#2`, ... and shared between the two views.
- `View > Memory Regions` lists them with a `Save` checkbox, number, address range and comment.
  Comments are edited in place and end up in every export.
- Checked regions can be exported as hex bytes, as text or as a disassembly listing; the memory is
  read in 64 KiB chunks and a failed read removes the incomplete file. The disassembly listing is
  instructions only, without addresses or byte columns, so it can be pasted at a different load
  address.
- The selected region is previewed below the list (disassembly, hex and text of its first 16 KiB).
  Double clicking a region or `Show in CPU view` jumps to it; the view is part of the dock tab
  layout and is restored with the others.

## Assembler

- **xasm engine.** A built-in assembler front-end (`src/dbg/xasm`) is the default for new
  configurations; the saved `Engine, Assembler` setting still wins, so XEDParse and asmjit keep
  working. xasm parses Intel syntax, builds a Zydis encoder request and decodes the produced bytes
  again before returning them, so it never patches the debuggee with bytes that do not decode back
  to the requested instruction; a wrong encoding becomes an error instead.
- **Zydis 5.** The vendored decoder (`src/zydis_wrapper/Zydis`) is regenerated from Zydis 5.x,
  which provides the encoder request structures xasm needs. The wrapper keeps the default ISA modes
  (APX, AMX, AVX10, EVEX) and enables AMD branches explicitly; KNC/MVEX stays off because it
  reinterprets every `0x62` prefix and would break AVX-512 disassembly.
- The parser tolerates missing space after a comma, missing commas, upper case, implicit sizes
  (`mov rax, 23443`), decimal and hex immediates, symbols and debugger expressions (including
  brackets and nested calls) through the debugger resolver, relative branches resolved against the
  instruction address, and absolute memory operands turned into RIP-relative ones where the encoding
  allows it. Embedded NUL bytes and trailing separators are rejected as malformed input, and
  encoder-side validation checks address-size mismatches, non-canonical REX/VEX/EVEX forms,
  redundant prefixes and displacement edge cases. Errors carry a readable reason for the dialog.
- The mnemonic table (2024 canonical names plus 21 aliases) is exposed to the UI, so the completion
  popup and the validation thread use the same vocabulary as the encoder.
- The Assemble dialog is a block editor: one instruction per line, `Enter` inserts a newline,
  `Ctrl+Enter` assembles the block (also from inside the completion popup) and `Esc` cancels.
  The engine radio row starts with `xasm`; picking another engine stores the setting and
  re-validates the editor immediately.
- Every line is validated separately in the background; a bad line is highlighted with its error
  and a hint, and the rest of the block is unaffected. Hinted lines are limited to the first five.
- A completion popup offers mnemonics (including AVX-512), prefixes, `db/dw/dd/dq`, registers,
  sizes and debugger symbols. `Enter`/`Tab` accept the entry, `Esc` closes only the popup,
  `Ctrl+Space` opens it.
- `Fix` rewrites a mistyped mnemonic when the corrected variant actually encodes (`mvo` -> `mov`).
- Selecting several instructions pre-fills one line per instruction (up to 200) and patches the
  whole range. `Keep Size` refuses a block that does not fit, `Fill with NOP's` pads the replaced
  range with `0x90`; unchanged bytes are not re-patched. The replaced range is the sum of the
  original instructions covered by every typed line, not just the first one, so both options work
  for multi-line blocks and the selection afterwards starts at the right place.
- Pasting a listing line (`Address ... Bytes ... instruction` or `address | bytes | instruction`)
  is recognised and only the instruction part is assembled.
- Text is normalised on apply: extra spaces, space after comma, `0X` -> `0x`, `dwordptr` ->
  `dword ptr`, comments removed.

## Memory mask search

- `patternfind` now prepares each pattern once in a stack buffer (no allocation on the hot path),
  scans 16 candidate offsets per iteration with SSE2 comparing two anchor bytes, then verifies
  candidates against the 16-byte masked pattern.
- On AVX2-capable CPUs (runtime CPUID check) the scan runs in an AVX2 dual-anchor kernel from its
  own translation unit (`patternfind_avx2.cpp`, built per-file with `/arch:AVX2` via
  `cmake/VSFlags.cmake`): without the flag MSVC spills the YMM constants and inserts `vzeroupper`
  transitions in the loop, making it slower than SSE2, so the TU also reports "no AVX2" when
  `__AVX2__` is not defined and the SSE2 baseline is kept. Measured against the SSE2 kernel in one
  interleaved process: 1.1вЂ“1.35Г— on cache-resident data for typical 4вЂ“16 byte patterns (up to
  1.8Г— for 32-byte patterns), 1.15вЂ“1.3Г— at 64 MB where it approaches the DRAM ceiling.
- Cache-resident data reached 2.0вЂ“2.8Г— throughput with SSE2 alone (16-byte literal 19.8 в†’ 49.2 GB/s;
  `48 8B ?? ?? ?? ?? 89` 17.1 в†’ 47.2 GB/s), and 3.1вЂ“3.9Г— against the original scalar baseline with
  AVX2; 64 MB scans are DRAM-limited at 1.9Г— geometric mean. One-byte first-match patterns retain
  the existing `std::find` path.
- The implementation matched the baseline for 3.3 million randomized and fixed differential cases,
  including nibble masks, oversized and wildcard-only patterns, unaligned reads and buffers ending
  at a `PAGE_NOACCESS` guard page. An x86 build was separately exercised.
- Find-all callers (`findall`, `findallmem`, page-wise memory scanning) reuse the compiled pattern
  through `patternfindAll`, which now collects matches in a single streaming pass instead of
  restarting the scan after every hit: 1.04вЂ“1.08Г— on 16 MB with 256 sparse matches, 1.36Г— with a
  match every 1 KB, and 3.5вЂ“6Г— dense (a match every 16вЂ“32 bytes), with address sets identical to
  the previous per-match loop (differentially verified, including the result cap, overlapping
  matches and a `PAGE_NOACCESS` guard page for the AVX2 kernels).
- A `patternfind` regression test checks literals, `??`, nibble masks, selecting a later match by
  its tail, nonzero search offsets, absent patterns, patterns longer than the readable range, and
  `findall` result counts for overlapping and masked occurrences.
- **Every Search-for kind** (Command, Constant, String references, Intermodular calls, Pattern,
  GUID, plus Function pointers) was sped up end to end:
  - `RefFindInRange` now reads instruction types from a cached encode-map buffer for the current
    segment instead of two locked lookups (`EncodeMapGetType`) per instruction; map-less segments
    are cached negatively with a 1 MiB re-check. Progress fires only on percent change (the old
    `i % percentCount` divided by zero for ranges under 500 bytes). Text-less sweeps use
    `Zydis::Decode`; `Zydis::InstructionText()` after `Decode` now formats lazily and caches, so
    callback fallbacks are unaffected.
  - Command (`findasm`) compares mnemonic ids first and formats text only for mnemonic matches.
    A **bare mnemonic** (`jmp`, `call`, `je`, including the formatter's conditional aliases) is a
    valid query matching every instruction with that mnemonic regardless of operands, instead of
    failing assembly with "no encoding matches the operands". The Find Command dialog passes
    single-token input through to the engine; unknown mnemonics are still rejected in the log.
    Covered by the `findasm` regression test (89 tests in the suite).
    String references memoize `DbgGetStringAt` per search and pre-filter candidates with one
    16-byte read (a strict superset of the wrapper's accept cases). Intermodular calls cache the
    containing-module range, jmp-thunk resolutions (keyed by thunk + calling module) and symbolic
    names. GUID caches per-address misses and the `HKCR\CLSID` enumeration for the process
    (found-GUID details are still read live).
  - Pattern gained `patternfindAllParallel` (bit-identical results, work-queued chunks over up to
    16 threads, 16 MiB threshold, watermark early exit at the result cap;
    `X64DBG_PATTERNFIND_THREADS=1` forces sequential). `MemFindInMap` merges contiguous committed
    pages into segments (cross-region matches are now found), scans segments in parallel with the
    same watermark, reuses worker buffers and throttles progress by bytes. `MemRead`/`MemReadDumb`
    bulk-read with single `ReadProcessMemory` calls and fall back to the per-page loop (preserving
    evicted-page zero-fill and hole prefill) on partial reads.
  - Reference-view output is batched: one `SetRowCount` per result set (Pattern) or 512-row blocks
    trimmed to the exact total at the end (RefFind callbacks); `findall` formats its Data column
    from the already-read buffer instead of a `MemRead` per row.
  - End-to-end (headless, x64dbg.exe debuggee at the entry breakpoint, all modules, 5-run medians,
    before в†’ after): Constant 1672 в†’ 985 ms, Command 4734 в†’ 2828 ms, GUID 2031 в†’ 1282 ms, String
    references 10438 в†’ 6672 ms, Intermodular calls 14093 в†’ 11109 ms (the rest is GUI disassembly
    of result rows, whose text must not change), cap-bound Pattern 531 в†’ 360 ms. Constant/ModCall/
    Pattern result counts are identical before and after; GUID/FindAsm/StrRef can differ by a few
    hits from sweep edge cases (Decode vs format-failure lengths, real evicted-page data vs zeros).

## Script editor and engine

- A separate **View в†’ Script Editor** tab provides New/Open/Save/Save As/Run, a filename and
  unsaved marker, line numbers, syntax coloring for commands, labels, strings and `//` / `;`
  comments, and completion while typing or with `Ctrl+Space`. `Up`/`Down` navigate suggestions;
  `Enter`/`Tab` accept; `Esc` closes the list.
- File encodings are retained when saving: UTF-8 with or without BOM, UTF-16 LE/BE and ANSI.
  Line endings are retained as well: a CRLF file is written back with CRLF, an LF file keeps LF,
  and new documents use CRLF as native Windows script files do. A 5 MB script opens in about two
  seconds without freezing the UI; syntax coloring is skipped for files larger than 1 MB. Closing
  with unsaved changes asks to Save, Cancel or Discard; Run saves modified content first.
- Label indexing now uses `unordered_map`, making duplicate checks and runtime label lookup O(1).
  A cached next-executable-line table makes stepping past comments/labels O(1), and the file parser
  splits input in one pass with reserved capacity.
- Temporary profiling was used during development and removed from the shipped code. Release x64
  headless measurements (5-run medians, startup-subtracted): a 20,000-label load went from 1.79 s
  to below measurement noise; 20,000 label jumps from 4.15 s to 6.8 ms; a 30,000-iteration loop
  with 1,000 labels from 1.45 s to 0.89 s; loading a flat 10 MB script from 123 ms to 102 ms.

## Verification

- `BUILD_AND_TESTS_PASSED` for a CMake + Ninja x64 Release build of `exe`, `headless` and
  `x64dbg_tests`; 89/89 headless tests pass. New coverage includes `patternfind`,
  `script_run_exit/branching`, `findasm` and the `xasm` integration test. The build was done after
  the branch was rebased onto upstream `development` (`e77968e`), so it covers the current upstream
  engine as well.
- `xasm_tests.exe` (standalone, no debuggee): 2024 of 2024 canonical mnemonics and 21 aliases
  recognised, the directed table and robustness cases pass, and both corpora round-trip - 3006 x64
  instructions (2940 byte-identical, 97.8%) and 3949 x86 instructions (100% byte-identical), 9165
  checks with 0 failures. The x64 corpus is the one where a different but equivalent encoding is
  allowed. `heuristics_core.exe` passes 60 checks.
- UI acceptance scripts ran against distributions built from the same GUI sources with
  `=== failures: 0 ===` each: the assembler (popup, `Fix`, NOP padding, Keep Size, block apply,
  listing paste, and the replaced span of a multi-line block), the PE structures tab (parse from
  dump and from a region, report, field edit and restore, auto-parse) and its filter (`Esc` clears,
  value search finds `e_magic`, the filter survives a re-parse). The rebase after those runs only
  added upstream commits and touched no file this fork modifies.
- Analysis and database changes were checked for parity against the unmodified implementation:
  function list comparison, and upstream reading the fork's `.dd64` and reproducing all tables.
- The PE parser was compared field-by-field with `dumpbin /headers` for PE32 and PE32+ samples.
- The Script Editor UI was automated through tab navigation, text entry, syntax-highlighting edge
  cases, keyboard and mouse completion, Save/Save As/Open/Run, line-ending preservation (CRLF stays
  CRLF, LF stays LF), BOM handling, 40 tab switches, resizing, a 5 MB document and the unsaved-close
  prompt; all harness checks pass (10_editor 45/45, 11_files 35/35, 12_run 25/25, 13_robust 22/22,
  14_bigfile 8/8, 15_final 11/11).

## Known limitations

- The `heur` command exists in the x64 build only, and its weights are tuned for x86-64.
- Jump tables resolved through pointer-anchored and register switch forms are tracked when their
  base interpretation is consistent or unique; exotic indirect forms can still produce rare false
  dead-code positives.
- Opaque-predicate detection is intra-block only; there is no interprocedural or aliasing analysis.
- The PE parser handles the mapped image layout only; ROM images (`Magic 0x107`) are unsupported,
  directory contents are not parsed and array fields are edited as hex bytes.
- Memory regions live in the GUI process and are not saved into the `.dd64`; they disappear when
  x64dbg exits.
- `did you mean` covers one-edit mnemonic typos only; operand typos are not guessed.
- Pattern verification beyond 16 bytes falls back to scalar checks (32-byte literal scans reach
  about 2.0вЂ“2.2Г—); on very small buffers (в‰¤512 bytes), 32-byte pattern preparation can outweigh
  the search (about 0.92Г— in the measured case).
- Syntax highlighting is disabled above 1 MB to avoid UI stalls; the editor's completion command
  vocabulary is static and should be kept synchronized with `src/dbg/script_commands.txt`.
- The x86 build of the GUI needs an x86 Qt kit; building it with the x64 kit fails at link time
  with LNK4272. That is an environment issue, not a code issue.

## Building

Submodules are required (`git submodule update --init --recursive`). The upstream build
instructions in `README.md` apply unchanged; the changes were verified with a CMake + Ninja
Release build on Windows. The added GUI sources are already listed in `CMakeLists.txt`.

## Licensing

x64dbg is GPLv3. This fork keeps the original licence (`LICENSE`), the original copyright notices
and the upstream history; the modifications are published under the same terms.
