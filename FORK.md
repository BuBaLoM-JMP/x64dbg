# x64dbg fork: analysis, database and GUI improvements

This repository is a personal fork of [x64dbg](https://github.com/x64dbg/x64dbg). It keeps the
upstream tree and adds a set of changes on top of the `development` branch. It is not an official
x64dbg build and is not endorsed by the x64dbg project; report problems with the changes described
here in this fork, not upstream.

Everything below is contained in the `improvements` branch (11 commits on top of upstream
`development`, currently `09fb6dc`). The branch is split into three areas:

| Area | Commits |
| --- | --- |
| Analysis engine + database layer | `analysis:`, `database:` (7 commits) |
| GUI: PE structures, memory regions, assembler | `gui:` (3 commits) |
| Documentation (this file, `FORK_RU.md`, README link) | `docs:` (1 commit) |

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
- **Heuristic dead-code / obfuscation engine.** The new `heur [module|address] [-dbfuncs]
  [-nopointers] [-nomark]` command (aliases `heuranal`, `heuranalyse`, `heuranalyze`) walks the
  image from the entry point, exports, `.pdata`, TLS callbacks, user database functions, pointer
  anchors and resolved jump tables, scores unreachable islands and reports opaque predicates,
  jump-over-junk, call/pop, push/ret, dead stores and overlapping instructions. On kernel32.dll
  (x64 Release) it reports 126871 reachable instructions, 2 dead regions (78 bytes), 12 findings
  and 2491 anchors.
- **Database save/load.** For a 4.9 MB `.dd64` (238 647 xrefs, 10 624 functions): `save`
  1047 ms to 532 ms (2.0x), `load` 2172 ms to 641 ms (3.4x); the parse phase of a load
  1256.6 ms to 271.6 ms; the JSON written next to the database shrinks from 44.1 MB to 29.3 MB.
- **Very large databases.** For a 91 MB `.dd64` (2 885 994 xrefs, 360 029 functions): `load`
  28 484 ms to 7203 ms (4.0x), `save` 11 234 ms to 5750 ms (2.0x), peak memory 9359 MB to
  2560 MB, full save+load cycle about 134 s to about 53 s. Streaming writer/reader, parallel LZ4
  compression and a switchable jansson allocator (`X64DBG_JSON_HEAP`) are responsible.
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
- Adding the tab does not change the initially visible dump page.

## Memory regions

- Alt+Left click in the dump selects the first byte, a second Alt+Left click closes the region;
  in the disassembly the selection snaps to whole instructions. Direction does not matter, `Esc`
  cancels a pending selection.
- Pending ranges are highlighted in orange, stored regions in light blue, in both the hex dump and
  the disassembly. Regions are numbered `#1`, `#2`, ... and shared between the two views.
- `View > Memory Regions` lists them with a `Save` checkbox, number, address range and comment.
  Comments are edited in place and end up in every export.
- Checked regions can be exported as hex bytes, as text or as a disassembly listing; the memory is
  read in 64 KiB chunks and a failed read removes the incomplete file.
- The selected region is previewed below the list (disassembly, hex and text of its first 16 KiB).
  Double clicking a region or `Show in CPU view` jumps to it; the view is part of the dock tab
  layout and is restored with the others.

## Assembler

- The Assemble dialog is a block editor: one instruction per line, `Enter` applies,
  `Shift+Enter` inserts a newline, `Ctrl+Enter` applies with the completion popup closed.
- Every line is validated separately in the background; a bad line is highlighted with its error
  and a hint, and the rest of the block is unaffected. Hinted lines are limited to the first five.
- A completion popup offers mnemonics (including AVX-512), prefixes, `db/dw/dd/dq`, registers,
  sizes and debugger symbols. `Enter`/`Tab` accept the entry, `Esc` closes only the popup,
  `Ctrl+Space` opens it.
- `Fix` rewrites a mistyped mnemonic when the corrected variant actually encodes (`mvo` -> `mov`).
- Selecting several instructions pre-fills one line per instruction (up to 200) and patches the
  whole range. `Keep Size` refuses a block that does not fit, `Fill with NOP's` pads the replaced
  range with `0x90`; unchanged bytes are not re-patched.
- Pasting a listing line (`Address ... Bytes ... instruction` or `address | bytes | instruction`)
  is recognised and only the instruction part is assembled.
- Text is normalised on apply: extra spaces, space after comma, `0X` -> `0x`, `dwordptr` ->
  `dword ptr`, comments removed.

## Verification

- `BUILD_AND_TESTS_PASSED` for a CMake + Ninja x64 Release build of `exe`, `headless` and
  `x64dbg_tests`; 85/85 headless tests pass. The build was done after the branch was rebased onto
  upstream `development` (`09fb6dc`), so it covers the current upstream engine as well.
- The fork was first verified on a distribution built from the same GUI sources before that
  rebase (the rebase added only upstream commits and touched no file this fork modifies):
  two UI acceptance scripts, each with `=== failures: 0 ===`, exercised the assembler (popup,
  `Fix`, NOP padding, Keep Size, block apply, listing paste) and the PE structures tab (parse from
  dump and from a region, report, field edit and restore, auto-parse).
- Analysis and database changes were checked for parity against the unmodified implementation:
  function list comparison, and upstream reading the fork's `.dd64` and reproducing all tables.
- The PE parser was compared field-by-field with `dumpbin /headers` for PE32 and PE32+ samples.

## Known limitations

- The `heur` command exists in the x64 build only, and its weights are tuned for x86-64.
- Jump tables resolved as `movsxd reg,[table+idx*4]; add reg,base; jmp reg` are not tracked, which
  can produce rare false dead-code positives.
- Opaque-predicate detection is intra-block only; there is no interprocedural or aliasing analysis.
- The PE parser handles the mapped image layout only; ROM images (`Magic 0x107`) are unsupported,
  directory contents are not parsed and array fields are edited as hex bytes.
- Memory regions live in the GUI process and are not saved into the `.dd64`; they disappear when
  x64dbg exits.
- `did you mean` covers one-edit mnemonic typos only; operand typos are not guessed.
- The x86 build of the GUI needs an x86 Qt kit; building it with the x64 kit fails at link time
  with LNK4272. That is an environment issue, not a code issue.

## Building

Submodules are required (`git submodule update --init --recursive`). The upstream build
instructions in `README.md` apply unchanged; the changes were verified with a CMake + Ninja
Release build on Windows. The added GUI sources are already listed in `CMakeLists.txt`.

## Licensing

x64dbg is GPLv3. This fork keeps the original licence (`LICENSE`), the original copyright notices
and the upstream history; the modifications are published under the same terms.
