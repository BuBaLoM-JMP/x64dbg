# heuranalyse/heuranalyze/heuranal/heur

Run the heuristic dead-code and obfuscated-code analysis on a module and mark
the results in the database (labels and comments).

The analysis is independent from the normal function analysis: it decodes the
image recursively from the entry point, exports, exception directory, TLS
callbacks and pointer-sized values that point into executable sections, then

* classifies unreachable instruction-like islands as **dead code** with a
  confidence score,
* detects **opaque predicates** by local constant folding of flags,
* detects unconditional jumps over **junk bytes** (with a hotpatch guard for
  two-byte slots),
* detects **call/pop** get-PC thunks and **push/ret** control transfers,
* detects **dead stores** inside a basic block (a register is overwritten
  before its previous value is read),
* reports branches that land in the middle of an already decoded instruction,
* detects **useless identity instructions** injected by morphing passes
  (`mov reg,reg`, `lea reg,[reg]`, `add reg,0`, `push`/`pop` of one register,
  jumps to the following instruction; the hotpatch filler `mov edi,edi` is
  excluded),
* resolves **register switch tables** (`movsxd reg,[table+idx*4]; add reg,base;
  jmp reg`, qword absolute tables and `mov reg,[rip+ptr]; jmp reg`) as anchors,
  so their case blocks are not misclassified as dead code. An entry run is
  accepted only when the base added in the instruction chain matches the
  interpretation it resolves under, or when exactly one interpretation works.

Dead code starts are labelled `dead_code_<rva>` and explained in a comment.
Junk regions are labelled `junk_<rva>`. All other findings are written as
comments at the affected instruction.

## arguments

`heur [module|address] [-dbfuncs] [-nopointers] [-nomark]`

- `module|address` — optional. Module name, an address inside a module, or an
  address range base. Without it the module selected in the disassembly view is
  used.
- `-dbfuncs` — also trust function starts that are already in the database.
  By default only user-defined functions are trusted, because automatically
  guessed functions can hide dead code from the detector.
- `-nopointers` — do not use pointer-sized values from non-executable sections
  as weak code anchors.
- `-nomark` — run the analysis and print the summary without writing labels or
  comments.

## results

This command does not set any result variables.

The console receives one summary line per run:

```text
[heuristics] summary: reachable_insns=... dead_regions=... dead_bytes=... findings=...
[heuristics] dead code 0x...-0x... score=... insns=... reason=...
[heuristics] findings: opaque_taken=... opaque_not_taken=... call_pop=... push_ret=... dead_store=... overlap=... jump_over_junk=... useless=... jump_next=...
```

Set the environment variable `X64DBG_HEURISTICS_VERBOSE=1` to additionally dump
the instructions at the reported regions and findings.
