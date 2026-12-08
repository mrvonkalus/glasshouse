# Symbolic Automata v2: Unicode/POSIX, 4-Runtime Equivalence, & Formal ReDoS Ambiguity

This specification documents the Symbolic Automata v2 extensions built atop the
Stage 4 Symbolic DFA engine (`docs/GLOB-AUTOMATA-FRAGMENT.md`), preserving
strict backward compatibility with Stage 4 defaults:

- `lib/char-intervals.ts` — adds `SURROGATE_CHARSET`, `BMP_SCALAR_CHARSET`, and
  `AlphabetOptions.excludeSurrogates`.
- `lib/regex-ast.ts` — adds opt-in `allowUnicodeProperties?: boolean` (default
  `false`) and `preserveStarNesting?: boolean` (default `false`).
- `lib/python-regex-adapter.ts` — translates Python 3.12 `fnmatch.translate`
  regular expressions into `RegexAstNode` / `SymbolicDfa` with suffix-invariant
  `(?>...)` lowering and graceful `python3` unavailability provenance.
- `lib/glob-cross-runtime-automata.ts` — models Node `path.posix.matchesGlob`
  and coordinates 4-runtime formal equivalence across `minimatch`, `picomatch`,
  `path.posix.matchesGlob`, and Python `fnmatch`.
- `lib/regex-ambiguity.ts` — compiles pure-regular ASTs into simple-`ε`-path
  contracted NFAs, detects **EDA** and **IDA** via `Q × Q` cycle analysis,
  synthesizes minimal failing `(u, v, w)` witnesses via `dfaComplement`, and
  runs strictly time-bounded V8 scaling probes (`k = 4, 8, 12, 16`).
- `harnesses/glob-automata-v2.ts` — deterministic CLI harness
  (`npm run glob:automata:v2`, `npm run glob:automata:v2:json`).

---

## 1. Opt-In Unicode & POSIX Property Classes (`allowUnicodeProperties`)

By default (`allowUnicodeProperties: false`), `parseRegex` retains the exact
Stage 4 fragment contract: `/u`, `\p{...}`, and `\P{...}` return structured
`unsupported-flag` / `unsupported-unicode-property` errors.

When `allowUnicodeProperties: true`:

1. **Alphabet & Surrogate Exclusion:** UTF-16 surrogates `[0xD800, 0xDFFF]` are
   excluded from `Σ` (`BMP_SCALAR_CHARSET = [0x0000, 0xD7FF] ∪ [0xE000, 0xFFFF]`).
   Excluding surrogates guarantees a strict 1-to-1 bijection between single UTF-16
   code units and Unicode scalar code points over `Σ*`, ensuring V8 `/u`
   evaluation agrees identically with single-code-unit DFA transitions.
2. **Flag Rules:** `/u` is accepted alongside `/s`. Combining `/i` with `/u`,
   `\p{...}` / `\P{...}`, or non-ASCII alphabets is rejected cleanly as
   `unsupported-flag` to prevent unsound non-ASCII Unicode case folding (e.g.,
   `/^\p{Ll}$/iu.test('A') === true` in V8). Literal astral/surrogate escapes
   (`> 0xFFFF` or `0xD800..0xDFFF`) return `unsupported-unicode-property`.
3. **Memoized V8 Interval Resolution:** Each `\p{X}` / `\P{X}` escape is probed
   once over `BMP_SCALAR_CHARSET` using live V8 `new RegExp('^\\p{' + X + '}$', 'u')`,
   memoized into normalized disjoint `CharInterval[]` sets, and intersected with
   `Σ`. POSIX classes (`[[:alpha:]]`, `[[:digit:]]`, `[[:alnum:]]`,
   `[[:xdigit:]]`, `[[:punct:]]`, `[[:space:]]`, `[[:print:]]`, `[[:graph:]]`)
   therefore compile into compact congruence minterms even over `full-bmp`.
4. **V8 `/u` Syntax Parity:** Unnecessary identity escapes outside `SyntaxCharacter`
   (`\-`, `\,`, `\#`, `\ `), quantified assertions (`(?=a)?`), and shorthand
   ranges (`[\p{Nd}-a]`) are rejected cleanly as `parse-error`, matching V8 `/u`
   semantics (including Node `#67322` `[[:alpha:]]-`).

---

## 2. Python 3.12 `fnmatch.translate` Adapter (`lib/python-regex-adapter.ts`)

Python `fnmatch.translate(pattern)` emits regexes of the form
`(?s:<body>)\Z` on Python `<= 3.13` and `(?s:<body>)\z` on Python `>= 3.14`,
executed with `re.compile(...).match(name)`:

- **Inline & Anchor Semantics:** `(?s:...)` activates `dotAll` (`.` matches
  every character in `Σ` including `\n`, whereas unflagged Python `.` excludes
  only `\n`). `\Z`, `\z` (Python `3.14+`), and `\A` translate directly to
  `AST_END_ANCHOR` and `AST_START_ANCHOR`. Unsupported inline flags (`(?i:...)`,
  `(?m:...)`), lookbehinds, backreferences, and `\b` / `\B` return structured
  `out-of-fragment` reasons.
- **Python Character Classes:** Follows Python `re` bracket rules (`]`
  immediately after `[` or `[^` is a literal `]` in `[]a]` and `[!]]`,
  distinct from ECMAScript empty `[]`), Python `(?!)` (`AST_EMPTY` for `[z-a]`),
  and Python `re.escape` punctuation/whitespace escapes.
- **Suffix-Invariant Atomic Group `(?>...)` Theorem:** Python 3.12 emits
  `(?>.*?<fixed>)` for interior `*` wildcards (e.g., `*.*` →
  `(?s:(?>.*?\.).*)\Z`). Because `<fixed>` consists solely of fixed-width
  single-character atoms and is immediately followed in sequence by `.*` or
  another `(?>.*?<fixed2>)` (whose language is suffix-closed under `Σ*`),
  taking the earliest `<fixed>` match never drops any match of `.*<fixed>.*`.
  `lowerPyInternal` verifies both structural invariants before lowering
  `(?>.*?<fixed>)` to `.*<fixed>`; arbitrary non-suffix-invariant `(?>...)`
  groups (e.g., `(?>a|ab)c`, `(?>.*?a)b`) and possessive quantifiers (`a++`)
  are rejected cleanly as `unsupported-atomic-group`.
- **Graceful Degradation Provenance:** When `python3` is missing or errors,
  `detectPython`, `translatePythonFnmatchBatch`, and `evaluatePythonFnmatchBatch`
  return `{ status: 'unavailable', reason }` cleanly. Offline reference translation
  (`python312FnmatchTranslate`) is opt-in only (`allowPythonOfflineModel`) and
  explicitly labeled `python312-reference-model` without claiming live verification.

---

## 3. Node `path.posix.matchesGlob` & 4-Runtime Equivalence (`lib/glob-cross-runtime-automata.ts`)

Node.js's built-in `path.posix.matchesGlob(path, pattern)` aligns with
`minimatch` using `{ platform: 'linux', nonegate: true, nocomment: true, windowsPathsNoEscape: true, optimizationLevel: 2 }`
(with platform `nocase` on macOS/Windows):

- **Domain Soundness Boundary:** Because `optimizationLevel: 2` applies
  `levelTwoFileOptimize` (`..` parent-traversal cancellation such as
  `a/../b` → `b`), which is context-free on arbitrary paths with `..`, formal
  equivalence proofs (`status: 'equivalent'`) involving `node-matches-glob` are
  strictly scoped to `normalized-posix-path` (`D_posix_norm`) and
  `single-segment-posix` (`(Σ \ {'/'})+ \ {'.', '..'}`), where `levelTwoFileOptimize`
  is the mathematical identity. On `nonempty-segments` and `unrestricted-ascii`,
  live-verified counterexamples (e.g. `**` → `""`) are still emitted, while
  unwitnessed pairs abort cleanly as `unsupported-option` rather than emitting
  false equivalence claims.
- **Fidelity Validation:** `runNodeMatchesGlobFidelityFuzz` validates
  `compileNodeMatchesGlobFaithful` against live `path.posix.matchesGlob` across
  `13,380` seeded `(pattern, path)` pairs covering `printable-ascii` and
  `full-bmp` with `0` mismatches.
- **4-Runtime Product Witness Search:** Every emitted witness across
  `minimatch`, `picomatch`, `path.posix.matchesGlob`, and Python `fnmatch` is
  globally shortest and `≺`-minimal inside `D`, and live-verified against both
  runtimes.

---

## 4. Formal NFA Ambiguity & `(u, v, w)` ReDoS Witness Synthesizer (`lib/regex-ambiguity.ts`)

1. **Pure-Regular Fragment:** Accepts regular ASTs (with `preserveStarNesting: true`
   so nested quantifiers like `(a*)*` are never collapsed before analysis) and
   permits top-level boundary `^`/`$` anchors while rejecting lookaheads
   (`unsupported-lookahead`) and anchors inside loops or non-boundary positions
   (`unsupported-anchor-in-loop`).
2. **Simple-`ε`-Path NFA Contraction:** Compiles the body AST to a Thompson
   `ε`-NFA and contracts `ε`-transitions into an `ε`-free multi-edge NFA
   `N = (Q_N, M, E)` by counting simple (cycle-free) `ε`-paths capped at `2`
   (using `O(V + E)` DAG memoization outside `ε`-SCCs). Restricting to simple
   `ε`-paths preserves ECMAScript's `RepeatMatcher` empty-iteration exit rule,
   accurately separating linear `/^(a?)+b$/` from exponential `/^(a*)*b$/` and
   `/^((a?)*)*b$/`.
3. **EDA & IDA Self-Product Cycle Analysis:**
   - **EDA (Exponential Degree of Ambiguity):** Searches `Q_N × Q_N × {0, 1}`
     over useful cycle states to find the globally shortest `(u, v)` where state
     `q` has `>= 2` distinct non-empty `v`-paths back to `q` (`(q, q, 0) →+ (q, q, 1)`).
   - **IDA (Infinite / Polynomial Degree of Ambiguity):** Computes Tarjan SCCs
     on `Q_N × Q_N` and runs synchronized 3-way BFS `(q_1, q_1, q_2) →+ (q_1, q_2, q_2)`
     to find distinct `q_1 ≠ q_2` lying on `v`-cycles with `q_1 →+(v) q_2`.
4. **Failing Suffix Synthesis & Bounded V8 Probe:**
   - Synchronized BFS in `dfaComplement(DFA(R))` yields the globally shortest
     `≺`-minimal suffix `w` such that `u v^k w ∉ L(R)` for `k ∈ {4, 8, 12, 16}`
     (or returns `w: null` when every `u v^k w ∈ L(R)`).
   - `probeV8ReDoSScaling` gates every call with a `node:vm` `Script` timeout
     (`25 ms` default) before measuring direct `RegExp.prototype.test()` scaling
     over `k = 4, 8, 12, 16`, confirming superlinear/timeout ReDoS blowup vs
     linear-time V8 execution, and retaining EDA+IDA-free globs/regexes as
     verified null results.
