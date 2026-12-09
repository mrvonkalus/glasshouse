# Symbolic Glob Automata Fragment & Soundness Contract (Stage 4)

This specification defines the exact regular-plus-lookahead-and-anchor language
fragment, character-interval alphabet profiles, Domain DFAs, dual compilation
layers, and explicit `out-of-fragment` classification implemented by
Glasshouse's Stage 4 symbolic automata equivalence engine:

- `lib/char-intervals.ts` — interval algebra, ASCII `/i` case folding, minimal
  congruence minterm partitioning, and deterministic character order `≺`.
- `lib/regex-ast.ts` — recursive-descent ECMAScript RegExp AST parser and
  `OutOfFragmentReason` classifier.
- `lib/symbolic-dfa.ts` — Extended Brzozowski Derivative Symbolic DFA compiler
  (hash-consed NNF Boolean continuation formulas), exact DFA combinators, Moore
  minimization, and Domain DFAs.
- `lib/glob-equivalence.ts` — Product Automaton FIFO BFS globally shortest
  witness finder, dual `regex-level` / `matcher-faithful` / `minimatch-self-audit`
  layers, and mandatory live JS empirical verification gate.
- `harnesses/glob-automata-equivalence.ts` — deterministic CLI harness
  (`npm run glob:automata`, `npm run glob:automata:json`).

This addresses the explicit Stage 4 gate in `docs/DEMO-SPRINT.md` (*"Evaluate
automata equivalence only after defining the supported glob language"*).
For v2 extensions (opt-in Unicode/POSIX property classes, Python 3.12 `fnmatch`
& Node `path.posix.matchesGlob` 4-runtime equivalence, and formal EDA/IDA
ambiguity & ReDoS witness synthesis), see [`docs/GLOB-AUTOMATA-V2.md`](./GLOB-AUTOMATA-V2.md).

---

## 1. Supported RegExp Fragment (`REGULAR_LOOKAHEAD_ANCHOR`)

Both `minimatch@10.2.6` and `picomatch@4.0.5` emit positive/negative lookaheads
and nested `^`/`$` anchors across the majority of core glob patterns (`[!a]`,
`*`, `?`, `*.*`, `**`). Because regular expressions extended with regular
Boolean lookaheads and start/end anchors remain regular, Glasshouse compiles
them directly via Extended Brzozowski Derivatives over `(formulaId, atStart)`
states rather than rejecting lookaheads.

### Supported Constructs

- **Atoms:** Literals, standard escapes (`\.`, `\/`, `\[`, `\]`, `\-`, `\n`,
  `\r`, `\t`, `\f`, `\v`, `\0`, `\xHH`, `\uHHHH`, `\cX`, Annex B identity
  escapes), `.` (`Σ \ {\n, \r, \u2028, \u2029}` unless `/s`).
- **Character classes:** `[...]` and `[^...]` including ranges (`a-z`),
  leading/trailing literal `-`, escaped `\]`, empty `[]` (matches nothing),
  universal `[^]` (matches any `c ∈ Σ`), `\b` (backspace inside `[...]`), and
  ECMAScript shorthands `\d`, `\D`, `\w`, `\W`, `\s`, `\S`.
- **Combinators:** Concatenation, alternation `|`, capturing `(...)`, named
  capturing `(?<name>...)` (V8-faithful validation rejecting duplicate group
  names and bare `\k`/`[\k]` when named groups exist), non-capturing `(?:...)`,
  greedy and lazy quantifiers `*`, `+`, `?`, `{n}`, `{n,}`, `{n,m}`, `*?`,
  `+?`, `??`, `{n,}?`, `{n,m}?` (up to `maxQuantifierExpansion = 64` per
  quantifier and cumulative `maxAstNodes = 2048` across nested expansions, with
  DAG memoization in AST traversal, node interning, and nullability evaluation).
- **Assertions:** Top-level and nested `^` (start of string) and `$` (end of
  string), positive lookahead `(?=R)` and negative lookahead `(?!R)` anywhere
  (including inside Kleene star `*`, handled via call-stack-scoped cycle guards
  for nullable star bodies and memoized `derivSeq` evaluation).
- **Anchoring fidelity:** Unanchored regex ends are wrapped in `Σ*` (over the
  full normalized alphabet `Σ`, including line terminators) so
  `L(DFA) = { s ∈ Σ* | re.test(s) }`. Custom `options.alphabet` inputs are
  normalized via `normalizeIntervals()` and rejected cleanly (`parse-error`) if
  empty.
- **Flags:** Subset of `{'i', 's'}`. Under `/i`, positive character sets are
  ASCII `[A-Za-z]` case-folded **before** `[^...]` complementation, matching
  ECMAScript `Canonicalize` semantics identically on ASCII alphabets.

### Explicit `OutOfFragmentReason` Classification

Constructs outside the supported fragment never crash, hang, or silently
approximate; they return structured `{ status: 'out-of-fragment', side, reason, detail }`:

| `OutOfFragmentReason` | Trigger |
|---|---|
| `regex-compilation-failed` | `makeRe()` returned `false` or threw (e.g., empty pattern `""`, minimatch `#comment` at `regex-level`) |
| `unsupported-flag` | Any flag outside `{'i', 's'}` (`/u`, `/v`, `/m`, `/g`, `/y`, `/d`), or `/i` combined with `full-bmp` alphabet |
| `unsupported-lookbehind` | `(?<=...)` or `(?<!...)` |
| `unsupported-backreference` | `\1`–`\9` or `\k<name>` |
| `unsupported-unicode-property` | `\p{...}` or `\P{...}` (e.g., `minimatch.makeRe('[[:alpha:]]')` emitting `[\p{L}\p{Nl}]/u`) |
| `unsupported-word-boundary` | `\b` or `\B` outside `[...]` |
| `unsupported-inline-modifier` | ES2025 inline modifier group `(?ims-ims:...)` |
| `unsupported-option` | Non-modeled matcher options (minimatch: `matchBase`, `flipNegate`, `partial`, `windowsPathsNoEscape`, `platform: 'win32'`, `preserveMultipleSlashes`, any `optimizationLevel` not strictly equal to `0` or `1`, etc.; picomatch: `windows`, `format`, `ignore`, `capture`, `matchBase`, `basename`, `contains`, callbacks) |
| `quantifier-bound-exceeded` | `{n}`, `{n,}`, or `{n,m}` exceeding `maxQuantifierExpansion` (default `64`), or nested quantifier/DAG expansion exceeding `maxAstNodes` (default `2048`) |
| `parse-error` | Malformed or V8-invalid regex syntax (unclosed `[`/`(`, inverted range `[z-a]`, stacked quantifier, duplicate named capture group, bare `\k`/`[\k]` with named groups, unknown/duplicate flag, or empty custom `options.alphabet`) |
| `state-limit-exceeded` | Determinization exceeds `maxDfaStates` (default `2048`), `minimatch` `maxGlobstarRecursion` (`200`) is reached, or product BFS exceeds `maxProductStates` (default `8192`) |
| `formula-complexity-exceeded` | Derivative formula AST size exceeds `maxFormulaNodes` (default `256`), compiled sequence exceeds `NodeInterner` limit, or derivative evaluation exceeds `maxDerivativeSteps` (default `50,000`) |

---

## 2. Alphabet Profiles, Minterms & Canonical Order `≺`

| Profile | Code-Unit Universe `Σ` | `/i` Case Folding |
|---|---|---|
| `printable-ascii` *(default)* | `[0x20, 0x7E]` (95 chars) | Supported (exact `[A-Za-z]` closure) |
| `printable-ascii-newlines` | `[0x20, 0x7E] ∪ {0x0A, 0x0D}` (97 chars) | Supported (exact `[A-Za-z]` closure) |
| `printable-ascii` + `includeLineTerminators: true` | `[0x20, 0x7E] ∪ {\n, \r, \u2028, \u2029}` (99 chars) | Supported (`\u2028`/`\u2029` have no `/i` fold partners) |
| `full-bmp` | `[0x0000, 0xFFFF]` (65,536 UTF-16 code units) | **Rejected** (`unsupported-flag`) to prevent unsound non-ASCII BMP case-fold gaps |

`partitionMinterms(charSets, Σ)` merges elementary intervals with identical
membership bitvectors across AST A, AST B, and Domain DFA D into minimal
equivalence classes `M_0, …, M_{m-1}` (lossless congruence). Direct library
helpers (`dfaLiteral`, `buildDomainDfa`) assert singleton-minterm congruence for
literal code units, `'/'`, and `'.'` so non-congruent caller partitions fail
fast rather than silently over-approximating. Each minterm `M_j` is assigned
canonical representative `rep(M_j) = min_≺(M_j)` under strict total order `≺`:

1. `'a'..'z'` (`0x61..0x7A`)
2. `'0'..'9'` (`0x30..0x39`)
3. `'.'`, `'/'`, `'-'`, `'_'`
4. `'A'..'Z'` (`0x41..0x5A`)
5. Remaining printable ASCII (`0x20..0x7E` in code-point order)
6. Remaining BMP code units (`0x0000..0x001F`, `0x007F..0xFFFF` in code-point order)

Minterms are sorted strictly by ascending `rep(M_j)` under `≺`. Expanding FIFO
BFS in minterm index order guarantees that the first discovered state in
`(L(A) \ L(B)) ∩ D` (Type I) and `(L(B) \ L(A)) ∩ D` (Type II) yields the
**unique globally shortest and `≺`-lexicographically minimal** witness in `D`.

---

## 3. Selectable Domain DFAs `D`

| Domain Name | Symbol | Language | Purpose |
|---|---|---|---|
| `normalized-posix-path` *(default)* | `D_posix_norm` | Non-empty `/`-separated segments over `Σ \ {'/'}`; no leading/trailing `/`, no `//`, no `.` or `..` segments (5-state DFA) | Matches `docs/CROSS-RUNTIME-GLOB-CONTRACT.md` and `lib/glob-shrink.ts` normalized path contract |
| `nonempty-segments` | `D_segments` | Non-empty `/`-separated segments over `Σ \ {'/'}`; permits `.` and `..` segments (3-state DFA) | Exposes bare `.` / `..` segment drift (e.g. `picomatch('[!a]', { posix: true, strictSlashes: true })('.') === true`) |
| `unrestricted-ascii` | `D_ascii` | All strings in `Σ*` (1-state DFA) | Exposes empty-string `""`, leading/trailing `/`, `//`, and raw line-terminator behavior |

---

## 4. Dual Compilation Layers & Self-Audit

Because `minimatch.makeRe()` diverges from runtime `minimatch()` (acknowledged
in `minimatch` source and upstream issues `#124`, `#188`, `#268`) and
`picomatch.makeRe()` diverges from runtime `picomatch()` on `input === ""` and
`input === glob` (`lib/picomatch.js:133,139`, upstream `picomatch#71` / open
`PR #219`, distinct from `lib/parse.js`'s per-segment `(?:\[ab\]|[ab])` regex
compilation), equivalence is evaluated on two explicit layers plus an internal
self-audit:

1. **`regex-level`:** Compares `minimatch.makeRe(p, opts)` vs
   `picomatch.makeRe(p, opts)` directly on `D`. Answers whether the compiled
   regular expressions denote the same language on `D`.
2. **`matcher-faithful`:**
   - **minimatch (`minimatch@10.2.6`):** Compiles `new Minimatch(p, opts).set`
     directly at segment level, faithfully mirroring `minimatch@10.2.6` runtime
     semantics across all 3 domains (`D_posix_norm`, `D_segments`, `D_ascii`):
     - **`slashSplit` (`/\/+/`) invariant (`index.js:1053`):** Only `file[0]`
       and `file[file.length - 1]` may be `""`; every interior segment (between
       two `/+` separators) and every interior globstar-skipped segment is
       intersected with `(Σ \ {'/'})+` so nullable extglobs (`?(...)`, `*(...)`,
       `!(...)`) never split `"//"`.
     - **Own-property `fastTest` overrides (`index.js:900-943`):** Exact
       reconstruction of all five overrides (`starRE`, `starDotExtRE`,
       `qmarksRE`, `starDotStarRE`, `dotStarRE`).
     - **Greedy `#matchGlobstar` tail-first priority (`index.js:701-724`):**
       When a globstar row has a non-empty `tail`, matching `tail` directly at
       `file.length - tail.length` takes priority; the trailing-`/` fallback
       (`tailStart--`) is gated via exact `dfaDifference` so it applies only
       when the direct match against the trailing `""` segment fails.
     - **Multi-`GLOBSTAR` `#matchGlobStarBodySections` (`index.js:752-825`):**
       Models exact dot-segment checks (including tail segments at
       `index.js:791`), `maxGlobstarRecursion` guard, and `minimatch@10.2.6`'s
       exact reversed `nonGsPartsSums` segment-count lower bound (via regular
       `dfaAtLeastSlashRuns` intersection whenever
       `nonGsPartsSums[k - 1 - c] > trueSuffixSum[c]`), ensuring even asymmetric
       `>= 3`-globstar patterns (e.g., `**/a/b/**/c/**/d`) are modeled faithfully
       without false equivalence proofs.
     - Unioned across brace-expanded rows and complemented when `mm.negate`.
   - **picomatch (`picomatch@4.0.5`):** Compiles
     `(L(picomatch.makeRe(p, opts)) ∪ {p}) \ {""}`, matching
     `lib/picomatch.js:133-155` verbatim.
3. **`minimatch-self-audit`:** Compares `DFA(Minimatch.set)` (left) vs
   `DFA(minimatch.makeRe)` (right) on `D` to formally prove or produce shortest
   witnesses for `minimatch`'s internal `makeRe`-vs-`match()` divergences.

---

## 5. Soundness Guarantees & Scope Limits

- **Mandatory live cross-verification gate:** Every emitted witness `w` is
  immediately checked against native V8 `RegExp.prototype.test(w)` (hard
  invariant — throws on any disagreement) and live JS `minimatch()` /
  `picomatch()` (hard invariant on `matcher-faithful` and
  `minimatch-self-audit`; recorded as `liveMatcherVerified` and
  `regexVsMatcherDrift` on `regex-level`). Harness soundness counters
  (`internalRegexMismatches`, `matcherFaithfulMismatches`) are explicitly
  derived across all evaluated results, and corpus `Live-Verified (Non-Eq)`
  counts tally only non-equivalent rows so 0-witness `equivalent` rows on
  `regex-level` are never vacuously reported as live-matcher agreement.
- **What `status: 'equivalent'` proves:** Exact language equality
  `L(A) ∩ D = L(B) ∩ D` across **all infinitely many strings** in the selected
  domain `D` over alphabet `Σ`, for the pinned matcher versions and option set.
- **What `status: 'equivalent'` does NOT claim:** It does not generalize across
  strings outside `Σ*` (e.g., non-ASCII characters when `Σ = printable-ascii`,
  or line terminators unless `includeLineTerminators: true`), paths outside `D`
  (e.g., trailing slashes or `.`/`..` when `D = D_posix_norm`), unmodeled
  matcher options, or different package versions.
- **Budget soundness:** If `maxAstNodes`, `maxDfaStates`, `maxFormulaNodes`,
  `maxDerivativeSteps`, or `maxProductStates` is reached before both witness
  directions are exhaustively decided, the engine aborts cleanly with a
  structured `out-of-fragment` reason rather than hanging, exhausting heap, or
  returning `null` for an unexhausted difference language.
