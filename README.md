# glasshouse

[![verify](https://github.com/mrvonkalus/glasshouse/actions/workflows/verify.yml/badge.svg)](https://github.com/mrvonkalus/glasshouse/actions/workflows/verify.yml)

Glasshouse is a deterministic testing lab for finding and explaining semantic
drift between widely used software components. It generates reproducible inputs,
compares independent implementations or checks invariants, preserves null
results, and reduces disagreements to evidence a maintainer can replay.

## Thirty-second demo

```bash
npm ci
npm run demo
```

![Glasshouse terminal demonstration comparing minimatch@10.2.6 and picomatch@4.0.5 across 40,000 seeded glob cases (seed 3): 294 bracket-negation disagreements reduce to minimized witnesses b and a against rule [!a], expose contrasting compiled regular expressions, and reach 294/294 agreement under { posix: true } across the generated witness set.](./assets/glob-route-drift-demo.svg)

The demo replays 40,000 seeded glob cases, shows the minimized Type I and
Type II route-matching witnesses, exposes the compiled regular expressions, and
verifies `{ posix: true }` convergence from live harness data.

For the complete harness suite and detailed Markdown or compact JSON report:

```bash
npm run verify
npm run --silent glob:middleware
npm run --silent glob:middleware:json
npm run --silent glob:cross-runtime
npm run --silent glob:automata
npm run --silent glob:automata:json
npm run --silent gitignore:diff
npm run --silent cidr:diff
npm run --silent cidr:diff:json
```

Every generator uses a seeded xorshift32. Results reproduce exactly instead of
depending on a lucky fuzzing run.

## Read-only Workbench (Stage A)

The Workbench uses one versioned `ExperimentReport` for CLI JSON, Markdown, and
two offline views. It adapts both the glob middleware drift harness and the
structurally different CIDR/IP oracle differential harness. Existing harness
commands still work as before. Generate a report, then render its saved JSON as
a single HTML file with no CDN or server:

```bash
npm run workbench:report -- --adapter glob-middleware-drift --format json --output glob-report.json
npm run workbench:report -- --adapter cidr-ip-differential --format json --output cidr-report.json
npm run workbench:report -- --report glob-report.json --format markdown --output glob-report.md
npm run workbench:report -- --report glob-report.json --format html --output glob-workbench.html
```

Open `glob-workbench.html` locally to switch between the Guided five-question
walkthrough and the Advanced witness, compiler, oracle, and null-result explorer.
The saved viewer only reads evidence; it cannot start experiments. Counts and
classifications are tied to the report's declared evaluation basis, and
unavailable cross-runtime oracles remain explicit in the evidence. The
[local application architecture](./docs/LOCAL-APP-ARCHITECTURE.md) describes the
contract and execution boundary.

## Live local Workbench (Stage B)

```bash
npm ci
npm run workbench:serve
```

Open the printed `http://127.0.0.1:<ephemeral-port>/` address. The live shell
offers fixed glob and CIDR presets, a validated event stream, cancellation,
links to the same read-only Guided/Advanced report viewer, and one-click
evidence-bundle download. The bounded CIDR preset uses its 221 curated cases
and records Python/Go oracles as skipped; the original full CIDR CLI remains
available separately. Both current harnesses compute in a batch, so progress
and witness events appear after that computation finishes.

The service binds only to `127.0.0.1` and keeps at most three recent runs in
memory. It accepts one active run at a time and runs built-in adapters in a
bounded child process. There is no CDN, account, telemetry, manifest editor,
custom adapter loading, or server-side artifact write. The launch token is
embedded in the local shell and required with the exact local Origin and Host
for state-changing requests. Refreshing the same tab reattaches to its most
recent run while that run remains in the service's in-memory history.

The downloaded `glasshouse-run-<id>.tar.gz` contains `run/manifest.json`,
`report.json`, `report.md`, `replay.txt`, `witnesses.ndjson`, and a generated
`node:test` regression test. Extract it at the root of a Glasshouse checkout,
run `npm run build`, then run:

```bash
node --test run/regression/replay.test.cjs
```

The test builds an argument array from the validated manifest and compares
classifications and witness decisions with the saved report. It never executes
the text in `replay.txt`.

## Evidence status

Tracker searches happened after every independent find. Across the original
2026-08-03 npm harnesses, **none of the findings are novel** (one open
correctness defect, one matcher defect fixed on upstream `master` and unreleased
on npm through `picomatch@4.0.7`, one adjudicated expected behavior, and two
clean harnesses). The 2026-12-03 Stage 4 expansion onto thinner cross-runtime
surfaces (`node:path.matchesGlob`, `node:fs.globSync`, Python 3 `fnmatch` /
`pathlib`, and `ignore@7.0.17` vs `git check-ignore`) independently rediscovered
two known upstream defects, documented cross-runtime `[^a]` drift, preserved one
high-volume `.gitignore` null result, and surfaced **one unfiled candidate novel
correctness defect** in Node.js `fs.globSync` / `fsPromises.glob`. The
2026-12-06 Symbolic Automata pass (`minimatch@10.2.6` vs `picomatch@4.0.5`
across `1,324` formal checks / `1,486` verified shortest witnesses) proved
scoped regex/matcher equivalences over `D_posix_norm` and isolated upstream
`picomatch` (`PR #253`, `#71`/`PR #219`, `#207`, `#281`/`PR #202`) and
`minimatch` (`#124`, `#188`, `#268`) divergences. The 2026-12-06 CIDR/IP
differential sweep (`ipaddr.js@2.5.0`, `netmask@2.1.2`, `ip-cidr@4.0.2`,
`cidr-matcher@2.1.1`, `range_check@4.1.0` against a pure 32/128-bit `BigInt`
RFC oracle plus Python `ipaddress` and Go `net/netip`) confirmed a clean
`946/946` canonical-core baseline, cataloged `845` upstream-tracked evaluations
and `1,616` documented dialect evaluations, and isolated **four unfiled candidate
novel correctness-drift clusters** (`644` evaluations, `0` unclassified across
`2,221` curated + fuzzed pairs):

| Observation | Status | Upstream |
|---|---|---|
| `semver.subset()` returns `true` for provably disjoint ranges | Open correctness defect | [node-semver PR #889](https://github.com/npm/node-semver/pull/889) |
| Picomatch default and POSIX bracket negation diverge | Fixed on upstream `master`; unreleased on npm (`4.0.5`–`4.0.7`) | [picomatch PR #196](https://github.com/micromatch/picomatch/pull/196) (merged), [#187](https://github.com/micromatch/picomatch/issues/187) (closed), [#180](https://github.com/micromatch/picomatch/pull/180), [#188](https://github.com/micromatch/picomatch/pull/188) (closed unmerged) |
| `semver` `ltr` and `gtr` both return `true` for an excluded prerelease | Expected behavior | [node-semver #328](https://github.com/npm/node-semver/issues/328) |
| Node `fs.globSync` / `fsPromises.glob` literal + trailing `/**` (`f/**`) returns regular files (`isFile() === true`) | Candidate novel correctness defect (unfiled; Node `22.23.5` + verified in `nodejs/node` `main` `src/glob/glob_walker.cc`) | Local draft in [UPSTREAM-NODE-GLOBSTAR-DRAFT.md](./docs/UPSTREAM-NODE-GLOBSTAR-DRAFT.md) — not submitted upstream |
| `picomatch` `*.*` fastpath rejects trailing-dot names (`a.`) | Open correctness defect (known) | [picomatch #207](https://github.com/micromatch/picomatch/issues/207) |
| Node `path.posix.matchesGlob` POSIX class next to `-`, `,`, `#`, or space throws `SyntaxError` | Fixed upstream; reproduces on Node `22.23.5` | [nodejs/node #67322](https://github.com/nodejs/node/issues/67322) (closed) |
| Node vs Python 3 `fnmatch` / `pathlib` diverge on `[^a]` and dotfiles | Documented cross-runtime drift (`1,315/1,315` convergence on shared `[!a]` non-dot core) | Contract in [CROSS-RUNTIME-GLOB-CONTRACT.md](./docs/CROSS-RUNTIME-GLOB-CONTRACT.md) |
| `minimatch` vs `picomatch` symbolic DFA equivalence (`D_posix_norm`) & shortest witnesses | Known upstream divergences + scoped equivalence proofs (`0/144` Type I under `matcher-faithful`, `74/144` regex-level equiv, `22/144` matcher-faithful equiv) | [picomatch PR #253](https://github.com/micromatch/picomatch/pull/253), [#71](https://github.com/micromatch/picomatch/issues/71)/[PR #219](https://github.com/micromatch/picomatch/pull/219), [#281](https://github.com/micromatch/picomatch/issues/281)/[PR #202](https://github.com/micromatch/picomatch/pull/202); [minimatch #124](https://github.com/isaacs/minimatch/issues/124), [#188](https://github.com/isaacs/minimatch/issues/188), [#268](https://github.com/isaacs/minimatch/issues/268) |
| `netmask@2.1.2`, `range_check@4.1.0`, `ip-cidr@4.0.2`, `cidr-matcher@2.1.1` (`ip6addr@0.2.5`) CIDR/IP parsing & containment edge cases | Four candidate novel correctness-drift clusters (unfiled; `644` evaluations across `2,221` pairs; reproduces on published npm & upstream `main`/`master`) | Contract & provenance in [CIDR-IP-DIFFERENTIAL-CONTRACT.md](./docs/CIDR-IP-DIFFERENTIAL-CONTRACT.md) — not submitted upstream |
| `ipaddr.js@2.5.0` (`#219`, `#213` `NOT_PLANNED`, `PR #217`, `#222`), `netmask@2.1.2` stale `dist/` (`PR #61`, `#62`/`PR #63`, `#50`/`PR #66`, `PR #65`), `ip-cidr@4.0.2` (`#51`, `#53` / `CVE-2026-101912` / `CVE-2026-69192`), `cidr-matcher` (`node-ip6addr#3`, `#16`) | Known upstream defects (`845` evaluations; separated from `1,616` documented dialect evaluations) | Linked per-rule in [CIDR-IP-DIFFERENTIAL-CONTRACT.md](./docs/CIDR-IP-DIFFERENTIAL-CONTRACT.md) |
| Canonical RFC 4632/4291 CIDR/IP core across all 5 npm parsers & 3 oracles (`BigInt`, Python `3.12`, Go `1.24`) | Clean (`946/946` unanimous 5-library agreement; `1,515/1,515` 3-way oracle parity) | No finding (see `NULL-RESULTS.md`) |
| Semver range invariants | Clean | No new finding |
| jsdiff round-trip invariants | Clean across 80,000 generated cases | No finding |
| `ignore@7.0.17` vs `git check-ignore` (`{ ignorecase: false }`) | Clean across 33,282 aligned checks | No finding |

The signal is not hype or a vulnerability claim. It is that small deterministic
harnesses independently reach real defects, distinguish documented dialect
differences from bugs, retain their own testing mistakes and null results, and
reduce surviving witnesses to evidence a maintainer can replay.

---

## What the harnesses actually do

Two techniques, and the difference between them matters.

**Property testing** — state a rule the library must never break, then generate
inputs trying to break it. The risk is that *you can state the rule wrong*, and
then you get a pile of confident nonsense. That happened here twice; see below.

**Differential testing** — run independent implementations over the same inputs
and compare. This removes the need to hand-code a behavioral oracle, but a
disagreement is a signal rather than automatic proof of a defect: specifications,
defaults, and documented semantics still have to be adjudicated. The 66
non-bracket glob disagreements below are retained for exactly that reason.

| Harness | Technique | Result |
|---|---|---|
| `harnesses/semver-subset.js` | property | 8 unsound `subset()` results, each with a witness version |
| `harnesses/glob-brackets.js` | differential | 360 disagreements, 294 of them bracket negation |
| `harnesses/glob-middleware-drift.ts` | downstream differential projection | 190 Type I and 104 Type II route-matching drifts; `{ posix: true }` resolves all 294 |
| `harnesses/glob-automata-equivalence.ts` | symbolic DFA equivalence (Stage 4) | 1,324 formal checks (`144` corpus patterns × 4 profiles × 2 layers + 22 probes + `minimatch` self-audit), 1,486 empirically verified globally shortest witnesses, 0 internal DFA/matcher mismatches |
| `harnesses/glob-cross-runtime.ts` | cross-runtime differential + fs soundness | 6,921 core pairs (`1,315/1,315` normalized convergence, `picomatch#207`, Python `[^a]` X-ray); 13 `fs.globSync` regular-file `/**` witnesses all shrunk to `f/**` on `f` (Node >= 22) |
| `harnesses/gitignore-differential.ts` | oracle differential (`git check-ignore`) | **clean** — 0 disagreements across 33,282 aligned checks |
| `harnesses/cidr-ip-differential.ts` | 3-tier oracle + 5-library differential (`BigInt` + Python `ipaddress` + Go `net/netip`) | `2,221` pairs (`11,105` evals, seed `4040`): **clean** `946/946` canonical core & `1,515/1,515` 3-way oracle parity; `1,616` documented dialect, `845` known upstream, `644` candidate novel across 4 clusters, `0` unclassified |
| `harnesses/semver-invariants.js` | property | **clean** — 0 new findings |
| `harnesses/jsdiff-roundtrip.js` | property | **clean** — 0 findings in 80,000 cases |

### `semver.subset()`

The property: `subset(a, b) === true` ⟹ no version satisfies `a` but not `b`.

```js
semver.subset('1.0.0-alpha.0 <2.0.0', '<0.0.1')      // true — must be false

semver.satisfies('1.0.0-alpha.0', '1.0.0-alpha.0 <2.0.0')  // true  (in sub)
semver.satisfies('1.0.0-alpha.0', '<0.0.1')                // false (not in dom)
```

`subset` returns `true` for **any** super-range, including disjoint ones.

Root cause, `ranges/subset.js` lines 126–133 at 7.8.5: the emptiness test asks
`satisfies(eq, String(lt), options)` — testing the `eq` version against the bound
comparator *in isolation, stripped from its comparator set*. node-semver's
default prerelease gating requires some comparator **in the set** to carry a
matching prerelease tuple. The `=1.0.0-alpha.0` comparator is exactly that
vouching comparator, but it is excluded from the string being tested. The gate
fails, the set is misjudged as the null set, and "the null set is a subset of
everything" does the rest.

`patches/semver-subset-soundness-test.patch` adds a generative regression test to
node-semver's own suite. Against unpatched 7.8.5 it fails with named witnesses;
with PR #889 applied it passes; full suite `1..51`, 0 failures, eslint clean.

**The load-bearing observation:** node-semver's existing test suite is 100% green
*with and without* the fix. Zero failures either way, while the defect is
demonstrably present in the unpatched tree. The suite structurally cannot see
this class of bug. That is the argument for a property test.

### `picomatch` bracket negation

```js
picomatch('[!a]')('a')                   // true   — should be false
picomatch('[!a]')('b')                   // false  — should be true
picomatch('[!a]', { posix: true })('a')  // false  — correct
minimatch('a', '[!a]')                   // false  — correct
```

Visible in the generated regex:

```
picomatch  "[!a]"  ->  /^(?:(?:\[!a\]|[!a])\/?)$/
picomatch  "[^a]"  ->  /^(?:[^a\/]\/?)$/
```

`[^a]` is translated to a negated JS class. `[!a]` is emitted **raw** — and
JavaScript negates with `^`, not `!`, so JS reads `[!a]` as "the literal
characters `!` or `a`", the inverse of the POSIX/bash meaning. Affects every
position in a pattern, not only the leading one. On released versions through
`picomatch@4.0.7` (pinned here at `4.0.5`), `{ posix: true }` restores POSIX
bracket negation; upstream later merged
[PR #196](https://github.com/micromatch/picomatch/pull/196) onto `master` to
translate `[!...]` by default (closing
[#187](https://github.com/micromatch/picomatch/issues/187) and superseding
[#180](https://github.com/micromatch/picomatch/pull/180) and
[#188](https://github.com/micromatch/picomatch/pull/188)), though that fix is
not yet published to npm.

### Downstream route-matching consistency

`glob-middleware-drift.ts` replays the bracket-negation witnesses in a layered
architecture: minimatch is the policy-filter layer and picomatch is the
router/static-resolver layer. It reads the generated witnesses directly from
`glob-brackets.js`; there is no copied fixture list to fall out of sync.

| Picomatch resolver mode | Agreement with minimatch policy | Type I | Type II | Total |
|---|---:|---:|---:|---:|
| default options | 0 | 190 | 104 | 294 |
| `{ posix: true }` | 294 | 0 | 0 | 294 |

A deterministic, predicate-preserving shrinker reduces every generated
bracket-negation witness while holding its drift classification, POSIX
convergence, and matcher option state invariant. Across all 294 generated
bracket-negation witnesses (`190` Type I and `104` Type II), reduction reaches
the same reducer-canonical pattern (`[!a]`, combined length five)—certified
1-minimal relative to this reducer's candidate neighborhood (which directly
proposes `[!a]`, `a`, and `b` alongside deletions, so this is not a claim of
unconstrained global minimality)—and each of the 17 structural placement groups
is likewise reduced within its structural class:

| Type | Pattern | Input | minimatch RegExp | picomatch default RegExp | picomatch POSIX RegExp |
|---|---|---|---|---|---|
| I | `[!a]` | `b` | `^(?!\.)[^a]$` | `^(?:(?:\[!a\]\|[!a])\/?)$` | `^(?:[^a/]\/?)$` |
| II | `[!a]` | `a` | `^(?!\.)[^a]$` | `^(?:(?:\[!a\]\|[!a])\/?)$` | `^(?:[^a/]\/?)$` |

The compiler output makes the root cause visible: minimatch and picomatch
POSIX mode emit a negated character class, while picomatch default mode treats
`!` as a literal class member. Replaying all six genuinely comparable shared
flags (`dot`, `nocase`, `nobrace`, `noglobstar`, `noext`, `nonegate`) against
each witness's recorded `dot` state preserves `294/294` agreement under
`{ posix: true }`—with `dot: false`, `nobrace`, `noglobstar`, and the combined
all-flags profile actively altering match decisions on this corpus, while
`dot: true`, `nocase`, `noext`, and `nonegate` serve as `0/294`-change
non-regression checks on the lowercase, non-extglob, non-negated generator
output (targeted interactions are covered in `test/glob-shrink.test.ts`).
Picomatch `{ strictSlashes: true }` resolves all `66/66` remaining
trailing-`/**` dialect disagreements (`360/360` combined). These results are
exhaustive for this deterministic generated witness set, not a universal proof
over every possible glob pattern and candidate string.

- **Type I:** the minimatch policy matches, but the picomatch resolver rejects.
- **Type II:** the minimatch policy does not match a restricted-route rule,
  while the picomatch resolver matches the route.

The Type II model is a potential policy-enforcement gap in the specified
architecture, not a claim that every use of picomatch is exploitable. The
zero-framework regression suite uses only `node:test` and `node:assert`:

```bash
npm run test:middleware
```

### Cross-runtime glob & `.gitignore` expansion (Stage 4)

`harnesses/glob-cross-runtime.ts` and `harnesses/gitignore-differential.ts`
extend Glasshouse onto thinner cross-runtime surfaces under the explicit
normalization contract in
[docs/CROSS-RUNTIME-GLOB-CONTRACT.md](./docs/CROSS-RUNTIME-GLOB-CONTRACT.md):

- **Node vs Python core string globs (`6,921` unique pairs, seed `505`):**
  Every disagreement partitions cleanly (`0` unclassified). Python `fnmatch` /
  `PurePosixPath.match` compiles `[^a]` as literal `(?s:[\^a])\Z` (the mirror
  image of picomatch's `[!a]` behavior) and matches dotfiles by default; on the
  shared non-dotfile `[!a]` fragment, Node `path.posix.matchesGlob`, `minimatch`,
  `picomatch({ posix: true })`, and Python reach `1,315/1,315` agreement. The
  same corpus independently isolates `picomatch('*.*', { posix: true })('a.') === false`
  due to the `(?=.)` lookahead in picomatch fastpaths ([picomatch #207](https://github.com/micromatch/picomatch/issues/207)),
  and probes Node's POSIX-class `/u` `SyntaxError` ([nodejs/node #67322](https://github.com/nodejs/node/issues/67322)).
- **Node `fs.globSync` file-type soundness (`1,810` patterns, seed `808`, Node >= 22):**
  Isolates `13` regular-file trailing-`/**` witnesses and reduces all `13/13` to
  the canonical witness `fs.globSync('f/**') === ['f']` where `f` is a regular
  file (`isFile() === true, isDirectory() === false`), contradicting
  `fs.globSync('f*/**')`, `fs.globSync('?(f)/**')`, `fs.globSync('f/')`,
  `fs.globSync('f/**/')`, `path.posix.matchesGlob('f', 'f/**')`, `bash -O globstar`,
  and Python `pathlib.Path.glob('f/**')`. Verified in both Node `v22.x`
  (`lib/internal/fs/glob.js`) and `nodejs/node` `main` (`src/glob/glob_walker.cc`);
  an unfiled local draft sits in
  [docs/UPSTREAM-NODE-GLOBSTAR-DRAFT.md](./docs/UPSTREAM-NODE-GLOBSTAR-DRAFT.md).
  On Node `20.x` (where `fs.globSync` does not exist), the harness emits explicit
  `unavailable` provenance.
- **`.gitignore` oracle differential (`33,282` checks, seed `1111`):**
  Compares `ignore@7.0.17` (`{ ignorecase: false }`) against real
  `git check-ignore --no-index --stdin -z` (`core.ignorecase = false`) across
  brackets, `pinWildcards` multi-stars, escapes, whitespace, multi-rule negation,
  and existing directories—reaching `0` disagreements (see `NULL-RESULTS.md`).

### Symbolic automata equivalence & globally shortest witnesses (Stage 4)

`harnesses/glob-automata-equivalence.ts` implements Stage 4's formal-methods
upgrade over the explicitly defined regular-plus-lookahead-and-anchor fragment
in [docs/GLOB-AUTOMATA-FRAGMENT.md](./docs/GLOB-AUTOMATA-FRAGMENT.md)
(`lib/char-intervals.ts`, `lib/regex-ast.ts`, `lib/symbolic-dfa.ts`,
`lib/glob-equivalence.ts`) with zero additional npm dependencies:

- **Extended Brzozowski Derivatives + Minterm Partitioning:** Compiles
  ECMAScript RegExps with positive/negative lookaheads and nested `^`/`$` anchors
  into minimal DFAs over lossless character-interval congruence classes, running
  Product Automaton FIFO BFS over selectable Domain DFAs (`D_posix_norm`,
  `D_segments`, `D_ascii`) to either prove exact language equality over all
  infinitely many strings in `D` or emit the mathematically shortest,
  `≺`-minimal Type I and Type II witnesses—cross-verified live against V8
  `RegExp.prototype.test()` and live `minimatch()` / `picomatch()` (`0` internal
  mismatches across `1,324` formal checks and `1,486` emitted witnesses).
- **What formal equivalence reveals beyond the 40k fuzzer (`144` unique corpus patterns on `D_posix_norm`):**
  - Under `regex-level` `{ posix: true, strictSlashes: true }`, `74/144` patterns
    (including `[!a]`, also proven on `full-bmp` in 4 minterms) are **formally
    equivalent** at the compiled-regex level over all strings in `D_posix_norm`
    (of the `70` non-equivalent regex-level rows, `9/70` have live-verified
    witnesses and `61` exhibit `makeRe ≠ Live` drift).
  - Under `matcher-faithful` `{ posix: true, strictSlashes: true }`, Type I drops
    to **0/144** (proving `L(minimatch) ∩ D_posix_norm ⊆ L(picomatch)` across the
    entire corpus) and `22/144` trailing-`/**` patterns (such as `a/**`) are
    formally equivalent—while `122/144` remain Type II non-equivalent (`122/122`
    live-verified) due to two distinct picomatch behaviors: `104/144` from
    `lib/picomatch.js` `input === glob` literal self-matching (`[!a]` → `"[!a]"`,
    tracked in open [picomatch #71](https://github.com/micromatch/picomatch/issues/71)
    and open [picomatch PR #219](https://github.com/micromatch/picomatch/pull/219),
    which modifies only `lib/picomatch.js`), and `18/144` from `lib/parse.js`
    per-segment literal-bracket alternation `(?:\[ab\]|[ab])` (`[!a]/[ab]` →
    `"b/[ab]"`, untouched by PR #219).
  - Targeted probes automatically emit globally shortest witnesses for leading
    negated-bracket dotfile drift (`[!a]*` → `".a"`, `[!a]b` → `".b"`, `[!a]` on
    `D_segments` → `"."`; tracked in open
    [picomatch PR #253](https://github.com/micromatch/picomatch/pull/253)),
    positive bracket dotfile drift (`[a.]b` → `".b"`), `*.*` fastpath rejection
    (`"a."`, [picomatch #207](https://github.com/micromatch/picomatch/issues/207)
    — formally proven equivalent when `{ fastpaths: false }`), `**` newline
    exclusion (`"\n"`, tracked in open
    [picomatch #281](https://github.com/micromatch/picomatch/issues/281) and
    fixed in merged [picomatch PR #202](https://github.com/micromatch/picomatch/pull/202),
    unreleased on npm through `4.0.7`; open `PR #215` addresses `*`/POSIX
    `ONE_CHAR`, not `**`), and `minimatch` internal `makeRe`-vs-`match()`
    self-audit drift (`61/144` corpus patterns; tracked in `minimatch`
    [#124](https://github.com/isaacs/minimatch/issues/124),
    [#188](https://github.com/isaacs/minimatch/issues/188),
    [#268](https://github.com/isaacs/minimatch/issues/268)).
  - Constructs outside the fragment (e.g. `[[:alpha:]]` emitting `\p{...}/u`,
    lookbehinds, backreferences, `\b`, non-shared options, or AST/derivative/state
    budgets) return explicit structured `out-of-fragment` reasons.

### CIDR / IP containment & normalization differential

`harnesses/cidr-ip-differential.ts` runs a 3-tier differential architecture
under the explicit contract in
[docs/CIDR-IP-DIFFERENTIAL-CONTRACT.md](./docs/CIDR-IP-DIFFERENTIAL-CONTRACT.md):
a pure 32/128-bit `BigInt` strict RFC 4632/4291/5952/4007/6874 oracle
(`lib/ip-math-oracle.ts`), batched Python `ipaddress` and Go `net/netip`
cross-runtime oracles (`lib/ip-cross-runtime-oracles.ts`,
`lib/oracles/netip_oracle.go`), and normalized tri-state adapters
(`lib/ip-parser-adapters.ts`, with dynamic ESM `import()` for both `ip-cidr`
and `range_check` and a `<= 128`-char input length cap) across `221` curated
boundary cases (13 categories) and `2,000` seeded fuzzer pairs (`seed = 4040`,
`2,221` pairs / `11,105` library evaluations, `0` unclassified):

- **Canonical core null baseline (`946/946`) & 3-way oracle parity (`1,515/1,515`):**
  All five npm parsers (`ipaddr.js@2.5.0`, `netmask@2.1.2`, `ip-cidr@4.0.2`,
  `cidr-matcher@2.1.1`, `range_check@4.1.0`) reach `26/26` curated + `920/920`
  fuzzed (`946/946`) unanimous agreement on strict canonical RFC 4632/4291
  inputs, while `BigInt`, `Python 3.12.16`, and `go1.24.3` achieve `0`
  unexpected mismatches across `1,515` strict non-zoned valid pairs (isolating
  5 documented Python vs Go oracle boundaries).
- **Documented dialect (`1,616` evals) & known upstream (`845` evals):**
  Separates masked host bits, leading-zero CIDR prefixes (`/08`), BSD `inet_aton`
  IPv4, zoned IPv6 (including `ip-address` `ec80fcd` permissive zone parsing),
  and `ip6addr` unified `::ffff:0:0/96` dialects from verified
  upstream-tracked defects — including `netmask@2.1.2`'s stale npm `dist/`
  build (byte-identical to `2.1.1`, missing `master` fixes `PR #61`, `#62`/`PR #63`,
  `#50`/`PR #66`), `ipaddr.js#219`, `#213` (`NOT_PLANNED`), `PR #217`, `#222`,
  and `ip-cidr#53` (`ip-address@9.0.5` `CVE-2026-101912` & `CVE-2026-69192`).
- **Four unfiled candidate novel correctness-drift clusters (`644` evals):**
  Reproduce on both published npm and upstream `main`/`master` with no matching
  upstream issues/PRs as of `2026-12-06`: `netmask@2.1.2` (`259` evals:
  unconditional `%` stripping, unvalidated `parseInt(g, 16)` IPv6 hextets,
  `inet_aton` embedded IPv4, zero-length `::`, IPv4 `split('/', 2)`),
  `range_check@4.1.0` (`191` evals: `inRange()` bypassing `parseCIDR` on `/`,
  `/-1`, `/abc`, `/8/16`, `/8.5`, `/33`, bare-IP vs `/32` `inet_aton`
  asymmetry, uncaught `ip6.normalize` throw), `ip-cidr@4.0.2` (`142` evals:
  unconditional dotted-quad IPv6-to-IPv4 coercion and dotted-quad IPv6 CIDR
  collapse), and `cidr-matcher@2.1.1` / `ip6addr@0.2.5` (`52` evals: decimal
  leading-zero IPv4 octets, `>4`-digit IPv6 hextets, zero-length `::`).

---

## What this repo got wrong

Kept deliberately, because a hunt log that only lists hits is worthless.

Raw anomalies produced across the initial 2026-08-03 evening: **roughly 450.
Upstream-tracked behaviors surfaced: 3** (one open correctness defect, one
matcher defect since fixed on upstream `master` via PR #196 but unreleased on
npm, and one adjudicated expected behavior). **Novel defects from that evening:
0.** The great majority of that noise was self-inflicted:

- **22 false `simplifyRange` findings.** The harness passed `simplifyRange` a
  pre-filtered list containing only *matching* versions, then compared the result
  against the full universe. Its contract is "same selection from the list you
  gave it" — `*` was a correct answer every time. Bug in the test. Invariant removed.
- **~400 false glob disagreements.** The path generator emitted empty segments,
  producing trailing slashes, double slashes and empty paths, where minimatch and
  picomatch diverge by documented design. Fixed by removing the empty segment;
  the count dropped from 402 to 360 and the character of the remainder changed
  entirely.
- **1 false trichotomy finding.** The range was empty. `ltr` and `gtr` are
  vacuously true over an empty set — correct behaviour.
- **A standalone test file** broke node-semver's `test/map.js`, which enforces
  1:1 correspondence between source and test files. Caught by their suite, not
  by inspection.
- **`t.plan(cases.length + 1)`** needed to be `+ 2`. Same.

Of the 360 surviving glob disagreements, only the 294 involving `[!` are tied to
picomatch [#187](https://github.com/micromatch/picomatch/issues/187) (fixed on
upstream `master` in [PR #196](https://github.com/micromatch/picomatch/pull/196)).
The other 66 are mostly globstar and trailing-path semantics that these libraries
are documented to treat differently, and are **not** claimed as defects here.

The 2026-12-03 Stage 4 pass added four more caught-and-discarded scouting
mistakes (default `ignorecase: true` on Linux, leading-`:` git pathspec magic,
documented `path.posix.matchesGlob` backslash separation, and `./**` prefix
normalization), and the 2026-12-06 CIDR/IP sweep recorded six further
adjudication catches (stale npm `netmask@2.1.2` `dist/`, `ipaddr.js#213`
`NOT_PLANNED`, `ip-address@10.3.1` `CVE-2026-69192` stacked IPv6 subnet
suffixes, `ec80fcd` permissive zone attribution & classifier precedence,
intended `ip-cidr#16` unwrapping, and `range_check` `exports` / `NODE_PATH`
ESM resolution); all are recorded in `FINDINGS-LOG.md`.

---

## Why the null results are in the repo

`harnesses/jsdiff-roundtrip.js` finds nothing across 80,000 generated cases and
four separate invariants, with an input alphabet deliberately loaded with lines
that look like patch syntax (`---`, `+++`, `@@`, `\ No newline at end of file`).
jsdiff survives all of it. `harnesses/semver-invariants.js` likewise finds
nothing new, `harnesses/gitignore-differential.ts` records `0` disagreements
across 33,282 aligned checks of `ignore@7.0.17` against real `git check-ignore`,
`harnesses/glob-automata-equivalence.ts` establishes formal zero-drift
equivalence proofs over `D_posix_norm` (recorded in `NULL-RESULTS.md`), and
`harnesses/cidr-ip-differential.ts` preserves a `946/946` unanimous 5-library
canonical RFC 4632/4291 baseline (`1,515/1,515` 3-way oracle parity).

All five are kept and covered by `npm run verify`. Anyone can publish hits.

---

## Provenance

The original fuzzing, analysis, and patches were produced by Claude working
under my direction on 2026-08-03. The middleware projection, compiler X-ray,
TypeScript suite, and demo were developed with Codex, with Gemini contributing
research, sequencing, and the Stage 4 cross-runtime glob, `.gitignore`,
symbolic automata equivalence, and CIDR/IP differential expansions. Rather than
ask you to trust the agents or the narrative: every result is reproducible with
`npm run verify`, every generator is seeded, and upstream links are provided for
adjudication. Credit for previously reported upstream issues belongs to the
people who reported them first, named and linked above.

MIT licensed. Nothing here is a security vulnerability; every previously
reported defect or contested behavior is linked to its upstream tracker, the
unfiled candidate Node.js `fs.globSync` and CIDR/IP correctness findings are
documented locally pending owner review, and no disclosure embargo applies.
