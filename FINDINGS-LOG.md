# Bug hunt session log — 2026-08-03

Method: property-based and differential testing. Generate inputs, check a rule
the library must never break, minimize failures, root-cause, **then check the
issue tracker before claiming anything.**

## Scoreboard

| # | Target | Finding | Real? | Novel? |
|---|---|---|---|---|
| 1 | `diff` (jsdiff) 9.0.0 | none — survived ~440k cases across 4 invariants × 4 context settings | — | — |
| 2 | `fast-json-patch` 3.1.1 | silent wrong patch on scalar document roots | Weak — out of declared type contract (`Object \| Array`); all nested cases pass | Not pursued |
| 3 | `semver` 7.8.5 | `subset()` false-positive: prerelease `eq` + differing bound ⇒ `true` for any superset | **Yes** | **No** — [PR #889](https://github.com/npm/node-semver/pull/889), filed 2026-07-23, open |
| 4 | `semver` 7.8.5 | `ltr` and `gtr` both `true` on a non-empty range | Yes, but | **No** — [#328](https://github.com/npm/node-semver/issues/328), closed 2023 as expected prerelease behavior |
| 5 | `picomatch` 4.0.5 | POSIX bracket negation `[!a]` inverted by default vs minimatch/bash | **Yes** | **No** — [#187](https://github.com/micromatch/picomatch/issues/187) (open on 2026-08-03; closed 2026-08-24 by merged [PR #196](https://github.com/micromatch/picomatch/pull/196), unreleased on npm through `4.0.7`); [#180](https://github.com/micromatch/picomatch/pull/180), [#188](https://github.com/micromatch/picomatch/pull/188) (closed unmerged) |

## Own errors caught and discarded

Recorded because a hunt log that only lists hits is worthless.

- **22 false `simplifyRange` findings.** Passed a pre-filtered list of only
  matching versions, then compared against the full universe. `simplifyRange`'s
  contract is "same selection from the list given" — `*` was correct. My bug.
- **~400 false glob disagreements.** Path generator emitted empty segments,
  producing trailing slashes, double slashes, and empty paths — where minimatch
  and picomatch diverge by documented design. My bug.
- **1 false trichotomy finding.** Range was empty; `ltr`/`gtr` are vacuously
  true over an empty set. Correct behavior.
- **Standalone test file** broke `test/map.js` (1:1 source-to-test rule).
- **`t.plan(cases.length + 1)`** needed `+ 2`.

Raw anomalies produced: ~450. Real defects: 3. Novel defects: 0.

## Detail — picomatch bracket negation

```js
picomatch('[!a]')('a')                  // true   -- should be false
picomatch('[!a]')('b')                  // false  -- should be true
picomatch('[!a]', { posix: true })('a') // false  -- correct
minimatch('a', '[!a]')                  // false  -- correct
```

Root cause, visible in the generated regex:

```
picomatch  "[!a]"  ->  /^(?:(?:\[!a\]|[!a])\/?)$/
picomatch  "[^a]"  ->  /^(?:[^a\/]\/?)$/
```

`[!a]` is emitted as a raw JS character class. JavaScript negates with `^`, not
`!`, so JS reads `[!a]` as "the literal characters `!` or `a`" — the inverse of
the POSIX/bash meaning. `[^a]` is translated correctly. Affects every position in
a pattern, not just the leading one.

**Shape:** a token that means "negate" in the source language being passed
through to a target language where it means "literal." Data mistaken for syntax —
the same class as the jsdiff hypothesis that opened the session, and a cousin of
the `subset()` and Spout defects.

## Conclusion

The method reliably surfaces genuine defects in minutes. It did not surface a
novel one, because the top of the npm dependency tree is the most heavily fuzzed
code in the ecosystem. Novelty requires looking where fewer people look, not
where the impact is highest.

**Nothing submitted upstream. Nothing posted. No PR opened.**

---

# Bug hunt session log — 2026-12-03 (Stage 4: cross-runtime glob & `.gitignore`)

Method: same Glasshouse discipline applied to thinner surfaces—Node.js built-in
`path.posix.matchesGlob` and `fs.globSync`, Python 3.12 `fnmatch` / `pathlib`,
and `ignore@7.0.17` vs real `git check-ignore` (`git 2.56.1`) under an explicit
normalization contract (`docs/CROSS-RUNTIME-GLOB-CONTRACT.md`).

## Scoreboard (Session 2)

| # | Target | Finding | Real? | Novel? |
|---|---|---|---|---|
| 6 | `ignore` 7.0.17 vs `git` 2.56.1 | none — survived 33,282 deterministic checks in `harnesses/gitignore-differential.ts` (and >118k exploratory checks) with `{ ignorecase: false }` | — | — |
| 7 | `node:fs` (`fs.globSync` / `fsPromises.glob`, Node 22.23.5 + verified in `nodejs/node` `main` `src/glob/glob_walker.cc`) | Literal segment + trailing `/**` (`f/**`, `[f]/**`, `d/f/**`, `*/f/**`) returns regular files (`isFile() === true, isDirectory() === false`), contradicting `f*/**`, `?(f)/**`, `**/f/**`, `f/`, `f/**/`, `path.posix.matchesGlob`, `bash -O globstar`, and Python `Path.glob` | **Yes** | **Candidate (unfiled)** — no prior `nodejs/node` issue or PR found as of 2026-12-03; local draft in `docs/UPSTREAM-NODE-GLOBSTAR-DRAFT.md` |
| 8 | `node:fs` (`fs.globSync`, default `followSymlinks: false`) | Trailing `/` patterns (`sym_f/`, `broken/`, `./**/`) match symlinks to regular files and dangling symlinks as directories while wildcard forms (`sym_f*/`, `broken*/`) return `[]` | **Yes** | **Adjacent** — related to closed `NOT_PLANNED` [nodejs/node#67575](https://github.com/nodejs/node/issues/67575) |
| 9 | `node:path` (`path.posix.matchesGlob`, Node 22.23.5) | POSIX classes adjacent to `-`, `,`, `#`, or space (`[[:alpha:]]-`) throw `SyntaxError: Invalid escape` under `/u` | **Yes** | **No** — [nodejs/node#67322](https://github.com/nodejs/node/issues/67322) (closed/fixed on newer Node; still reproduces on LTS `v22.23.5`) |
| 10 | `picomatch` 4.0.5 (`{ posix: true }`) | `*.*` returns `false` on trailing-dot names (`a.`) due to fastpath lookahead `(?=.)`, while `{ fastpaths: false }`, Node, `minimatch`, and Python return `true` | **Yes** | **No** — [picomatch#207](https://github.com/micromatch/picomatch/issues/207) (open) |
| 11 | Node (`path.posix.matchesGlob` / `minimatch` / `picomatch`) vs Python 3.12 (`fnmatch` / `PurePosixPath.match`) | `[^a]` negates in Node/JS matchers while Python compiles `[^a]` to `(?s:[\^a])\Z` (literal `^` or `a`, mirror image of picomatch `[!a]`); Python also matches dotfiles by default | Documented cross-runtime drift | Expected by spec; shared `[!a]` non-dot core reaches `1,315/1,315` convergence |

## Own errors caught and discarded (Session 2)

- **Case-sensitivity mismatch against `git` on Linux.** `ignore` defaults to
  `{ ignorecase: true }` while Linux `git` uses `core.ignorecase = false`,
  producing false positives on uppercase `A` vs `[a-]`. Fixed by explicitly
  aligning both to case-sensitive mode.
- **~125 false `ignore` vs `git` disagreements from leading-`:` filenames.**
  Candidate filenames `:`, `:]`, and `:]a` triggered git pathspec magic in
  `git check-ignore` (which rejects `--literal-pathspecs`), making valid bracket
  rules like `[a-[:alpha:]]` and `[[:alpha:a]` look broken. Testing non-leading
  colons (`x:`, `x:]`) dropped all file-path disagreements to `0`.
- **Suspected POSIX backslash bug in `path.posix.matchesGlob`.** Observed
  `path.posix.matchesGlob('a/b', 'a\\b') === true` and
  `path.posix.matchesGlob('a\\b', 'a\\b') === false` and nearly classified it as
  a defect before checking `nodejs/node` `doc/api/fs.md` (*Glob patterns -> Path
  separators*), which explicitly documents `\` as a path separator on every
  platform (`windowsPathsNoEscape: true`). Reclassified as documented dialect.
- **False `./**` violation in early `fs.globSync` oracle.** Comparing
  `fs.globSync('./**')` outputs directly against `path.posix.matchesGlob(entry, './**')`
  flagged legitimate child files (`f`, `d/f`) because returned entries omit
  leading `./`. Fixed by checking `entry`, `./${entry}`, and
  `path.posix.normalize(pattern)`.

**Nothing submitted upstream. Nothing posted. No PR opened on external repositories.**

---

# Bug hunt session log — 2026-12-06 (Stage 4: Symbolic Automata Equivalence & Shortest Witness Finder)

Method: formal automata equivalence over the explicitly defined regular-plus-lookahead-and-anchor
fragment (`docs/GLOB-AUTOMATA-FRAGMENT.md`) using Extended Brzozowski Derivatives, lossless
character-interval minterm partitioning, selectable Domain DFAs (`D_posix_norm`, `D_segments`,
`D_ascii`), dual `regex-level` / `matcher-faithful` layers, Product Automaton FIFO BFS for
globally shortest `≺`-minimal witnesses, and mandatory live V8 `RegExp` + matcher cross-verification
(`harnesses/glob-automata-equivalence.ts`).

## Scoreboard (Session 3)

| # | Target | Finding (Globally Shortest Witness) | Real? | Novel? |
|---|---|---|---|---|
| 12 | `picomatch` 4.0.5 (`{ posix: true, strictSlashes: true }`) | Leading negated brackets match dotfiles under `dot: false`: `[!a]*` → `".a"`, `[!a]b` → `".b"`, `[!a]` on `D_segments` → `"."` (missed by 40k fuzzer; still reproduces on `picomatch` `master`) | **Yes** | **No** — open [picomatch PR #253](https://github.com/micromatch/picomatch/pull/253) (*"fix: do not match dotfiles with a negated bracket at the start of a segment"*) |
| 13 | `picomatch` 4.0.5 (`{ posix: true, strictSlashes: true }`) | Positive bracket containing `.` (`[a.]b` → `".b"`) and extglob `!(a)` (`{ nonegate: true }` → `".a"`) match dotfiles under `dot: false`, diverging from POSIX/bash/minimatch/`path.posix.matchesGlob` literal-dot rule | Semantic/dialect drift | Tracked adjacent to [picomatch PR #253](https://github.com/micromatch/picomatch/pull/253) (PR #253 explicitly scopes only negated classes `[^...]` and cites picomatch README's *"unless a `.` is in the pattern"* rule) |
| 14 | `picomatch` 4.0.5 (`{ posix: true, strictSlashes: true }`) | Two distinct bracket-literal behaviors prevent matcher-faithful equivalence even after `{ posix: true, strictSlashes: true }`: `lib/picomatch.js` `input === glob` literal self-match (`[!a]` → `"[!a]"`, `\*` → `"\\*"`; `104/144` corpus patterns) and `lib/parse.js` per-segment literal-bracket alternation `(?:\[ab\]\|[ab])` (`[!a]/[ab]` → `"b/[ab]"`; `18/144` corpus patterns) | **Yes** | **No** (`104/144` self-match tracked by open [picomatch #71](https://github.com/micromatch/picomatch/issues/71) and open [picomatch PR #219](https://github.com/micromatch/picomatch/pull/219), which modifies only `lib/picomatch.js`; `18/144` `lib/parse.js` `(?:\[ab\]\|[ab])` compilation is distinct and untouched by PR #219) |
| 15 | `picomatch` 4.0.5 | `**` compiles unflagged `.` without `/s`, rejecting `"\n"` on `D_posix_norm` + line terminators while `minimatch('\n', '**')` returns `true` | **Yes** | **No** — open [picomatch #281](https://github.com/micromatch/picomatch/issues/281) and merged [picomatch PR #202](https://github.com/micromatch/picomatch/pull/202) (*"fix: allow globstars to match paths containing newlines"*, merged `2026-08-27`, unreleased on npm through `4.0.7`; open `PR #215` fixes `ONE_CHAR` for `*`/POSIX classes, not `**`) |
| 16 | `minimatch` 10.2.6 (internal self-audit: `Minimatch.set` vs `minimatch.makeRe`) | `61/144` corpus patterns diverge internally on `D_posix_norm`: trailing `/**` optional group (`a/**` → `"a"`), middle `/**/` `twoStarNoDot` dotfile leak (`*/**/[!a]` → `"a/.a/b"`), multi-globstar `#matchGlobStarBodySections` tail dot check (`**/a/**/.b` → `"a/.b"`), and `**` newline mismatch (`"\n"`) | **Yes** | **No** — documented in `minimatch` source comment (*"It's better to use .match(). This function shouldn't be used, really"*) and closed issues [#124](https://github.com/isaacs/minimatch/issues/124), [#188](https://github.com/isaacs/minimatch/issues/188), [#268](https://github.com/isaacs/minimatch/issues/268) |

## Verification & Epistemic Hygiene Notes (Session 3)

- **PR check prevented a false novelty claim and corrected scope attribution:** Searching only
  `micromatch/picomatch` issues returned zero hits for leading negated-bracket dotfile matching
  (`[!a]*` → `".a"`). Checking PRs and PR diffs surfaced open
  [picomatch PR #253](https://github.com/micromatch/picomatch/pull/253), open `PR #208` (`#207`),
  merged [picomatch PR #202](https://github.com/micromatch/picomatch/pull/202) (`**` newlines,
  tracked on npm `<= 4.0.7` by open `#281`, whereas open `PR #215` targets `*` `ONE_CHAR`), and
  open [picomatch PR #219](https://github.com/micromatch/picomatch/pull/219) (`#71`, modifying only
  `lib/picomatch.js` `input === glob` and leaving `lib/parse.js`'s `(?:\[ab\]|[ab])` untouched).
- **Soundness verification across the engine:** `1,324` formal equivalence checks (`1,486` emitted
  witnesses; `9/70` non-eq rows live-verified on `regex-level` `{ posix: true, strictSlashes: true }`,
  `122/122` on `matcher-faithful`) in `harnesses/glob-automata-equivalence.ts`, `6,000+` seeded
  `(regex, string)` differential checks against native V8 `RegExp.prototype.test()`, and `20,000+`
  seeded `(pattern, path)` matcher-faithful checks (plus multi-globstar and `D_ascii` regression
  and randomized fuzz suites) against live `minimatch()` and `picomatch()` all recorded **0
  mismatches**.
- **Scope boundary preserved:** Formal proofs hold strictly within the selected alphabet `Σ` and
  Domain DFA `D` for constructs inside `docs/GLOB-AUTOMATA-FRAGMENT.md`. Non-ASCII `/i` folding
  (`full-bmp` + `/i`), Unicode properties (`[[:alpha:]]`), lookbehinds, backreferences, `\b`,
  inline modifiers, non-shared options (including non-numeric `optimizationLevel`), V8-invalid
  duplicate named captures / bare `\k`, empty custom alphabets, and AST/derivative/state budget
  limits emit structured `out-of-fragment` codes.

**Nothing submitted upstream. Nothing posted. No PR opened on external repositories.**


