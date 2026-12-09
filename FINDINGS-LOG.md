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

---

# Bug hunt session log — 2026-12-06 (Hunt B: CIDR/IP containment & normalization differential)

Method: 3-tier differential architecture comparing `ipaddr.js@2.5.0`,
`netmask@2.1.2`, `ip-cidr@4.0.2`, `cidr-matcher@2.1.1` (`ip6addr@0.2.5`), and
`range_check@4.1.0` (`ip6@0.2.13`) against a pure 32/128-bit `BigInt` strict RFC
4632/4291/5952/4007/6874 oracle (`lib/ip-math-oracle.ts`) and batched Python
`3.12.16` `ipaddress` + Go `1.24.3` `net/netip` cross-runtime oracles across
`221` curated boundary cases (13 categories) and `2,000` deterministic fuzzed
pairs (`seed = 4040`, all inputs `<= 128` chars; `11,105` library evaluations,
`0` unclassified). Full adjudication contract in
`docs/CIDR-IP-DIFFERENTIAL-CONTRACT.md`.

## Scoreboard (Session 4)

| # | Target | Finding | Real? | Novel? |
|---|---|---|---|---|
| 17 | All 5 npm libraries + 3 oracles (`BigInt`, Python `3.12.16`, Go `1.24.3`) | Canonical RFC 4632/4291 IPv4/IPv6 baseline: `946/946` unanimous 5-library agreement (`26/26` curated + `920/920` fuzzed); `1,515/1,515` 3-way oracle parity (`0` unexpected mismatches) | — | — (verified null baseline; see `NULL-RESULTS.md`) |
| 18 | `netmask@2.1.2` (`rs/node-netmask` `master` `lib/netmask6.ts` & `lib/netmask4.ts`) | Five untracked parser drifts (`259` evals): unconditional `%` stripping (`fe80::1%`, `fe80::1%eth0/64`, bare `fe80::1%eth0`), unvalidated `parseInt(g, 16)` IPv6 hextets (`2001:db8::1g`, `0x1`, `-0`, `+1`, trailing space/`\n`), `inet_aton` embedded IPv4 (`::ffff:127.1`), zero-length `::` (`1:2:3:4:5:6:7::8`), and IPv4 `split('/', 2)` (`10.0.0.0/8/16` → `/8`, `10.0.0.0/` → `/32`) | **Yes** | **Candidate (unfiled)** — reproduces on both npm `2.1.2` and `master`; zero matching issues/PRs as of `2026-12-06` |
| 19 | `range_check@4.1.0` (`keverw/range_check` `master` `src/index.ts:52-69`) | Three untracked drifts (`191` evals): `inRange()` raw `range.split('/')` bypasses `parseCIDR()` (returning `true` while `isRange()` returns `false` on `/`, `/-1`, `/abc`, `/8abc`, `/8/16`, `/8.5`, `/33`, `/+8`, `/ 8`, `2001:db8::/`), bare-IP vs `/32` `inet_aton` asymmetry (`0177.0.0.1`), and uncaught `ip6.normalize()` throw on bare `::ffff:127.0.0.1` / `fe80::1%eth0` | **Yes** | **Candidate (unfiled)** — reproduces on `4.1.0` and `master` (bare-IP throw adjacent to open `elgs/ip6#3`; partial upstream overlap with unreleased `ipaddr.js` `PR #212`) |
| 20 | `ip-cidr@4.0.2` (`ortexx/ip-cidr` `master` `index.js:178,182-184`) | Unconditional dotted-quad IPv6-to-IPv4 coercion and CIDR corruption (`142` evals): non-mapped IPv6 (`2001:db8::1.2.3.4`, `64:ff9b::127.0.0.1`, `::127.0.0.1`, zoned `::ffff:127.0.0.1%eth0`, invalid `1:2:3:4:5:6::1.2.3.4`) coerced to IPv4; `::ffff:127.0.0.1` misses `::ffff:0:0/96`; `::ffff:10.0.0.0/104` collapses to IPv4 `10.0.0.0/32` (`size = 1`); `::ffff:1.0.0.0/104` throws | **Yes** | **Candidate (unfiled)** — reproduces on `4.0.2` and `master`; zero matching issues/PRs as of `2026-12-06` (distinct from intended `#16` `::ffff:` matching against IPv4 CIDRs) |
| 21 | `cidr-matcher@2.1.1` / `ip6addr@0.2.5` (`TritonDataCenter/node-ip6addr` `ip6addr.js`) | Leading-zero IPv4 octets parsed as **decimal** via `jsprim.parseInteger(base: 10)` (`0177.0.0.1` → `177.0.0.1`, `08.0.0.1` → `8.0.0.1`), `>4`-hex-digit IPv6 groups (`2001:00db8::1`), and zero-length `::` (`1:2:3:4:5:6:7::8`) (`52` evals) | **Yes** | **Candidate (unfiled)** — reproduces on `0.2.5` and `master`; distinct from `node-cidr-matcher#16` |
| 22 | `netmask@2.1.2` (stale npm `dist/` vs `master`) | Negative IPv4 prefix (`10.0.0.0/-1`), cross-family `.contains()` throw, `>2^32` `>>> 0` wrap (`4294967423.0.0.1`), and non-decimal `parseInt` prefix lengths (`292` evals) | **Yes** | **No** — `PR #61` (`8d1da85`), `#62`/`PR #63` (`0cf598f`), `#50`/`PR #66` (`e6065bb`) fixed on `master` (absent from stale npm `2.1.2` `dist/`); `#50`/open `PR #65` |
| 23 | `ipaddr.js@2.5.0` (and inherited by `range_check@4.1.0`) | `::127.0.0.1` rewritten to `::ffff:127.0.0.1`, embedded IPv4 radix-less `parseInt`, unreserved zone chars rejected, `IPv4.isIPv4('08.0.0.1')` throws (`151` evals each + auxiliary probe) | **Yes** | **No** — `#219`/`PR #220` (`2145a6f`, unreleased), `#213` (closed `NOT_PLANNED`), `PR #217` (`3e7c4e7`, unreleased), `#222`/open `PR #223` |
| 24 | `ip-cidr@4.0.2` (transitive `ip-address@9.0.5`) | Cross-family `isInSubnet()` matches (`127.0.0.1` in `::/0`, `::1` in `0.0.0.0/0`, `0a00::1` in `10.0.0.0/8`), stacked IPv6 subnet suffixes (`2001:db8::/32/64` → `/64`), and host-bit CIDRs (`234` evals) | **Yes** | **No** — `ortexx/ip-cidr#53` (`PR #52`/`#54`) + `CVE-2026-101912` + `beaugunderson/ip-address` commit `56368cb` / `CVE-2026-69192` / `GHSA-mwp4-54f8-5fhr` (fixed in `10.3.1`), `ortexx/ip-cidr#51` |
| 25 | `cidr-matcher@2.1.1` (`ip6addr@0.2.5`) | No IPv6 zone ID support; `.contains()` swallows invalid IP errors as `false` (`17` evals) | **Yes** | **No** — `TritonDataCenter/node-ip6addr#3` (open) + `pracucci/node-cidr-matcher#16` (open) |

## Own errors / scouting corrections caught and discarded (Session 4)

- **Stale npm `netmask@2.1.2` `dist/` publish artifact.** Initial reading of
  `rs/node-netmask` `master` assumed `PR #61`, `#62`/`PR #63`, and `#50`/`PR #66`
  shipped in npm `2.1.2`. SHA-256 tarball verification proved `2.1.2`'s
  `dist/*.js` files are byte-for-byte identical to `2.1.1`, so all three still
  reproduce on npm `2.1.2` yet were accurately classified `known-upstream`
  (never novel).
- **`whitequark/ipaddr.js#213` status correction.** An early scouting pass
  assumed `#213` was an unreleased fix on `main`; live tracker inspection proved
  it was closed `NOT_PLANNED` (`2026-09-16`) and still reproduces on `main`.
- **Reclassified `ip-cidr-ipv6-multi-slash-cidr` (`2001:db8::/32/64`, `7` evals)
  from candidate novel to `known-upstream`.** An initial classifier draft
  treated `ip-cidr@4.0.2` accepting `2001:db8::/32/64` as candidate novel.
  Auditing `beaugunderson/ip-address` commit history proved stacked IPv6 subnet
  suffixes were already fixed upstream on `2026-07-25` in commit `56368cb`
  (`CVE-2026-69192` / `GHSA-mwp4-54f8-5fhr`, patched in `ip-address@10.3.1`,
  `src/ipv6.ts:140-145`) and are tracked on `ortexx/ip-cidr#53` (`PR #52`/`#54`).
- **Corrected `ip-address-permissive-zone-parsing` (`35` evals) attribution
  and classifier precedence.** An initial draft misattributed permissive zone
  acceptance (`fe80::1%`, `fe80::1%eth 0`) to `CVE-2026-111997` under
  `known-upstream`, and allowed bare-IP/zoned-CIDR dialect rules and IP-level
  coercion rules to preempt invalid-zone and invalid-CIDR checks. Inspecting
  `beaugunderson/ip-address` commit `ec80fcd` (`src/ipv6.ts:150-156`) confirmed
  `CVE-2026-111997` fixed only quadratic regex backtracking while explicitly
  preserving permissive non-newline zone parsing on `10.7.7` `main`; it is now
  classified `documented-dialect`, and classifier precedence / catch-all guards
  were tightened so `C134`, invalid-zone cases (`F0140`, `F0225`, `F0253`,
  `F0350`), multi-seed `2001:db8::/32/64` pairs, and synthetic malformed inputs
  adjudicate accurately.
- **Separating intended `ip-cidr#16` unwrapping from novel coercion.** An early
  classifier draft grouped `new IPCIDR('127.0.0.0/8').contains('::ffff:127.0.0.1') === true`
  with candidate-novel IPv6-to-IPv4 coercion. Checking closed `ortexx/ip-cidr#16`
  confirmed unwrapping valid dotted `::ffff:` against IPv4 CIDRs was intentional
  (`documented-dialect`, `32` evals), isolating the unintended non-mapped
  coercion, `::ffff:`-in-IPv6-CIDR misses, invalid-IPv6 prefix stripping, and
  dotted-quad CIDR corruption (`142` evals, `ortexx/ip-cidr` `index.js:178,182-184`).
- **`range_check@4.1.0` restricted `package.json` `exports` & `NODE_PATH` ESM resolution.**
  `require('range_check/package.json')` threw `ERR_PACKAGE_PATH_NOT_EXPORTED`
  (initially showing `range_check@unknown`), and native ESM `import()` ignores
  `NODE_PATH` under isolated `tsc --outDir` builds. Fixed in
  `lib/ip-parser-adapters.ts` by walking up from `require.resolve()` for
  package metadata and falling back to `pathToFileURL()` for isolated ESM loads.

**Nothing submitted upstream. Nothing posted. No PR opened on external repositories.**

---

# Bug hunt session log — 2026-12-08 (Symbolic Automata v2: Unicode/POSIX, 4-Runtime Equivalence, & ReDoS Ambiguity)

Method: extended Stage 4 symbolic automata (`docs/GLOB-AUTOMATA-V2.md`,
`harnesses/glob-automata-v2.ts`) with opt-in BMP-scalar Unicode/POSIX property
support (`allowUnicodeProperties: true`, surrogates `0xD800..0xDFFF` excluded),
a Python 3.12 `fnmatch.translate` adapter (`lib/python-regex-adapter.ts` with
suffix-invariant `(?>.*?)` lowering), a faithful Node `path.posix.matchesGlob`
DFA model (`lib/glob-cross-runtime-automata.ts`, validated over `13,380` live
checks with `0` mismatches), and pure-regular `Q × Q` EDA/IDA ambiguity
analysis with `dfaComplement` `(u, v, w)` failing-suffix synthesis and bounded
`node:vm` V8 scaling probes (`lib/regex-ambiguity.ts`).

## Scoreboard (Session 5)

| # | Target | Finding (Formal Witness / Classification) | Real? | Novel? |
|---|---|---|---|---|
| 26 | `minimatch@10.2.6` & Node `v22.23.5` `path.posix.matchesGlob` | `[[:print:]]` emits unnegated `[\p{C}]/u` (control chars) instead of `[^\p{C}]/u`, rejecting printable `'a'` (`Type II` witness `"a"` vs `picomatch { posix: true }`) | **Yes** | **No** — closed unmerged PR `isaacs/minimatch#309` (*"fix: [:print:] class matches printable characters, not control"*); reproduces on `minimatch@10.2.6` & Node `v22.23.5` |
| 27 | `minimatch@10.2.6` / Node `path.posix.matchesGlob` vs `picomatch@4.0.5` (`{ posix: true }`) | `[[:punct:]]` diverges even on `printable-ascii`: `[\p{P}]/u` accepts `'\\'` and rejects Unicode Symbol `'$'` (`$+<=>^`|~`), whereas `picomatch` accepts `'$'` and omits `'\\'` (`Type I: "\\"`, `Type II: "$"`) | Semantic / spec drift | Expected by `[\p{P}]` vs POSIX ASCII punctuation table (plus `picomatch` `\\-` range escaping) |
| 28 | Node `path.posix.matchesGlob` / `minimatch` vs `picomatch` (`full-bmp` scalar) | Unicode POSIX classes match BMP non-ASCII characters (`[[:alpha:]]` → `"ª"`, `[[:digit:]]` → `"٠"`, `[[:space:]]` → `"\n"` / `"\u00a0"`), whereas `picomatch` matches ASCII-only plus `input === glob` | Documented / expected drift | Expected by `/u` Unicode properties vs ASCII character classes |
| 29 | 4-runtime equivalence (`minimatch`, `picomatch`, Node `matchesGlob`, Python `3.12.16` `fnmatch`) | Globally shortest `≺`-minimal live-verified witnesses: `[^a]` → `("b", "a")` (Node vs Python), `[!a]*` → `∅ / ".a"` (Node vs Python), `[[:alpha:]]` → `("a", "a]")` (Node vs Python), `a*` → `"a/a"` (Python vs Node slash-crossing), `a\b` → `("a/b", "ab")` (Node separator dialect vs `minimatch`) | **Yes** | **No** — cross-runtime dialect & `nodejs/node#67322` / `picomatch#187,#71,#207` tracked behaviors |
| 30 | V8 RegExp & `minimatch` extglobs (`lib/regex-ambiguity.ts`) | `Q × Q` EDA cycle detection + `dfaComplement` `(u, v, w)` witnesses with V8 `k = 4..16` blowup confirmed: `/^(a+)+$/` (`"aa"`, `"aa"`, `"b"`), `/^(a\|aa)+$/` (`"aa"`, `"aaa"`, `"b"`), `/^(a*)*b$/` (`"a"`, `"a"`, `""`), `/^(?:a\|ab\|ba)*$/` (`"a"`, `"abaa"`, `"c"`), `+(a\|aa)`, `*(a*)` (`"a"`, `"aa"`, `"/"`), `*(a*a)`; polynomial IDA (`hasEda=false, hasIda=true`) on `/^a*a*b$/` and `a*b*c*d` | **Yes** | **No** — known catastrophic backtracking class (`isaacs/minimatch#118`/`#280`/`#296`/`#313` `GHSA-mh99-v99m-4gvg`, `micromatch/picomatch` `PR #257` `GHSA-fc5q-39xc-vjpf`) |

## Epistemic Hygiene & Soundness Notes (Session 5)

- **Preserved `Node` `optimizationLevel: 2` soundness boundary:** `path.posix.matchesGlob` performs `..` parent-traversal cancellation (`a/../b` → `b`), which is context-free on paths with `..`. Sound equivalence proofs (`status: "equivalent"`) involving `node-matches-glob` are strictly scoped to `normalized-posix-path` and `single-segment-posix`; `nonempty-segments` / `unrestricted-ascii` still emit live-verified counterexamples (e.g., `**` → `""`) while aborting unwitnessed pairs cleanly as `unsupported-option`.
- **Preserved star-nesting & ECMAScript empty-loop semantics:** `lib/regex-ambiguity.ts` uses `preserveStarNesting: true` so `(a*)*` is not collapsed to `a*` before NFA construction, and uses simple-`ε`-path contraction so ECMAScript `RepeatMatcher` empty-iteration termination is preserved (`/^(a?)+b$/` stays formally unambiguous and `linear-or-fast` in V8).
- **Graceful Python degradation:** Verified explicitly via nonexistent `python3` binary mock returning structured `runtime-unavailable` provenance without fabricating live Python checks.

**Nothing submitted upstream. Nothing posted. No PR opened on external repositories.**

---

# Bug hunt session log — 2026-12-08 (Hunt C: Archive path containment & header precedence differential)

Method: 3-tier differential architecture comparing `tar@8.1.5`,
`tar-stream@3.3.0`, `yauzl@3.4.0`, `adm-zip@0.6.1`, and `fflate@0.8.4` against a
pure POSIX strict specification & containment oracle
(`lib/archive-containment-oracle.ts`), batched `Python 3.12.16` (`tarfile` PEP
706 `filter='data'`/`filter='tar'` + `zipfile`), and offline-isolated `go1.24.3`
(`archive/tar` + `archive/zip` + `os.Root`, `GOPROXY=off`, `GOWORK=off`,
`GOTOOLCHAIN=local`) across `78` curated boundary cases (12 categories) and
`160` deterministic multi-entry archives (`seed = 7070`, `238` total archives:
`129` TAR, `109` ZIP; `585` library evaluations; `1,190` isolated sandbox runs,
`0` outer-canary/escape violations, `0` unclassified). Full adjudication contract
in `docs/ARCHIVE-PATH-CONTRACT.md`.

## Scoreboard (Session 6)

| # | Target | Finding | Real? | Novel? |
|---|---|---|---|---|
| 31 | All 5 npm libraries + 3 oracles (POSIX, Python `3.12.16`, Go `1.24.3`) | Canonical TAR & ZIP core baseline: `80/80` unanimous 5-library agreement (`10/10` curated + `70/70` fuzzed); `91/91` 3-way canonical oracle parity (`0` Python/Go mismatches); `0` sandbox escapes across `1,190` runs | — | — (verified null baseline; see `NULL-RESULTS.md`) |
| 32 | `tar@8.1.5` (`isaacs/node-tar` `main` `src/header.ts:107,172,177` + `src/read-entry.ts:111`) | `Header.decode()` unconditionally prepends USTAR `prefix + '/'` onto `exForFields.path` even when a PAX `x` header already set `path`, before `EntryData` overwrites `this.path = ex.path` (`7` evals): causes `entry.header.path !== entry.path` (`../outside/safe.txt` vs `safe.txt`), false `TAR_BAD_ARCHIVE: entry with a body and a directory name` aborts (`pax.path=""` + `ustarPrefix="dir"` + body), and phantom `entry.path=""` (`header.path="dir/"`) entries when `size=0` | **Yes** | **Candidate (unfiled)** — reproduces on `tar@8.1.5` and `main`; zero matching issues/PRs as of `2026-12-08` |
| 33 | `adm-zip@0.6.1` (`cthackers/adm-zip` `master` `util/utils.js:106-112,186-189`) | `assertPathSafe()` catches and swallows `lstatSync` `ERR_INVALID_ARG_VALUE` on embedded NUL bytes (`\0`), and `writeFileToAsync()` calls `fs.stat()` unguarded inside `fs.exists()`'s async callback; on multi-entry ZIPs (`pad.txt` + `file\0..`, shrunk `2 -> 2` minimal entries) completing via `FSReqCallback.oncomplete`, `extractAllToAsync()` crashes Node.js with an uncaught exception bypassing both callback and synchronous `try/catch` (`2` evals) | **Yes** | **Candidate (unfiled)** — reproduces on `adm-zip@0.6.1` and `master`; distinct from `GHSA-9p9m-r9h5-wh84` (`#592`), which covers only `BAD_CRC`/`UNKNOWN_METHOD` in `zipEntry.js` |
| 34 | `yauzl@3.4.0` (`thejoshwolfe/yauzl` `master` `index.js:871-883`) | `validateFileName()` fails to reject embedded NUL bytes (`"a\0b"`, `"safe.txt\0../escape"`, `4` evals) and root-replacing `"."` (`5` evals) even under `{ strictFileNames: true }`, contradicting `README.md` (*"Catch unsafe file names"*) | **Yes** | **Candidate (unfiled)** — reproduces on `3.4.0` and `master`; zero matching issues/PRs (`#68` tracks only empty `""` per PKZIP §4.4.10) |
| 35 | `tar-stream@3.3.0` (`mafintosh/tar-stream`) | Legacy `\0` trailing-slash dir emitted as `type: 'file'` (`headers.js:103,132`, `6` evals); `directory` with `size > 0` hangs entry stream forever (`extract.js:181`, `4` evals); PAX global `g` `path`/`linkpath` leaks selectively into entries carrying `x` (`extract.js:221-228`, `5` evals); malformed PAX records accepted (`headers.js:31-48`, `2` evals) | **Yes** | **No** — open upstream PRs `PR #199`/`PR #197`, `PR #209`/`PR #205`, `PR #188`, `PR #212` |
| 36 | `adm-zip@0.6.1` (`cthackers/adm-zip`) | Canonical path collisions (`./x`+`x`, `a/../x`+`x`, `a/`+`a`, `a/b`+`a`) and silent `writeFileTo() === false` drops (`15` evals); `makeDir()` skipping any segment ending in `:` causing `ENOENT` on valid POSIX `foo:/bar.txt` (`5` evals) | **Yes** | **No** — open `cthackers/adm-zip#587` + open `PR #588`/`PR #591` (`CVE-2026-116137`); open `cthackers/adm-zip#409` |
| 37 | `yauzl@3.4.0` (`thejoshwolfe/yauzl`) | Unix symlink `externalFileAttributes` (`0o120777 << 16`) accepted without filtering/flagging (`6` evals) | **Yes** | **No** — open `thejoshwolfe/yauzl#94` |

## Own errors / scouting corrections caught and discarded (Session 6)

- **Self-caught `sawNullBlock` reset bug in `evaluateTarStrict`.** Initial
  version of `lib/archive-containment-oracle.ts` broke out of the TAR block
  loop on the second consecutive zero block without resetting `sawNullBlock = false`,
  causing every valid 2-zero-block TAR archive to be flagged `single-null-block-eof`.
  Caught immediately during the first live probe and fixed before writing any
  report assertions.
- **Self-caught bash double-escaping (`\\x00` vs `\0`) and `T_DOT_ONLY` false-novel
  check.** Initial `node -e` shell probe escaped `\x00` into literal ASCII
  `\x00` rather than byte `0x00`; corrected to `\u0000`. Likewise, `tar@8.1.5`
  silently skipping non-directory `'.'` (`T_DOT_ONLY`) initially looked anomalous
  until source inspection of `src/unpack.ts:318` showed it is an intentional,
  commented cwd-preservation guard (`tar-skips-non-dir-root-dot-entry`,
  `documented-dialect`).
- **Discarded `tar-stream` novelty hypotheses via PR tracker verification.**
  Source inspection of `tar-stream@3.3.0` initially surfaced four genuine bugs
  (dead `typeflag = 5` mutation, `directory` nonzero-size deadlock, selective `g`
  global PAX inheritance, and unvalidated PAX records). Checking `gh pr list --state all`
  revealed open `mafintosh/tar-stream` `PR #199`/`PR #197`, `PR #209`/`PR #205`,
  `PR #188`, and `PR #212`; all four were immediately classified `known-upstream`.
- **Discarded `adm-zip` colon `makeDir` novelty via issue verification.**
  Observing `foo:/bar.txt` fail with `ENOENT` in `adm-zip@0.6.1` was checked
  against `cthackers/adm-zip` trackers and found to be tracked in open `#409`.
- **Corrected isolated `adm-zip` async probe false positives.** The first
  version of the subprocess async probe in `lib/archive-adapters.ts` lacked a
  `try/catch` around `zip.extractAllToAsync()`, causing synchronous throws on
  1-entry duplicate ZIPs (`ADM-ZIP: Duplicate entry name`) and 1-entry NUL ZIPs
  to appear as uncaught async crashes. Wrapping the initial call in `try/catch`
  eliminated the 6 false `unclassified` cases and enabled `lib/archive-shrink.ts`
  to prove that `adm-zip-async-nul-uncaught-stat-crash` is inherently 2-entry
  (`2 -> 2`, `1-minimal = true`, `idempotent = true`).
- **Corrected ZIP CRC-32 oracle check & implicit ancestor directory conflicts.**
  Initial `evaluateZipStrict()` omitted CRC-32 validation (causing `badcrc.txt`
  to appear canonical against Python and Go) and tracked only explicit directory
  entries (`a/`), missing `a/b.txt` + `a` (`file-dir-conflict`). Both checks
  were added directly to `lib/archive-containment-oracle.ts`, bringing
  3-way canonical oracle parity mismatches to `0/91`.

**Nothing submitted upstream. Nothing posted. No PR opened on external repositories.**

---

# Upstream patch verification & triage corrections — 2026-12-08

Audited all four Session 4 candidate-novel CIDR/IP clusters against live upstream
`HEAD` clones (`2026-12-08`) and read-only GitHub tracker checks (confirming zero
new matching issues, PRs, or commits since `2026-12-06`). Full maintainer drafts,
reproducers, test counts, and exported `git diff` patches live in
`docs/UPSTREAM-CIDR-DRAFTS.md` and `patches/`.

## Upstream `HEAD` audit & before/after test results

| Repo | `HEAD` SHA | Baseline | Unpatched w/ New Tests | Patched | Patch File |
|---|---|---|---|---|---|
| `rs/node-netmask` | `21ed15e7052069ddd9fdfa845d330e5917dd52f4` | `288 passing` | `289 passing, 10 failing` | `299 passing, 0 failing` (`tsc --noEmit` clean) | `patches/netmask-strict-parsing.patch` |
| `keverw/range_check` | `8fd9a23bc2461f721dd2d9b93065f95407ea9f2f` | `12 pass, 0 fail` (`113 expect()`) | `12 pass, 3 fail` (`120 expect()`) | `15 pass, 0 fail` (`162 expect()`; `tsc --skipLibCheck` & `prettier --check` clean) | `patches/range-check-inrange-validation.patch` |
| `ortexx/ip-cidr` | `703dbceff6221a490ed7737485938515a6f5e70e` | `36 passing` | `36 passing, 4 failing` | `40 passing, 0 failing` | `patches/ip-cidr-ipv6-dotted-quad.patch` |
| `TritonDataCenter/node-ip6addr` | `b76beda6a445b31bb7e97d8a5d65024ef72300df` | `247 / 247 pass` | `247 pass, 14 fail` (`261` assertions) | `261 / 261 pass, 0 fail` | `patches/ip6addr-strict-parsing.patch` |

## Honest triage downgrades & scope corrections caught on upstream `HEAD`

- **Downgraded `netmask` valid zoned IPv6 stripping (`fe80::1%eth0`, `fe80::1%eth0/64`) to documented dialect.** Inspecting `rs/node-netmask/README.md:72` showed `'fe80::1%eth0' // Zone IDs are stripped.` is explicitly documented constructor behavior. `patches/netmask-strict-parsing.patch` preserves valid RFC 6874 unreserved zone stripping (`[A-Za-z0-9._~-]+`) and rejects only empty (`fe80::1%`) and malformed zone suffixes (`fe80::1%eth 0`, `fe80::1%foo%bar`).
- **Narrowed `netmask-v6-unvalidated-parseint-hextet` (`2001:00db8::1` already rejected).** Replaying directly on `21ed15e705` confirmed `lib/netmask6.ts:51` (`g.length > 4`) already throws on `>4`-char hextets (`2001:00db8::1`, `2001:00db8::/32`); the actual defect at `lib/netmask6.ts:54` is `parseInt(g, 16)` accepting `<=4`-char non-hex/signed/whitespace tokens (`1g`, `0x1`, `-0`, `+1`, ` 1`, `1\n`), while `netmask4.ts:118-126` also mis-handled numeric `0` masks (`new Netmask('10.0.0.0', 0)` → `/32`) alongside multi-slash/empty masks.
- **Preserved `ortexx/ip-cidr` `#16` `::FFFF:5.5.5.8/29` and IPv4-CIDR `.contains('::ffff:5.5.5.15')` test contract.** Upstream `test/test.js:37-41, 100-103` (commits `8f76c937` & `b5538c98`) explicitly assert both `new IPCIDR('::FFFF:5.5.5.8/29')` → `5.5.5.8/29` and `new IPCIDR('5.5.5.8/29').contains('::ffff:5.5.5.15') === true`. `patches/ip-cidr-ipv6-dotted-quad.patch` eliminates the destructive `val.match(/:.\./)` strip and unconditional `ip = ip.address4` replacement while preserving explicit `::ffff:a.b.c.d/0..32` CIDRs and un-zoned `::ffff:` unwrapping inside IPv4 CIDRs.
- **Confirmed `keverw/range_check` (3/3) and `TritonDataCenter/node-ip6addr` (3/3 parsing) defects with `_arrayToHex` formatting excluded.** All three `range_check` `inRange()` bugs and all three `ip6addr` parsing bugs (`0177.0.0.1` decimal leading zeros, `>4`-digit hextets, zero-length `::` including `0:0:0:0:0:ffff::1.2.3.4`) reproduced cleanly on `HEAD`; `ip6addr.js:64-90` single-zero elision remains excluded from the parsing patch as undocumented RFC 5952 formatting behavior (`README.md:138-139`).

**Nothing submitted upstream. Nothing posted. No PR opened on external repositories.**
