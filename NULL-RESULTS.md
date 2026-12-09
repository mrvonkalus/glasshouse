# Phase 1 open hunt — null result log

**Date:** 2026-08-03
**Target:** npm/node-semver @ `6e05b76` (7.8.5) **with PR #889 applied**, so the
known `subset()` defect cannot account for anything found here.
**Harness:** `hunt.js` — 15,000 generated ranges × 2 option sets × 144-version universe.

Recording negatives deliberately. A hunt that only ever reports hits is not a
hunt, it's a press release.

## Invariants checked

1. `minVersion(r)` must satisfy `r`
2. `simplifyRange(versions, r)` must select the same versions as `r`
3. `maxSatisfying` / `minSatisfying` must be in-range and actually extremal
4. Trichotomy — at most one of `ltr(v,r)` / `gtr(v,r)` / `satisfies(v,r)`
5. `outside()` must agree with `ltr` / `gtr`

## Results — 25 raw anomalies, 0 real bugs

| count | anomaly | disposition |
|---|---|---|
| 22 | `simplifyRange` selection mismatch | **Harness bug (mine).** I passed a pre-filtered list of only *matching* versions, then compared the result against the full universe. `simplifyRange`'s contract is "same selection from the list you gave it" — `*` is a correct simplification of a list containing only matches. Invalid test, discarded. |
| 1 | `ltr` and `gtr` both true — `^1.x.* ~2.2.2-beta.1` | **Correct behavior.** Normalizes to `>=1.0.0 <2.0.0-0 >=2.2.2-beta.1`, an empty range. Both predicates are vacuously true over an empty set. |
| 2 | `ltr` and `gtr` both true, range non-empty | **Known, closed as expected.** See below. |

`minVersion`, `maxSatisfying`, `minSatisfying` produced no anomalies at all.

## On the two surviving cases

```js
ltr('2.0.1-beta.1', '>=2.0.0 <3.0.0-0')  // true
gtr('2.0.1-beta.1', '>=2.0.0 <3.0.0-0')  // true
// range is non-empty (2.0.0, 2.0.1, 2.0.2, ... all satisfy)
// 2.0.0 < 2.0.1-beta.1 < 2.0.2, so neither claim holds
```

Logically incoherent — a version cannot be below every member *and* above every
member of a non-empty set. Root cause is prerelease gating: the version falls
inside the range's numeric span but is excluded by the prerelease rules, and
`outside()` has no way to express "excluded, but not by ordering."

**Already adjudicated.** [Issue #328](https://github.com/npm/node-semver/issues/328)
raised this class in 2023 and was closed by maintainer `wraithgar`:
*"The prerelease tags are the reason for the apparent inconsistency."*

The framing here is stronger than #328's (simultaneous `ltr`+`gtr` on a non-empty
range, versus #328's two individually-suspect claims). That is not sufficient
grounds to reopen a three-year-old maintainer decision. **Not reported.**

## Status

No new defect found. Nothing to submit from this sweep.

---

# Phase 2 open hunt — `.gitignore` null result log

**Date:** 2026-12-03
**Target:** `ignore@7.0.17` (`{ ignorecase: false }`) vs `git version 2.56.1`
(`git check-ignore --no-index --stdin -z`, `core.ignorecase = false`)
**Harness:** `harnesses/gitignore-differential.ts` (`seed = 1111`, `33,282`
deterministic checks across 6 categories; preceded by >118,000 exploratory
scouting checks across the same feature matrix)

## Categories checked

1. Bracket expressions on files (`ignores()`): `7,200` checks (ranges, reversed
   ranges `[c-a]`, POSIX classes, malformed `[:`, escapes, `/` inside ranges)
2. Multi-wildcard `pinWildcards` patterns on files (`ignores()`): `7,200` checks
3. Escapes, trailing whitespace, comments, negation prefixes, and `*`/`**`/`***`
   runs on files (`ignores()`): `7,200` checks
4. Multi-rule negation and parent-directory re-inclusion on files (`ignores()`):
   `7,200` checks
5. Globstar and trailing-slash rules on files (`ignores()`): `3,888` checks
6. Globstar and trailing-slash rules on existing on-disk directories
   (`checkIgnore()`): `594` checks
7. Basename-shortcut internal invariance (adding unreachable basename or
   inner-slash rules across `100` multi-rule sets × `20` files): `0` flips

## Results — 0 real bugs after alignment

- **File-path disagreements (`ignores()`):** `0 / 32,688`
- **Existing-directory disagreements (`checkIgnore()`):** `0 / 594`
- **Basename-shortcut flips:** `0`
- **Documented `ignores()` vs `checkIgnore()` trailing-slash directory deltas:**
  `59` (explicitly documented in `ignore` for `git status` vs `git check-ignore`
  semantics)

Two early scouting false-positive waves (default `ignorecase: true` on Linux and
leading-`:` git pathspec magic in `git check-ignore`) were traced to harness
alignment bugs and fixed; both are recorded in `FINDINGS-LOG.md`.

## Status

`ignore@7.0.17` survived the entire aligned differential suite cleanly. Retained
explicitly as a verified null result (not a universal proof of `gitignore(5)`
equivalence).

---

# Phase 3 — Symbolic Automata formal equivalence proofs (verified zero-drift sets)

**Date:** 2026-12-06
**Target:** `minimatch@10.2.6` vs `picomatch@4.0.5` over `D_posix_norm`
(`printable-ascii`, plus `full-bmp` where noted)
**Harness:** `harnesses/glob-automata-equivalence.ts` (`docs/GLOB-AUTOMATA-FRAGMENT.md`)

Unlike finite fuzzing (which can only report "no counterexample observed"),
product-automaton emptiness (`L(A) \ L(B) ∩ D = ∅` and `L(B) \ L(A) ∩ D = ∅`)
yields genuine scoped equivalence proofs across all infinitely many strings in
`D`:

## Verified equivalence proofs (0 drift across all strings in `D_posix_norm`)

1. **`minimatch` vs `picomatch` Type I direction on corpus (`matcher-faithful`, `{ posix: true }` & `{ posix: true, strictSlashes: true }`):**
   `0 / 144` corpus patterns have any Type I witness (`L(minimatch) ∩ D_posix_norm ⊆ L(picomatch)`
   proven for all 144 patterns).
2. **`matcher-faithful` full two-sided equivalence under `{ posix: true, strictSlashes: true }`:**
   `22 / 144` corpus patterns (all non-`[!`/`[ab]` trailing-`/**` patterns such as
   `a/**`, `ab/**`, `*b/**`, `?/**`, `**/*b/**`) are formally proven equivalent over
   all strings in `D_posix_norm` (`0` Type I, `0` Type II).
3. **`regex-level` full two-sided equivalence under `{ posix: true, strictSlashes: true }`:**
   `74 / 144` corpus patterns (including `[!a]`, also proven equivalent over all
   65,536 UTF-16 code units in `full-bmp` using 4 congruence minterms) are formally
   proven equivalent at the compiled-regex level on `D_posix_norm` (0 witnesses;
   distinct from runtime matcher equivalence, where `9 / 70` non-eq regex-level
   rows are live-verified and `matcher-faithful` isolates `input === glob` drift
   on those `74` rows).
4. **Targeted clean controls (`D_posix_norm`):**
   - `*.*` with `{ posix: true, strictSlashes: true, fastpaths: false }` (`matcher-faithful`):
     formally equivalent (confirming `picomatch#207` is isolated to `fastpaths`).
   - Extglobs `@(a|b)`, `?(a)`, `+(a)`, `*(a)` with `{ posix: true, strictSlashes: true }`
     (`regex-level`): formally equivalent.
   - `minimatch` internal self-audit (`Minimatch.set` vs `minimatch.makeRe`): `83 / 144`
     corpus patterns (including `[!a]`) are formally equivalent on `D_posix_norm`.
5. **Engine soundness verification:** `0` internal DFA-vs-V8 mismatches across
   `6,000+` seeded `(regex, string)` checks and `0` matcher-faithful mismatches
   across `20,000+` seeded `(pattern, path)` checks (plus multi-globstar and
   `D_ascii` regression/fuzz suites) in `test/glob-automata-equivalence.test.ts`.

## Scope limits

Every equivalence proof above is strictly scoped to the declared alphabet `Σ`,
Domain DFA `D`, option profile, and pinned versions (`minimatch@10.2.6`,
`picomatch@4.0.5`). Changing the domain (e.g., `D_posix_norm` → `D_segments`
for `[!a]` → `"."`, or enabling `includeLineTerminators: true` for `**` → `"\n"`)
or switching layers (`regex-level` → `matcher-faithful` for `[!a]` → `"[!a]"`)
provably breaks equivalence where the corresponding upstream behavior applies.

---

# Phase 4 open hunt — CIDR/IP canonical core null result log

**Date:** 2026-12-06
**Targets:** `ipaddr.js@2.5.0`, `netmask@2.1.2`, `ip-cidr@4.0.2`,
`cidr-matcher@2.1.1` (`ip6addr@0.2.5`), and `range_check@4.1.0` (`ip6@0.2.13`)
compared against the pure 32/128-bit `BigInt` strict RFC 4632/4291/5952 oracle
(`lib/ip-math-oracle.ts`), `Python 3.12.16` `ipaddress`, and `go1.24.3`
`net/netip`
**Harness:** `harnesses/cidr-ip-differential.ts` (`seed = 4040`, `221` curated
cases across 13 boundary categories + `2,000` seeded fuzzer pairs = `2,221`
total pairs / `11,105` library evaluations)

## Canonical fragments checked

1. **Curated strict RFC 4632 IPv4 & RFC 4291/5952 IPv6 baseline (`26` pairs):**
   IPv4 `/8`, `/24`, RFC 3021 `/31`, `/32` and IPv6 `/32`, `/48`, `/64`, RFC
   6164 `/127` network/interior/broadcast/neighbor boundaries.
2. **Seeded-fuzzer strict canonical core (`920` pairs):** Randomly generated
   canonical IPv4 (`/0`–`/32`) and pure-hex IPv6 (`/0`–`/128`) pairs across
   uppercase/expanded/compressed forms with canonical zero host bits and no
   zone IDs or cross-family/embedded-IPv4 edge cases.
3. **Extreme prefix boundaries (`17` curated pairs):** `/0`, `/1`, `/32`,
   `/128` across IPv4 and IPv6 (`15` canonical pairs including `0.0.0.0/0`,
   `255.255.255.255/32`, `::/0`, `::/128`, `ffff:...:ffff/128` plus `2`
   host-bit `/0` cases `10.0.0.1/0` and `2001:db8::1/0`, reaching `17/17`
   inter-library agreement; `/31`, `/64`, and `/127` are covered in item 1
   above).
4. **Three-way oracle parity (`1,515` strict non-zoned valid pairs — `1,309`
   canonical + `206` host-bit CIDRs — plus reverse invalid-input rejection
   parity across all `2,221` pairs):** Pure `BigInt` oracle vs Python `3.12.16`
   `ipaddress` vs Go `1.24.3` `net/netip` across canonical formatting (including
   RFC 5952 §5 `::ffff:a.b.c.d` and §4.2 leftmost tie-break), `isCanonicalNetwork`,
   strict/masked containment, and invalid-input rejection outside the five
   documented oracle boundaries.

## Results — 0 disagreements across canonical baseline & 3-way oracle core

- **Curated canonical core (5 npm libraries):** `26 / 26` unanimous agreement (`0` disagreements)
- **Seeded-fuzzer canonical core (5 npm libraries):** `920 / 920` unanimous agreement (`0` disagreements)
- **Combined canonical core (5 npm libraries):** `946 / 946` unanimous agreement (`0` disagreements)
- **Three-way oracle parity (`BigInt` vs Python `3.12.16` vs Go `1.24.3`):**
  - Python strict/masked parity mismatches: `0 / 1,515`
  - Go strict/masked parity mismatches: `0 / 1,515`
  - Three-way canonical formatting mismatches: `0 / 1,515`

## Status

All five npm CIDR/IP libraries agreed `100%` (`946/946`) on strictly canonical
RFC 4632 IPv4 and RFC 4291/5952 IPv6 containment, and all three independent
reference oracles achieved `0` mismatches across `1,515` strict non-zoned valid
pairs. Every drift recorded in `FINDINGS-LOG.md` and
`docs/CIDR-IP-DIFFERENTIAL-CONTRACT.md` arises strictly outside this canonical
core (embedded IPv4, `inet_aton` / leading-zero octets, zone IDs, malformed
CIDR masks, non-hex IPv6 hextets, zero-length `::`, 32-bit overflow, and
cross-family queries). Retained explicitly as a verified null baseline.

---

# Phase 5 — Symbolic Automata v2 null results (cross-runtime equivalences & unambiguous controls)

**Date:** 2026-12-08
**Targets:** `minimatch@10.2.6`, `picomatch@4.0.5`, Node.js `v22.23.5`
`path.posix.matchesGlob`, Python `3.12.16` `fnmatch`, and native V8 `RegExp`
**Harness:** `harnesses/glob-automata-v2.ts` (`docs/GLOB-AUTOMATA-V2.md`)

## Verified zero-drift & zero-ambiguity controls

1. **Node `path.posix.matchesGlob` faithful-DFA validation (`13,380` checks):**
   `runNodeMatchesGlobFidelityFuzz` compiled `240` seeded and curated POSIX glob
   patterns (`printable-ascii` and `full-bmp` scalar subsets including Unicode
   letters/digits/spaces, backslashes, extglobs, globstars, braces, and POSIX
   classes) and achieved **0 mismatches** and **0 unexpected compilation errors**
   against live `path.posix.matchesGlob`.
2. **Formally proven cross-runtime equivalences (`8` scoped proofs, `0` drift across `D`):**
   - `node-matches-glob` vs `minimatch` on `D_posix_norm` (`printable-ascii`):
     `[[:digit:]]`, `[[:alnum:]]`, `[[:xdigit:]]` (`4` congruence minterms each).
   - `node-matches-glob` vs `minimatch` on `D_posix_norm` (`full-bmp` excluding surrogates):
     `[[:alpha:]]`.
   - Direct `/^\P{Nd}$/u` vs `/^[^0-9]$/` on `D_posix_norm` (`printable-ascii`).
   - `node-matches-glob` vs Python `3.12.16` `fnmatch` on `single-segment-posix`:
     `[!a]` (no dotfile or `.`/`..` segment in domain), `a*.*`, and `a*b*c`
     (formally proving Python 3.12's suffix-invariant `(?>.*?<fixed>)` atomic
     groups preserve exact regular language equivalence on single segments).
3. **Formally proven unambiguous (`EDA = false, IDA = false`) controls (`5` proofs):**
   - `/^(a?)+b$/` — ECMAScript `RepeatMatcher` terminates zero-length
     iterations, matching simple-`ε`-path contraction (`linear-or-fast` in V8).
   - `/^(?:a|ab)*$/` — disambiguated alternation (`b` forces unique factorization).
   - `minimatch` `a*` (`/^a[^/]*?$/`), `minimatch` `a*b` (`/^a[^/]*?b$/`), and
     `picomatch` `a*` (`/^a[^/]*?$/`) — formally free of both exponential (EDA)
     and polynomial (IDA) ambiguity.
4. **Polynomial IDA without V8 blowup at `k <= 16` (`2` controls):**
   `/^a*a*b$/` and `minimatch` `a*b*c*d` exhibit formal IDA (`hasEda = false,
   hasIda = true`) while executing `linear-or-fast` in bounded `k = 4..16` V8 probes.

## Scope limits

All equivalence proofs hold strictly within the declared alphabet (`printable-ascii`
or surrogate-free `full-bmp`), Domain DFA (`D_posix_norm` or `single-segment-posix`),
and pinned runtime versions. Unambiguous classifications apply strictly to the
pure-regular fragment without lookaheads or inner/looped anchors.


---

# Phase 5 open hunt — Archive path containment & canonical baseline null result log

**Date:** 2026-12-08
**Targets:** `tar@8.1.5`, `tar-stream@3.3.0`, `yauzl@3.4.0`, `adm-zip@0.6.1`,
and `fflate@0.8.4` compared against the pure POSIX strict archive oracle
(`lib/archive-containment-oracle.ts`), `Python 3.12.16` (`tarfile` PEP 706
`filter='data'` + `zipfile`), and `go1.24.3` (`archive/tar` + `archive/zip` +
`os.Root`)
**Harness:** `harnesses/archive-path-differential.ts` (`seed = 7070`, `78`
curated cases across 12 boundary categories + `160` seeded multi-entry
archives = `238` total archives / `585` library evaluations / `1,190` isolated
sandbox runs)

## Canonical fragments checked

1. **Curated strict canonical TAR & ZIP baseline (`10` archives):**
   Single flat files, nested multi-level directories/files, empty directories and
   0-byte files, safe intra-directory relative symlinks (`dir/link -> target.txt`),
   UTF-8 paths via PAX `x` and ZIP `gpFlag 0x0800`, safe GNU LongName `>100`
   bytes, and stored + deflated ZIP members.
2. **Seeded-fuzzer strict canonical multi-entry baseline (`70` archives):**
   Randomly generated 4–5 entry TAR and ZIP trees with nested relative
   directories, multiple stored/deflated files, and disjoint relative paths.
3. **Three-way cross-runtime oracle parity (`91` canonical core archives):**
   Pure POSIX oracle vs `Python 3.12.16` (`tarfile` PEP 706 `filter='data'` and
   `zipfile` `extractall` + `open`) vs `go1.24.3` (`archive/tar` + `archive/zip`
   + `os.Root`, executed strictly offline with `GOPROXY=off`, `GOSUMDB=off`,
   `GOTOOLCHAIN=local`, `GOWORK=off`, `GODEBUG=tarinsecurepath=0,zipinsecurepath=0`).
4. **Sandbox containment invariant (`1,190` total isolated runs):**
   Every archive extraction across all 5 npm targets, Python, and Go executed
   inside per-case `outer/dest` directories under `os.tmpdir()` alongside an
   `outer/canary` sentinel file verified intact after extraction.

## Results — 0 disagreements across canonical baseline, 3-way parity, & sandbox safety

- **Curated canonical core (all applicable npm libraries):** `10 / 10` unanimous agreement (`0` disagreements)
- **Seeded-fuzzer canonical core (all applicable npm libraries):** `70 / 70` unanimous agreement (`0` disagreements)
- **Combined canonical core baseline:** `80 / 80` unanimous agreement (`0` disagreements)
- **Three-way canonical oracle parity (Pure POSIX vs Python `3.12.16` vs Go `1.24.3`):**
  - Python canonical mismatches: `0 / 91`
  - Go canonical mismatches: `0 / 91`
- **Sandbox escape / outer-canary violations:** `0 / 1,190` (`allCanariesIntact = true`)

## Status

All five npm archive libraries agreed `100%` (`80/80`) on strictly canonical
multi-entry TAR and ZIP archives, all three independent reference oracles
achieved `0/91` canonical mismatches, and zero sandbox escapes occurred across all
`1,190` isolated runs (including adversarial `../`, `/`, `\`, `C:\`, symlink
chains, and PAX/GNU overrides). Every drift recorded in `FINDINGS-LOG.md` and
`docs/ARCHIVE-PATH-CONTRACT.md` arises strictly outside this canonical baseline
(USTAR `prefix` + PAX `path` contamination, NUL bytes / `.` in `validateFileName`,
multi-entry async NUL `fs.stat` crashes, colon directory names, directory-with-size
deadlocks, PAX `g` leaks, and canonical path collisions). Retained explicitly as
a verified null baseline.
