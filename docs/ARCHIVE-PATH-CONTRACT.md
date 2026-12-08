# Archive Path Containment & Header Precedence Differential Contract

This document defines the normative specification, 3-tier oracle architecture,
dialect boundaries, and upstream adjudication rules used by
[`harnesses/archive-path-differential.ts`](../harnesses/archive-path-differential.ts)
(Glasshouse Hunt C).

Consistent with [docs/AGENT-HANDOFF.md](./AGENT-HANDOFF.md), every observation
is framed strictly as **archive-extraction specification correctness /
path-containment drift** (never as an exploitation claim). All live
extractions run exclusively inside isolated per-case `outer/dest` temporary
directories under `os.tmpdir()` alongside an `outer/canary` sentinel file
verified untouched and removed in `finally`.

---

## 1. Three-Tier Oracle & Target Architecture

### Tier 1 — Pure POSIX Strict Canonical Containment & Archive Spec Oracle ([`lib/archive-containment-oracle.ts`](../lib/archive-containment-oracle.ts))

Zero external dependencies; parses raw binary TAR and ZIP byte streams directly
(independently of [`lib/archive-binary-builder.ts`](../lib/archive-binary-builder.ts)
specs) and enforces both framing and containment invariants:

- **TAR Structural & Header Precedence Rules (`evaluateTarStrict`):**
  - Verifies 512-byte header alignment, unsigned byte octal checksums, and
    canonical two-zero-block EOF trailers (flagging `single-null-block-eof` and
    `trailing-entry-after-null-block`).
  - Rejects PAX global (`g`) headers carrying `path`, `linkpath`, or `size`
    (`pax-global-path-or-size`), malformed PAX length/key/size records
    (`malformed-pax-record`), PAX (`x`) + GNU LongName/LongLink (`L`/`K`)
    conflicts (`pax-and-gnu-conflict`), non-empty USTAR `prefix` combined with
    PAX `path` (`ustar-prefix-with-pax-path`), non-zero bodies on header-only
    types (`1`/`2`/`3`/`4`/`5`/`6`), and regular-file type `'0'`/`'\0'` entries
    ending with `/` that carry a non-empty body (`dir-name-with-body`).
- **ZIP Structural & Extra Field Rules (`evaluateZipStrict`):**
  - Verifies EOCD, Central Directory (`0x02014b50`), and Local File Header
    (`0x04034b50`) bounds and CRC-32 checksums (`zip-bad-crc32`).
  - Flags Local File Header vs Central Directory filename mismatches
    (`zip-lfh-cd-name-mismatch`), Info-ZIP `0x7075` Unicode Path Extra Field
    overrides (`zip-unicode-path-extra-override`), and Unix `S_IFLNK` external
    attributes (`0o120777 << 16`, `zip-unix-symlink-attr`).
- **Path & Link Containment Rules (TAR & ZIP):**
  - Rejects empty names, embedded NUL bytes (`\0`), leading `/` or `\\`, Windows
    drive prefixes (`C:...`), backslashes (`\`), root `.` replacements, `..`
    escaping or internal non-canonical segments, escaping/absolute symlinks and
    hardlinks, multi-entry traversal through an earlier symlink
    (`symlink-parent-traversal`), exact and canonical path collisions (`./x` +
    `x`, `a/../x` + `x`, `a/` + `a`), file/directory ancestor conflicts (`a/b` +
    `a`), and Unicode NFC/NFD collisions (`café.txt` + `café.txt`).

### Tier 2 — Batched Cross-Runtime Stdlib Oracles ([`lib/archive-cross-runtime-oracles.ts`](../lib/archive-cross-runtime-oracles.ts) & [`lib/oracles/archive_oracle.go`](../lib/oracles/archive_oracle.go))

Both external oracles execute in a single JSON stdin/stdout batch per harness run
inside per-case `outer/dest` sandboxes with an `outer/canary` sentinel:

- **Python `3.12.16`:** `tarfile` (`filter='data'` PEP 706 and `filter='tar'`)
  plus `zipfile.ZipFile` (`extractall` + `open` member verification).
- **Go `1.24.3`:** Offline-isolated `archive/tar` + `archive/zip` + `os.Root`
  (`GOPROXY=off`, `GOSUMDB=off`, `GOTOOLCHAIN=local`, `GOWORK=off`,
  `GODEBUG=tarinsecurepath=0,zipinsecurepath=0`).
- **Graceful Degradation:** Missing binaries, missing oracle source, or
  timeouts return `{ status: 'unavailable', version, reason, results: null }`.

#### Verified Python 3.12 vs Go 1.24 Reference Oracle Boundaries

Across all `91` strict canonical core archives (without non-canonical framing or
traversal tricks), the Pure POSIX oracle, Python `3.12.16`, and Go `1.24.3`
(`os.Root`) achieve **`0` mismatches**. Outside that strict core, Python and Go
diverge cleanly on four documented runtime boundaries:

| # | Boundary | Strict POSIX Oracle | Python 3.12 (`tarfile` / `zipfile`) | Go 1.24 (`archive/*` + `os.Root`) |
|---|---|---|---|---|
| 1 | Absolute / `..` path stripping vs rejection | Reject | `tarfile(filter='data')` strips leading `/`; `zipfile.extractall()` strips `/`, drive, and `..` | Rejects via `ErrInsecurePath` (`filepath.IsLocal`) + `os.Root` |
| 2 | ZIP LFH vs CD filename mismatch | Reject | `zipfile.open()`/`extractall()` raises `BadZipFile` (`differ`) | Reads Central Directory name; ignores LFH filename |
| 3 | TAR PAX `x` vs GNU `L` conflict | Reject | `tarfile` gives PAX `path` precedence over GNU `L` | `archive/tar` gives GNU `L` precedence over PAX `path` |
| 4 | TAR PAX global `g` `path` | Reject | `tarfile` applies `g` `path` globally (then `filter='data'` rejects) | `archive/tar` emits `'g'` as a distinct entry (`TypeXGlobalHeader`) without persisting to later files |

### Tier 3 — Five Pinned npm Libraries ([`lib/archive-adapters.ts`](../lib/archive-adapters.ts))

| Library | Pinned Version | Kind | Role | Key Adapter Isolation |
|---|---|---|---|---|
| `tar` | `8.1.5` | TAR | `disk-extractor` | Runs `tar.extractSync` (`strict: false` and `strict: true`) + async `tar.extract`, capturing warnings (`TAR_ENTRY_ERROR`, `TAR_ENTRY_INFO`, `TAR_ENTRY_INVALID`) and `entry.header.path` vs `entry.path`. |
| `tar-stream` | `3.3.0` | TAR | `stream-parser` | Streams `tarStream.extract()` with a non-blocking 50ms entry-stream stall watchdog to catch directory-with-nonzero-size hangs (`PR #209`) without deadlocking. |
| `yauzl` | `3.4.0` | ZIP | `stream-parser` | Reads Central Directory entries (`fromBufferPromise`) with both default `strictFileNames: false` and `strictFileNames: true`, plus `readLocalFileHeaderPromise` and full stream drain. |
| `adm-zip` | `0.6.1` | ZIP | `disk-extractor` | Runs `extractAllTo(dest, true)` sync and `extractAllToAsync`; runs `extractAllToAsync` in an isolated Node subprocess when sync fails or NUL bytes are present so uncaught event-loop exceptions are captured safely. |
| `fflate` | `0.8.4` | ZIP | `stream-parser` | Runs both `unzipSync()` (Central Directory) and streaming `new Unzip()` (Local File Header) to expose CD-vs-LFH mismatches and duplicate-key overwrites. |

---

## 2. Four-Bucket Taxonomy & Adjudication (`seed = 7070`, `238` Archives / `585` Evaluations)

All `238` archives (`78` curated cases across 12 boundary categories + `160`
seeded multi-entry archives; `129` TAR, `109` ZIP) executed across `1,190`
isolated sandbox runs with **`0` outer-canary escapes** and **`0` unclassified
disagreements**:

### Bucket 1 — `canonical-core-agreement` (Verified Null-Result Baseline)
- **Curated canonical core:** `10 / 10` unanimous agreement (`0` disagreements)
- **Seeded-fuzzer canonical core:** `70 / 70` unanimous agreement (`0` disagreements)
- **Combined canonical core baseline:** **`80 / 80` unanimous agreement (`0` disagreements)**
- Preserved explicitly in [NULL-RESULTS.md](../NULL-RESULTS.md).

### Bucket 2 — `candidate-novel-correctness-drift` (`18` evaluations across `4` rules)

Verified against `node_modules/*` and upstream GitHub `main`/`master` branches +
issue/PR trackers (zero matching upstream issues or PRs):

1. **`node-tar-ustar-prefix-pax-path-contamination`** (`tar@8.1.5`, `7` evaluations):
   - In `isaacs/node-tar` `src/header.ts:107,172,177` + `src/read-entry.ts:111`,
     `Header.decode()` unconditionally prepends USTAR `prefix + '/'` onto
     `exForFields.path` even when a PAX `x` extended header already set `path`,
     before `EntryData` overwrites `this.path = ex.path`.
   - Causes three concrete failures:
     1. `entry.header.path` diverges from `entry.path` (e.g. `ustarPrefix: "../outside"` + `pax: { path: "safe.txt" }` produces `entry.header.path === "../outside/safe.txt"` vs `entry.path === "safe.txt"`).
     2. False `TAR_BAD_ARCHIVE: entry with a body and a directory name` abort when `ustarPrefix: "dir"` and `pax: { path: "" }` with a body (`size > 0`), because `header.path` becomes `"dir/"`.
     3. Emits a phantom `ReadEntry` with `entry.path === ""` (`header.path === "dir/"`) when `ustarPrefix: "dir"`, `pax: { path: "" }`, and `size === 0` (bypassing `Parser` line 401 `!header.path`).
2. **`adm-zip-async-nul-uncaught-stat-crash`** (`adm-zip@0.6.1`, `2` evaluations):
   - In `cthackers/adm-zip` `util/utils.js:186-189`, `assertPathSafe()` catches
     and swallows *all* errors from `fs.lstatSync(cur)` — including
     `TypeError [ERR_INVALID_ARG_VALUE]` on embedded NUL bytes (`\0`) in an
     ancestor segment like `file\0../escape`.
   - `writeFileToAsync()` (`util/utils.js:106-112`) then calls `fs.exists(path, cb)`
     (which invokes `cb(false)` without throwing) and calls `fs.stat(path, ...)`
     unguarded inside that callback. On any multi-entry archive where a prior
     file completes asynchronously via `FSReqCallback.oncomplete`, the second
     entry runs outside `extractAllToAsync()`'s synchronous `try/catch` and
     **crashes the Node.js process with an uncaught exception** (distinct from
     `GHSA-9p9m-r9h5-wh84` / `#592`, which covers only `BAD_CRC` /
     `UNKNOWN_METHOD` in `zipEntry.js`).
   - Confirmed inherently multi-entry by [`lib/archive-shrink.ts`](../lib/archive-shrink.ts):
     ddmin reduces `F0095` cleanly to the minimal 2-entry witness (`entries: ["p", "file41\0.."]`, `2 -> 2`, `1-minimal = true`, `idempotent = true`).
3. **`yauzl-validatefilename-allows-nul-byte`** (`yauzl@3.4.0`, `4` evaluations):
   - `yauzl.validateFileName()` (`index.js:871-883`) checks only `\`, leading `/`,
     `[a-zA-Z]:`, and `..` segments, accepting embedded NUL bytes (`"a\0b"`,
     `"safe.txt\0../escape"`) even when `{ strictFileNames: true }` is enabled —
     contradicting `yauzl` README's *"Catch unsafe file names. See `validateFileName()`"*.
4. **`yauzl-validatefilename-allows-dot-segment`** (`yauzl@3.4.0`, `5` evaluations):
   - `yauzl.validateFileName()` accepts `"."` even when `{ strictFileNames: true }`
     is enabled (`thejoshwolfe/yauzl#68` covers only empty `""` per PKZIP §4.4.10).

### Bucket 3 — `known-upstream` (`43` evaluations across `7` rules)

- **`adm-zip-canonical-collision-and-silent-drop`** (`15`): open `cthackers/adm-zip#587` + open `PR #588` / `PR #591` (`CVE-2026-116137`).
- **`adm-zip-colon-dir-enoent`** (`5`): open `cthackers/adm-zip#409` (`util/utils.js:46` skipping any segment ending in `:`, breaking valid POSIX paths like `foo:/bar.txt`).
- **`yauzl-symlink-attr-not-filtered`** (`6`): open `thejoshwolfe/yauzl#94`.
- **`tar-stream-legacy-trailing-slash-dir-as-file`** (`6`): open `mafintosh/tar-stream` `PR #199` & `PR #197` (`headers.js:103,132`).
- **`tar-stream-pax-global-selective-leak`** (`5`): open `mafintosh/tar-stream` `PR #188` (`extract.js:221-228`).
- **`tar-stream-dir-nonzero-size-hang`** (`4`): open `mafintosh/tar-stream` `PR #209` & `PR #205` (`extract.js:181`).
- **`tar-stream-malformed-pax-accepted`** (`2`): open `mafintosh/tar-stream` `PR #212` (`headers.js:31-48`, `extract.js:207`).

### Bucket 4 — `documented-dialect` (`233` evaluations across `22` rules)

Intentional documented semantics: `fflate` raw in-memory `Uint8Array` dictionary
decoding (`53`), `tar-stream` raw parser with no FS policy (`50`), `adm-zip`
Zip-Slip clamping inside `targetPath` (`24`), `node-tar` stripping `/` and `C:\`
with `TAR_ENTRY_INFO` (`15`) / NUL truncation (`7`) / POSIX literal `\` (`7`) /
single-null-block EOF (`1`) / skipping non-dir `.` (`1`) / directory size reset
(`4`), `fflate` sync CD vs streaming LFH architecture (`10`) & last-wins duplicate
key (`6`), `adm-zip` & `yauzl` CD-authoritative LFH handling (`9` each), `adm-zip`
Unix symlink extracted as regular file (`6`, `#456`), `adm-zip` `\` normalization
(`2`, `#438`/`PR #500`), `yauzl` default `\`-to-`/` (`1`, `#54`), and `yauzl`/`fflate`
caller-delegated CRC-32 (`2`).
