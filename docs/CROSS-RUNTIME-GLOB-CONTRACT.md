# Cross-runtime glob and `.gitignore` normalization contract

This document defines the input domain, option alignment, and adjudication rules
used by `harnesses/glob-cross-runtime.ts` and `harnesses/gitignore-differential.ts`
(Stage 4 of `docs/DEMO-SPRINT.md`).

Every cross-runtime comparison separates **documented dialect differences** from
**defects** before reporting counts.

---

## 1. String-level glob differential (`harnesses/glob-cross-runtime.ts`)

### Subjects compared

| Subject | Invocation | Platform / mode |
|---|---|---|
| Node.js built-in | `path.posix.matchesGlob(candidatePath, pattern)` | POSIX (`node:path`, available Node >= 20.17 / 22.5) |
| `minimatch@10.2.6` | `minimatch(candidatePath, pattern, { nonegate: true })` | POSIX, leading-`!` pattern negation disabled to match `path.matchesGlob` |
| `picomatch@4.0.5` | `picomatch(pattern, { posix: true, nonegate: true })(candidatePath)` | POSIX bracket mode enabled (isolates non-`[!]` drift) |
| Python 3 `fnmatch` | `fnmatch.fnmatchcase(candidatePath, pattern)` | Single-segment pairs only (see below) |
| Python 3 `pathlib` | `PurePosixPath(candidatePath).match(pattern)` | Same-depth pairs only (see below) |

### Normalized input domain

- POSIX relative paths made of 1–3 non-empty segments joined by `/`.
- No leading `/`, no trailing `/`, no empty segments (`//`).
- Core glob fragment: literals, `*`, `?`, `[ab]`, `[!a]`, `[^a]`, `[a-b]`,
  `[]a]`, `[!]]`, `[a-]`, `[-a]`, `a.b`, `*.*`.

### Explicit dialect boundaries (NOT claimed as defects)

1. **Slash handling in Python `fnmatch.fnmatchcase`:** `fnmatch` does not treat
   `/` as a path separator (`*` crosses `/`). It is therefore compared only on
   single-segment pattern/path pairs (`!pattern.includes('/') && !path.includes('/')`).
2. **Right-anchoring in Python `PurePosixPath.match`:** Relative patterns in
   Python 3.12 `PurePosixPath.match` match from the right (`PurePosixPath('a/b').match('b') === true`).
   It is therefore compared only on same-depth pattern/path pairs
   (`pattern.split('/').length === path.split('/').length`).
3. **Backslash separator in Node `path.posix.matchesGlob`:** Node's `doc/api/fs.md`
   (*Glob patterns -> Path separators*) explicitly documents that a backslash in
   a pattern is always treated as a path separator and never as an escape
   character on every platform (`windowsPathsNoEscape: true`). Thus
   `path.posix.matchesGlob('a/b', 'a\\b') === true` and
   `path.posix.matchesGlob('a\\b', 'a\\b') === false` are documented Node dialect
   behavior, not a bug.
4. **Leading `!` negation:** `path.matchesGlob` disables leading-`!` pattern
   negation (`nonegate: true`). Both `minimatch` and `picomatch` are run with
   `{ nonegate: true }` so leading-`!` negation does not confound character-class
   or wildcard comparisons.
5. **Case sensitivity on macOS/Windows:** Node's `path.matchesGlob` sets
   `nocase: isMacOS || isWindows`. The generated core corpus uses lowercase
   segments so Linux, macOS, and Windows comparisons remain deterministic.

### Observed semantic drift classes

| Class | Meaning | Classification |
|---|---|---|
| `python-caret-literal` | `[^a]` negates in Node / `minimatch` / `picomatch`, while Python `fnmatch` / `pathlib` compiles `[^a]` to `(?s:[\^a])\Z` (literal `^` or `a`, negating only with `[!a]`) | Cross-runtime semantic drift (mirror image of picomatch `[!a]`) |
| `python-dotfile-default` | Python `fnmatch` / `pathlib` match leading-dot segments (`.a`) under `*`, `?`, `[!b]`, while Node / `minimatch` / `picomatch` gate dotfiles by default | Documented default difference |
| `picomatch-fastpath-trailing-dot` | `picomatch('*.*', { posix: true })('a.')` returns `false` while `fastpaths: false`, Node, `minimatch`, and Python return `true` | Known open defect ([picomatch#207](https://github.com/micromatch/picomatch/issues/207)) |
| Node POSIX-class `SyntaxError` probe | `path.posix.matchesGlob('a-', '[[:alpha:]]-')` throws `SyntaxError: Invalid escape` under `/u` on Node 22.23.5 | Known defect, fixed on newer Node ([nodejs/node#67322](https://github.com/nodejs/node/issues/67322)) |

### Shared convergence fragment

Excluding `[^...]` caret classes, leading-dot path segments, and picomatch's
`*.*` trailing-dot fastpath defect, all four subjects (`path.posix.matchesGlob`,
`minimatch`, `picomatch({ posix: true })`, and Python `PurePosixPath.match` /
`fnmatchcase`) converge `100%` across the generated core corpus.

---

## 2. Filesystem glob soundness (`fs.globSync`, Node >= 22.0.0)

### Availability provenance

`fs.globSync` was added in Node.js `v22.0.0` and is absent on Node `20.x`.
When `typeof fs.globSync !== 'function'`, the harness records explicit
`status: 'unavailable'` provenance rather than failing or faking results.

### Invariants checked on a deterministic fixture tree

1. **Trailing-`/**` regular-file soundness:** On a fixture tree containing
   regular files (`f`, `fa`, `d/f`, `.hf`) and directories (`d`, `d/sub`, `.hd`),
   a pattern ending in `/**` whose prefix names a regular file must not emit
   that regular file when `path.posix.matchesGlob(entry, pattern) === false`.
   - **Observed defect (unfiled candidate novel defect):** `fs.globSync('f/**')`
     and `fsPromises.glob('f/**')` emit `['f']` (with `Dirent.isFile() === true`,
     `isDirectory() === false`), contradicting `fs.globSync('f*/**')` (`[]`),
     `fs.globSync('?(f)/**')` (`[]`), `fs.globSync('**/f/**')` (`[]`),
     `fs.globSync('f/')` (`[]`), `fs.globSync('f/**/')` (`[]`),
     `path.posix.matchesGlob('f', 'f/**')` (`false`), `bash -O globstar`, and
     Python `pathlib.Path.glob('f/**')` (`[]`).
   - **Root cause verified in upstream source:** In both Node `v22.x`
     (`lib/internal/fs/glob.js` lines 404–413 sync / 610–623 async) and Node `main`
     (`src/glob/glob_walker.cc` lines 1488–1496 and 1637–1648), literal-segment
     dispatch queues the next index without checking `is_directory`, and
     `VisitDirectory` emits `path` for a trailing globstar **before** checking
     `if (!is_directory ...)`—even though the inline comment explicitly states
     *"A pattern ending in `**` returns the directory itself."*
2. **Trailing-`/` non-directory soundness:** A pattern ending in `/` must not
   emit regular files, symlinks to regular files (`sym_f`), or dangling symlinks
   (`broken`).
   - **Observed behavior:** Regular files pass (`0` violations), while
     non-directory symlinks (`sym_f/`, `broken/`, `./**/`) are emitted under
     default `followSymlinks: false` because `VisitDirectory` treats unvisited
     symlinks as directories without checking target type (related to closed
     `NOT_PLANNED` [nodejs/node#67575](https://github.com/nodejs/node/issues/67575)).

---

## 3. `.gitignore` differential (`harnesses/gitignore-differential.ts`)

### Subjects compared

- Ground-truth oracle: `git check-ignore --no-index --stdin -z` inside an
  isolated temporary git repository with `core.ignorecase = false`.
- Subject under test: `ignore@7.0.17` constructed with `{ ignorecase: false }`.

### Explicit alignment and pitfalls caught during scouting

1. **Case-sensitivity alignment:** `ignore` defaults to `{ ignorecase: true }`
   for cross-platform macOS/Windows ergonomics, whereas Linux `git` defaults to
   `core.ignorecase = false`. Aligning both to case-sensitive mode eliminated
   all case-folding false positives.
2. **Git pathspec magic on leading `:`:** `git check-ignore` interprets paths
   starting with `:` (such as `:` or `:]`) as git pathspec magic signatures and
   does not support `--literal-pathspecs`. Candidate filenames in the corpus
   therefore exclude leading `:` (testing colons in non-leading positions like
   `x:` and `x:]` instead).
3. **Directory trailing-slash mode (`ignores()` vs `checkIgnore()`):** `ignore`
   explicitly documents that `.ignores('d/')` models `git status` traversal
   (`d/*` and `d/**` ignore contents under `d`, not `d/` itself), while
   `.checkIgnore('d/')` models `git check-ignore` on a literal trailing-slash
   directory path. The harness tests regular files against `.ignores()` and
   existing on-disk directories against `.checkIgnore()`.

### Claim boundaries

- Every count, witness, and null result applies to the pinned runtime/package
  versions and deterministic generated corpora.
- Zero disagreements in `harnesses/gitignore-differential.ts` is an empirical
  null result over the generated suite, not a universal proof of `gitignore(5)`
  equivalence.
- None of the findings here are claimed as security vulnerabilities.
