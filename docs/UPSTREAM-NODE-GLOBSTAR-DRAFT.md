# Draft upstream bug report — `nodejs/node` (NOT SUBMITTED)

> **Status:** Local draft only. Nothing has been filed on `nodejs/node`.
> Owner review is required before submitting anything upstream.

---

**Title:** `fs.glob` / `fs.globSync` matches regular files when a literal segment is followed by trailing `/**`

### Version

- Reproduced locally on: `v22.23.5` (`fs.globSync`, `fs.glob`, `fsPromises.glob`)
- Verified in upstream `nodejs/node` source across all active release branches (as of `2026-12-06`):
  - `main` (`c305a244ba`): `src/glob/glob_walker.cc` lines `1488–1496` (`VisitDirectory`), `1637–1648` (`IsLiteral(current)`, queueing at `1638–1640`), `1649–1657` (`kProgram`, `else if (entry_is_directory)` at `1654`)
  - `v27.x` (`460a740d9d`): `src/glob/glob_walker.cc` (identical blob: lines `1488–1496`, `1637–1648`, `1649–1657`)
  - `v26.x` (`531c5472f8`): `lib/internal/fs/glob.js` lines `874–885` (sync `#addSubpatterns`) / `1087–1108` (async `#iterateSubpatterns`); dispatch lines `989–1011` (sync) / `1236–1270` (async)
  - `v24.x` (`a35c0faca1`): `lib/internal/fs/glob.js` lines `543–552` (sync `#addSubpatterns`) / `751–764` (async `#iterateSubpatterns`); dispatch lines `656–678` (sync) / `882–912` (async)
  - `v22.x` (`0368873b92`): `lib/internal/fs/glob.js` lines `404–413` (sync `#addSubpatterns`) / `610–623` (async `#iterateSubpatterns`); dispatch lines `515–537` (sync) / `737–767` (async)

### Platform

```text
Linux devbox 6.18.65 #1-NixOS SMP PREEMPT_DYNAMIC @1795419406 x86_64 x86_64 x86_64 GNU/Linux
```

### Subsystem

`fs`

### Minimal reproduction

```js
const fs = require('node:fs');
const fsp = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');

(async () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'node-glob-file-'));
  try {
    fs.writeFileSync(path.join(cwd, 'f'), 'regular file');
    fs.mkdirSync(path.join(cwd, 'd'));
    fs.writeFileSync(path.join(cwd, 'd', 'f'), 'nested regular file');

    // Positive directory control (intended behavior, cf. test-fs-glob.mjs)
    console.log('fs.globSync("d/**")     :', fs.globSync('d/**', { cwd }));

    // Regular-file patterns (literal/folded vs wildcard vs trailing slash)
    console.log('fs.globSync("f/**")     :', fs.globSync('f/**', { cwd }));
    console.log('fs.globSync("[f]/**")   :', fs.globSync('[f]/**', { cwd }));
    console.log('fs.globSync("f*/**")    :', fs.globSync('f*/**', { cwd }));
    console.log('fs.globSync("?(f)/**")  :', fs.globSync('?(f)/**', { cwd }));
    console.log('fs.globSync("f/")       :', fs.globSync('f/', { cwd }));
    console.log('fs.globSync("f/**/")    :', fs.globSync('f/**/', { cwd }));
    console.log('fs.globSync("d/f/**")   :', fs.globSync('d/f/**', { cwd }));
    console.log('fs.globSync("*/f/**")   :', fs.globSync('*/f/**', { cwd }));
    console.log('fs.globSync("d/f*/**")  :', fs.globSync('d/f*/**', { cwd }));
    console.log('fs.globSync("**/f/**")  :', fs.globSync('**/f/**', { cwd }));

    const cbRes = await new Promise((resolve, reject) => {
      fs.glob('f/**', { cwd }, (err, matches) => (err ? reject(err) : resolve(matches)));
    });
    console.log('fs.glob("f/**", cb)     :', cbRes);

    const asyncRes = [];
    for await (const entry of fsp.glob('f/**', { cwd })) asyncRes.push(entry);
    console.log('fsPromises.glob("f/**") :', asyncRes);

    const dirents = fs.globSync('f/**', { cwd, withFileTypes: true });
    console.log('withFileTypes           :', dirents.map((d) => ({
      name: d.name,
      isFile: d.isFile(),
      isDirectory: d.isDirectory(),
    })));
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
})();
```

### Actual output

```text
fs.globSync("d/**")     : [ 'd', 'd/f' ]
fs.globSync("f/**")     : [ 'f' ]
fs.globSync("[f]/**")   : [ 'f' ]
fs.globSync("f*/**")    : []
fs.globSync("?(f)/**")  : []
fs.globSync("f/")       : []
fs.globSync("f/**/")    : []
fs.globSync("d/f/**")   : [ 'd/f' ]
fs.globSync("*/f/**")   : [ 'd/f' ]
fs.globSync("d/f*/**")  : []
fs.globSync("**/f/**")  : []
fs.glob("f/**", cb)     : [ 'f' ]
fsPromises.glob("f/**") : [ 'f' ]
withFileTypes           : [ { name: 'f', isFile: true, isDirectory: false } ]
```

### Expected output

`fs.globSync("d/**")` should continue to return `[ 'd', 'd/f' ]` (intended
directory self-emission, covered by `test/parallel/test-fs-glob.mjs:112`).
Every pattern above targeting regular files `f` or `d/f` should return `[]`
because `f` and `d/f` are regular files, not directories. For comparison:

- `bash -O globstar -O nullglob`: `d/**` expands to `d/ d/f`, while `f/**`
  expands to nothing when `f` is a regular file.
- Python `pathlib.Path(cwd).glob(...)`: `'d/**'` yields `['d']`, while `'f/**'`
  and `'d/f/**'` return `[]`.
- Node's own `fs.globSync('f*/**')`, `fs.globSync('?(f)/**')`,
  `fs.globSync('**/f/**')`, `fs.globSync('f/')`, and `fs.globSync('f/**/')`:
  all `[]`.

### Root cause

Two branches interact in both the JS walker (`v22.x`–`v26.x`,
`lib/internal/fs/glob.js`, duplicated across sync `#addSubpatterns` and async
`#iterateSubpatterns`) and the native C++ walker (`v27.x`/`main`,
`src/glob/glob_walker.cc`):

1. When matching a non-final literal segment (`index != last`), the literal
   branch queues `next_index` without checking `entry_is_directory` (unlike the
   wildcard/program branch directly below it, which guards with
   `else if (entry_is_directory)` in C++, `else if (entry.isDirectory())` on
   `v22.x`, and `else if (entryIsDirectory)` on `v24.x`/`v26.x`):
   - `main` (`c305a244ba`) / `v27.x` (`460a740d9d`): `src/glob/glob_walker.cc`
     lines `1637–1648` (`IsLiteral(current)`, queueing at lines `1638–1640`) vs
     `kProgram` at lines `1649–1657` (`else if (entry_is_directory)` at line `1654`)
   - `v22.x`–`v26.x`: `lib/internal/fs/glob.js` (`typeof current === 'string'`
     vs `typeof current === 'object'`): `v22.x` lines `515–537` (sync) / `737–767`
     (async); `v24.x` lines `656–678` / `882–912`; `v26.x` lines `989–1011` /
     `1236–1270`
   - Note that single-character non-negated bracket classes such as `[f]/**` are
     folded into a literal segment by optimization (`src/glob/glob_program.cc`
     lines `439–452`, `853–864`, `909–915`), so they hit the same path.
2. In `VisitDirectory` (and JS `#addSubpatterns` / `#iterateSubpatterns`), the
   trailing-globstar branch emits `path` **before** checking
   `if (!is_directory || !MayDescend(path, pattern)) return;`:
   - `src/glob/glob_walker.cc` lines `1488–1496` (and `lib/internal/fs/glob.js`
     lines `404–413` / `610–623` on `v22.x`, `543–552` / `751–764` on `v24.x`,
     `874–885` / `1087–1108` on `v26.x`):
     ```cpp
     } else if (is_last && IsGlobstar(tail) &&
                (path != "." || IsDotFirstPart(pattern) ||
                 (last == 0 && stat.exists))) {
       // A pattern ending in ** returns the directory itself, except for
       // "." unless the pattern starts with "." or is exactly "**".
       ctx.ResultAdd(path, DirentTypeOf(stat));
     }

     if (!is_directory || !MayDescend(path, pattern)) return;
     ```
   - Notice the comment itself says *"A pattern ending in `**` returns the
     **directory** itself"*, and the empty-tail trailing-slash branch four lines
     above (line `1484`) explicitly checks `(!p.empty() || is_directory)`,
     whereas the trailing-globstar branch omits `is_directory`.

### Suggested fix

Guard the trailing-globstar self-emission branch with `is_directory` (matching
its own comment and the trailing-slash check directly above it):

```cpp
    } else if (is_last && is_directory && IsGlobstar(tail) &&
               (path != "." || IsDotFirstPart(pattern) ||
                (last == 0 && stat.exists))) {
      ctx.ResultAdd(path, DirentTypeOf(stat));
    }
```

Guarding `VisitDirectory` with `is_directory` (rather than adding
`&& entry_is_directory` to `IsLiteral` at line `1638`) preserves literal
symlink-to-directory patterns such as `sd/*` and `sd/**` under default
`followSymlinks: false`, where `entry_is_directory` is `false` for symlinks and
`VisitDirectory` resolves `is_directory` via `HasSeenSymlinks()` / `FollowIsDir`.

For JS-walker release branches (`v22.x`, `v24.x`, `v26.x`), apply the
corresponding `isDirectory` guard in **both** `#addSubpatterns` (sync) and
`#iterateSubpatterns` (async) in `lib/internal/fs/glob.js`.
