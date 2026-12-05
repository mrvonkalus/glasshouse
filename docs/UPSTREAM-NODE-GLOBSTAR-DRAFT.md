# Draft upstream bug report — `nodejs/node` (NOT SUBMITTED)

> **Status:** Local draft only. Nothing has been filed on `nodejs/node`.
> Owner review is required before submitting anything upstream.

---

**Title:** `fs.glob` / `fs.globSync` matches regular files when a literal segment is followed by trailing `/**`

### Version

- Reproduced locally on: `v22.23.5` (Linux x86_64)
- Verified in upstream source on `main`: `src/glob/glob_walker.cc` (lines 1488–1496, 1629–1631) and `v22.x`: `lib/internal/fs/glob.js` (lines 404–413)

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
    console.log('path.posix.matchesGlob  :', path.posix.matchesGlob('f', 'f/**'));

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
path.posix.matchesGlob  : false
fsPromises.glob("f/**") : [ 'f' ]
withFileTypes           : [ { name: 'f', isFile: true, isDirectory: false } ]
```

### Expected output

Every pattern above should return `[]` because `f` and `d/f` are regular files,
not directories. For comparison:

- `bash -O globstar -O nullglob`: `f/**` expands to nothing when `f` is a regular file.
- Python `pathlib.Path(cwd).glob('f/**')`: `[]`.
- Node's own `path.posix.matchesGlob('f', 'f/**')`: `false`.
- Node's own `fs.globSync('f*/**')`, `fs.globSync('?(f)/**')`, `fs.globSync('**/f/**')`,
  `fs.globSync('f/')`, and `fs.globSync('f/**/')`: all `[]`.

### Root cause

Two branches interact in both the JS walker (`v22.x`, `lib/internal/fs/glob.js`)
and the native C++ walker (`main`, `src/glob/glob_walker.cc`):

1. When matching a non-final literal segment (`index != last`), the literal
   branch queues `next_index` without checking `entry_is_directory` (unlike the
   wildcard/program branch directly below it, which guards with
   `else if (entry_is_directory)`):
   - `src/glob/glob_walker.cc` lines 1629–1631 (`IsLiteral(current)` vs `kProgram` at line 1647)
   - `lib/internal/fs/glob.js` (`typeof current === 'string'` vs `typeof current === 'object'`)
   - Note that single-character bracket classes such as `[f]/**` are folded into
     a literal segment by optimization, so they hit the same path.
2. In `VisitDirectory`, the trailing-globstar branch emits `path` **before**
   checking `if (!is_directory || !MayDescend(path, pattern)) return;`:
   - `src/glob/glob_walker.cc` lines 1488–1496:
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
     above (line 1484) explicitly checks `(!p.empty() || is_directory)`, whereas
     the trailing-globstar branch omits `is_directory`.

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

(And correspondingly `isDirectory` in `lib/internal/fs/glob.js` for `v22.x`.)
