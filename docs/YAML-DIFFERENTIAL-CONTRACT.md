# YAML typed-AST differential contract

## Scope

`harnesses/yaml-differential.ts` compares five safe parser APIs on the same
bounded document corpus. It observes parser behavior at the `string`, `integer`,
`float`, `boolean`, `null`, `sequence`, `mapping`, or `error` level. A difference
is an evidence item, not an automatic defect or security finding. YAML 1.1,
YAML 1.2, and parser policy legitimately differ on implicit scalar resolution,
merge keys, and duplicate keys.

| Parser | Invocation | Configuration |
|---|---|---|
| `js-yaml@4.1.1` | `load` | default safe schema |
| `yaml@2.9.1` | `parse` | `version: '1.2'`, unique keys on, merge off |
| Python PyYAML | `safe_load` | SafeLoader implicit resolution |
| Python ruamel.yaml | `YAML(typ='safe', pure=True).load` | version 1.2, unique keys on |
| Go `gopkg.in/yaml.v3@3.0.1` | `yaml.Unmarshal` | `interface{}` result, duplicate-key errors |

The JavaScript versions are pinned in `package-lock.json`; the Go module and
checksums are pinned in `lib/oracles/yaml/`. Python package versions are reported
at run time. `ruamel.yaml` and the Go toolchain are optional. A missing runtime,
package, failed batch, or timed-out adapter is `unavailable` with a reason and
does not silently become an agreement. The report records the exact participating
parser set. In this task's full local matrix, Python used PyYAML `6.0.3` and
ruamel.yaml `0.18.16`; the Go toolchain was `go1.24.1`.

## Normalization and oracle

Each parser returns a typed node. Mapping entries are sorted by Unicode scalar
value rather than JavaScript UTF-16 code-unit order. A curated JSON baseline
case with keys `U+E000` and `U+1F600` guards this cross-runtime boundary. Mapping
keys that are not strings become `unsupported-key`; arrays keep order. Integers
and floats retain their parser API's runtime type and a canonical string value.
JavaScript numbers outside the safe-integer range become `unsafe-number`. NaN
and infinities have explicit float spellings. Recursive aliases become `cycle`.
Parser exceptions
become `parse-error` for comparison, with the original first error line retained
beside the node. Equality compares canonical typed nodes recursively, independent
of JSON object member order. A parser equivalence partition such as `0,0,1,0,0`
means the third parser produced a different normalized result from the other
four; it does not designate the third parser as wrong.

There is one adjudicated null baseline: ten curated documents are valid JSON
texts with safely representable scalars, arrays, and string-keyed objects. The
independent `JSON.parse` result is normalized to the same typed AST and compared
with every available parser. This is a tested strict JSON **subset**, not a claim
about every JSON document or every YAML-compliant parser. The baseline must remain
zero mismatches. No normative oracle is asserted for the YAML-specific cases.

## Corpus and classifications

The default seed is `20261208`. The corpus has 28 curated cases, including the
ten JSON baseline cases, plus 144 deterministic generated cases. Every sixth
generated case is also a strict JSON document, so the default run checks 34
JSON-subset inputs. The generator varies keys, values, and ordering within five
documented surfaces: scalar
coercion (`no`, `off`, `010`, `0o10`, `1:20`, `1_000`, `.nan`); `<<` merge-key
precedence; duplicate keys; anchor/alias shadowing; and literal/folded blocks,
BOM, or tabs. Cases are limited to 4,096 characters, at most 1,000 per run.

Every case is classified from live normalized decisions. `agreement` requires
all available parser nodes to match. `baseline-disagreement` is reserved for a
JSON subset mismatch. Other classes name the surface that produced a split:
`scalar-coercion-drift`, `merge-key-drift`, `duplicate-key-drift`, `alias-drift`,
and `formatting-drift`. This taxonomy does not infer root cause from output
alone. The JSON report retains every case, parser decision, raw error line,
classification, and equivalence partition.

For one representative case per nonempty drift class, the reducer tries line
and field deletion, scalar unwrapping, shortening top-level keys and anchors,
and removing flow-map fields. It accepts only a shorter candidate that retains
the original tested surface and parser equivalence partition. `oneMinimal=true`
means no shorter candidate in this reducer's candidate neighborhood retains
those predicates; it is not a globally shortest YAML document.

## Reproduce

```sh
npm ci --ignore-scripts
npm run yaml:diff
npm run yaml:diff:json
node .build/harnesses/yaml-differential.js --seed 20261208 --fuzz-count 0
npm run typecheck
npm test
```

Set `YAML_PYTHON` or `YAML_GO` to a Python or Go executable to select an
installed runtime. `--skip-external` runs only the two pinned JavaScript
parsers, recording the other three as unavailable. Python and Go execute in
bounded batches through argument arrays without a shell; input length, time,
and output size are capped. The Go module may need the configured Go module
proxy on its first run. The harness does not install Python packages or Go
itself.

For a reproducible five-parser local matrix when Python 3.12 and Go 1.24 are
installed:

```sh
python3 -m venv .venv
.venv/bin/pip install 'PyYAML==6.0.3' 'ruamel.yaml==0.18.16'
YAML_PYTHON=.venv/bin/python npm run yaml:diff
```

If `go` is outside `PATH`, also set `YAML_GO` to its executable path. The
`.venv/` directory is ignored by Git.

With all five parsers available in the local run above, the default 172 cases
yielded `34/34` JSON baseline agreement, 63 all-parser agreements, 31 scalar
coercion splits, 26 merge-key splits, 26 duplicate-key splits, 25 alias splits,
and one formatting split. Counts are generated by the report at run time and
will change if the participating parser set or versions change. The minimized
`no` and `<<` witnesses demonstrate dialect and policy differences; no
unreported upstream defect or exploitable vulnerability is claimed.
