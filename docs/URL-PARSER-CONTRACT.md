# URL parser AST differential contract

`harnesses/url-parser-differential.ts` compares URL **parsing results**, not
network behavior. It sends each input unchanged to Node's WHATWG `URL`, Node's
legacy `url.parse`, `whatwg-url@14.2.0`, Python 3 `urllib.parse.urlsplit`, and
Go `net/url.Parse`. Python and Go run as bounded, batched standard-library
probes. Missing runtimes are recorded as `unavailable`; the report never counts
them as agreement.

## Normalized result

Each parser returns `ok` and an AST with `scheme`, `userinfo`, `host`, `port`,
`path`, `query`, and `fragment`, or `error` with provenance text. The seven AST
fields are strings or `null`, except `path`, which is always a string. `null`
means absent **or present but empty** for query and fragment because some
parsers do not preserve that distinction; this deliberately loses information.
The report compares error **status**, never error wording. It does not percent
decode paths, queries, or fragments or resolve path segments after parser
invocation. `host` is the parser's hostname without brackets or port.
`userinfo` is the decoded `username[:password]` component; malformed percent
escapes retain the parser's exposed string. The normalization is intended for
field comparison, not round-trip serialization.

## Comparison scopes

The strict canonical core contains absolute ASCII `http`/`https` URLs with a
lowercase scheme and host, an explicit slash path, and no credentials, explicit
port, dot segments, percent escapes, backslashes, or empty query/fragment
delimiters. Their paths, queries, and fragments use a small ASCII token
alphabet. On this subset, the harness expects all **available** parsers to
parse successfully and agree on the normalized fields. Any rejection or field
mismatch is `strict-core-drift` for manual review; a successful match is a
retained `strict-core-agreement` null result.

Outside that core, cases are tagged by the feature introduced. A mismatch
confined to that category's expected fields is `documented-dialect` **at the
category level** because WHATWG URL parsing,
RFC-style parsers, and Node's legacy parser have different contracts for these
features; the label does not adjudicate every field difference as correct. A
case where available parsers happen to agree is `out-of-core-agreement`.
`unclassified` catches fields outside each category's expected difference set.
Neither `documented-dialect` nor `strict-core-drift` means a vulnerability or a novel
upstream defect.

| Category | Boundary exercised |
|---|---|
| `host-case`, `unicode-host` | hostname case folding and IDNA handling |
| `default-port`, `empty-path` | special-scheme port removal and slash insertion |
| `dot-segments`, `percent-encoding`, `backslash` | WHATWG special-URL path preprocessing versus RFC/legacy parsing |
| `userinfo`, `ipv6-authority` | authority parsing and serialized components |
| `empty-delimiter` | present-but-empty query/fragment delimiters |
| `opaque-scheme`, `relative-reference`, `malformed` | parser scope and rejection rules |

The strict core and each out-of-core category have curated examples. The
xorshift32 fuzzer adds seeded examples with a bounded input length and stable
IDs. Field parity counts a case once per differing field, so field totals can
exceed the number of disagreeing cases. `parserEvaluations` counts only
available parsers. JSON includes every case, per-parser AST or error, category,
classification, and differing fields; Markdown is a summary of that JSON.

## Reduction

The reducer selects the first divergent example in each eligible category and
deletes input spans while preserving that category's source feature, its URL
profile, and one named field difference among the three local JavaScript
parsers. The reduced witness is re-evaluated live. Its claim is limited to this
reducer predicate and candidate neighborhood; it is not a globally shortest
witness or a Python/Go reduction proof. Original and reduced inputs stay in
the report so a reviewer can inspect both.

## Reproduction and sources

```bash
npm ci --ignore-scripts
npm run url:diff
npm run url:diff:json
node .build/harnesses/url-parser-differential.js --seed 6060 --fuzz-count 500
```

The Go and Python adapters are optional at run time and visibly degrade if their
executables are unavailable. The implementation uses no remote oracle service.

- [WHATWG URL Standard](https://url.spec.whatwg.org/)
- [RFC 3986, URI generic syntax](https://www.rfc-editor.org/rfc/rfc3986)
- [Node WHATWG and legacy URL documentation](https://nodejs.org/api/url.html)
- [Python `urllib.parse` documentation](https://docs.python.org/3/library/urllib.parse.html)
- [Go `net/url` documentation](https://pkg.go.dev/net/url)
