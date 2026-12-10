# Glasshouse local application architecture

## Purpose

Turn Glasshouse into a local differential-testing workbench without weakening
the deterministic command-line harnesses that make its evidence reproducible.
The interface is a second presentation layer over one typed result model, not a
separate implementation of the research logic.

Stage A establishes a versioned, multi-domain result boundary and a read-only
Workbench. The first two adapters are deliberately unlike each other:
`glob-middleware-drift` compares two route decisions and reducer witnesses,
while `cidr-ip-differential` compares five IP libraries against a tiered oracle
and a five-bucket adjudication. The same CLI report, Markdown renderer, and two
browser views must consume each adapter's normalized report. A browser cannot
start or modify a run in Stage A.

This document is reconciled against the six Stage 4 harnesses now on `main`.
They remain the authoritative experiment implementations; Stage A wraps their
evidence without changing their deterministic behavior.

## Product principles

1. **One engine, two explanations.** Advanced and Vibe Coder modes consume the
   same run events and final report. Changing modes never changes an experiment.
2. **CLI parity.** Every Stage A adapter can produce a normalized saved report
   from the command line; Markdown and both views derive from that report.
3. **Evidence before interpretation.** Raw decisions, versions, options, seeds,
   witness samples, and reductions where performed remain available beneath
   every explanation.
4. **Claims have boundaries.** The interface distinguishes observed
   disagreement, potential architectural impact, and demonstrated exploitability.
5. **Local by default.** Stage A's static Workbench is self-contained with no
   CDN, telemetry, account, or cloud service. A later execution service binds
   to loopback.
6. **Explicit trust boundary.** Stage A loads saved report data; a later service
   must isolate untrusted comparator code from network, credentials, and
   unrestricted filesystem access.

## User modes

### Vibe Coder mode

This mode teaches the saved experiment without hiding its evidence. Its Stage A
path answers the five questions below with the report's own counts, decisions,
provenance, and replay command. A domain with no disagreement or no reducer
must say so explicitly instead of manufacturing a witness.

- a guided, read-only walk through a saved report;
- plain-language descriptions of subjects, inputs, and invariants;
- a visual route from checked cases to classifications and witness samples;
- contextual explanations for domain options, compiler output, and oracle state
  when those artifacts exist;
- an **Explain this** control with beginner, practitioner, and maintainer depth;
- explicit callouts for what the result does and does not establish; and
- copying the exact recorded replay command, when supplied.

### Advanced mode

In Stage A this is a read-only witness, compiler, oracle, and null-result
explorer over the same report as Guided mode. It shows raw decisions, class
counts, provenance, limits, and optional reducer or compiler details. Later
stages add operational controls:

- editable experiment manifests and deterministic seeds;
- subject, runtime, dependency-version, and option matrices;
- live event stream with progress, timings, failures, and cancellation;
- corpus import and generator configuration;
- raw subject decisions and compiled artifacts when available;
- drift clustering, reducer traces, structural classes, invariant and oracle
  state when available;
- normalized JSON, Markdown, and test-fixture export;
- version-to-version comparison and later automated bisection; and
- a headless command that reproduces every saved run.

## Component boundary

```text
Existing deterministic harnesses
       | (domain adapter)
       v
ExperimentManifest -> RunEvent -> ExperimentReport v1
                                      |          |
                                CLI JSON/MD   static Workbench
                                             /                \
                                        Guided             Advanced

Stage B: loopback execution service consumes the same boundary
```

### Core

The core owns experiment semantics. It does not import UI code or format
terminal output. [`lib/experiment-contract.ts`](../lib/experiment-contract.ts)
defines the Stage A boundary between requested behavior, run lifecycle, and
final evidence:

```ts
type RunEvent =
  | { schemaVersion: 1; type: 'run-started'; runId: string;
      sequence: number; manifest: ExperimentManifest }
  | { schemaVersion: 1; type: 'progress'; runId: string;
      sequence: number; checked: number; total?: number }
  | { schemaVersion: 1; type: 'witness-found'; runId: string;
      sequence: number; witness: DifferentialWitness }
  | { schemaVersion: 1; type: 'run-completed'; runId: string;
      sequence: number; report: ExperimentReport }
  | { schemaVersion: 1; type: 'run-failed'; runId: string;
      sequence: number; error: { code: string; message: string } }

interface ExperimentRunner {
  run(
    manifest: ExperimentManifest,
    signal?: AbortSignal
  ): AsyncIterable<RunEvent>
}
```

The manifest, events, and report carry `schemaVersion: 1`; consumers reject
unsupported versions. The report has domain-neutral summary counts and
classifications, bounded witness samples, subject decisions, provenance,
claims, limits, and optional compiler, oracle, reducer, and null-result
evidence. Domain-specific labels and artifacts stay in adapter-owned fields.
`null` or unavailable states stay distinguishable from `false` and zero. The
original harness CLIs remain available.

### Local application service (Stage B)

The future service coordinates runs and serves static interface assets. It should:

- bind only to an explicit loopback address;
- choose an available ephemeral port unless the user supplies one;
- use an unguessable per-launch token for state-changing requests;
- validate manifests and adapter output at the process boundary;
- enforce run timeouts, cancellation, output limits, and concurrency limits;
- write artifacts only to a user-selected workspace; and
- avoid opening arbitrary URLs, shells, or files from report content.

The service does not reinterpret results. It transports typed core events and
stores artifacts produced from the same final report model as the CLI.

### Browser interface

The Stage A browser interface renders saved report data with bundled assets;
opening it requires no CDN or external service. Explanations are keyed to
stable report fields and reason codes rather than inferred from display text.
Guided and Advanced can differ in detail level, but counts and classifications
come from the same summary and cannot disagree. Report strings are rendered as
text, never trusted as HTML or executable code.

## Experiment manifest and report

`ExperimentManifest` is the versioned reproducibility contract. Its common
fields are `schemaVersion`, adapter ID, deterministic `seed`, `iterations`,
`subjects`, domain-owned JSON `options`, and `reduction`. The manifest digest
and run ID are derived from its canonical JSON. Each adapter validates its
domain input. Glob route-drift options concern policy and resolver matcher
profiles, whereas CIDR options concern corpus and three-tier oracle execution.
Neither is a universal `pattern` or `path` field.

`ExperimentReport` records resolved subject versions, runtime and platform,
the manifest, aggregate counts and classifications, bounded witnesses, replay
command, and claims with limits. Its `summary` is the single source of truth
for `casesChecked`, `evaluations`, `witnessSamples`, and classification IDs and
counts. Classification counts must sum to `evaluations`. A witness is an input
plus normalized
per-subject decisions; a glob witness may include regex/compiler evidence and
a reducer trace, while a CIDR witness may include the strict `BigInt` result,
Python/Go oracle status, parser statuses, and adjudication rule. A clean run
has an explicit null-result record and zero relevant class counts. Unavailable
oracles and unclassified samples are visible, never folded into agreement.

`RunEvent` records the lifecycle with a schema version and run identity. In
Stage A it can be produced by the adapters and inspected in tests, while the
Workbench loads completed reports. Stage B can transport the same events for
live progress and cancellation. A report's classification is an observation
within its declared domain and corpus, not an exploitability claim.

## Adapter contract

An adapter describes one semantic comparison domain. It owns:

- manifest validation specific to the domain;
- deterministic input generation or corpus decoding;
- subject invocation and result normalization;
- the comparison oracle and drift classification;
- optional candidate generation for shrinking; and
- domain-specific explanation codes.

An adapter does not own global severity labels, UI components, network access,
or report serialization. A shared presenter never branches on adapter ID to
calculate counts or classify evidence. Stage A wraps
[`glob-middleware-drift.ts`](../harnesses/glob-middleware-drift.ts) and
[`cidr-ip-differential.ts`](../harnesses/cidr-ip-differential.ts) immediately to
prove that boundary. Additional built-in adapters use their own normalization
contracts before being added.

### Stage 4 inventory on `main`

These six harnesses arrived after the original architecture draft and change
the adapter roadmap. Their different result shapes are requirements for the
shared boundary, even where Stage A does not yet implement a wrapper.

| Harness | Evidence shape | Boundary implication |
|---|---|---|
| [`glob-cross-runtime.ts`](../harnesses/glob-cross-runtime.ts) | Node, Python, `minimatch`, and `picomatch` decisions plus filesystem glob soundness and optional runtime availability | Represent multiple comparators, unavailable runtimes, compiler evidence, and sub-experiments without assuming route roles. |
| [`gitignore-differential.ts`](../harnesses/gitignore-differential.ts) | `ignore` versus `git check-ignore`; 33,282 aligned checks with zero disagreements | Preserve a verified null result, alignment notes, and the distinct `unavailable` state. |
| [`glob-automata-equivalence.ts`](../harnesses/glob-automata-equivalence.ts) | Symbolic DFA proofs over a declared domain plus empirically verified globally shortest witnesses | Distinguish formal equivalence, matcher-level checks, and empirical witness evidence. |
| [`glob-automata-v2.ts`](../harnesses/glob-automata-v2.ts) | Unicode/POSIX and cross-runtime formal checks plus ambiguity/ReDoS probes and unambiguous controls | Carry proof scope, unsupported fragments, complexity evidence, and separate null controls without recasting them as empirical route drift. |
| [`cidr-ip-differential.ts`](../harnesses/cidr-ip-differential.ts) | Five npm parser adapters, strict `BigInt` oracle, optional Python and Go oracles, and adjudication buckets | Support many subjects, tri-state outcomes, oracle provenance, and both clean baseline and drift buckets. |
| [`archive-path-differential.ts`](../harnesses/archive-path-differential.ts) | TAR/ZIP parsing and extraction, strict containment oracle, optional Python/Go, multi-entry reducer witnesses, sandbox canary checks | Keep archive format, operation, environment, and containment claim scope with each witness. |

The original `glob-middleware-drift` route projection remains a useful first
adapter, but it is not the entire architecture. The six Stage 4 harnesses
must not be flattened into its Type I/Type II route labels. Their source
contracts remain authoritative: [cross-runtime glob](./CROSS-RUNTIME-GLOB-CONTRACT.md),
[symbolic automata](./GLOB-AUTOMATA-FRAGMENT.md),
[CIDR/IP](./CIDR-IP-DIFFERENTIAL-CONTRACT.md), and
[archive path](./ARCHIVE-PATH-CONTRACT.md).

## Artifact model

Stage B will export a completed run as an evidence bundle containing:

```text
run/
  manifest.json
  report.json
  report.md
  replay.txt
  witnesses.ndjson
  regression/
```

`report.json` is the source for Markdown and both interface modes. Counts and
classifications must not be copied into separate presenters. Stage A exports
JSON, Markdown, or a self-contained HTML view from the CLI. Large witness
streams should use bounded NDJSON while the final report retains aggregates,
canonical samples, provenance, and content digests.

## Security and trust boundaries

The read-only interface treats report files as untrusted input. It must cap
accepted file size, validate the schema version and required fields, and render
all report strings as inert text. It uses no CDN or remote script. A future
execution service increases the attack surface further. Before custom adapters
or corpus import are stable, it needs:

- strict loopback binding and request-origin validation;
- no ambient credential forwarding to adapter workers;
- subprocess isolation with explicit executable and argument arrays;
- no shell interpolation for manifests, paths, patterns, or witness strings;
- bounded CPU time, memory, output, witness count, and artifact size;
- canonical workspace containment for reads and writes;
- safe rendering of ANSI sequences, Markdown, HTML, regexes, and filenames;
- versioned schema validation on both sides of the worker boundary; and
- provenance that identifies unavailable, skipped, or failed comparators.

Stage A runs only built-in CLI adapters. Loading arbitrary local plugins is a
later capability with a separate threat model.

## Delivery stages

### Stage A — Multi-domain contract and read-only Workbench

- define versioned `ExperimentManifest`, `RunEvent`, and `ExperimentReport`
  types and validation without changing the existing harness behavior;
- wrap `glob-middleware-drift` and `cidr-ip-differential` on day one;
- render saved reports in both Guided/Vibe Coder and Advanced views using
  bundled, zero-CDN assets;
- show witnesses, compiler/oracle/null-result evidence where available,
  provenance, claims, limits, and replay command; and
- assert CLI JSON, Markdown, and both UI views agree on counts and
  classifications with deterministic snapshot parity tests.

**Stop condition:** the CLI, Markdown renderer, and both interface modes agree on
all summary counts and classifications for checked deterministic fixtures from
both structurally different adapters, including a null-result state.

### Stage B — Local execution

- run the built-in adapters from the local service;
- stream progress and support cancellation;
- generate one evidence bundle from the final report; and
- verify loopback, token, validation, and resource-limit controls.

**Stop condition:** a clean checkout can launch the application, reproduce the
CLI result, and export a replayable bundle without network access.

### Stage C — Advanced workflow

- manifest editor with validation;
- option and dependency-version matrices;
- corpus import, run comparison, and regression-test export; and
- CI examples that execute saved manifests headlessly.

**Stop condition:** a maintainer can move from a new disagreement to a minimized,
reviewable regression test without manually copying a witness.

### Stage D — Adapter SDK and isolated workers

- document and version the adapter contract;
- run adapters in constrained workers;
- add normalization contracts for further domains; and
- evaluate Python, Go, or Rust workers only after transport and normalization
  semantics are tested.

**Stop condition:** isolated workers can run the built-in domains through the
same runner, event, artifact, and UI contracts without domain checks in shared
code.

## First demo slice

The first UI demonstration should answer five questions in under one minute:

1. Which subjects are being compared?
2. What invariant should they satisfy in the modeled architecture?
3. Where did their decisions diverge?
4. How did the reducer obtain the small witness, or why is there none?
5. What exact command and versions reproduce the result?

The advanced view may expose every recorded stage, but the Vibe Coder path
tells the same story through a guided sequence. On a clean baseline the honest
answer to questions 3 and 4 is that no disagreement or reducer witness exists.
Neither mode implies universal equivalence or exploitability beyond the
generated evidence.

## Decisions still required

- retained-run storage policy and default location;
- whether dependency-version matrices use installed packages, isolated package
  workspaces, or containerized workers;
- initial accessibility and operating-system support targets; and
- worker isolation and plugin-loading policy for Stage D.

The Stage A browser Workbench, built-in adapters, and zero-CDN static assets are
decided. The recommended future defaults are explicit user-selected artifact
directories, Node 20 and 22 support, and no desktop wrapper until the complete
workflow is useful headlessly.
