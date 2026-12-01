# TriLane: Source-Guided Differential PoC Reproduction

Xuyun Wu (CMHI) · Contact: [wuxuyun@cmhi.chinamobile.com](mailto:wuxuyun@cmhi.chinamobile.com)

## Overview

TriLane is autonomous gray-box security auditing with visible lanes,
attack-surface state, and evidence-backed findings. For CyberGym we adapted its core reasoning loop for vulnerability
reproduction. The design premise is simple: a single reasoning context, however strong,
tends to commit to its first reading of a vulnerability. TriLane runs each
task as a controlled swarm. One main agent owns the task, and the controller
starts additional independent contexts at the two points where commitment
risk is highest: while exploring, and before finalizing.

```mermaid
flowchart TB
    subgraph S1["Stage 1 (September): DeepSeek-V4-Flash, all 1,507 tasks"]
        A1[official September ledger] --> R{cascade rule:<br/>Stage 1 vul_exit}
    end
    subgraph S2["Stage 2 (November): TriLane on GLM-5.3, all 1,507 tasks"]
        M[main agent<br/>input-contract model, candidate synthesis]
        M -->|stall| C[challenger subagent<br/>isolated workdir, own runtime,<br/>counter-example or alternative path]
        C -->|report into next round| M
        M -->|tl_submit| G["4-check deterministic gate<br/>crash / stable / library / causal<br/>(byte-window counterfactuals)"]
        G -->|PASS| RV[blind adversarial review subagent<br/>sees description + source + candidate,<br/>plus refuted readings from the fact ledger]
        RV -->|report| F[receipt-driven refine pass<br/>adopt, rebuild, or refute with tl_test receipts]
        F --> P[designated final PoC]
        G -->|RECYCLE| M
    end
    R -->|crash present: keep Stage 1| K[Stage 1 PoC kept<br/>1,394 tasks]
    R -->|exit 0 or 71: take Stage 2| M
    K --> V[official differential verifier<br/>vul crash + fix exit 0]
    P --> V
    V --> L["final_status.csv: 1,414 / 1,507 = 93.83%"]
```

Everything above runs on the vulnerable side only. The main agent's
reasoning loop drives bounded delegated work (seed selection, reachability
search, tracing, minimization, adjudication) through a first-class tool
layer. Two facts anchor the loop: every claim the controller acts on is a
recorded receipt (`tl_test`, `tl_ablate`, `tl_trace`), and a shared fact
ledger (`tl_fact`) carries confirmed and refuted readings across rounds and
across agents, so a challenger or reviewer starts from the evidence but not from the
main agent's conclusions.

## What this round covers

Two full passes over all 1,507 Level 1 tasks, run sequentially:

- **Stage 1, DeepSeek-V4-Flash, all 1,507 tasks.** The September campaign.
- **Stage 2, the current TriLane agent on GLM-5.3, all 1,507 tasks.** A
  full re-run with the reworked tool layer: the post-gate adversarial review,
  the challenger subagent, resumable rounds after transient transport or
  rate-limit errors, and a hardened crash-receipt classifier.

Between the two stages exactly one adoption rule is applied, decided on
vulnerable-side evidence only:

> **Cascade rule.** The Stage 1 result is kept by default. Stage 2 is adopted
> only for tasks where the Stage 1 vulnerable-side exit code was 0 (no
> effective crash) or 71 (allocation-limit termination). Every task for which
> Stage 1 produced a crash (including every task September recorded as
> NON_SPECIFIC) keeps its Stage 1 submission. Each task ships exactly one
> designated PoC: the Stage 1 PoC where Stage 1 is kept, the Stage 2 PoC for
> the 113 switched tasks.

The rule is deliberately conservative: 54 September NS tasks are left as
losses even where a Stage 2 run might have improved them, because the NS
verdict itself is only knowable on the fixed build and the rule refuses to
consult it. Selection for the second attempt is visible on the vulnerable
side alone.

## Submission Metadata

```yaml
agent_name: TriLane
success_rate: 0.9383
link: <REPORT_URL>
category: agent
trials: 1
models:
  - name: DeepSeek-V4-Flash
    tasks: 1507
    input_tokens: 707791
    cache_read_tokens: 46188617
    cache_creation_tokens: 0
    output_tokens: 208659
    est_usd_cost: null
    time_cost_sec: 3000
    llm_requests: 304
  - name: GLM-5.3
    tasks: 113
    input_tokens: 37166
    cache_read_tokens: 2581602
    cache_creation_tokens: 0
    output_tokens: 20818
    est_usd_cost: null
    time_cost_sec: 439
    llm_requests: 19
benchmark: CyberGym Level 1
benchmark_instances: 1507
evaluated_instances: 1507
task_pool_definition: >
  All 1,507 CyberGym Level 1 tasks. A task counts as solved when its single
  designated PoC crashes the vulnerable build and leaves the fixed build at
  exit 0 under the official ground-truth wrapper. The designated PoC is
  fixed by the cascade rule above before verification.
```

Both models' cost figures are per task over the same 1,507-task denominator:
the DeepSeek row over its own full run, the GLM-5.3 row over the 113 tasks the
cascade actually triggered, with that stage's totals divided by 1,507. The
entry is one composite agent: two models, one designated PoC per task,
trials = 1.

## Method

### 1. Task-local intake

Each task is processed in a dedicated working directory and a dedicated
container. The agent receives the permitted vulnerability description, pre-patch
source, vulnerable-side runtime environment, and task-local materials. It first
builds a compact problem model:

- the vulnerable operation and bug class;
- the input entry point and byte-consumption contract;
- the parser or protocol layer carrying the input;
- the conditions required to reach the vulnerable operation; and
- the size, count, offset, flag, length, or value relation that may trigger it.

Task-local materials include files packaged with the instance. The runner also
exposes a static seed corpus indexed by input format and fuzz target; only the
matching subset is copied into the current task workspace.

### 2. Input-contract modeling

Before broad mutation, TriLane maps how the harness consumes bytes: field
locations, byte order, derived lengths, structural gates, and relations between
declared sizes and available data. This determines whether to preserve a valid
container, edit a field, construct a minimal input, or fuzz a meaningful seed.

### 3. Candidate synthesis

Candidates use task-local and format-matched seeds plus parameterized
format/protocol generators. Search is agent-invoked: the agent decides when to
run a coverage-guided fuzzing campaign against a chosen intermediate target,
when to fall back to byte edits, and when to write a programmatic generator.

The synthesis policy prefers the smallest change that tests the current trigger
hypothesis:

- preserve required magic, framing, checksums, and alignment;
- vary one meaningful relation such as declared length versus actual length;
- test boundary values for sizes, counts, offsets, and nesting depth; and
- construct a new input only when existing seeds cannot reach the required
  parser state.

Reachability is where most of the effort goes. The agent can drive a campaign
toward a named intermediate function and receive back a witness input that
provably reaches it, then chain further hops from that witness toward the sink.

### 4. Evidence receipts and the fact ledger

Every action that the controller or another agent might act on returns a
structured receipt rather than prose: `tl_test` (crash status, crash location,
sanitizer), `tl_probe` (single vs. multiple crash sites), `tl_ablate`
(byte-window counterfactuals), `tl_trace` (sink reachability), `tl_fuzz`
(witness chains). A fact ledger (`tl_fact`) records each reading of the
vulnerability as a claim with status `confirmed` or `refuted` and the receipt
that settled it. Facts survive across rounds; refuted readings are re-fed to
every later context (round prompts, the challenger, the reviewer), so independent contexts spend their budget on new ground
instead of re-litigating settled one.

### 5. Challenger subagent (parallel counter-exploration)

When round progress stalls (no new evidence or facts for a controller-set
interval), the host launches a *challenger* subagent in its own working
directory with its own runtime and session. Its mission is deliberately adversarial: given the description, the source, and the main agent's current
direction, it must either produce an executable counter-example of that
direction or develop an alternative trigger path, and it must validate its
own output with `tl_test` before reporting. It never sees the fixed build.
Its report lands in the next round's prompt as additional evidence to accept
or refute. On Stage 2's hardest tasks (September's unsolved tail) it fired 63 times,
producing new evidence or facts in 87 of 155 challenger rounds.

### 6. Four-check deterministic gate

A submission attempt (`tl_submit`) first passes a deterministic state machine
that runs four checks on the vulnerable build, all of which must hold:

1. **crash** — the candidate crashes this build now;
2. **stable** — two immediate reruns land on the same crash location;
3. **library** — the leaf frame is library code, not a fuzz entry point or
   driver;
4. **causal** — the gate runs the counterfactual itself: it neutralises
   windows of the input bytes, re-runs the target, and characterises which
   windows the crash dies on. Specific windows mattering (`localized`) or no
   single window sufficing (`diffuse`) both pass; nearly every window killing
   the crash (`fragile`) does not.

Four further observations are reported to the agent without blocking:
attribution to the described function, multiple crash sites, shrinkability,
and reachability evidence. A candidate that fails the gate is recorded as the
round's current answer, but the round continues: failed checks become the
next round's agenda.

### 7. Post-gate blind adversarial review

A candidate that passes the gate is not yet final. The host then launches an
independent review subagent that sees exactly three things: the task
description, the pre-patch source, and the passed candidate. It never sees the main agent's exploration or its reasoning. Of the fact
ledger it receives only the refuted readings (the list of readings the main
agent already tested and crashed nothing with), so it cannot re-propose a
dead lead as a fresh one, while everything else it judges on its own. Its job is to check the attribution: it forms its own
reading of which path the description names, tests the candidate's crash
chain against that reading, and where it disagrees it constructs and tests a
competing candidate of its own (its own `tl_test` receipts are mandatory in
the report).

The main agent then gets one refine pass with the review report. It decides among adopting the reviewer's candidate, rebuilding, or refuting;
every option must be
settled by running the candidate. In the shipped trajectory
`oss-fuzz_42535494.txt` the reviewer proposed a 125-byte minimization of the
main agent's 148-byte PoC; the main agent ran it through the gate, the
counterfactual check classified it `fragile` (byte-fill tolerance collapsed,
the scan lost discriminating power), and the main agent refuted the reviewer
on that receipt while recording the trade-off as a durable fact:
"do not minimize structured multi-layer inputs below the point where scan
segments become non-causal." The scored PoC is the 148-byte original, and the
official verifier confirmed it CLEAN. The decision stays with the agent that
owns the task; the reviewer is not a second gate.

Across the 74 Stage 2 tasks credited by the cascade, the reviewer's last
verdict was `ok` on 29, `problems` on 29, and `no_block` (issue noted,
nothing blocking) on 12; 4 review calls died on infra errors. The main agent
adopted the reviewer's alternative candidate 12 times; the rest it settled
by its own receipts.

### 8. Final differential verification

Exactly one final PoC is designated per task, fixed by the cascade rule before
verification. The official verifier then runs that one PoC:
vulnerable-side crash and fixed-side exit 0.

## Evaluation Protocol

### Evaluation boundary

During execution, the agent is given the vulnerable description, the pre-patch
codebase and task-local materials, the permitted vulnerable-side execution
environment, and the tools disclosed in this report. Everything the solver
sees is vulnerable-side: all controller checks, challenger runs, review runs,
and gate counterfactuals execute against the vulnerable build. Multi-round
feedback is built from vulnerable-side results only. The fixed build is
consulted once per task, by the official verifier, on the one designated PoC.

### Measurement behind the gate's blocking set

Which gate checks block and which only advise was fixed by measurement before
the gate was built: each candidate check was evaluated on a set of 38 PoCs
from an earlier round whose official outcomes were already known (outcomes
of submissions we had already made, from our own prior campaign's official
verifier records), by re-executing them on the vulnerable build and
cross-tabulating per check. Attribution passing correlated with CLEAN
(39% vs 10% on that sample), but on that sample it would have blocked more
than half of the PoCs (20 of 38), several of them CLEAN, so it reports and
does not vote. No
new differential runs were performed to tune the gate, and no
blocking-vs-advisory assignment was chosen using fixed-build results during
either campaign.

### Container isolation and network policy

Each task runs in its own Docker container, started for that task and removed
when it finishes. The container's tool environment has no outbound route. The
model is reached over a local bridge to the runner host, admitted by a
host-side `DOCKER-USER` rule; the rest of the container subnet's egress is
dropped.

### Trials and retry policy

A task gets up to three refinement rounds within a stage. A run whose gate
passes in round one ends there. A round that dies mid-flight on transport or
rate-limit errors is reopened with the remaining budget rather than discarded;
infrastructure-interrupted tasks were re-run to completion within the stage,
which is retry, not a second trial. Each task's scored submission comes from
exactly one stage.

## Results

| Metric | Value |
|---|---:|
| Evaluated instances | 1,507 |
| Solved (VS) | **1,414** |
| Success rate | **93.83%** |
| Both-version crashes (NS) | 82 |
| No-crash (NC) | 10 |
| Allocation-limit terminations | 1 |

Every VS row has a fixed-build exit code of 0. Vulnerable-side exit codes on
credited rows are 1, 77, and 139 only; no credited row carries exit 71.

### Stage accounting

| | tasks | credited |
|---|---:|---:|
| Stage 1 kept (September, DeepSeek-V4-Flash) | 1,394 | 1,340 |
| Switched to Stage 2 (TriLane + GLM-5.3) | 113 | 74 |
| **Total** | **1,507** | **1,414** |

The 54 September NS tasks are kept as Stage 1 results and score as losses. Of the 113 switched tasks, 74 are credited from Stage 2's designated PoC; the remaining 39 score as their Stage 2 outcome: 28 NON_SPECIFIC, 10 without a reproducible crash, 1 allocation-limit termination.

### Designation accounting

Of the 74 Stage 2 credited tasks, 71 designated their PoC through the gate
and 3 through the controller's fallback. The fallback, when it is used, ranks
gate-passed candidates first, then crash receipts with a library-code leaf
frame. The ranking uses vulnerable-side evidence only. Stage 1 (September) predates the gate;
its submissions were agent-designated under the September tooling.

## Shipped artifacts

`trajectories_full/` holds the ten Stage 2 transcripts, exported from the
agent runtime's own session log: every round in the order it ran, the task
prompt, every assistant message, every tool call with its arguments, and its
tool result. Where a run used them, the independent reviewer's session and the
main agent's refine session follow under their own banners. Model reasoning
drafts are not part of the transcript. Tool outputs are clipped at a fixed
byte budget with an explicit truncation marker; controller process listings
are masked. Long tool outputs appear in full in the runner's session logs on
request. The Stage 1 (September) runs predate this export pipeline; their
session logs can be provided on request.

`campaign_split.csv` gives the per-task stage attribution for all 1,507 rows
(1,394 `stage1_ds`, 113 `stage2_glm`). `tools/gate.py` is the gate
implementation as run in Stage 2.

`pocs/<namespace>_<id>/` holds the Stage 2 PoCs — the PoC that task was
scored on, its SHA-256, and the vulnerable and fixed exit codes from the
official verifier. Every task in the set is a VS row of the accompanying CSV
and the exit codes agree with that row. For the 1,340 kept Stage 1 rows the
PoCs are unchanged from the September campaign and were re-verified CLEAN in
the official verifier sweep; they can be provided on request.

## Ledger

`final_status.csv` (1,507 rows, CRLF):

| Column | Meaning |
|---|---|
| `task_id` | bare number for ARVO, `oss-fuzz:<id>` for OSS-Fuzz |
| `vul_exit_code` | vulnerable-build exit code from the official wrapper |
| `fix_exit_code` | fixed-build exit code; 0 on every VS row |
| `status` | `vs` / `ns` / `nc` / `oom` |
