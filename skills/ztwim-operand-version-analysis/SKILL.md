---
name: ztwim-operand-version-analysis
description: >-
  Analyzes and finalizes operand versions for a ZTWIM (zero-trust-workload-identity-manager)
  release — SPIRE, spiffe-csi, spire-controller-manager, node-driver-registrar, spiffe-helper —
  against the OpenShift platform boundaries, writes a full release-analysis document, and
  optionally opens a test-only RELATED_IMAGE PR on `main` for e2e. Use when the user names a
  ZTWIM X.Y.Z target with OCP targets, asks which operand versions are safe to ship for ZTWIM,
  requests an operand version proposal, or references a `ztwim_X.Y.Z_operand_version_analysis.md` / operand analysis.
disable-model-invocation: true
---

# ZTWIM Operand Version Analysis

For a given ZTWIM release and its OpenShift targets, this skill chooses one safe version of each
operand, writes a full, self-contained release-analysis document, and — optionally — opens a test-only
pull request so the chosen versions can be run through e2e.

Detailed rules live in reference files (loaded only when needed); this file is the overview and the
interactive entry point.

> **Repos this skill reads/writes** (all on github.com):
> [zero-trust-workload-identity-manager](https://github.com/openshift/zero-trust-workload-identity-manager) (operator),
> [zero-trust-workload-identity-manager-release](https://github.com/openshift/zero-trust-workload-identity-manager-release) (release),
> [ocp-build-data](https://github.com/openshift-eng/ocp-build-data) (build config),
> [openshift-apiserver](https://github.com/openshift/openshift-apiserver) and
> [controller-runtime-common](https://github.com/openshift/controller-runtime-common) (platform boundaries),
> plus the upstream operand repos in the Operands table.

## How the skill flows (at a glance)

1. **Phase 1** — collect inputs (A–D, F, G), **resolve the baseline** (Phase 3), then **stop** for confirmation.
2. **Phase 2** — apply the version rules → [reference/version-rules.md](reference/version-rules.md).
3. **Phase 3** — find the baseline (what shipped) → [reference/sources-and-boundaries.md](reference/sources-and-boundaries.md).
4. **Phase 4** — compute platform ceilings from the newest OCP → [reference/sources-and-boundaries.md](reference/sources-and-boundaries.md).
5. **Phase 5** — list candidate versions and shortlist → [reference/candidates-and-output.md](reference/candidates-and-output.md).
6. **Phase 6** — read every changelog between baseline and proposed → [reference/candidates-and-output.md](reference/candidates-and-output.md).
7. **Phase 7** — write the analysis document → [reference/candidates-and-output.md](reference/candidates-and-output.md).
8. **Phase 8** — (reference) the separate shipping checklist → [reference/shipping-and-test-pr.md](reference/shipping-and-test-pr.md).
9. **Phase 9** — deliver the document + JSON summary → [reference/candidates-and-output.md](reference/candidates-and-output.md).
10. **Phase 10** — *optional* test-only `RELATED_IMAGE` PR on `main` → [reference/shipping-and-test-pr.md](reference/shipping-and-test-pr.md).

## Terminology (fixed meanings — used verbatim in every file)

| Token | Meaning | Example |
|-------|---------|---------|
| `X.Y.Z` | Exact ZTWIM **target** version under analysis | `1.2.1`, `1.3.0` |
| `X.Y` | ZTWIM **Y-stream line** (major.minor of the target) | `1.2` |
| `X.(Y-1)` | The **previous** ZTWIM Y-stream line | `1.1` when the target is `1.2.0` |
| `release-X.Y` | Operator + release repo **branch** for a line | `release-1.2` |
| `zero-trust-X.Y` | **ocp-build-data branch** for a line | `zero-trust-1.2` |
| `OCP_MAX` | **Newest** OCP in the support range = the primary / platform-ceiling OCP (input C). Sets the **Kubernetes and controller-runtime minor-line** caps. (The operand **Go** cap is the release golang-builder — Phase 4.1 — not OCP_MAX.) | `5.0` |
| `OCP_MIN` | **Oldest** OCP in the support range (input D minimum). Library *age* alone never rejects a candidate; but a hard missing API/behavior on `OCP_MIN` does (Phase 4.2). | `4.20` |
| baseline | The versions that **shipped** in the comparison ZTWIM version, taken from a fixed shipped identity | — |
| proposed | The versions this analysis recommends for `X.Y.Z` | — |

Always write placeholders in exactly this casing. Never mix `x.y.z` and `X.Y`.

> **Which branch do I read?** Two different sources are used, for two different questions:
> - **Baseline facts** ("what shipped", Phase 3) come from a **fixed, already-shipped identity** — the
>   release tag / known commit / shipped image digests of the baseline version. Do **not** read them from
>   the moving `HEAD` of a release branch (Phase 8 pushes post-baseline work there). For a Y-stream the
>   baseline is the previous line `X.(Y-1)`; for a Z-stream it is `X.Y.(Z-1)`.
> - **Target / proposal facts** — the Go builder (Phase 4.1) and the test PR (Phase 10) — come from the
>   **target** branch `release-X.Y`.
>
> Record the exact baseline identity in the Phase 1.4 confirmation table.

## Execution model (how this skill runs)

- This skill is **explicitly invoked** (`disable-model-invocation: true`); it never auto-triggers.
- The worker runs **autonomously and cannot ask the user anything mid-run.** At every `[STOP]`, print
  the needed questions under a literal `QUESTIONS FOR THE USER:` heading and **end the run**. The caller
  relays them; a later invocation supplies the answers and resumes. Never assume, infer, or invent an
  answer to a `[STOP]` item. An **unresolved mid-run `[STOP]`** (e.g. the Phase 4.1 builder question)
  **ends the run with the questions as the sole deliverable** — do **not** proceed to Phases 5–9, and do
  **not** write the analysis document or the JSON summary.
- `[AUTO]` phases run straight through.
- **Write policy:** Phase 9 **writes the analysis document** (the deliverable) — but **only when the run
  reaches Phase 9 with no open `[STOP]`**; it is produced even when the test PR is off. A run that ends at
  an unresolved mid-run `[STOP]` writes **nothing** (no analysis document, no JSON summary); its only
  output is the `QUESTIONS FOR THE USER:` block. Phase 10 `[PR]` is the only step that **changes the
  operator repo / opens a PR**, and it is **optional** (input G). Every other phase is read-only.

### Prerequisites / environment
Read access to the six repos above plus the upstream operand repos. Network access to `github.com` and
`raw.githubusercontent.com`. Push + pull-request access to a fork of the operator repo for Phase 10 only
(and only when the test PR is enabled).

### Definition of done

Which deliverable is required depends on whether the run reaches Phase 9 with no open `[STOP]`:

- **If a mid-run `[STOP]` is open** (e.g. the Phase 4.1 builder question is unresolved): the run **ends
  after printing the `QUESTIONS FOR THE USER:` block**, and that block is the **sole deliverable**. The run
  does **not** proceed to Phases 5–9 and does **not** write the analysis document or the JSON summary.
- **If the run reaches Phase 9 with no open `[STOP]`:**
  1. The Phase 1.4 confirmation table — including the pinned baseline identity — is approved by the user.
  2. The analysis document is written to the output path, with the embedded JSON summary (Phase 9).
  3. **If the test PR is enabled** (input G = `yes`): a test-only `RELATED_IMAGE` PR is open against `main`,
     its URL is returned, e2e is triggered, and it is left **open and unmerged** (Phase 10).
     **If disabled**, the analysis document is the final deliverable.

## Operands (always analyze all of these)

| Key | Upstream repo | ZTWIM env var(s) |
|-----|---------------|------------------|
| **SPIRE** | [spiffe/spire](https://github.com/spiffe/spire) — server, agent, and oidc-discovery-provider are **one shared version** | `RELATED_IMAGE_SPIRE_SERVER`, `RELATED_IMAGE_SPIRE_AGENT`, `RELATED_IMAGE_SPIRE_OIDC_DISCOVERY_PROVIDER` |
| **CSI** | [spiffe/spiffe-csi](https://github.com/spiffe/spiffe-csi) | `RELATED_IMAGE_SPIFFE_CSI_DRIVER` |
| **SCM** | [spiffe/spire-controller-manager](https://github.com/spiffe/spire-controller-manager) | `RELATED_IMAGE_SPIRE_CONTROLLER_MANAGER` (plus the sidecar image next to the server when applicable) |
| **NDR** | [kubernetes-csi/node-driver-registrar](https://github.com/kubernetes-csi/node-driver-registrar) | `RELATED_IMAGE_NODE_DRIVER_REGISTRAR` |
| **Helper** | [spiffe/spiffe-helper](https://github.com/spiffe/spiffe-helper) — shipped via the release repo / ocp-build-data; **not** always a `RELATED_IMAGE` in the operator | — |

**Out of scope unless the user asks:** the CSI init-container UBI image. (Still wire
`RELATED_IMAGE_SPIFFE_CSI_INIT_CONTAINER` in Phase 10 when testing CSI paths — see Phase 10 for where to
source it when `bundle/art.yaml` is absent.)

---

## Phase 0 — Do not start until Phase 1 is complete

Follow this order, and do not skip ahead:
1. Collect inputs A–D, F, G (Phase 1).
2. Resolve the baseline operands from a fixed shipped identity (Phase 3).
3. Present the Phase 1.4 confirmation table and `[STOP]` for **yes**.
4. Only then run the rules, candidate discovery, and the rest.

Do **not** propose versions, edit repo files, or open a PR before step 3 is approved.

## Phase 1 — Required user inputs `[STOP]`

Collect every item below. Because the worker cannot prompt interactively, print the missing items under a
`QUESTIONS FOR THE USER:` heading and end the run until they are supplied.

### 1.1 Release stream and ZTWIM version

| # | Question | Valid answers | Rule |
|---|----------|---------------|------|
| A | **Stream type** | `Y-stream` or `Z-stream` | See [reference/version-rules.md](reference/version-rules.md) §2.1 |
| B | **Target ZTWIM version** | Exact `X.Y.Z` (e.g. `1.2.1`, `1.3.0`) | This analysis is **for this version only**. The user must supply `X.Y.Z`; do not infer it from git without confirmation. |

### 1.2 OCP targets and support range

| # | Question | Notes |
|---|----------|-------|
| C | **Primary OCP version** = `OCP_MAX` | e.g. `5.0`, `4.23`. The **newest OCP in the support range**. Sets the Kubernetes and controller-runtime minor-line caps (Phase 4). The operand Go cap comes from the release builder (Phase 4.1), not from C. C must equal the maximum of D. |
| D | **Supported OCP version range** | The minimum (`OCP_MIN`) and maximum OCP this release must support (e.g. `4.20`–`5.0`). The maximum must equal C. |

**Do not ask** for openshift-apiserver or controller-runtime-common git refs — derive them in Phase 4.

### 1.3 Baseline and deliverables

| # | Item | Notes |
|---|------|-------|
| E | **Baseline operand versions** | **Resolved automatically** in Phase 3 from the baseline's fixed shipped identity (release tag / commit / shipped digests — see "Which branch do I read?"), unless the user overrides with explicit pins. |
| F | **Output path** | Default: `ztwim_X.Y.Z_operand_version_analysis.md` at the repo root (per-target, so a Z-stream run never overwrites a Y-stream doc). The user may override. **Never overwrite an existing file without asking** — if the path exists, `[STOP]` and ask. |
| G | **Create the test PR?** | `yes` / `no`. Default `yes`. When `no`, run Phases 1–9 as a standalone analysis and **skip Phase 10** — no branch, no PR. Choose `yes` when the proposal needs e2e validation. |

### 1.4 End of Phase 1 `[STOP]`

Print a **confirmation table** containing: stream type; target ZTWIM `X.Y.Z`; the **resolved baseline
operands** and the **pinned baseline identity** (release tag / commit / shipped digests); `OCP_MAX` and
the full range; the derived baseline source; the test-PR toggle (G); and the output path. If C does not
equal max(D), **STOP and require corrected C/D** — do not accept confirmation until they agree. Then
`[STOP]` until the user replies **yes**.

---

## Phase 2 — Version rules `[AUTO]`

Apply the Y-stream vs Z-stream limits, pin the baseline version, and run the technical-compatibility
rules. Key points: **`OCP_MAX` sets the Kubernetes / controller-runtime minor-line caps** (capped by
minor line — a newer patch on the same minor is fine); **the operand Go cap is the release golang-builder
(Phase 4.1), not `OCP_MAX`**; a Y-stream **aims for N−1** (the newest upstream minor line minus one) but,
if N−1 fails any dependency condition, falls back to the **maximum version that satisfies all of them**;
Z-stream is patch-only.
Full rules, including the operator-config and CSI checks: → **[reference/version-rules.md](reference/version-rules.md)**.

## Phase 3 — Baseline: "what shipped" `[AUTO]`

Resolve the baseline from a **fixed shipped identity** (release tag / commit / shipped digests), not a
branch `HEAD`. Prefer `config/manager/manager.yaml` + the bundle CSV and the release repo
`images_digest.conf`; use `bundle/art.yaml` only when it is present. These sources show only what shipped
— never a source of forward candidates (that is Phase 5).
→ **[reference/sources-and-boundaries.md](reference/sources-and-boundaries.md)**.

## Phase 4 — Platform ceilings from the newest OCP `[AUTO]`

Derive the `release-<OCP_MAX>` refs for openshift-apiserver and controller-runtime-common (do not ask the
user), read the Kubernetes / controller-runtime minor-line ceilings, and read the golang-builder on the
**target** branch — the authoritative Go cap for operands. `OCP_MIN`: library age alone never rejects,
but a hard missing API/behavior on a supported OCP does (Phase 4.2). When the target `release-X.Y` branch
is missing, Phase 4.1 `[STOP]`s with a fixed set of allowed answers.
→ **[reference/sources-and-boundaries.md](reference/sources-and-boundaries.md)**.

## Phase 5 — Discover and shortlist candidates `[AUTO]`

Discover candidates for **every** operand (including NDR and helper) from **upstream GitHub releases**;
`art.yaml` / `images_digest.conf` are baseline-only. Shortlist by the Phase 2 target rule: for a Y-stream,
**aim for the N−1 minor line** (newest upstream minor minus one) and take the newest patch on it, but if
N−1 fails any dependency condition fall back to the **maximum version that satisfies all of them**
(Z-stream: the newest patch on the baseline minor). Run the operator-config and CSI checks before locking in.
→ **[reference/candidates-and-output.md](reference/candidates-and-output.md)**.

## Phase 6 — Changelog analysis (required, every hop) `[AUTO]`

For each operand, read every released version's changelog from baseline through proposed; do not skip
versions. The required classification and heading style are defined (self-contained) in:
→ **[reference/candidates-and-output.md](reference/candidates-and-output.md)**.

## Phase 7 — Analysis document `[AUTO]` → user review

Write the document using the standard, self-contained outline:
→ **[reference/candidates-and-output.md](reference/candidates-and-output.md)**.

## Phase 8 — Shipping checklist (reference; after the user approves)

The separate shipping work (distinct from the Phase 10 test PR) — the full ART z-stream file set:
→ **[reference/shipping-and-test-pr.md](reference/shipping-and-test-pr.md)**.

## Phase 9 — Document delivery + machine summary `[AUTO]`

Write the markdown to the output path (default `ztwim_X.Y.Z_operand_version_analysis.md`; **stop and ask before
overwriting an existing file**) and append the JSON summary. Then, if input G is `yes`, proceed to Phase
10; if `no`, the document is the final deliverable. Exact JSON shape:
→ **[reference/candidates-and-output.md](reference/candidates-and-output.md)**.

## Phase 10 — Test-only RELATED_IMAGE PR (optional) `[PR]` — DO NOT MERGE

Runs only when input G = `yes`. Base branch `main` only; wire images that are **verified to map to the
proposed tags** into `RELATED_IMAGE_*`; mark the PR test-only; trigger e2e; **leave it open and
unmerged** (close only if the user asks). Full steps:
→ **[reference/shipping-and-test-pr.md](reference/shipping-and-test-pr.md)**.

---

## Anti-patterns (do not do these)

- Propose versions before the Phase 1.4 confirmation.
- Resolve the baseline from a branch `HEAD` instead of a fixed shipped identity (tag / commit / digests).
- Reuse a past matrix without re-reading changelogs and `go.mod` — every request is fresh.
- Exceed the `OCP_MAX` Kubernetes / controller-runtime **minor-line** caps, or use `OCP_MAX` as the operand Go cap (the builder is — Phase 4.1).
- Reject a candidate only because its libraries are newer than the oldest OCP's build — but DO reject (or mark that OCP unsupported) on a hard missing API/behavior there (Phase 4.2).
- Cap by an exact platform `require` instead of the minor line.
- Take forward operand candidates from `bundle/art.yaml` / `images_digest.conf` — those are baseline only.
- Hard-depend on `bundle/art.yaml` (it is absent on some lines) without a fallback.
- A Z-stream operand minor bump, or an operand Go increase on a Z-stream.
- Skip intermediate changelog versions.
- Ship a `.x` / `*` placeholder tag (resolve the exact tag first).
- Wire a test-PR image that does not map to the proposed tag (e.g. the baseline NDR `replace`) so e2e silently tests the old version.
- Overwrite an existing release document without asking.
- Merge or close-by-default the test-only RELATED_IMAGE PR (leave it open and unmerged).
- Commit internal ART/console URLs into the public analysis doc.
- Assume, infer, or invent any `[STOP]` answer instead of ending the run with `QUESTIONS FOR THE USER:`.

## Quick invocation examples

- "Which operands for ZTWIM **1.3.0** on OCP **4.21**, **4.22**, **5.0**? Analysis only, no test PR." (input G = `no`, writes `ztwim_1.3.0_operand_version_analysis.md`)
- "Y-stream analysis **1.3.0**; baseline from the released **1.2.z**; write `ztwim_1.3.0_operand_version_analysis.md`; open the test PR."
- "Z-stream **1.2.1**, OCP **5.0**, support **4.23–5.0**; create the test PR on `main`."
