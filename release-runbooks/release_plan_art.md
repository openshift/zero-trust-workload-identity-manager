# ZTWIM ART Release Runbook — `release_plan_art.md`

> **Purpose:** canonical, unambiguous runbook for releasing **Zero Trust Workload
> Identity Manager (ZTWIM)** z-streams through the ART pipeline.
>
> **Invoke:** `@chai-bot release ztwim <version> using release-runbooks/release_plan_art.md`
>
> **Companion:** the build/stage **monitoring** procedure lives in
> `release_plan_monitor.md` (same `release-runbooks/` directory); Steps 4 and 5 hand off to it. Release
> **inputs are defined only here** — the monitor file never re-declares them.
>
> **This file lives in `release-runbooks/` of `openshift/zero-trust-workload-identity-manager`
> (`main`).** ⚠️ That repo is **public** — the internal companion doc (`release_plan_art.INTERNAL.md`) holds the internal pipeline/dashboard URLs;
> nothing internal-only is committed to this public file.

---

## 0. Operating rules — these ALWAYS win

- **No silent defaults.** Wherever Chai would pick a default, it presents the default
  and **requires an explicit yes/no** before proceeding.
- **Inputs are explicit.** Every step begins with a bold **"Inputs from you"** line so you
  always know exactly what Chai needs from you at that step — including when it needs
  **nothing** (read-only) and when it needs you to **trigger** something.
- **Be brief.** When driven by this file, Chai keeps every response short, states "this
  is a brief response," and offers an elaborate version on request.
- **[PR] Every real PR ends at a human approval click** — Chai returns the PR URL and
  says *"please get it approved."* **Exception:** the Step 7 test PR is never merged, so
  it needs **no approval**. No auto-merge anywhere.
- **No fabricated values.** Chai never invents or blindly pastes a value it must verify
  (versions, SHAs, digests, branch targets, approver names) — it resolves from the
  authoritative source or asks.
- **[HANDOFF] Chai never triggers the ART build/release pipelines** (`build-layered-products`,
  `release-from-fbc`, prod). It is read-only; a separate ART write-persona/human triggers
  them in the ART Konflux console. Chai handholds the inputs and confirms the hand-off
  actually started the run. (PR-driven CI such as `e2e-operator` is separate — see Step 7.)
- **RCA is evidence-based**, and **distinguishes infrastructure vs configuration vs
  functional failures.** Cite the failing step/log; "cause not determined from logs" is
  valid.
- **Legend:**
  - `[AUTO]` autonomous read-only — *if a read looks wrong/incomplete, highlight it to
    the user with next steps.*
  - `[PR]` Chai does it, human approves — *ensure the relevant PRs are actually merged
    before proceeding.*
  - `[HANDOFF]` user/ART triggers — *confirm the trigger succeeded.*
  - `[STOP]` stop and ask.

---

## Repositories & branches
Branch names are **version-parametrised, not hardcoded** (`zero-trust-X.Y` /
`release-X.Y`; `1.1` shown as the current example). **The operator branch is not always
two-part** — e.g. the `1.0` line is `release-1.0.0` while `1.1`/`1.2` are `release-1.1`/
`release-1.2`; Chai **lists the actual branch and confirms it**, never assumes the pattern.

| Role | Repo | Branch |
|---|---|---|
| ART config | `openshift-eng/ocp-build-data` | `zero-trust-X.Y` (e.g. `zero-trust-1.1`) |
| Operator (upstream) | `openshift/zero-trust-workload-identity-manager` | `release-X.Y` or `release-X.Y.Z` (confirm actual); **the Step 7 test PR targets this same release branch, not `main`** |
| Operand — spire-server / spire-agent / oidc-discovery-provider | `openshift/spiffe-spire` | per `images/*.yml` |
| Operand — spire-controller-manager | `openshift/spiffe-spire-controller-manager` | per `images/*.yml` |
| Operand — spiffe-csi | `openshift/spiffe-spiffe-csi` | per `images/*.yml` |
| Operand — spiffe-helper | `openshift/spiffe-spiffe-helper` | per `images/*.yml` |
| Konflux release config | `releng/konflux-release-data` (GitLab) | — |
| Shipment data | `hybrid-platforms/art/ocp-shipment-data` (GitLab) | `main` |

> Each operand is **independent** and may be shared across previous + new versions —
> Chai (or the human) verifies operand branch/version per release, never assumes.

---

## Step 1 — Collect & confirm inputs `[STOP]`
**Inputs from you:** **all of 1a–1g** — supply the release version (1a) and give an
explicit **yes/no** on every default. Chai raises nothing in this step.

| # | Input | File · field | Notes |
|---|---|---|---|
| 1a | Operator version | ztwim `Makefile` `VERSION`; `bundle/…package.yaml` `currentCSV`; `bundle/manifests/…csv.yaml` name/version/`createdAt`/`OPERATOR_VERSION`; `config/manifests/bases/…csv` name/version; `pkg/version/version.go` | **User supplies the explicit release version. `auto` is NOT supported.** Chai edits the full file set, modelled on the previous z-stream bump PR |
| 1a′ | group version | ocp-build-data `group.yml` `version` | Set to the explicit release version |
| 1b | Operator & operand target branch | ocp-build-data `images/<img>.yml` `branch.target` | Version-dependent; Chai lists all, flags pinned tags and any drift from `bundle/image-references`, user confirms each |
| 1c | OCP target versions | `group.yml` `OCP_TARGET_VERSIONS` | User supplies |
| 1d | Golang builder | `streams.yml` `rhel-9-golang.image` | **Ask which Go version and RHEL (9/10); verify the selected builder base image exists** |
| 1e | UBI base image | `streams.yml` `rhel9.image` | **Ask which UBI base; verify it exists.** Not limited to a fixed set (ubi-minimal, ubi-micro, ubi-pqc-minimal, … are examples) |
| 1f | Dependency images | ztwim `bundle/art.yaml` `external-images[].replace` on the operator branch; operand pins in `bundle/image-references` | Chai **reads** and asks the user to confirm; Chai does **not** edit — if a change is needed, point the user to update `bundle/art.yaml` in the ztwim repo |
| 1g | QE & DOC approvers | `group.yml` `mr_approvers.QE`/`.DOCS` + matching GitLab groups in `ocp-shipment-data` | User supplies real GitLab CEE usernames/groups |

**End of Step 1:** Chai summarises all chosen inputs in a **table** and gets explicit
yes/no before continuing.

## Step 2 — Pre-analysis (BEFORE any PR) `[AUTO]`
**Inputs from you:** *none* — read-only. Chai reports a go/no-go checklist; you only act
if it flags a red item.
1. **Multi-arch + health:** confirm the chosen UBI and dependency images exist for all
   `group.yml` `arches` (`x86_64, ppc64le, s390x, aarch64`); report the Red Hat catalog
   health grade (from the catalog, never estimated).
2. **Commits:** latest commit ID, short hash, date for each operator/operand `branch.target`.
3. **Containerfile/pre-reqs:** `Containerfile.art` + bundle files present and consistent
   on the target branches.
4. **Report** a go/no-go checklist; do not advance with an open red flag.

5. **Pre-Step-3 summary table (MANDATORY `[STOP]`):** before raising any PR, display ONE
   consolidated table covering **every Step 1 input (1a–1g)** PLUS, per operator/operand,
   the **`branch.target` commit (short hash + date)** and the **multi-arch verification
   result** (built/verified for every `group.yml` `arch`). Get an explicit **yes/no** on
   this table before advancing to Step 3.

   _Inputs (all of Step 1):_

   | # | Input | Value |
   |---|---|---|
   | 1a | Operator (release) version | |
   | 1a′ | Group version | |
   | 1b | Operator & operand branch targets | |
   | 1c | OCP target versions | |
   | 1d | Golang builder | |
   | 1e | UBI base image | |
   | 1f | Dependency images / operand pins | |
   | 1g | QE / DOC approvers | |

   _Commits + multi-arch (Step 2):_

   | Component | Source repo | branch.target | Commit | Date | Multi-arch (all arches) |
   |---|---|---|---|---|---|
   | operator | | | | | |
   | spire-server / agent / oidc | | | | | |
   | spire-controller-manager | | | | | |
   | spiffe-csi-driver | | | | | |
   | spiffe-helper | | | | | |

## Step 3 — Raise configuration PRs `[PR]`
**Inputs from you:** **approve each PR** (Chai returns the URLs) and **confirm any
operand-pin / branch-target change** before it is applied.
Apply confirmed values to ocp-build-data (`group.yml`, `streams.yml`, `images/*.yml`) and
the operator version bump (ztwim operator branch). Raise each PR, return the URL, say
*"please get it approved."* **[STOP]** until **merged**.

## Step 4 — Build images via `build-layered-products` `[HANDOFF]` → monitor
**Inputs from you:** **trigger `build-layered-products`** in the ART console (Chai can't)
and **confirm the run started**.
1. **Pre-build gate:** verify **all required PRs are merged** and ART is picking up the
   intended config + source commits. An approved-but-*unmerged* ocp-build-data PR can
   make ART build with the *previous* operand versions — flag and stop if so.
2. **Instruct the user to trigger `build-layered-products`**; handhold every mandatory
   input; confirm the run actually started.
3. **Monitoring, image inspection, and the green signal: follow `release_plan_monitor.md`
   (M1–M3).** Return here once the green signal is given.

## Step 5 — Stage release via `release-from-fbc` `[HANDOFF]` → monitor
**Inputs from you:** **trigger `release-from-fbc`** with the exact mandatory field values
Chai provides, and **confirm it started**.
Give the exact value for **every mandatory field** required to start `release-from-fbc`;
the user triggers it; confirm it started; **monitor per `release_plan_monitor.md` (M4).**

## Step 6 — Validate the stage build `[AUTO]`
**Inputs from you:** *none* — Chai reports; confirm the shipment MR / labels only if asked.
A shipment MR is auto-created in `ocp-shipment-data` (example: MR !962).
1. Verify the **`stage-release-success`** label.
2. Cross-check: **images file** (SHA digests for operator, operands, bundle),
   **advisory.yaml link** (full shipped-image list), **per-OCP-version files** (one per
   selected OCP version; **highlight any intended version missing**).

## Step 7 — Test-only `RELATED_IMAGES` PR on the operator **release branch** — DO NOT MERGE, NO APPROVAL `[PR]`
**Inputs from you:** *none to raise it*; **confirm once CI is green** so Chai can close it
in Step 8.
Purpose: run the existing e2e + CI suite against the latest stage builds. Throwaway PR,
never merged, **needs no approval**.
1. Cut the throwaway branch **off the operator release branch** confirmed in Step 1b
   (e.g. `release-1.1`), **never `main`**; the test PR targets that same
   `release-X.Y`/`release-X.Y.Z` branch.
2. Replace the `RELATED_IMAGES` entries in **both** `config/manager/manager.yaml` and
   `bundle/manifests/zero-trust-workload-identity-manager.clusterserviceversion.yaml`
   with the stage-build digests.
3. Raise the PR against the release branch and return the URL (no "get it approved" — it won't be merged).
4. **Trigger e2e** by commenting **`/test e2e-operator`** and **`/test e2e-operator-arm64`** on the PR.
   *Note:* the `e2e-operator-arm64` job may not yet be defined for every operator release
   branch; it is being enabled in parallel, so if Prow reports the arm64 job is unknown,
   proceed with `e2e-operator` (amd64) passing and run `e2e-operator-arm64` once it is
   available.
5. **All CI jobs must pass, including `e2e-operator` and `e2e-operator-arm64`.** On an **infra-related** failure (confirm from the Prow job logs), re-trigger the **failed job** by commenting `/test <failed-job>` on the PR.

## Step 8 — Report CI, then close the test PR `[AUTO]` → `[PR]` close
**Inputs from you:** **your ack on all-green** to close the unmerged PR.
1. Report pass/fail. **ALL CI jobs on the PR must pass, not only e2e** — on failure name
   the failing job/test and the log-based reason (infra vs config vs functional).
2. On **all green + user ack:** **close the PR without merging**, confirm `main`
   unchanged, proceed to Step 9.

## Step 9 — Prepare the PROD release command `[STOP]` → `[HANDOFF]`
**Inputs from you:** **explicit go-ahead** to start prod; **confirm the OCPBUGS/CVE Jira
list** Chai presents (add/remove links); **dry-run choice** (default `false`); then
**trigger prod**. (Manual testing may still happen after e2e passes.)
1. **Bug/CVE candidate list — Chai assembles it first.** Query Jira for issues in the
   **`ZTWIM`** project with **`component = zero-trust-workload-identity-manager`**, scan
   each issue **title for a `CVE` or `BUG` keyword**, and present the **probable list of
   Jira links** (key + title + link) for the user to pick which to include.
   *(A specific **label** filter will be added here once the team provides the label name;
   until then, filter by component + title keyword.)*
2. **MANDATORY:** the user **confirms/edits the final list** of fixed OCPBUGS + CVE Jira
   links from that candidate list — no guessing, no auto-fill.
   *(LP path has no auto bug-sweep; `jira-bugs` is a manual list; CVEs come from ProdSec
   `Vulnerability`-type Jira issues with `CVE-…`/`pscomponent:…` labels.)*
3. Assemble the prod parameters (`group`, `assembly`, `fbc-pullspecs`,
   **`jira-bugs` = the confirmed list**, `target-release-date`) and present for review.
4. **`dry-run` is OPTIONAL.** Default is **`dry-run=false`**; run `dry-run=true` only on
   explicit opt-in (stage was already validated). Running prod is `[HANDOFF]`.

---

## Resume & retry
Each step records completion; on resume Chai restarts from the first **incomplete** step
and does not repeat successful ones. A failed step is retried in place; re-running a
build/CI job is `[HANDOFF]`. **When a fix changes the inputs of an already-completed step
(e.g. a source/config change that needs a new build + stage), restart from the earliest
affected step and repeat its downstream validation — don't retry a later step against
stale images.** **Classify every failure as infrastructure, configuration, or
functional** — infra failures suggest a retry; config/functional failures need a fix
first.

## Stop / monitor / report rules
- **Stop + explicit yes/no:** Step 1 inputs, every default, each real-PR approval, the
  Step 4 pre-build gate, the Step 8 close, Step 9 go-ahead + OCPBUGS/CVE collection, any
  pre-analysis red flag.
- **Monitor:** Steps 4, 5, 8 (build/stage monitoring per `release_plan_monitor.md`);
  report meaningful changes + final outcome only.
- **Report failure:** evidence (step/test + log cause, classified) + concrete next step.
