# Baseline sources and platform boundaries (Phases 3 & 4)

Reference for `SKILL.md` Phases 3 and 4. Phase 3 = "what shipped" (the **baseline**). Phase 4 = the
**platform ceilings** derived from the newest OCP. Per "Which branch do I read?" in `SKILL.md`: baseline
facts come from a fixed shipped identity; the Go builder (Phase 4.1) comes from the **target**
`release-X.Y`.

## Contents
- Phase 3.1 Where operands are pinned
- Phase 3.2 Historical reference table (fallback only)
- Phase 3.3 Release repo
- Phase 3.4 Baseline operand sources (NDR, helper, art.yaml fallback)
- Phase 4.0 Derive the OpenShift component git refs
- Phase 4.1 Go builder cap (authoritative for operands)
- Phase 4.2 Oldest-OCP: test target, with a hard-incompatibility reject

---

## Phase 3 — Baseline: "what shipped" `[AUTO]`

Resolve the baseline from a **fixed, already-shipped identity** — the release tag, a known commit, or the
shipped image digests for the baseline version (§2.2 in [version-rules.md](version-rules.md)). Do **not**
read it from a branch `HEAD`. Everything here describes what **shipped** — never a source of forward
candidates (that is Phase 5).

### 3.1 Where operands are pinned (operator repo)

Primary, reliable sources (present on current lines):

| Operand | Pinned in (primary) |
|---------|---------------------|
| SPIRE, CSI, SCM | `pkg/version/version.go`, `config/manager/manager.yaml` `RELATED_IMAGE_*`, and the bundle CSV `relatedImages` |
| NDR | `config/manager/manager.yaml` `RELATED_IMAGE_NODE_DRIVER_REGISTRAR` + the bundle CSV, and the release repo `images_digest.conf` |
| Helper | The **release repo** `images_digest.conf` (3.3); confirm in ocp-build-data |

`bundle/art.yaml` is a **secondary** source for the NDR ship pullspec and is **not reliable across lines**
— it exists on `release-1.1` but is **absent (404) on `release-1.2` and `main`**. Use it only when
present; see 3.4 for the fallback.

### 3.2 Historical reference (fallback only)

Use this table only when the live sources are unreachable; **prefer the primary sources in 3.1**. Treat
every `.x` / `*` entry as **unresolved** — read the exact tag from the release repo / ocp-build-data for
the target line. **Never ship a `.x` or `*`.**

| ZTWIM | SPIRE | CSI | SCM | NDR | Helper |
|-------|-------|-----|-----|-----|--------|
| 1.0.0 | 1.13.3 | 0.2.8 | 0.6.3 | v2.9.4 | 0.10.0 |
| 1.0.1 | 1.13.3 | 0.2.8 | 0.6.4 | v2.9.4 | 0.10.0 |
| 1.0.2 | 1.13.6 | 0.2.8 | 0.6.4 | v2.9.4 | 0.10.0 |
| 1.0.3 | 1.13.6 | 0.2.8 | 0.6.4 | v2.9.4 | 0.10.0 |
| 1.0.4 | 1.13.6 | 0.2.8 | 0.6.4 | v2.9.4 | 0.10.0 |
| 1.1.0 | 1.14.7 | 0.2.8 | 0.6.4 | v2.15.0 | 0.11.x |
| 1.1.1 | 1.14.7 | 0.2.8 | 0.6.4 | v2.15.0 | 0.11.x |
| 1.1.2 | 1.14.7 | 0.2.13 | 0.6.6 | v2.15.0 | 0.11.x |
| 1.1.3 | 1.14.9 | 0.2.13 | 0.6.6 | v2.15.0 | 0.11.x |
| 1.2.0 | 1.15.5 | 0.2.13 | 0.7.1 | v2.17.0 | 0.12.0* |

\* Helper patch — confirm the exact tag in the release repo / ocp-build-data.

### 3.3 Release repo (re-read every analysis)

[zero-trust-workload-identity-manager-release](https://github.com/openshift/zero-trust-workload-identity-manager-release)

| Branch | What to read |
|--------|--------------|
| baseline's shipped identity | `.gitmodules` (the operand git branches built) and `images_digest.conf` (the digests that shipped, including NDR and helper — **baseline only**) |
| `main` | `catalogs/v4.XX`, `catalogs/v5.0` — which OCP lines carry which ZTWIM bundles |

Do **not** read the golang-builder here. The Go cap is decided in Phase 4.1 from the **target** branch;
reading a `Containerfile.*` off the baseline line would use the wrong branch (e.g. `release-1.2` for a
`1.3.0` analysis) and skip the question Phase 4.1 asks when `release-1.3` does not exist.

### 3.4 Baseline operand sources (NDR, helper, and the `art.yaml` fallback)

1. **ocp-build-data (baseline line):** `https://github.com/openshift-eng/ocp-build-data/tree/zero-trust-X.Y`
   for the **baseline line** (e.g. [`zero-trust-1.1`](https://github.com/openshift-eng/ocp-build-data/tree/zero-trust-1.1)
   when the target is `1.2.0`) — `images/*.yml` for the operator and operand branch targets/tags. Baseline
   only; forward candidates come from Phase 5.
2. **NDR / helper baseline — primary:** `config/manager/manager.yaml` + the bundle CSV (operator) and the
   release repo `images_digest.conf` for the baseline's shipped identity. These are present on current
   lines and are the source of truth for what shipped.
3. **`bundle/art.yaml` — only when present:** on lines where it exists (e.g. `release-1.1`), the
   `external-images[]` entry `name: csi-node-driver-registrar` maps `search` (upstream tag) → `replace`
   (Red Hat ship image). Example:
   [release-1.1/bundle/art.yaml](https://github.com/openshift/zero-trust-workload-identity-manager/blob/release-1.1/bundle/art.yaml).
   **Fallback when it is absent (404 on `release-1.2` / `main`):** take the NDR baseline from
   `manager.yaml`/CSV + `images_digest.conf` (step 2). Do not stall or invent a value because `art.yaml`
   is missing.

---

## Phase 4 — Platform ceilings from the newest OCP `[AUTO]`

### 4.0 Derive the OpenShift component git refs (do not ask the user)

From `OCP_MAX` (input C):

1. Use branch **`release-<OCP_MAX>`** on
   [openshift-apiserver](https://github.com/openshift/openshift-apiserver) and
   [controller-runtime-common](https://github.com/openshift/controller-runtime-common)
   (`5.0` → `release-5.0`, `4.23` → `release-4.23`).
2. Verify the branch exists (the `go.mod` URL returns HTTP 200). **If a component has no `release-<OCP>`
   branch** (e.g. `controller-runtime-common` has no `release-4.20` / `release-4.21`), read the same
   `release-<OCP>` branch of
   [cluster-network-operator](https://github.com/openshift/cluster-network-operator) and take the
   `k8s.io/*` / `sigs.k8s.io/controller-runtime` versions from its `go.mod` instead.
3. Also read the `OCP_MIN` branch, but **only** to spot API/behavior differences and **test targets**
   (4.2).

Raw `go.mod`:

- `https://raw.githubusercontent.com/openshift/openshift-apiserver/<ref>/go.mod`
- `https://raw.githubusercontent.com/openshift/controller-runtime-common/<ref>/go.mod`

**Ceiling set** (derived from `OCP_MAX`; document it in the analysis):

| Field | Source | How to apply |
|-------|--------|--------------|
| **k8s.io/api, apimachinery, client-go, apiserver** | `openshift-apiserver` `go.mod` require lines | Read the **minor** (`v0.XY`). Cap operands by that minor line; a newer patch on the same minor is allowed. |
| **Kubernetes version** | map `k8s.io/*` `v0.XY` → Kubernetes `1.XY` | — |
| **sigs.k8s.io/controller-runtime** | `controller-runtime-common` `go.mod` | Minor-line cap. |
| **Go (platform reference only)** | `go` directive in `openshift-apiserver` `go.mod` | Context only — the **operand** Go cap is the golang builder (4.1). |

No proposed operand may depend on a **newer minor** of `k8s.io/*` or **controller-runtime** than the
`OCP_MAX` minor line. The exact `require` versions in those two platform repos are the platform's own
build, **not** the operand ceiling — do not reject an operand merely for exceeding an exact platform
patch.

### 4.1 Go builder cap (authoritative for operands)

On the ztwim-release branch matching the **target** ZTWIM (`release-X.Y`), read the builder `FROM` line in
`Containerfile.*` (e.g. `Containerfile.spire-server`). It has the shape
`registry.redhat.io/openshift/golang-builder:golang-builder-v<GO_MINOR>-rhel9` — a **registry pullspec**,
not a GitHub repo. The `<GO_MINOR>` in that tag is the authoritative Go cap for operands (e.g.
`golang-builder-v1.26-rhel9` on both `release-1.1` and `release-1.2` → Go `1.26`); record it in the
analysis "Caps used" section.

**When `release-X.Y` does not exist** (common for a brand-new Y-stream not yet branched), **`[STOP]`** and
ask the user which Go builder to use. Accept exactly three answers:
- `main`,
- the previous release branch (`release-X.(Y-1)`), or
- a value the user types — another branch name, or a Go version such as `1.26`.

Do not add other choices, and do not guess. If the user did not give caps, state the caps from the
`OCP_MAX` boundaries + the builder explicitly.

### 4.2 Oldest-OCP: test target, with a hard-incompatibility reject

`OCP_MIN` (the oldest OCP in the range) is primarily a **test target**, not a library-age reject gate:
- **Library age alone does not reject.** Do not reject a candidate just because its libraries are newer
  than the oldest OCP's own build — that would reject versions that actually shipped (ZTWIM 1.2 shipped
  against `OCP_MAX` = 5.0 while 4.23 was also in range). Flag changelog API / CSI-spec / webhook-TLS items
  as **Testing required** on the oldest OCP.
- **A hard incompatibility does reject.** If a candidate requires an API, field, or behavior that is
  **missing on a supported OCP** (`OCP_MIN` or any OCP in Input D's range), **reject the candidate**, or
  **`[STOP]` and ask the user to approve dropping that OCP** from the supported range (Input D) — do not
  leave it as merely "Testing required," and do not mark an in-range OCP unsupported and continue on your
  own. Record the decision (and any approved range change) in the doc's "Supported OCP range" section.
- **An approved range change re-runs the analysis.** If the user approves dropping an OCP, update Input D,
  return to the Phase 1.4 confirmation with the corrected C/D (confirm `C == max(D)` again), then
  **re-derive the Phase 4 ceilings and re-run the Phase 5 shortlist** before continuing. Dropping the
  newest OCP changes `OCP_MAX` (and with it the Kubernetes / controller-runtime caps), and dropping any
  OCP can make a previously rejected candidate valid — so never reuse a shortlist built against the old
  range.
