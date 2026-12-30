# Shipping checklist and the test-only PR (Phases 8 & 10)

Reference for `SKILL.md` Phases 8 and 10. These are separate: Phase 8 is the real shipping work on the
product branches; Phase 10 is an optional, test-only PR on `main` that must never merge (but is left
**open**).

## Contents
- Phase 8 Shipping checklist (after the user approves the proposal)
- Phase 10 Test-only RELATED_IMAGE PR (optional) — DO NOT MERGE, leave open

---

## Phase 8 — Shipping checklist (after the user approves the proposal)

This is the **separate** shipping work — distinct from the Phase 10 test PR. When the versions are
approved for the product branches, update:

| Location | What to change |
|----------|----------------|
| `Makefile` | `VERSION ?=` (the operator version — for a ZTWIM version bump) |
| `pkg/version/version.go` | Operand version constants (plus `OperatorVersion` for a ZTWIM version bump) |
| `config/manager/manager.yaml` | `RELATED_IMAGE_*` (plus the `OPERATOR_VERSION` env for a ZTWIM version bump) |
| Bundle CSV `bundle/manifests/...clusterserviceversion.yaml` | `relatedImages` + matching `env`; for a ZTWIM version bump also `metadata.name`, `metadata.annotations.createdAt`, the container `OPERATOR_VERSION`, and `spec.version` |
| `config/manifests/bases/...clusterserviceversion.yaml` | `metadata.name` and `spec.version` (for a ZTWIM version bump) |
| `bundle/<operator>.package.yaml` | `currentCSV` (for a ZTWIM version bump) |
| `pkg/controller/` + tests | ConfigMap templates, if any config keys changed |
| Operator `go.mod` | Only if SCM API types changed |
| Release repo `release-X.Y` | `.gitmodules`, rebuild, and refresh `images_digest.conf` |

> The ZTWIM-version-bump rows above are the ART layered-product z-stream file set. The exact set varies
> by operator — **always confirm against the previous z-stream version-bump PR in the same repo** before
> opening the shipping PR. `bundle/<operator>.package.yaml` is required by the `olm_bundle_konflux`
> pipeline for any operator with `update-csv`.

Do **not** bump ocp-build-data or Konflux in this skill unless the user extends the scope.

---

## Phase 10 — Test-only RELATED_IMAGE PR (optional) `[PR]` — DO NOT MERGE, leave open

Runs only when input G = `yes`. Pattern:
[PR #180](https://github.com/openshift/zero-trust-workload-identity-manager/pull/180) and the test-PR step
in the release process.

1. **Base branch: `main` only** (never `master`). Create the feature branch from `main`.
2. Update **`config/manager/manager.yaml`** and the **bundle CSV**
   (`bundle/manifests/...clusterserviceversion.yaml` — both `env` and `relatedImages`) for the SPIRE
   triple, CSI, SCM, NDR, and `RELATED_IMAGE_SPIFFE_CSI_INIT_CONTAINER`.
3. **Images must map to the proposed tags.** For **each bumped operand (including NDR)**, use a stage /
   Konflux digest or another pullspec **verified to map to the proposed tag**. Do **not** default to the
   already-shipped `art.yaml` `replace` value when the proposal upgrades the operand — that wires the old
   image and e2e silently tests the baseline. If a proposed-tag image is unavailable, **`[STOP]` and ask**
   for a verified pullspec; proceed with a partial test **only if the user explicitly approves**, and then
   note in the PR body which operand was tested against a non-proposed image and that e2e did not cover
   that bump. Do not open the PR with a mismatched image on the strength of a PR-body note alone.
4. **CSI init-container image source:** take `RELATED_IMAGE_SPIFFE_CSI_INIT_CONTAINER` (UBI) from
   `bundle/art.yaml` **only on a line where that file exists** (e.g. `release-1.1`). When `art.yaml` is
   absent on the target `release-X.Y` (it is 404 on `release-1.2` / `main`), fall back to the init-image
   pullspec in the release repo `images_digest.conf` / `manager.yaml`, or, if none is found, `[STOP]` and
   ask — do not hard-depend on the missing file.
5. PR title/body: mark it **test-only**, name the target ZTWIM `X.Y.Z`, include the operand table, link
   the analysis doc, note any operand whose proposed-tag image was unavailable, and state **"Do not
   merge."**
6. Open the PR against **`main`**; return the URL; trigger the documented e2e (e.g. `/test e2e-operator`).
7. **Leave the PR open and unmerged** (it is the durable e2e / review surface). Close it only if the user
   explicitly asks to close it.
