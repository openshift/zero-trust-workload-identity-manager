# Candidates, changelogs, and the analysis document (Phases 5, 6, 7, 9)

Reference for `SKILL.md` Phases 5–7 and 9. The document format here is **self-contained** — it does not
depend on an external `ztwim_X.Y_operand_version_analysis.md` existing in the repo.

## Contents
- Phase 5 Discover and shortlist candidates
- Phase 6 Changelog analysis
- Phase 7 Analysis document outline
- Phase 9 Document delivery + JSON summary
- Upstream changelog URLs

---

## Phase 5 — Discover and shortlist candidates `[AUTO]`

Discover candidates for **every** operand — including NDR and helper — from **upstream GitHub releases**.
The baseline sources (`bundle/art.yaml`, `images_digest.conf`, ocp-build-data) only show what shipped, so
they can never move the shortlist forward; use them for the **baseline** (Phase 3) only.

| Operand | Candidate source (forward versions) | Baseline source (do **not** use for candidates) |
|---------|-------------------------------------|-------------------------------------------------|
| SPIRE | [spiffe/spire releases](https://github.com/spiffe/spire/releases) + `CHANGELOG.md` | operator pins / ocp-build-data |
| CSI | [spiffe/spiffe-csi releases](https://github.com/spiffe/spiffe-csi/releases) + `CHANGELOG.md` | operator pins / ocp-build-data |
| SCM | [spire-controller-manager releases](https://github.com/spiffe/spire-controller-manager/releases) + `CHANGELOG.md` | operator pins / ocp-build-data |
| NDR | [node-driver-registrar releases](https://github.com/kubernetes-csi/node-driver-registrar/releases) + changelog | `manager.yaml`/CSV + `images_digest.conf` (ship pullspec) |
| Helper | [spiffe/spiffe-helper releases](https://github.com/spiffe/spiffe-helper/releases) | release repo `images_digest.conf` / ocp-build-data |

**Shortlist:** apply the Y-/Z-stream target rule in [version-rules.md](version-rules.md) (§2.1). For a
Y-stream, **aim for the N−1 minor line** (the newest upstream minor line minus one) and take the **newest
patch on that line**, but if N−1 fails any dependency condition — §2.3, the Phase 4 ceilings, or the Go
builder (Phase 4.1, in [sources-and-boundaries.md](sources-and-boundaries.md)) — **fall back to the
maximum version that satisfies all of them** (Z-stream: the newest patch on the baseline minor). Read each candidate tag's
`go.mod`. Run **§2.3 rule 6** (operator config) and **rule 7** (CSI) before locking the proposal.

**Rejected versions:** keep a list with a one-line reason each, for the doc and the JSON (Phase 9).

---

## Phase 6 — Changelog analysis (required, every hop) `[AUTO]`

For **each operand**, and for **every** released version **after the baseline through the proposed
version**:

1. Read the upstream `CHANGELOG.md` or release notes.
2. Classify each bullet: **Security** (note the CVE when stated), **Fixed**, **Added**, **Changed**,
   **Deprecated**, **Removed**, **Breaking**.
3. Use this heading style per operand version (self-contained — no external document is required):

   ```
   ##### <operand> <version> — <YYYY-MM-DD>
   - Security: ...
   - Fixed: ...
   - Added: ...
   - Changed / Deprecated / Removed / Breaking: ...
   ```

4. **Do not skip versions.**

SPIRE: a single changelog covers server, agent, and OIDC (they are one version).

---

## Phase 7 — Analysis document `[AUTO]` → user review

Use this self-contained outline (it does not require an existing baseline document to mirror):

1. **Summary** — a table: Operand | Baseline (ZTWIM `X.Y.Z` + pinned identity) | Proposed | Bump type.
2. **Caps used** — Kubernetes and controller-runtime (from `OCP_MAX`), and Go (from the release builder, Phase 4.1).
3. **Constraint context** — the ceiling table from Phase 4.
4. **Supported OCP range** — the oldest-OCP conclusion: **Testing required** items, and any candidate
   **rejected / OCP marked unsupported** for a hard missing API (Phase 4.2).
5. **Per-operand sections** — an attribute table; the changelog (Phase 6); upstream links; and
   **operator config impact** if any.
6. **Versions considered but not recommended** — the reject table.
7. **Per-operand reasoning** — why the chosen version is best, and the residual risks.
8. **Ceiling assertion** (per operand) — the highest permissible tag for this ZTWIM release and **why no
   newer** tag is allowed.

---

## Phase 9 — Document delivery + machine summary `[AUTO]`

1. Write the markdown to the output path. **Default: `ztwim_X.Y.Z_operand_version_analysis.md`** at the repo root (per
   target, so a Z-stream run does not overwrite a Y-stream doc). **If the file already exists, `[STOP]`
   and ask** before overwriting — never clobber an existing release document.
2. Append (or include at the end of the doc) this JSON summary:

```json
{
  "ztwim_release": "<X.Y.Z>",
  "ocp_targets": ["<OCP_1>", "<OCP_2>", "...", "<OCP_N>"],
  "ocp_min": "<OCP_MIN>",
  "ocp_max": "<OCP_MAX>",
  "ocp_primary": "<OCP_MAX>",
  "operands": {
    "spire-server": "<ver>",
    "spire-agent": "<ver>",
    "spire-oidc-discovery-provider": "<ver>",
    "spiffe-csi-driver": "<ver>",
    "spire-controller-manager": "<ver>",
    "csi-node-driver-registrar": "<ver>",
    "spiffe-helper": "<ver>"
  },
  "rejected": [
    {"component": "<name>", "version": "<ver>", "reason": "<why>"}
  ]
}
```

> `spire-server`, `spire-agent`, and `spire-oidc-discovery-provider` are always the **same** SPIRE
> version (§2.3 rule 5 in [version-rules.md](version-rules.md)).

> **`ocp_targets` must list every OCP target** from Input D, **in order** — not just the min and max. A
> four-target run emits `["4.22","4.23","5.0","5.1"]`, never `["4.22","5.1"]`. The derived caps stay
> machine-readable as the separate fields `ocp_min` / `ocp_max` (and `ocp_max` == `ocp_primary`).

> **Every entry must be concrete and factual.** In both `operands` and `rejected`, `version` is an exact
> released version — **never** a pattern like `1.16.x` or `*` — and `reason` describes what **actually**
> happened — **never** an if/then hypothetical like "rejected if the builder stays Go 1.26". Patterns and
> conditional "if/then" wording are not allowed in `version` or `reason`. (This dovetails with the
> execution model's `[STOP]` rule: a run with an open `[STOP]` emits no JSON at all, so the JSON only ever
> describes a fully resolved run and contingent entries should not arise.)

3. Present the path to the user. If the input G toggle is `yes`, proceed to **Phase 10** (see
   [shipping-and-test-pr.md](shipping-and-test-pr.md)). If `no`, the analysis document is the final
   deliverable and the run is complete.

Any worked examples in a team `evals/` folder (if one exists) are **calibration only** — not the answer
for a new release.

---

## Upstream changelog URLs

| Operand | Changelog |
|---------|-----------|
| SPIRE | https://github.com/spiffe/spire/blob/main/CHANGELOG.md |
| CSI | https://github.com/spiffe/spiffe-csi/blob/main/CHANGELOG.md |
| SCM | https://github.com/spiffe/spire-controller-manager/blob/main/CHANGELOG.md |
| NDR | https://github.com/kubernetes-csi/node-driver-registrar/tree/master/CHANGELOG |
| Helper | https://github.com/spiffe/spiffe-helper/releases |
