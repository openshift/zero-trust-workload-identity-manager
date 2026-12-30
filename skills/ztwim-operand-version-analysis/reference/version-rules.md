# ZTWIM version rules (Phase 2)

Reference for `SKILL.md` Phase 2. Covers the Y-stream vs Z-stream limits, how to pin the baseline
version, and the per-candidate technical-compatibility rules.

## Contents
- §2.1 Y-stream vs Z-stream
- §2.2 Which version is the baseline?
- §2.3 Technical compatibility (10 rules)

## §2.1 Y-stream vs Z-stream

Operand semver is `MAJOR.MINOR.PATCH` (NDR uses a `v` prefix, e.g. `v2.15.0`).

| Stream | ZTWIM example | Allowed operand change | Forbidden |
|--------|---------------|------------------------|-----------|
| **Y-stream** | `1.1.0` → `1.2.0` | **Target the newest available upstream MINOR line minus one (N−1)** per operand, for stability; then take the newest PATCH on that minor line that fits the Phase 4 ceilings. The target **may sit several minor lines above the baseline**. | An operand **MAJOR** bump (needs explicit user approval). |
| **Z-stream** | `1.2.0` → `1.2.1` | **PATCH only** on each operand. | Any operand **MINOR** or **MAJOR** bump. |

**Y-stream target selection (N−1).** Prefer the **N−1 upstream minor line**: take the newest upstream minor
line available for the operand and step **one minor below it** (N−1).

- **"Latest/newest" means the newest upstream MINOR line, not the newest patch** — `1.17.0` and `1.17.3`
  are the same step (both are minor line `1.17`).
- **N−1 is the aim only when all the dependency conditions are satisfied** — the `k8s.io/*` Kubernetes
  library caps, the controller-runtime cap, the Go builder cap (Phase 4.1), **and** any other important
  package/library dependencies the operand hop pulls in (§2.3). It is **not a hard-and-fast rule**: if the
  N−1 target fails any of those conditions (i.e. upgrading to it would break compatibility), do not take
  it — fall back to the **maximum (newest) operand version that satisfies every condition**.
- Within the chosen minor line, take the **newest patch that fits**.
- The old baseline-anchored minor-step cap **no longer applies** — under N−1 the target can sit several
  minor lines above the baseline.

**Go directive on a Z-stream.** *(Z-streams only — on a Y-stream the builder cap in §2.3 rule 3 is the sole Go gate, and the builder choice is already gated by the Phase 4.1 [STOP].)* An operand patch release often raises the `go` directive in its upstream
`go.mod` (upstream rebuilds on the current toolchain, e.g. SPIRE `v1.14.7` `go 1.26.3` → `v1.14.9`
`go 1.26.10`). A **patch-level** `go` increase is normal drift, **not** a reject — ZTWIM 1.1.3 and 1.0.2
both shipped one; record it in the analysis. If the operand's `go` **minor** line moves (e.g. `1.25.x` →
`1.26.x`), **`[STOP]`** and get explicit user approval before proposing it. The binding build constraint
in every case is §2.3 rule 3 (operand `go` ≤ builder `go`).

## §2.2 Which version is the baseline?

The baseline is a **fixed, already-shipped identity** — a release tag, a known commit, or the shipped
image digests for that ZTWIM version. **Do not read it from the moving `HEAD` of a release branch**: that
branch can already contain post-baseline work (Phase 8 pushes to it), which would silently shift the
starting operands. Record the exact baseline identity in the Phase 1.4 confirmation table.

| Stream | Target version | Baseline ZTWIM version for operands | Pinned to |
|--------|----------------|-------------------------------------|-----------|
| **Z-stream** | `X.Y.Z` | **`X.Y.(Z-1)`**. If `Z == 0` this is invalid — the first patch on a new Y-stream is a **Y-stream** analysis, not a Z-stream. | the `X.Y.(Z-1)` release tag / shipped digests on the `release-X.Y` line |
| **Y-stream** | `X.Y.0` (or, if your team ships the first GA as a later patch, the exact version the user names) | **the latest released Z-stream on the previous Y-stream line** — the highest released `X.(Y-1).*` (e.g. target `1.2.0` → baseline `1.1.3`) | the `X.(Y-1).*` release tag / shipped digests |

Example of the trap this avoids: target `1.2.1`, baseline should be **1.2.0** (SPIRE `1.15.5`). If someone
has already pushed `1.15.6` toward `1.2.1` onto `release-1.2`, reading `HEAD` would make the baseline
`1.15.6` and understate the hop (or miss a Go bump) relative to the real `1.2.0`. Pin to the shipped
`1.2.0` identity instead.

## §2.3 Technical compatibility (apply to every candidate)

These apply on top of §2.1 and the Phase 4 ceilings (see
[sources-and-boundaries.md](sources-and-boundaries.md)).

1. **The newest OCP (`OCP_MAX`) sets the Kubernetes and controller-runtime caps.** Every operand must fit
   `OCP_MAX`'s Kubernetes and controller-runtime minor lines. The operand **Go** cap is the ztwim-release
   golang builder (Phase 4.1), **not** `OCP_MAX`. `OCP_MIN` (the oldest OCP): library age alone never
   rejects a candidate, but a hard missing API/behavior on `OCP_MIN` does (Phase 4.2).
2. **Cap by minor line, not by an exact `require`.** An operand's `k8s.io` **minor** must not exceed the
   `OCP_MAX` Kubernetes minor. OCP Kubernetes `1.36.y` allows `k8s.io` `v0.36.*` or older; `v0.37` is a
   **reject** for SPIRE, SCM, NDR, and helper. A newer **patch** on the *same* minor (platform `1.36.2`,
   library `v0.36.3`) **is allowed** — call it out in the doc. The exact `k8s.io` / controller-runtime
   versions pinned in `openshift-apiserver` and `controller-runtime-common` are the **platform's own
   build**; use them to read the minor line, not as an exact-version ceiling for operands.
3. **Go.** The **authoritative Go cap for operands is the ztwim-release golang builder** (Phase 4.1) —
   that image is what compiles the operand builds. Read each operand's `go.mod` `go` directive and
   compare the **full** version (e.g. `1.21.1`), not only the minor, against the builder's full Go
   version: the builder must be **at least** the operand's `go` directive. A hermetic builder does not
   auto-download a newer toolchain, so an operand requiring `1.21.1` is a **reject** on a `1.21.0`
   builder, and an operand requiring Go `1.27` is a reject when the builder is on `1.26.x` — unless the
   builder moves first. Older `go` lines the builder already satisfies are fine; confirm which toolchain
   the build will actually use. (The `openshift-apiserver` `go` directive read in Phase 4.0 is the
   platform's Go for context; the builder governs operand builds.)
4. **controller-runtime** (SPIRE and SCM) must be at or below the `OCP_MAX` minor line. **SCM** talks to
   the API server — treat this cap as the highest risk.
5. **SPIRE** server, agent, and OIDC stay the **same** version. Pick that version by the Y-/Z-stream
   target rule (§2.1) — for a Y-stream, the **newest (maximum) operand version that satisfies every
   dependency condition, aiming for the N−1 minor line**. After the other checks pass, prefer the newest
   **patch** on the chosen minor.
6. **Operator-rendered config (no Helm).** The operator emits agent, server, OIDC, and SCM config and
   container args. For every version hop, read the changelog and confirm that the keys/flags the operator
   still emits are **valid** in the candidate operand. A removed or renamed option is a **required
   operator code change** (SPIRE rejects unknown keys). **Where to look:** `pkg/controller/` ConfigMap
   code and tests (agent, server, OIDC, controller-manager). Example: `retry_bootstrap` →
   `rebootstrap_mode: auto`.
7. **CSI protocol (CSI + NDR).** The *CSI spec version* — the kubelet↔driver protocol defined by
   [container-storage-interface/spec](https://github.com/container-storage-interface/spec), e.g. spec
   `v1.11` → `v1.12` — is **different** from the *spiffe-csi image version* (e.g. `0.2.13`). Kubelet uses
   CSI spec **v1** (`NodePublishVolume`, `NodeUnpublishVolume`). A CSI **spec** bump `v1.11` → `v1.12` is
   allowed (it adds optional RPCs only). A **new CSI spec major** that changes call semantics is a
   reject. Read the driver changelog for behavior on those calls — for example, spiffe-csi `0.2.12`
   returning success when the path is already mounted **prevented** duplicate mounts after a kubelet
   restart. spiffe-csi often has no `k8s.io` client; **NDR** does, so NDR must pass rule 2.
8. **SCM API SDK** should track the chosen SPIRE minor. Call out a **datastore schema migration** if the
   SPIRE changelog lists one.
9. **Do not downgrade the operator's `go.mod`** to match an operand — operand images build separately.
   Note CVEs only when they change which tag you pick; reachability is a separate analysis.
10. **Helper** uses the same Kubernetes and Go caps as the other operands — it is **not** waived just
    because it only imports `wait` / `retry`.
