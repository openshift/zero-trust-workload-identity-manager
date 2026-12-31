# ZTWIM ART Release — Build & Stage Monitoring (`release_plan_monitor.md`)

> **Purpose:** the build/stage **monitoring and green-signal** procedure for ZTWIM
> z-stream releases. Companion to `release_plan_art.md` (the main runbook) — its Step 4
> and Step 5 hand off to this file and back.
>
> **Single source of truth for inputs:** the release version, branches, OCP targets and
> image values are defined **only in `release_plan_art.md` (Step 1)**. This file never
> re-declares them — it uses the values already confirmed there.
>
> **This file lives in `release-runbooks/` of `openshift/zero-trust-workload-identity-manager`
> (`main`) and is PUBLIC** — no internal URLs (those stay in `release_plan_art.INTERNAL.md`).

---

## M0. Rules (inherited from `release_plan_art.md` §0)
Same legend. Chai **does not trigger** builds/releases (`[HANDOFF]`); here it only
**monitors and reports**. Be brief. RCA is evidence-based and **classified
(infrastructure / configuration / functional)**; cite the failing step/log.

## M1. Build monitoring — after `build-layered-products` is triggered `[AUTO]`
**Inputs from you:** *none* (read-only). Chai monitors and flags.
1. Monitor the build of: **operator + all operands + 1 bundle + 1 catalog image**.
2. Watch each to completion; on failure, name the component + log-based cause (classified).

## M2. Image inspection `[AUTO]`
**Inputs from you:** *none.*
For each built image (operator, operands, bundle, catalog), `skopeo inspect` and verify:
- **multi-arch** manifest for all `group.yml` `arches` (`x86_64, ppc64le, s390x, aarch64`)
- **creation timestamp** is fresh (this run, not a stale rebuild)
- **version label** values match the intended release version
- built **versions / commits / arches** match what Step 1 confirmed

## M3. Green signal `[AUTO]` → `[STOP]`
**Inputs from you:** *none* to compute; Chai reports the result.
Give the **green signal** only when M1 + M2 fully pass. Any red flag → stop, report
(classified), and return to `release_plan_art.md` for the fix. Never advance to stage
release with an open red flag.

## M4. Stage-release monitoring — after `release-from-fbc` is triggered `[AUTO]`
**Inputs from you:** *none.*
Watch the `release-from-fbc` run to completion and confirm it produced the stage
shipment (main runbook Step 6 validates the shipment MR). On failure, name the cause
(classified).

---
*Return to `release_plan_art.md` once the green signal (M3) is given and stage
monitoring (M4) completes.*
