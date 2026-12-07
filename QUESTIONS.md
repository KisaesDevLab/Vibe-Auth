# QUESTIONS.md

The Q&A session of 2026-09-16 was folded into the build plan as D25–D30, and the session of 2026-10-02 as D31–D33. Kept for the record.

## Open

- **H1 (Entra tenants)** — deferred, not part of v1 (D26). `docs/entra-setup.md` stays ready.
- **H3 (Phase 7)** — bare-metal box on the office LAN, run by the human with `test/scripts/phase7.sh` (D30, `docs/phase7-checklist.md`). Results to be pasted into `STATE.md`.
- **H4** — runbooks in `docs/firm/runbooks.md` still need execution by a non-author. A proxy dry run against the local Docker stack (2026-12-06, see STATE.md) fixed commands, paths and console labels; the Appliance-only steps (`sudo vibe …`, Vibe Backup, the emergency port) still need the human on a real box.
- **Follow-up: restore ordering in Vibe Backup** (separate PR in `Vibe-Backup`: ordering field in the contract + multi-module restore).
- **Follow-up: the Appliance verifies break-glass** (D33) — the `oidc_only` guard, the console pill and `identity status` should prove the stored `VIBE_BREAKGLASS_PASSWORD_<SLUG>` signs in, so a product database restore that breaks the pair is caught. Not built yet; lands in `Vibe-Appliance`. Register §A and §D.
- **Follow-up: per-product break-glass factor** (D33) — each plan under `docs/integration-plans/` must state password-only or TOTP at provisioning; Time & Billing's plan must provision a factor.
- **Backup contract vs Appliance storage** (found in the 2026-12-06 runbook dry run) — `deploy/backup.contract.yaml` lists volumes `vibe-auth-media` and `vibe-auth-data`. Vibe Backup (`internal/stage/stage.go`, `dockerapi.VolumeMountpoint`) only accepts a named volume of that exact name mounted in the container that carries the contract label (the broker). On the Appliance the broker mounts a host directory (`/opt/vibe/data/apps/vibe-auth/data:/data`) and authentik's media is another host directory, so neither matches: `Stager.Build` returns "declares volume … but its container does not mount it" and `engine.go` aborts the whole run on it, so a backup that includes Vibe Auth would produce no snapshot at all (read in the source, not run); in the standalone `deploy/compose.yml` the broker mounts `vibe-auth-data`, which Compose names `vibe_vibe-auth-data` (project `vibe`), and not the media volume at all. Not run against Vibe Backup here. Decide: list no volumes (the database holds the state; runbook R8 tells the firm to copy the host directories) or move the Appliance to named volumes and mount media in the broker.


## Answered 2026-11-11

| Question | Decision |
|---|---|
| A client ID saved on the settings page silently beat the Appliance's registration ("Client ID Error" on Vibe Portal) | **The environment wins** for issuer, internal base, client ID and secret once it sets the client ID (D35, v1.0.23) |
| A mode saved on the settings page beat `VIBE_AUTH_MODE`, so `vibe identity mode <slug> local` did nothing after a page switch to `oidc_only` | Owner 2026-11-11 (Q&A): **the appliance wins** once it registered the product and sets the mode (D36, v1.0.24) |

## Answered 2026-11-10

| Question | Decision |
|---|---|
| Step-up and Test connection on authentik: its re-sign-in logs the old session out over back-channel, ending the product session (found with Vibe Portal, v1.0.20) | **Keep the session**: hold that one session's logout during the re-sign-in, then move the session to authentik's new one (D34, v1.0.21) |

## Answered 2026-10-02

| Question | Decision |
|---|---|
| Email / SMS codes and regulated products | **Treated as MFA**; no product-side refusal. A firm that needs app/passkey only leaves both off (D31) |
| What should `vibe-it` mean inside products? | **Product administrators**; the "no product access" wording was a documentation error (D32) |
| What does D12 mean for a second factor? | **Per-product policy** stated in each integration plan (D33) |
| Must the Appliance verify break-glass, not just store a password? | **Yes, in scope** — follow-up above (D33) |
| Is Tailscale-mode SSO in scope? | **Not now**; revisit if a firm asks (D33) |
| Directory-driven app access | **Not now**; revisit if a firm asks (D33) |

## Answered 2026-09-16

| # | Question | Decision |
|---|---|---|
| Q1–Q5 | Phase 0 unknowns (secret injection, JWT sessions, Connect keys, LAN routing, Redis) | Resolved by discovery — COMPAT.md |
| Q6 | Phase 7 hardware | Bare-metal LAN box; human runs `phase7.sh` (D30) |
| Q7 | D9 premise false (subpath supported) | **Subpath `/auth/` is the default**; `:8443` kept as `port` profile (D9 revised) |
| Q8 | `sentinel-core` bundles Authentik | **Vibe Auth is the only IdP**; Sentinel consumes it (D25) |
| Q9 | Vibe Backup has no restore ordering | Accept runbook for v1; **follow-up PR** to add ordering |
| Q10 | Console uses shared Basic auth | Stays for v1 |
| Q11 | LAN internal CA not distributed | Accept per-device click-through (D29) |
| Q12 | Entra tenants (H1) | **Not for v1** (D26) |
| Q13 | MyBooks `user_type='client'` | **Denied** SSO (D5/D29) |
| Q14 | Default role maps | Confirmed (D29) |
| Q15 | Sentinel has no audit-ingest endpoint | Added in the **Sentinel roll-out** (Phase 8 step 7, D25) |
| Q16 | Tauri loopback plugin | Use `@fabianlars/tauri-plugin-oauth` (D29) |
| Q17 | Artifact owner | **KisaesDevLab** (D27) — renamed everywhere |
| Q18 | `oidc_only` guard split console/product | Accepted (D28) |
| Q19 | Sibling-repo changes | **Committed on `vibe-auth-integration` branches** |
| Q20 | Pre-existing failing Appliance test on Windows | Ignore |
