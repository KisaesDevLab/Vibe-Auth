# Per-product SSO implementation plans

One file per product, each self-contained enough to hand to an engineer (or a Claude Code session) with the repo checked out. They instantiate the shared recipe in `../INTEGRATION-PLAN.md` §2 against each product's actual code, with `file:line` anchors verified on 2026-09-17, and they fold in what the first real appliance run taught us (below). Read `../INTEGRATION-PLAN.md` §1 (rules I1–I14) once; every plan assumes it.

Reference implementation: `trial-balance-app` (Express + stateless JWT). Files to copy from, all on its `main`:

| Concern | File |
|---|---|
| Engine, session adapter, `/auth/*` middleware, local-login policy | `server/src/lib/vibeAuth.ts` (409 lines) |
| User adapter + audit sink | `server/src/lib/vibeAuthUsers.ts` |
| Break-glass CLI adapter | `server/src/vibeAuthAdapter.ts` (31 lines) |
| Migration (package SQL + `auth_sessions_oidc`) | `server/migrations/20260916000001_vibe_auth.js` |
| SPA login flow, `#sso_token` hand-off | `client/src/utils/loginFlow.ts`, `client/src/pages/LoginPage.tsx`, `client/src/pages/AuthenticationSettingsPage.tsx` |
| Private package in a Docker build | `Dockerfile.server` (BuildKit secret `NODE_AUTH_TOKEN`, `server/.npmrc`) |
| End-to-end test against the fake IdP | `test/sso-e2e.mjs` (648 lines), `test/fake-idp.mjs`, `.github/workflows/sso-e2e.yml` |
| Operator note | `docs/sso.md` |
| Manifest `sso` block | `.appliance/manifest.json` and `Vibe-Appliance/console/manifests/vibe-tb.json` |

## Lessons from the first LAN-box run (2026-09-17) that every plan must respect

These are not in `INTEGRATION-PLAN.md`; they were learned enabling Vibe Auth and Trial Balance on `vibebackup01` (Ubuntu 24.04, LAN mode, `http://192.168.68.50`).

1. **Scheme follows the rendered origin.** LAN mode is plain `http://<ip>`; Caddy binds :443 with `tls internal` but its CA never issues a certificate for a bare IP, so `https://<ip>` fails the TLS handshake. Every URL a product builds or registers (`VIBE_OIDC_PUBLIC_URL`, redirect URIs, the issuer, the SPA's callback) must carry the scheme of `ALLOWED_ORIGIN` as rendered, never a hardcoded `https`. Appliance fixes: `lib/identity.sh` (broker origin and product base URL), broker 1.0.2 (`applyApplianceHints`). If your product computes an absolute URL anywhere in the login flow, derive it from `X-Forwarded-Proto` (the package's `requestOrigin` with `trustProxy: true`) or from `VIBE_OIDC_PUBLIC_URL`.
2. **No secure context on the LAN.** WebAuthn/passkeys are unavailable at `http://<ip>`; authentik's MFA enrolment silently offers only TOTP/static there. Do not make a product's SSO session depend on a passkey step. Session cookies must honour the product's existing `SESSION_SECURE`-style switch (Trial Balance: `cookiesAreSecure()`); the appliance renders it `false` in LAN mode.
3. **`Cross-Origin-Opener-Policy` warnings are noise on http.** Helmet-style COOP headers are ignored by browsers on untrustworthy origins and logged to the console. Trial Balance strips the header only on the package's own HTML pages (popup hand-off). Do not chase this warning.
4. **Caddy strips the product prefix, and the `/auth/*` matcher is mandatory when the SPA is a separate container.** The API sees `/auth/oidc/callback`; the browser sees `/<prefix>/auth/oidc/callback`. Engine `basePath: ""`, React `basePath: import.meta.env.BASE_URL`. (The one app that must keep its prefix, the broker, uses the new manifest flag `routing.stripPrefix: false`; products do not.)
5. **Every overlay service must hang off the routed service's `depends_on`.** `enable-app.sh` runs `compose up -d <routed services>`; anything outside that closure never starts. `Vibe-Appliance/tests/compose/overlay-closure.test.js` enforces it. If your product adds a worker for SSO (none should), wire it in.
6. **The DB password extractor reads `DATABASE_URL=`, `DB_PASSWORD=`, any `*_DATABASE_URL=` or `*POSTGRESQL__PASSWORD=`.** A product env template that names its database URL differently must use one of those shapes.
7. **`breakglassCommand` runs inside the shipped image, from its `WORKDIR`.** Trial Balance's is `["node","server/node_modules/@kisaesdevlab/vibe-auth/dist/cli.js","breakglass","ensure","--json"]` because its `WORKDIR` is `/app` and the server package lives under `server/`. Verify with `docker run --rm --entrypoint sh <image> -c 'ls <path>'` (or `node -e` on distroless) before committing the manifest. The console token travels on stdin, never argv.
8. **Console images copy the whole directory; guard the require graph.** A new top-level module that is not copied into the image crash-loops the container and aborts bootstrap. Products with hand-listed `COPY` lines in their Dockerfiles have the same exposure: prefer `COPY . ./` + `.dockerignore`, and add a build-time `require.resolve` pass (see `Vibe-Appliance/console/scripts/check-requires.js`).
9. **authentik 2026.8 wants its Base URL.** The appliance seeds `AUTHENTIK_WEB__BASE_URL` and broker 1.0.3 writes the setting. Nothing for products to do; noted so nobody "fixes" it product-side.
10. **Registration only happens on enable or via the Identity panel.** After changing a product's `sso` block, the host needs `sudo vibe identity register <slug>` (or "Fix registration"); a rebuilt image alone does not re-register.

## Lessons from the Payroll & Time implementation (2026-09-20)

Both were errors in a written plan, caught while implementing. Check them on every remaining product.

11. **Check what the SPA already owns under `/auth` before writing the `/auth/*` matcher.** Lesson 4 says the matcher is mandatory when the SPA is a separate container; it does not say the SPA may already have routes there. Payroll & Time serves its emailed login-link and password-reset landing pages at `/auth/magic` and `/auth/reset`; a blanket matcher would have sent every such link to the API, which answers `404 not_found`. Grep the SPA's router for `/auth` first. On a collision, route the engine's paths one by one — `/auth/oidc/*`, `/auth/status`, `/auth/me`, `/auth/settings`, `/auth/settings/*` — in the manifest **and** in the product's own reverse proxy and dev proxy. `lib/identity.sh` still finds the tier (first matcher under `/auth`); the Appliance's manifest validator was generalised to allow it (`Vibe-Appliance` PR #9: every `redirectPaths` / `logoutPaths` entry must be covered by a matcher on the auth tier).
12. **Break-glass must not be provisioned before the product's first-run setup.** A product whose setup wizard locks once *any* admin row exists (Payroll & Time: `anySuperAdminHasExisted`) is bricked by `identity register` running first: `ensure` creates the only admin, the wizard refuses for ever, and there is no company to administer. Payroll & Time's adapter refuses `createLocalUser` and JIT `create` until setup has completed — but the Appliance swallows that failure (`_id_breakglass … || true`), so the operator must run setup and then register again. Appliance follow-up D.1 (verify break-glass) would surface it.
13. **Do not trust `linked.user.role` when minting the session.** If the adapter's `setRole` keeps the old role (last-admin protection — the package offers no way to refuse, follow-up D.3), `linkOrProvision` still returns the *mapped* role. Re-read the row in `SessionAdapter.create`.
14. **A `sid` claim does not survive token refresh by itself.** Products with short access tokens and rotating refresh rows (Payroll & Time: 15 min) must carry the `sid` on the refresh row, or the first rotation turns an SSO session into an anonymous one that sign-out cannot match to its `auth_sessions_oidc` row.

## Order and status

Status checked against each product's GitHub repository and `Vibe-Appliance` main on **2026-12-07**. Client version is what the product's lockfile resolves. Below 1.0.27 lacks the `return_to` open-redirect fix and the D34 hold-extension fix; below 1.0.28 lacks the login-CSRF browser binding. Below 1.0.30 lacks the IdP reachability probe (`vibe_auth_error=idp_unreachable` instead of a blank 502) and the slower-IdP callback timeouts. The eight products in use were upgraded to 1.0.30 and released on 2026-12-07. "Real sign-in" means a sign-in recorded against real authentik, not the fake IdP; "real authentik 2026-12-07" means SSO sign-in, sign-out (old token refused at once), wrong-browser refusal and break-glass in `oidc_only` all passed against authentik 2026.8.2 and broker 1.0.30 on the dev box, from each product's published release image, plus sign-in start redirecting to the login page with `idp_unreachable` while authentik was stopped (scripted browser over http; not yet on an appliance). The Appliance pins no versions (`defaultTag: latest`): a box gets these only when an operator runs Update.

| # | Product | Plan | Variant | SSO on default branch | Released | Client | Appliance manifest `sso` | Real sign-in recorded | Notes |
|---|---|---|---|---|---|---|---|---|---|
| 0 | Trial Balance | (reference) | Express + JWT | yes, PR #8 (2026-09-17), hardening #9 | v0.1.61 | 1.0.30 | yes (`vibe-tb`) | yes: real authentik 2026-12-07 | sign-out now revokes the session (PR #41) |
| 1 | Time & Billing | `vibe-time-billing.md` | Express + Redis sessions, Tauri | yes, direct commits 2026-09-22 | **no** | 1.0.8 | **no manifest** | no (`ops/docs/progress/sso.md`: H5 not run) | not ready |
| 2 | MyBooks | `mybooks.md` | Express + JWT | **no**: PR #291 merged into `release/engine-compat` (135 commits ahead of `main`), engine PR #157 is on main | **no** | 1.0.25 (on that branch) | yes; break-glass not provided by design | yes: real browser against the Vibe Auth test stack (PR #291) | `both` only; not on main |
| 3 | AI Router | `vibe-ai-router.md` | Fastify + memory sessions | no | — | — | no | — | planned |
| — | **all products** | `break-glass-and-rollout-risks.md` | — | — | — | — | — | — | read first |
| 4 | Tax Research Chat | `vibe-tax-research-chat.md` | Express + JWT | yes, PR #11 (2026-09-22) | v0.11.5 | 1.0.30 | yes | yes: real authentik 2026-12-07 | API image base pinned to `node:24-alpine3.22` |
| 5 | 1099 | `vibe-1099.md` | Express + Redis sessions | yes, PR #6 (2026-09-18) | v0.1.25 | 1.0.3 | yes | no | **hardening PR #7 still open**; not ready |
| 6 | Entity | `vibe-entity.md` | Express + Postgres sessions | no repository in the org | — | — | no | — | planned |
| 7 | Investments | `vibe-investments.md` | Express + Postgres sessions | no repository in the org | — | — | no | — | planned |
| 8 | Calculators | `vibe-calculators.md` | Express + Postgres sessions, distroless | yes, PR #4 (2026-09-22) | **no** | 1.0.5 | yes | no (PR #4) | not ready |
| 9 | 1040 | `vibe-1040.md`, `vibe-1040-findings.md` | Fastify + Postgres sessions, MFA gate | yes, PR #1 (2026-09-22) | v0.12.3 | 1.0.30 | yes | yes: real authentik 2026-12-07 | no step-up by design; Test connection signs an SSO admin out of authentik (`docs/sso.md`) |
| 10 | Recap | `vibe-recap.md` | Fastify + Postgres sessions | yes, `3b876b2` (2026-09-20) | v0.6.4 | 1.0.30 | yes | yes: real authentik 2026-12-07; earlier real browser on the dev box | |
| 11 | Connect | `vibe-connect.md` | Express + express-session, existing OIDC, Tauri | no | — | — | no | — | planned |
| 12 | Backup | `vibe-backup.md` | Go, no auth, console-proxied | — | — | — | — | — | decided: no in-app SSO |
| 13 | Payroll & Time | `vibe-payroll-time.md` | Express + JWT, kiosk realm untouched | yes, PRs #3, #4, #6 (firm-only, 2026-10-19) | v1.8.3 | 1.0.30 | yes | yes: real authentik 2026-12-07 | sign-out now revokes the session (PR #16); kiosk realm untouched |
| 14 | Printer | `vibe-printer.md` | no users; edge gate only | — | — | — | — | — | decided: no in-app SSO |
| 15 | Transaction Converter | `vibe-transaction-convertor.md` | Express + Postgres sessions, single image | yes, `e530578` (2026-10-03) | v0.1.58 | 1.0.30 | yes | yes: real authentik 2026-12-07 | |
| 16 | Notes | (built on Vibe Auth from the start) | Express, desktop app + admin site | yes, `8233da4` (2026-12-04) | v0.3.5 | 1.0.30 | yes, `minBroker` 1.0.20 | yes: real authentik 2026-12-07 (no ordinary local passwords, so the local-sign-in check is break-glass only) | Vibe Auth is its only sign-in besides `vibe-breakglass` |
| 17 | Sentinel | (Phase 8 step 7) | — | yes, PR #1 (2026-10-03) | v0.1.0 | 1.0.6 | **no `sso` block** (`sentinel-core`) | no | the Appliance cannot register it; not ready |
| 18 | Files portal (Vibe-Portal) | — | — | yes, `b0196ff` (2026-11-10) | v0.5.29 | 1.0.30 | yes (`vibe-files-portal`), `minBroker` 1.0.20 | yes: real authentik 2026-12-07; its own e2e also runs against real authentik | release is cut locally (`pnpm release:image`); the tag workflow cannot write the package |

Products on a different box from Vibe Auth: see `remote-broker.md` (not supported yet; gap analysis and design).

Each plan ends with the same exit gate (`../INTEGRATION-PLAN.md` §2 "Exit gate per product") plus one appliance check: `sudo vibe identity register <slug>` on the LAN box, then a sign-in in `both` mode, then `oidc_only` with the break-glass login.
