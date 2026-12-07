# Vibe Auth — runbooks

Each runbook is meant to be executed by someone who did not build the system (checkpoint H4). Commands run on the Appliance host as root unless stated.

## R1. A user lost their phone / MFA device
1. Vibe Auth admin → Users → the user → **Reset MFA**. Their sessions end.
2. They sign in with their password and are asked to enrol a new device.
Audit: `vibe.auth.settings.changed { what: "mfa_reset" }`.

## R2. Single sign-on is down; staff must work
Products in `both` mode keep working with passwords; nothing to do.
Products in `oidc_only` mode: open the product's `/login/local` page and sign in as `vibe-breakglass` with the password from `sudo vibe credentials` (section "Vibe Auth break-glass local admins"). Every use is logged (`vibe.auth.breakglass.used`) and Sentinel raises `SENT-V-AUTH-001`.
Two products differ. **Vibe 1099** signs people in by email and rejects the bare username: sign in as `vibe-breakglass@vibe-1099.local`. **Vibe 1040** requires a second factor even for this account: it must be signed in once and its authenticator app enrolled **when the account is provisioned**, not during the outage; keep that authenticator with the password.
**Check break-glass before you need it:** `sudo vibe identity breakglass-status <slug>` (or the console's Single sign-on panel, which shows "break-glass verified" or "NOT ready" with the reason). It asks the product whether the account exists, is an active administrator, has any required second factor enrolled, and whether the stored password still signs in. The appliance refuses to switch a product to `oidc_only` unless that check passes.
**Test the break-glass sign-in after provisioning and after any product database restore or rollback.** The console's "break-glass ready" pill only means a password is stored; it does not mean the account exists or that the password still matches. If the password is refused: `sudo vibe identity rotate-breakglass <slug>`. If the account is gone: `sudo vibe identity register <slug>`.
When the outage is over, rotate the break-glass password: `sudo vibe identity rotate-breakglass <slug>`.

## R3. Diagnose "Identity provider unavailable"
```
sudo vibe identity status vibe-tb          # registered? mode? provider healthy?
docker logs vibe-auth --tail 100           # broker
docker logs vibe-auth-authentik-server --tail 100
docker exec vibe-console curl -s http://vibe-auth:8080/health   # broker health from inside vibe_net
```
`/health` answers at the bare path whatever the broker's base path (`/vibe-auth` on a shared host, the root of `auth.<domain>` in subdomain-per-app mode). It reports `ok`, `db` and `authentik` (true once the broker has bootstrapped authentik; it stays true if authentik goes down later, so also check authentik's own log).
Common causes: Postgres down (health answers 503 with `db:false`; broker images up to 1.0.28 exit instead and Docker restarts them once Postgres is back, so the health check fails without showing `db:false`), authentik still migrating after an upgrade (wait), a host/IP change without a rebase (R4).

## R4. The firm's IP address or domain changed, or the routing mode was switched
```
sudo vibe identity rebase
```
Re-derives every product's issuer and redirect URIs and recreates the products. The console runs this automatically after a Network settings save; run it by hand after a manual change to `/opt/vibe/state.json`.

## R5. A product cannot sign in after an update ("Fix")
Appliance console → **Single sign-on (Vibe Auth)** panel → the product → **Fix registration** (**Register** if it was never registered), or `sudo vibe identity register <slug>`. Idempotent: keeps the client id, rewrites the env block, recreates the product, ensures the break-glass account.

## R6. Rotate a product's client secret
`sudo vibe identity rotate <slug>` (or **Rotate secret** in the console's Single sign-on panel). The product restarts once with the new secret. People already signed in to the product stay signed in.

## R7. Turn single sign-on off for one product / for everything
- One product: Appliance console → Single sign-on panel → **Disable SSO** (`sudo vibe identity disable <slug>`): registration dropped, mode back to `local`, product restarted.
- Everything: disabling the Vibe Auth app does this for every product first, then stops Vibe Auth.

## R8. Backup and restore
Vibe Backup captures database `vibe_auth` and the `vibe-auth-media` / `vibe-auth-data` volumes through `deploy/backup.contract.yaml`. **Restore order matters** (QUESTIONS Q9): Postgres globals → `vibe-auth` module → products. After the Vibe Auth restore its `post_restore` hook (`/app/hooks/post-restore.sh` in the broker container) runs a rebase + verify; then re-run `sudo vibe identity register-all` if any product reports "provider missing". To run the hook by hand: `docker exec vibe-auth sh /app/hooks/post-restore.sh` (prints the verify result as JSON; every entry should read `"ok":true`). Broker images up to 1.0.28 build the wrong URL for a root-served broker (subdomain-per-app) and the hook fails after five minutes; there, run `sudo vibe identity rebase` instead.
**Check that backups succeed once Vibe Auth is enabled.** On the Appliance the broker's `/data` (audit log) and authentik's `/data` (uploaded logos), `/templates` (the welcome-email template) and `/certs` are host directories under `/opt/vibe/data/apps/vibe-auth/` (`data`, `media`, `templates`, `certs`), not the named volumes `vibe-auth-media` / `vibe-auth-data` that the contract lists. Vibe Backup's staging accepts only a named volume of that name mounted in the container carrying the contract (the broker) and otherwise stops the whole run with "declares volume … but its container does not mount it" (read in the Vibe-Backup source, not yet seen on a box; QUESTIONS.md, Open: "backup contract vs Appliance storage"). After enabling Vibe Auth, run a backup and confirm it completes; until that question is settled, also copy `/opt/vibe/data/apps/vibe-auth/` in your off-box backup. The database `vibe_auth` holds users, MFA devices, registrations and flows; restoring it with the same secrets brought back all of them in a local drill.
Secrets that must survive with the backup: `VIBE_AUTH_AUTHENTIK_SECRET_KEY`, `VIBE_AUTH_SECRET_KEY` (both in `/opt/vibe/env/vibe-auth.env`, root-600 — include `/opt/vibe/env` in your off-box copy of CREDENTIALS).

## R9. Upgrade authentik
The image is pinned by digest in `apps/vibe-auth.yml`. `sudo vibe update vibe-auth` pulls the new broker + authentik pair; blueprints re-apply automatically on start (atomic per file). If the sign-in flow disappears after an upgrade: `docker logs vibe-auth-authentik-worker | grep -i blueprint`.

## R10. Disable MFA enforcement (not recommended)
Vibe Auth admin → Overview → "Disable enforcement (logged)". Recorded as `vibe.auth.mfa.enforcement.disabled` with the administrator's identity (D23). Re-enable from the same place.

## R11. Emergency access to the Vibe Auth console itself
`http://<host-ip>:5180/vibe-auth/admin` (emergency proxy straight to the broker; LAN/Tailscale only). In subdomain-per-app mode the broker is root-served, so it is `http://<host-ip>:5180/admin`. Signing in still needs the `/auth/` route; if authentik is down, use the products' break-glass accounts (R2) — the console has no local password by design.
