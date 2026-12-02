# Aisz private deployment

- Worker: `aisz-vault`; custom domain: `https://vault.aisz.mom`.
- Independent D1 database: `aisz-vault`, binding `vault1`.
- Source fork: `yiying6964/warden-worker`; upstream base: `7a9f6b9e3cb46449f50df33d7577481ccb9f1b71`.
- Deployments run only through the manual `Deploy Aisz Vault` workflow in `yiying6964/cloudflare_temp_email`. That repository already holds the authorized Cloudflare deployment credential. The mail deployment workflow is not changed or triggered.
- The source fork's GitHub Actions are disabled. No upstream sync, automatic deployment, attachment storage, mobile push relay, cron deletion, or scheduled backup is enabled.
- Web Vault is pinned to `v2026.6.4` and its published SHA-256 digest is checked before extraction.

## Registration and credentials

`DISABLE_USER_REGISTRATION=true` now blocks both the UI and the registration handler. Registration fails closed unless explicitly enabled; the upstream email allowlist is still enforced when enabled.
Set `ALLOWED_EMAILS` to one exact login address, not a wildcard. Open registration only briefly while provisioning the owner's account, then set `DISABLE_USER_REGISTRATION=true` again.
The allowlist does not verify email ownership. Do not leave an unclaimed owner address open for registration.

`JWT_SECRET`, `JWT_REFRESH_SECRET`, and `ALLOWED_EMAILS` are Worker encrypted secrets, provisioned from dedicated GitHub Secrets, not plaintext Wrangler bindings. The main mailbox JWT is unrelated and grants no access to this vault.
Locally generated credentials are stored under the sibling `.private` directory with Windows current-user DPAPI. Do not commit or log these values. The master password is never placed in a deployment secret or sent to Cloudflare in plaintext by the web client.

## Recovery and limitations

### Operator-approved login email changes

`POST /api/accounts/email-token` and `/api/accounts/email` support the pinned
Web Vault's email-change flow without enabling an outbound email service.
The first endpoint validates approval and the current master password; it does
not send mail. The UI locale override explains that the operator supplies the code.

The `EMAIL_CHANGE_GRANT` Worker secret is a JSON object containing `user_id`,
`old_email`, `new_email`, `security_stamp`, Unix-seconds `expires_at`, and
`token_sha256` (lowercase SHA-256 hex of a random code with at least 128 bits).
Provision only after explicit owner approval and deliver the code separately.
No grant means fail closed. Match both email addresses in normalized lowercase.
Bind the grant to the current security stamp, give it a short expiry, and delete
it after completion. A password change or logout-all invalidates the grant.

The client keeps the master password and user key, derives authentication using
the new email salt, and rewraps the user key. A single conditional SQL update
changes email, verifier, wrapped key and security stamp together. Concurrent
changes and code replay fail; existing vault ciphertext and user ID stay intact.
This is operator approval, NOT proof of destination email ownership; the email
verified flag is reset. Registration remains closed. Update the registration
allowlist separately if the owner's login email changes.

Before authorizing a real change, take an encrypted backup and record item counts
and ciphertext digests. Afterward sign in with the new email and the SAME master
password, verify existing entries/TOTP decrypt, compare ciphertext digests, and
remove the grant. Never restore just the old email without its matching verifier
and wrapped key. Existing password-protected exports remain independently usable.

Checks: `cargo test --locked --lib`, `cargo fmt -- --check`, and
`node --test scripts/email-change.test.mjs`.

Use the Web Vault's password-protected encrypted JSON export for a portable backup. Keep the export and its password outside this Cloudflare account and outside the only device holding the live vault.
For a full server backup, follow `db-backup-recovery.md` and export D1 with a suitable credential. D1 includes unencrypted account metadata; encrypt database exports before storing them externally. No external backup destination has been configured yet.

This deployment does not provide emergency access or email-based master-password recovery. Forgetting the master password without a usable recovery method or backup can make the vault data unrecoverable.
The project has not been formally audited. Before importing important credentials, test creating, editing, locking/unlocking, exporting and restoring a dummy item and TOTP entry. Do not use the vault's own TOTP as its only unlock factor.
