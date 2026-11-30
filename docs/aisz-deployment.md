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

Use the Web Vault's password-protected encrypted JSON export for a portable backup. Keep the export and its password outside this Cloudflare account and outside the only device holding the live vault.
For a full server backup, follow `db-backup-recovery.md` and export D1 with a suitable credential. D1 includes unencrypted account metadata; encrypt database exports before storing them externally. No external backup destination has been configured yet.

This deployment does not provide emergency access or email-based master-password recovery. Forgetting the master password without a usable recovery method or backup can make the vault data unrecoverable.
The project has not been formally audited. Before importing important credentials, test creating, editing, locking/unlocking, exporting and restoring a dummy item and TOTP entry. Do not use the vault's own TOTP as its only unlock factor.
