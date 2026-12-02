//! Operator-approved email changes for deployments without outbound email.
//! The client rewraps the existing user key; vault ciphertext is never rewritten.
use axum::{extract::State, Json};
use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::Utc;
use constant_time_eq::constant_time_eq;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use uuid::Uuid;
use worker::Env;

use crate::{
    auth::Claims,
    crypto::{generate_salt, hash_password_for_storage},
    d1_query, db,
    error::AppError,
    models::user::User,
    notifications,
};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailTokenRequest {
    master_password_hash: String,
    new_email: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EmailRequest {
    #[serde(flatten)]
    auth: EmailTokenRequest,
    new_master_password_hash: String,
    key: String,
    token: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Grant {
    user_id: String,
    old_email: String,
    new_email: String,
    security_stamp: String,
    expires_at: i64,
    token_sha256: String,
}

fn denied() -> AppError {
    AppError::BadRequest("Email change requires a current administrator approval and code; no email is sent by this deployment.".into())
}

fn normalize_email(value: &str) -> Result<String, AppError> {
    let value = value.trim().to_ascii_lowercase();
    let parts: Vec<_> = value.split('@').collect();
    if value.len() > 254
        || !value.is_ascii()
        || value.chars().any(char::is_whitespace)
        || parts.len() != 2
        || parts[0].is_empty()
        || !parts[1].contains('.')
        || parts[1].starts_with('.')
        || parts[1].ends_with('.')
        || value.chars().any(char::is_control)
    {
        return Err(AppError::BadRequest("Invalid email address".into()));
    }
    Ok(value)
}

impl Grant {
    fn allows(&self, id: &str, old: &str, new: &str, stamp: &str, now: i64) -> bool {
        self.user_id == id
            && self.old_email == old
            && self.new_email == new
            && old != new
            && self.security_stamp == stamp
            && self.expires_at > now
            && self.token_sha256.len() == 64
            && self.token_sha256.bytes().all(|c| c.is_ascii_hexdigit())
    }

    fn accepts_token(&self, token: &str) -> bool {
        let digest = hex::encode(Sha256::digest(token.as_bytes()));
        constant_time_eq(digest.as_bytes(), self.token_sha256.as_bytes())
    }
}

fn valid_wrapped_key(key: &str) -> bool {
    // Bitwarden AES-256-CBC/HMAC user-key wrapper: IV | encrypted 64-byte key | MAC.
    let Some(parts) = key.strip_prefix("2.") else {
        return false;
    };
    let decoded: Result<Vec<_>, _> = parts.split('|').map(|s| STANDARD.decode(s)).collect();
    decoded.is_ok_and(|p| p.len() == 3 && p[0].len() == 16 && p[1].len() == 80 && p[2].len() == 32)
}

async fn authorize(
    env: &Env,
    claims: &Claims,
    payload: &EmailTokenRequest,
) -> Result<(User, Grant, String), AppError> {
    super::enforce_rate_limit(
        env,
        "LOGIN_RATE_LIMITER",
        format!("email-change:{}", claims.sub),
        "Too many email change attempts. Try again later.",
    )
    .await?;
    let target = normalize_email(&payload.new_email)?;
    let db = db::get_db(env)?;
    let row: Value = d1_query!(&db, "SELECT * FROM users WHERE id = ?1", claims.sub)
        .map_err(|_| AppError::Database)?
        .first(None)
        .await?
        .ok_or_else(denied)?;
    let user: User = serde_json::from_value(row).map_err(|_| AppError::Internal)?;
    // Recheck against the primary; token validation may have read a replica.
    if user.security_stamp != claims.sstamp {
        return Err(denied());
    }
    let grant: Grant = serde_json::from_str(
        &env.secret("EMAIL_CHANGE_GRANT")
            .map_err(|_| denied())?
            .to_string(),
    )
    .map_err(|_| denied())?;
    if !grant.allows(
        &user.id,
        &user.email,
        &target,
        &user.security_stamp,
        Utc::now().timestamp(),
    ) {
        return Err(denied());
    }
    if !user
        .verify_master_password(&payload.master_password_hash)
        .await?
        .is_valid()
    {
        return Err(AppError::Unauthorized("Invalid password".into()));
    }
    if User::find_by_email(&db, &target).await?.is_some() {
        return Err(AppError::BadRequest("Email is already in use".into()));
    }
    Ok((user, grant, target))
}

#[worker::send]
pub async fn request_token(
    claims: Claims,
    State(env): State<Arc<Env>>,
    Json(payload): Json<EmailTokenRequest>,
) -> Result<Json<Value>, AppError> {
    authorize(&env, &claims, &payload).await?;
    // The separately provisioned high-entropy code is delivered by the operator.
    Ok(Json(json!({})))
}

#[worker::send]
pub async fn change_email(
    claims: Claims,
    State(env): State<Arc<Env>>,
    Json(payload): Json<EmailRequest>,
) -> Result<Json<Value>, AppError> {
    let (user, grant, target) = authorize(&env, &claims, &payload.auth).await?;
    if !grant.accepts_token(&payload.token) {
        return Err(denied());
    }
    if !valid_wrapped_key(&payload.key)
        || !STANDARD
            .decode(&payload.new_master_password_hash)
            .is_ok_and(|v| v.len() == 32)
        || payload.key == user.key
        || payload.new_master_password_hash == payload.auth.master_password_hash
    {
        return Err(AppError::BadRequest("Client must rederive authentication and rewrap the existing user key for the new email".into()));
    }
    let salt = generate_salt()?;
    let iterations = super::server_password_iterations(&env);
    let hash =
        hash_password_for_storage(&payload.new_master_password_hash, &salt, iterations).await?;
    if grant.expires_at <= Utc::now().timestamp() {
        return Err(denied());
    }
    let now = db::now_string();
    let db = db::get_db(&env)?;
    // One atomic compare-and-swap consumes the grant, revokes old sessions and
    // keeps the email, password verifier and wrapped key consistent on failure.
    // Do not touch ciphers, folders, private keys, attachments or the user ID.
    let updated: Option<Value> = d1_query!(&db,
        "UPDATE users SET email = ?1, email_verified = 0, master_password_hash = ?2, password_salt = ?3, password_iterations = ?4, key = ?5, security_stamp = ?6, updated_at = ?7 WHERE id = ?8 AND security_stamp = ?9 AND email = ?10 AND NOT EXISTS (SELECT 1 FROM users WHERE lower(email) = ?1) RETURNING id",
        target, hash, salt, iterations, payload.key, Uuid::new_v4().to_string(), now,
        user.id, user.security_stamp, user.email)
        .map_err(|_| AppError::Database)?.first(None).await?;
    if updated.is_none() {
        return Err(denied());
    }
    notifications::publish_user_logout((*env).clone(), claims.sub, now, Some(claims.device));
    Ok(Json(json!({})))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant() -> Grant {
        Grant {
            user_id: "u".into(),
            old_email: "old@example.com".into(),
            new_email: "new@example.com".into(),
            security_stamp: "s".into(),
            expires_at: 200,
            token_sha256: hex::encode(Sha256::digest(b"secret-code")),
        }
    }

    #[test]
    fn grant_is_scoped_expiring_and_single_use() {
        let g = grant();
        assert!(g.allows("u", "old@example.com", "new@example.com", "s", 199));
        for (id, old, new, stamp, now) in [
            ("other", "old@example.com", "new@example.com", "s", 199),
            ("u", "wrong@example.com", "new@example.com", "s", 199),
            ("u", "old@example.com", "other@example.com", "s", 199),
            ("u", "old@example.com", "new@example.com", "rotated", 199),
            ("u", "old@example.com", "new@example.com", "s", 200),
        ] {
            assert!(!g.allows(id, old, new, stamp, now));
        }
        assert!(g.accepts_token("secret-code"));
        assert!(!g.accepts_token("wrong-code"));
    }

    #[test]
    fn validates_email_and_key_shapes() {
        assert_eq!(
            normalize_email(" New@Example.COM ").unwrap(),
            "new@example.com"
        );
        for bad in ["", "a@@b.com", "a@b", "a @b.com", "a@.com", "a@b.com\0"] {
            assert!(normalize_email(bad).is_err());
        }
        let valid = format!(
            "2.{}|{}|{}",
            STANDARD.encode([1; 16]),
            STANDARD.encode([2; 80]),
            STANDARD.encode([3; 32])
        );
        assert!(valid_wrapped_key(&valid));
        assert!(!valid_wrapped_key("2.invalid|invalid|invalid"));
        assert!(!valid_wrapped_key(&format!("{valid}|extra")));
    }
}
