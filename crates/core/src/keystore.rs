use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use p256::ecdsa::SigningKey;
use pbkdf2::pbkdf2_hmac;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const PBKDF2_ITERATIONS: u32 = 600_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedKeystoreFile {
    pub version: String,
    pub alg: String,
    pub kdf: String,
    pub kdf_iterations: u32,
    pub key_id: String,
    pub permitted_actor: String,
    pub created_at_epoch: u64,
    pub expires_at_epoch: u64,
    pub retired: bool,
    pub rotated_to_key_id: Option<String>,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

fn now_epoch() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn derive_kek(passphrase: &str, salt: &[u8], iters: u32) -> Zeroizing<[u8; 32]> {
    let mut kek = Zeroizing::new([0u8; 32]);
    pbkdf2_hmac::<Sha256>(passphrase.as_bytes(), salt, iters, kek.as_mut());
    kek
}

pub fn enforce_owner_only_permissions(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(path).map_err(|e| e.to_string())?.permissions();
        perms.set_mode(0o600);
        std::fs::set_permissions(path, perms).map_err(|e| e.to_string())?;
    }
    #[cfg(windows)]
    {
        if let Ok(user) = std::env::var("USERNAME") {
            let grant = format!("{user}:(F)");
            let _ = std::process::Command::new("icacls")
                .arg(path)
                .args(["/inheritance:r", "/grant:r", &grant])
                .output();
        }
    }
    Ok(())
}

pub fn encrypt_p256_scalar(
    scalar: &[u8; 32],
    passphrase: &str,
    key_id: &str,
    permitted_actor: &str,
    ttl_secs: u64,
) -> Result<EncryptedKeystoreFile, String> {
    crate::identifiers::validate_key_id(key_id)?;
    crate::identifiers::validate_did_or_actor(permitted_actor)?;
    if passphrase.len() < 12 {
        return Err("passphrase must be at least 12 characters".into());
    }
    let mut salt = [0u8; 16];
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut salt);
    rand::thread_rng().fill_bytes(&mut nonce_bytes);

    let kek = derive_kek(passphrase, &salt, PBKDF2_ITERATIONS);
    let cipher = Aes256Gcm::new_from_slice(kek.as_ref()).map_err(|e| e.to_string())?;
    let ct = cipher.encrypt((&nonce_bytes).into(), scalar.as_ref())
        .map_err(|_| "AES-256-GCM encryption failed".to_string())?;

    let now = now_epoch();
    Ok(EncryptedKeystoreFile {
        version: "suitemark-keystore/v1".into(),
        alg: "AES-256-GCM".into(),
        kdf: "PBKDF2-HMAC-SHA256".into(),
        kdf_iterations: PBKDF2_ITERATIONS,
        key_id: key_id.into(),
        permitted_actor: permitted_actor.into(),
        created_at_epoch: now,
        expires_at_epoch: now.saturating_add(ttl_secs.max(60)),
        retired: false,
        rotated_to_key_id: None,
        salt_b64: B64.encode(salt),
        nonce_b64: B64.encode(nonce_bytes),
        ciphertext_b64: B64.encode(ct),
    })
}

pub fn with_decrypted_signing_key<F, R>(
    ks: &EncryptedKeystoreFile,
    passphrase: &str,
    actor: &str,
    f: F,
) -> Result<R, String>
where
    F: FnOnce(&SigningKey) -> Result<R, String>,
{
    if ks.retired {
        return Err("signing key has been retired via key rotation".into());
    }
    if now_epoch() > ks.expires_at_epoch {
        return Err("signing key time-bound lease has expired".into());
    }
    if ks.permitted_actor != actor {
        return Err(format!("actor '{actor}' is not authorized for key '{}'", ks.key_id));
    }
    let salt = B64.decode(&ks.salt_b64).map_err(|e| e.to_string())?;
    let nonce_bytes = B64.decode(&ks.nonce_b64).map_err(|e| e.to_string())?;
    let ct = B64.decode(&ks.ciphertext_b64).map_err(|e| e.to_string())?;
    let nonce_arr: [u8; 12] = nonce_bytes.try_into().map_err(|_| "invalid GCM nonce length".to_string())?;

    let kek = derive_kek(passphrase, &salt, ks.kdf_iterations);
    let cipher = Aes256Gcm::new_from_slice(kek.as_ref()).map_err(|e| e.to_string())?;
    let pt = Zeroizing::new(
        cipher.decrypt((&nonce_arr).into(), ct.as_ref())
            .map_err(|_| "AES-256-GCM decryption failed (invalid passphrase or tampered keystore)".to_string())?
    );
    if pt.len() != 32 { return Err("decrypted key must be 32 bytes".into()); }
    let mut raw_scalar = Zeroizing::new([0u8; 32]);
    raw_scalar.copy_from_slice(&pt);
    let sk = SigningKey::from_slice(raw_scalar.as_ref()).map_err(|e| e.to_string())?;
    let res = f(&sk);
    drop(sk);
    res
}

pub fn generate_new_encrypted_keyfile(
    out_path: &Path,
    passphrase: &str,
    key_id: &str,
    permitted_actor: &str,
    ttl_secs: u64,
    import_scalar: Option<[u8; 32]>,
) -> Result<String, String> {
    let mut scalar = Zeroizing::new([0u8; 32]);
    if let Some(imp) = import_scalar {
        scalar.copy_from_slice(&imp);
    } else {
        rand::thread_rng().fill_bytes(scalar.as_mut());
    }
    let sk = SigningKey::from_slice(scalar.as_ref()).map_err(|e| e.to_string())?;
    let pub_hex = hex::encode(sk.verifying_key().to_encoded_point(false).as_bytes());
    drop(sk);

    let ks = encrypt_p256_scalar(&scalar, passphrase, key_id, permitted_actor, ttl_secs)?;
    let json = serde_json::to_string_pretty(&ks).map_err(|e| e.to_string())?;
    std::fs::write(out_path, format!("{json}\n")).map_err(|e| e.to_string())?;
    enforce_owner_only_permissions(out_path)?;
    Ok(pub_hex)
}

pub fn rotate_encrypted_keyfile(
    old_path: &Path,
    new_path: &Path,
    passphrase: &str,
    new_key_id: &str,
    actor: &str,
    ttl_secs: u64,
) -> Result<String, String> {
    let raw = std::fs::read_to_string(old_path).map_err(|e| e.to_string())?;
    let mut old_ks: EncryptedKeystoreFile = serde_json::from_str(&raw).map_err(|e| e.to_string())?;
    if old_ks.key_id == new_key_id { return Err("ERR_DUPLICATE_KEY_ID: new_key_id must differ from retired key_id".into()); }
    with_decrypted_signing_key(&old_ks, passphrase, actor, |_| Ok(()))?;

    let pub_hex = generate_new_encrypted_keyfile(new_path, passphrase, new_key_id, actor, ttl_secs, None)?;
    old_ks.retired = true;
    old_ks.rotated_to_key_id = Some(new_key_id.into());
    let updated = serde_json::to_string_pretty(&old_ks).map_err(|e| e.to_string())?;
    std::fs::write(old_path, format!("{updated}\n")).map_err(|e| e.to_string())?;
    enforce_owner_only_permissions(old_path)?;
    Ok(pub_hex)
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Signer, Signature};

    #[test]
    fn test_encrypted_keystore_lease_actor_and_rotation() {
        let dir = std::env::temp_dir().join(format!("sm_ks_{}", now_epoch()));
        std::fs::create_dir_all(&dir).unwrap();
        let k1 = dir.join("k1.enc.json");
        let k2 = dir.join("k2.enc.json");

        let pub1 = generate_new_encrypted_keyfile(&k1, "CorrectHorseBattery99!", "key-v1", "c2pa-mark-operator", 3600, None).unwrap();
        assert!(pub1.starts_with("04"));

        let mut ks1: EncryptedKeystoreFile = serde_json::from_str(&std::fs::read_to_string(&k1).unwrap()).unwrap();
        assert_eq!(ks1.alg, "AES-256-GCM");
        assert_eq!(ks1.kdf_iterations, 600_000);

        // Authorized signing succeeds
        let sig: Signature = with_decrypted_signing_key(&ks1, "CorrectHorseBattery99!", "c2pa-mark-operator", |sk| Ok(sk.sign(b"c2pa-claim"))).unwrap();
        assert_eq!(sig.to_bytes().len(), 64);

        // Wrong passphrase or unauthorized actor rejected
        assert!(with_decrypted_signing_key(&ks1, "WrongPassphrase123!", "c2pa-mark-operator", |_| Ok(())).is_err());
        assert!(with_decrypted_signing_key(&ks1, "CorrectHorseBattery99!", "untrusted-actor", |_| Ok(())).is_err());

        // Expired lease rejected
        ks1.expires_at_epoch = 1;
        assert!(with_decrypted_signing_key(&ks1, "CorrectHorseBattery99!", "c2pa-mark-operator", |_| Ok(())).is_err());

        // Key rotation retires k1 and activates k2
        let pub2 = rotate_encrypted_keyfile(&k1, &k2, "CorrectHorseBattery99!", "key-v2", "c2pa-mark-operator", 3600).unwrap();
        assert_ne!(pub1, pub2);
        let ks1_retired: EncryptedKeystoreFile = serde_json::from_str(&std::fs::read_to_string(&k1).unwrap()).unwrap();
        assert!(ks1_retired.retired);
        assert!(with_decrypted_signing_key(&ks1_retired, "CorrectHorseBattery99!", "c2pa-mark-operator", |_| Ok(())).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }
}