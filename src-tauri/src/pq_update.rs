//! Couche post-quantique de la mise à jour (modèle commun, copié dans chaque appli Tauri).
//!
//! Le plugin Tauri vérifie l'installeur avec minisign (Ed25519). On ajoute une SECONDE signature, ML-DSA-65 (FIPS 204) :
//! `latest.json` porte un champ `pq_signature` = signature ML-DSA du message canonique ci-dessous (version, et pour chaque
//! plateforme : url + signature minisign de l'installeur). Une mise à jour n'est acceptée que si les DEUX tiennent : un
//! ordinateur quantique qui casserait Ed25519 ne peut pas forger de mise à jour (il changerait la signature minisign du
//! manifeste, donc invaliderait la signature ML-DSA). Signature faite en CI (scripts/sign-update-pq.mjs).
use base64::Engine;
use fips204::ml_dsa_65;
use fips204::traits::{SerDes, Verifier};
use serde_json::Value;

/// Clé publique ML-DSA-65 de cette appli (base64). La clé privée est le secret CI `UPDATE_SIGNING_KEY_PQ`.
const PUBLIC_KEY_B64: &str = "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";
/// Séparation de domaine : une signature d'une autre appli ou d'un autre usage ne passe pas.
const DOMAIN: &str = "forge update pq1|filescanner\n";

/// Message canonique signé : identique à scripts/sign-update-pq.mjs.
pub fn canonical_message(manifest: &Value) -> Option<String> {
    let version = manifest.get("version")?.as_str()?;
    let mut lines: Vec<String> = Vec::new();
    for (platform, entry) in manifest.get("platforms")?.as_object()? {
        lines.push(format!("{platform}|{}|{}", entry.get("url")?.as_str()?, entry.get("signature")?.as_str()?));
    }
    if lines.is_empty() {
        return None;
    }
    lines.sort();
    Some(format!("{DOMAIN}version:{version}\n{}\n", lines.join("\n")))
}

fn verify_with(public_key_b64: &str, message: &[u8], signature_b64: &str) -> Result<(), String> {
    let b64 = base64::engine::general_purpose::STANDARD;
    let pk_bytes: [u8; ml_dsa_65::PK_LEN] = b64
        .decode(public_key_b64.trim())
        .map_err(|_| "clé publique post-quantique illisible".to_string())?
        .try_into()
        .map_err(|_| "clé publique post-quantique de mauvaise taille".to_string())?;
    let sig: [u8; ml_dsa_65::SIG_LEN] = b64
        .decode(signature_b64.trim())
        .map_err(|_| "signature post-quantique illisible".to_string())?
        .try_into()
        .map_err(|_| "signature post-quantique de mauvaise taille".to_string())?;
    let pk = ml_dsa_65::PublicKey::try_from_bytes(pk_bytes).map_err(|_| "clé publique post-quantique invalide".to_string())?;
    if pk.verify(message, &sig, &[]) { Ok(()) } else { Err("signature post-quantique invalide".to_string()) }
}

/// Vérifie le manifeste de mise à jour (tel que le plugin l'a reçu : `update.rawJson`) avec la clé embarquée.
pub fn verify_manifest(manifest: &Value) -> Result<(), String> {
    verify_manifest_with(PUBLIC_KEY_B64, manifest)
}

fn verify_manifest_with(public_key_b64: &str, manifest: &Value) -> Result<(), String> {
    let sig = manifest.get("pq_signature").and_then(Value::as_str).ok_or("signature post-quantique absente : mise à jour refusée")?;
    let message = canonical_message(manifest).ok_or("manifeste de mise à jour incomplet")?;
    verify_with(public_key_b64, message.as_bytes(), sig)
}

/// Vérifie un fichier isolé (ex. exe portable) : la signature couvre `DOMAIN + nom + SHA-256` (hex minuscule).
pub fn verify_file(name: &str, sha256_hex: &str, signature_b64: &str) -> Result<(), String> {
    let message = format!("{DOMAIN}file:{name}\nsha256:{}\n", sha256_hex.to_ascii_lowercase());
    verify_with(PUBLIC_KEY_B64, message.as_bytes(), signature_b64)
}

/// Commande Tauri : à appeler depuis le front AVANT de proposer ou de télécharger la mise à jour.
#[tauri::command]
pub fn update_verify_pq(raw: Value) -> Result<(), String> {
    verify_manifest(&raw)
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips204::traits::Signer;
    use serde_json::json;

    fn signed(manifest: &mut Value) -> String {
        let (pk, sk) = ml_dsa_65::try_keygen().unwrap();
        let msg = canonical_message(manifest).unwrap();
        let sig = sk.try_sign(msg.as_bytes(), &[]).unwrap();
        let b64 = base64::engine::general_purpose::STANDARD;
        manifest["pq_signature"] = json!(b64.encode(sig));
        b64.encode(pk.into_bytes())
    }

    fn sample() -> Value {
        json!({ "version": "1.2.3", "notes": "x", "platforms": {
            "windows-x86_64": { "url": "https://example.test/a.exe", "signature": "SIGA" },
            "linux-x86_64": { "url": "https://example.test/a.AppImage", "signature": "SIGB" } } })
    }

    #[test]
    fn accepts_a_signed_manifest_and_ignores_extra_fields() {
        let mut m = sample();
        let pk = signed(&mut m);
        m["notes"] = json!("changed notes are not covered");
        assert!(verify_manifest_with(&pk, &m).is_ok());
    }

    #[test]
    fn refuses_tampering() {
        let mut m = sample();
        let pk = signed(&mut m);
        for edit in [
            |v: &mut Value| v["version"] = json!("9.9.9"),
            |v: &mut Value| v["platforms"]["windows-x86_64"]["url"] = json!("https://evil.test/a.exe"),
            |v: &mut Value| v["platforms"]["windows-x86_64"]["signature"] = json!("EVIL"),
            |v: &mut Value| { v["platforms"]["mac"] = json!({"url": "u", "signature": "s"}); },
        ] {
            let mut t = m.clone();
            edit(&mut t);
            assert!(verify_manifest_with(&pk, &t).is_err());
        }
    }

    #[test]
    fn refuses_missing_wrong_or_garbage_signature() {
        let mut m = sample();
        let pk = signed(&mut m);
        let mut none = m.clone();
        none.as_object_mut().unwrap().remove("pq_signature");
        assert!(verify_manifest_with(&pk, &none).is_err());
        let mut junk = m.clone();
        junk["pq_signature"] = json!("not base64 !!");
        assert!(verify_manifest_with(&pk, &junk).is_err());
        let mut other = sample();
        let other_pk = signed(&mut other);
        assert!(verify_manifest_with(&other_pk, &m).is_err(), "signature d'une autre clé");
    }

    #[test]
    fn shipped_key_rejects_a_test_signature() {
        let mut m = sample();
        signed(&mut m);
        assert!(verify_manifest(&m).is_err());
    }
}
