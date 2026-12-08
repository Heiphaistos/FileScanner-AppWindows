/// Téléchargement des bases ClamAV depuis le miroir officiel.
///
/// Protocole ClamAV CDN :
///   https://database.clamav.net/main.cvd   (~170MB) — base principale
///   https://database.clamav.net/daily.cvd  (~70MB)  — mise à jour quotidienne
///
/// Optionnel : permettre à l'utilisateur de pointer vers son installation ClamAV locale
/// (ex: C:\ProgramData\ClamAV\) — évite de re-télécharger.
use std::path::{Path, PathBuf};

use reqwest::Client;
use serde::{Deserialize, Serialize};

use crate::error::ScanError;

// Miroir officiel Microsoft : database.clamav.net renvoie 403 (CloudFlare bot
// management) aux clients non-freshclam, dont notre user-agent custom.
const CDN_BASE: &str = "https://packages.microsoft.com/clamav";
const DATABASES: &[(&str, &str)] = &[
    ("main.cvd", "Base principale ClamAV"),
    ("daily.cvd", "Mise à jour quotidienne"),
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProgress {
    pub file: String,
    pub downloaded_bytes: u64,
    pub total_bytes: Option<u64>,
    pub done: bool,
}

/// Retourne le chemin par défaut de la DB ClamAV (données app)
pub fn default_db_dir() -> PathBuf {
    dirs::data_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("FileScanner")
        .join("clamav_db")
}

/// Télécharge les bases ClamAV vers db_dir.
/// Retourne la liste des fichiers téléchargés.
pub async fn download_databases(db_dir: &Path) -> Result<Vec<String>, ScanError> {
    std::fs::create_dir_all(db_dir)?;

    let client = Client::builder()
        .timeout(std::time::Duration::from_secs(600))
        .user_agent("FileScanner/1.0 (ClamAV database client)")
        .https_only(true)
        .build()?;

    let mut downloaded = Vec::new();

    for (filename, _description) in DATABASES {
        let url = format!("{}/{}", CDN_BASE, filename);
        let dest = db_dir.join(filename);

        log::info!("Téléchargement ClamAV : {}", url);

        let response = client.get(&url).send().await?;

        if !response.status().is_success() {
            log::warn!(
                "Échec téléchargement {} : HTTP {}",
                filename,
                response.status()
            );
            continue;
        }

        if response.content_length().is_some_and(|n| n > MAX_DB_BYTES) {
            log::warn!("Base {} refusée : taille annoncée démesurée", filename);
            continue;
        }
        let bytes = response.bytes().await?;
        // Une base tronquée, corrompue ou remplacée par une page d'erreur écrasait la bonne :
        // les signatures n'étaient alors plus chargées et les malwares connus ressortaient
        // « sains », sans aucun avertissement. On vérifie avant de remplacer.
        if let Err(why) = validate_cvd(&bytes) {
            log::warn!("Base {} refusée ({why}) : l'ancienne est conservée", filename);
            continue;
        }
        // Écriture atomique : fichier temporaire puis renommage.
        let tmp = db_dir.join(format!("{filename}.part"));
        std::fs::write(&tmp, &bytes)?;
        if let Err(e) = std::fs::rename(&tmp, &dest) {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        log::info!("Écrit {} ({} octets)", dest.display(), bytes.len());
        downloaded.push(filename.to_string());
    }

    Ok(downloaded)
}

/// Plafond de taille d'une base (main.cvd pèse ~170 Mo).
const MAX_DB_BYTES: u64 = 1024 * 1024 * 1024;

/// Vérifie qu'un téléchargement est bien une base ClamAV complète et intacte.
///
/// En-tête CVD (512 octets, champs séparés par `:`) : `ClamAV-VDB:date:version:nb:niveau:MD5:…`.
/// Le champ MD5 est l'empreinte du contenu qui suit l'en-tête. Ce contrôle détecte troncature
/// et corruption ; l'authenticité repose sur HTTPS (la signature RSA de ClamAV n'est pas vérifiée).
fn validate_cvd(bytes: &[u8]) -> Result<(), String> {
    use md5::{Digest, Md5};
    if bytes.len() as u64 > MAX_DB_BYTES {
        return Err("fichier trop volumineux".into());
    }
    if bytes.len() <= 512 || !bytes.starts_with(b"ClamAV-VDB:") {
        return Err("ce n'est pas une base ClamAV".into());
    }
    let header = String::from_utf8_lossy(&bytes[..512]);
    let expected = header.split(':').nth(5).map(str::trim).unwrap_or_default();
    if expected.len() != 32 {
        return Err("en-tête sans empreinte".into());
    }
    let actual = hex::encode(Md5::digest(&bytes[512..]));
    if !expected.eq_ignore_ascii_case(&actual) {
        return Err("empreinte différente de celle de l'en-tête (téléchargement incomplet ou altéré)".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests_cvd {
    use super::validate_cvd;
    use md5::{Digest, Md5};

    fn cvd(corps: &[u8]) -> Vec<u8> {
        let mut h = format!("ClamAV-VDB:01 Jan 2026:1:10:90:{}:sig:builder:0", hex::encode(Md5::digest(corps))).into_bytes();
        h.resize(512, b' ');
        h.extend_from_slice(corps);
        h
    }

    #[test]
    fn base_intacte_acceptee_base_tronquee_ou_etrangere_refusee() {
        let ok = cvd(b"contenu de la base");
        assert!(validate_cvd(&ok).is_ok());
        assert!(validate_cvd(&ok[..ok.len() - 3]).is_err(), "tronquée");
        assert!(validate_cvd(b"<html>403 Forbidden</html>").is_err(), "page d'erreur");
        let mut altere = ok.clone();
        *altere.last_mut().unwrap() ^= 1;
        assert!(validate_cvd(&altere).is_err(), "altérée");
    }
}

/// Détecte si ClamAV est installé localement et retourne le chemin de sa DB.
/// Priorité au dossier `clamav_db` à côté de l'exe (mode portable, bases embarquées).
pub fn detect_local_clamav() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let portable = dir.join("clamav_db");
            if portable.exists() && has_cvd_files(&portable) {
                return Some(portable);
            }
        }
    }
    let candidates = &[
        r"C:\ProgramData\ClamAV",
        r"C:\Program Files\ClamAV\db",
        r"C:\Program Files (x86)\ClamAV\db",
    ];
    for candidate in candidates {
        let path = PathBuf::from(candidate);
        if path.exists() && has_cvd_files(&path) {
            return Some(path);
        }
    }
    None
}

fn has_cvd_files(dir: &Path) -> bool {
    std::fs::read_dir(dir)
        .map(|entries| {
            entries.flatten().any(|e| {
                e.path()
                    .extension()
                    .and_then(|x| x.to_str())
                    .map(|x| matches!(x, "cvd" | "cld" | "hdb" | "msb"))
                    .unwrap_or(false)
            })
        })
        .unwrap_or(false)
}
