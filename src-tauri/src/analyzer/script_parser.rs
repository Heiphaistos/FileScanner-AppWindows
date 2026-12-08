use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::report::types::{IoC, ScriptInfo, ScriptMatchedLine, Severity};

// H1 — Pré-compilation des regexes au premier accès (évite les panics à l'exécution).
static RE_BASE64: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{64,}={0,2}").unwrap());

/// Candidat Base64 court : une commande PowerShell `-EncodedCommand` tient en 30 caractères.
static RE_ENCODED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z0-9+/]{24,}={0,2}").unwrap());

static RE_CONCAT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#"['"][^'"]{1,3}['"]\s*\+\s*['"]"#).unwrap());

const DANGEROUS_CALLS: &[(&str, &str, Severity)] = &[
    ("Invoke-Expression", "Exécution de code dynamique PowerShell", Severity::High),
    ("IEX", "Alias Invoke-Expression (obfuscation PS)", Severity::High),
    ("DownloadString", "Téléchargement de payload réseau", Severity::High),
    ("DownloadFile", "Téléchargement de fichier réseau", Severity::High),
    ("WebClient", "Accès HTTP sortant", Severity::Medium),
    ("Invoke-WebRequest", "Accès HTTP sortant", Severity::Medium),
    ("Start-Process", "Lancement de processus", Severity::Medium),
    ("cmd.exe", "Shell CMD invoqué depuis script", Severity::Medium),
    ("powershell.exe", "PowerShell invoqué depuis script", Severity::Medium),
    ("reg.exe", "Modification du registre Windows", Severity::High),
    ("schtasks", "Création de tâche planifiée", Severity::High),
    ("net user", "Gestion de comptes utilisateurs", Severity::High),
    ("net localgroup", "Modification des groupes locaux", Severity::High),
    ("netsh", "Modification du pare-feu / réseau", Severity::High),
    ("wmic", "Exécution WMI", Severity::Medium),
    ("certutil", "Possible décodage/téléchargement via certutil", Severity::High),
    ("bitsadmin", "Téléchargement via BITS", Severity::High),
    ("mshta", "Exécution HTA (bypass)", Severity::Critical),
    ("regsvr32", "Exécution COM via regsvr32 (bypass)", Severity::Critical),
    ("rundll32", "Exécution DLL via rundll32", Severity::High),
    ("vssadmin delete", "Suppression des clichés instantanés (préparation de rançongiciel)", Severity::Critical),
    ("wbadmin delete", "Suppression des sauvegardes système (préparation de rançongiciel)", Severity::Critical),
    ("bcdedit", "Modification du démarrage Windows (désactivation de la restauration)", Severity::High),
];

const BASE64_MIN_LENGTH: usize = 64;

/// Analyse lexicale d'un script (BAT/PS1/VBS/JS).
pub fn analyze(path: &Path, content: &str) -> (ScriptInfo, Vec<IoC>) {
    let script_type = detect_script_type(path);
    let mut dangerous_calls = Vec::new();
    let mut ioc_list = Vec::new();
    let mut matched_lines: Vec<ScriptMatchedLine> = Vec::new();

    let content_lower = content.to_lowercase();

    for (pattern, description, severity) in DANGEROUS_CALLS {
        if contains_token(&content_lower, &pattern.to_lowercase()) {
            dangerous_calls.push(pattern.to_string());
            ioc_list.push(IoC {
                ioc_type: "Appel dangereux".to_string(),
                value: pattern.to_string(),
                severity: severity.clone(),
                description: description.to_string(),
            });
            // Collect up to 3 matching lines per pattern
            let pat_lower = pattern.to_lowercase();
            for (i, line) in content.lines().enumerate() {
                if contains_token(&line.to_lowercase(), &pat_lower) {
                    let trimmed: String = line.trim().chars().take(200).collect();
                    matched_lines.push(ScriptMatchedLine {
                        line_number: i + 1,
                        pattern: pattern.to_string(),
                        line_content: trimmed,
                    });
                    if matched_lines.iter().filter(|m| m.pattern == *pattern).count() >= 3 {
                        break;
                    }
                }
            }
        }
    }

    // Couche cachée : commandes dissimulées dans du Base64 (PowerShell -EncodedCommand,
    // FromBase64String…). Sans décodage, un script entièrement encodé ne montrait qu'un
    // « blob Base64 » anodin et passait pour sain.
    let mut hidden_calls: Vec<&str> = Vec::new();
    for text in hidden_text(content) {
        let low = text.to_lowercase();
        for (pattern, description, severity) in DANGEROUS_CALLS {
            if !contains_token(&low, &pattern.to_lowercase()) {
                continue;
            }
            if !hidden_calls.contains(pattern) {
                hidden_calls.push(pattern);
            }
            if !dangerous_calls.iter().any(|c| c == pattern) {
                dangerous_calls.push(pattern.to_string());
                ioc_list.push(IoC {
                    ioc_type: "Appel dangereux".to_string(),
                    value: pattern.to_string(),
                    severity: severity.clone(),
                    description: format!("{description} (dans une charge Base64 décodée)"),
                });
            }
            if matched_lines.iter().filter(|m| m.pattern == *pattern).count() < 3 {
                let excerpt: String = text.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(180).collect();
                matched_lines.push(ScriptMatchedLine {
                    line_number: 0,
                    pattern: pattern.to_string(),
                    line_content: format!("[Base64 décodé] {excerpt}"),
                });
            }
        }
    }

    let base64_blobs_count = count_base64_blobs(content);
    let base64_samples = get_base64_samples(content);
    let obfuscation_detected = !hidden_calls.is_empty() || base64_blobs_count > 0 || detect_obfuscation(content);

    if base64_blobs_count > 0 {
        ioc_list.push(IoC {
            ioc_type: "Obfuscation".to_string(),
            value: format!("{} blob(s) Base64", base64_blobs_count),
            severity: Severity::High,
            description: "Blobs Base64 détectés — payload potentiellement caché".to_string(),
        });
    }

    if !hidden_calls.is_empty() {
        ioc_list.push(IoC {
            ioc_type: "Obfuscation".to_string(),
            value: format!("Commandes cachées dans du Base64 : {}", hidden_calls.join(", ")),
            severity: Severity::Critical,
            description: "Des commandes exécutables sont dissimulées dans un bloc encodé".to_string(),
        });
    }

    if detect_obfuscation(content) {
        ioc_list.push(IoC {
            ioc_type: "Obfuscation".to_string(),
            value: "Caractères d'échappement anormaux".to_string(),
            severity: Severity::Medium,
            description: "Pattern d'obfuscation par concaténation ou échappement détecté"
                .to_string(),
        });
    }

    (
        ScriptInfo {
            obfuscation_detected,
            dangerous_calls,
            base64_blobs_count,
            script_type,
            matched_lines,
            base64_samples,
        },
        ioc_list,
    )
}

/// Texte dissimulé dans les blocs Base64 du script, sur deux niveaux d'encodage au plus.
///
/// Ne garde que ce qui se décode en TEXTE (UTF-16LE de PowerShell, ou UTF-8) : une image ou
/// un certificat encodé ne produit rien. Bornes fixes : le contenu vient du fichier analysé.
pub fn hidden_text(content: &str) -> Vec<String> {
    let mut out = decode_layer(content);
    let second: Vec<String> = out.iter().flat_map(|t| decode_layer(t)).take(16).collect();
    out.extend(second);
    out
}

fn decode_layer(content: &str) -> Vec<String> {
    use base64::engine::{general_purpose, DecodePaddingMode, GeneralPurpose};
    use base64::Engine;
    const MAX_BLOCKS: usize = 64;
    const MAX_BLOCK_LEN: usize = 1024 * 1024;
    let engine = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        general_purpose::GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let mut out = Vec::new();
    for m in RE_ENCODED.find_iter(content).take(MAX_BLOCKS) {
        let raw = m.as_str().trim_end_matches('=');
        if raw.len() > MAX_BLOCK_LEN {
            continue;
        }
        // Une longueur ≡ 1 (mod 4) n'est jamais du Base64 valide : le dernier caractère est du bruit.
        let raw = if raw.len() % 4 == 1 { &raw[..raw.len() - 1] } else { raw };
        let Ok(bytes) = engine.decode(raw) else { continue };
        if let Some(text) = as_text(&bytes) {
            out.push(text);
        }
    }
    out
}

/// Octets → texte s'ils en sont vraiment (UTF-16LE ou UTF-8 presque entièrement imprimable).
fn as_text(bytes: &[u8]) -> Option<String> {
    let printable = |s: &str| {
        let n = s.chars().count();
        n >= 8 && s.chars().filter(|c| !c.is_control() || c.is_whitespace()).count() * 10 >= n * 9
            && s.chars().filter(|c| c.is_ascii_alphabetic()).count() * 2 >= n
    };
    if bytes.len() >= 16 && bytes.len() % 2 == 0 {
        let zeros = bytes.iter().skip(1).step_by(2).filter(|b| **b == 0).count();
        if zeros * 10 >= (bytes.len() / 2) * 8 {
            let units: Vec<u16> = bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
            let s = String::from_utf16_lossy(&units);
            return printable(&s).then_some(s);
        }
    }
    let s = std::str::from_utf8(bytes).ok()?;
    printable(s).then(|| s.to_string())
}

fn is_word(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// Recherche `needle` en respectant les limites de mot : « IEX » ne doit pas
/// correspondre dans « PIEXEC » ni « iexplore ». Les bords non alphanumériques
/// du motif (« cmd.exe », « net user ») servent eux-mêmes de délimiteur.
fn contains_token(hay: &str, needle: &str) -> bool {
    let (Some(first), Some(last)) = (needle.chars().next(), needle.chars().last()) else {
        return false;
    };
    let mut start = 0;
    while let Some(pos) = hay[start..].find(needle) {
        let at = start + pos;
        let end = at + needle.len();
        let before_ok = !is_word(first) || hay[..at].chars().next_back().is_none_or(|c| !is_word(c));
        let after_ok = !is_word(last) || hay[end..].chars().next().is_none_or(|c| !is_word(c));
        if before_ok && after_ok {
            return true;
        }
        start = at + first.len_utf8();
    }
    false
}

fn detect_script_type(path: &Path) -> String {
    path.extension()
        .and_then(|e| e.to_str())
        .unwrap_or("unknown")
        .to_uppercase()
}

fn count_base64_blobs(content: &str) -> usize {
    RE_BASE64
        .find_iter(content)
        .filter(|m| m.len() >= BASE64_MIN_LENGTH)
        .count()
}

fn get_base64_samples(content: &str) -> Vec<String> {
    RE_BASE64
        .find_iter(content)
        .filter(|m| m.len() >= BASE64_MIN_LENGTH)
        .take(5)
        .map(|m| {
            let s = m.as_str();
            if s.len() > 80 {
                format!("{}…", &s[..80])
            } else {
                s.to_string()
            }
        })
        .collect()
}

fn detect_obfuscation(content: &str) -> bool {
    let caret_density = content.chars().filter(|&c| c == '^').count() as f64
        / content.len().max(1) as f64;

    let concat_ps =
        content.contains("` ") || content.contains("`\"") || RE_CONCAT.is_match(content);

    caret_density > 0.05 || concat_ps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn limites_de_mot() {
        assert!(contains_token("iex (new-object net.webclient)", "iex"));
        assert!(contains_token("x=1;iex($a)", "iex"));
        assert!(!contains_token("start iexplore.exe", "iex"));
        assert!(!contains_token("alexander", "iex"));
        assert!(contains_token("a & cmd.exe /c x", "cmd.exe"));
    }

    #[test]
    fn script_legitime_sans_iex() {
        let (info, _) = analyze(Path::new("run.ps1"), "Start iexplore.exe\nWrite-Host 'Alexander'\n");
        assert!(!info.dangerous_calls.iter().any(|c| c == "IEX"));
    }
}
