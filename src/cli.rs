//! Kommandozeile für Skripte und KI-Agenten (docs/AUTOMATION.md §2): ein Aufruf, ein JSON-Objekt in einer Zeile, feste
//! Exit-Codes. Sie arbeitet neben einem offenen Fenster am selben Tresor – jede Änderung läuft unter der Schreibsperre
//! (nachladen, sichern, ändern, schreiben). Kennwörter, Passphrasen und private Schlüssel stehen nie in der Ausgabe und
//! nie auf der Kommandozeile; das Master-Passwort kommt aus der Auto-Entsperrung oder aus `RM_MASTER_PASSWORD`.

use crate::model::*;
use crate::paths;
use crate::pm::{self, Provider};
use crate::vault::{auto_unlock_enabled, Vault, VaultError};
use base64::Engine;
use sha2::Digest;
use std::io::Read;
use std::path::Path;
use zeroize::Zeroize;

/// Umgebungsvariable mit dem Master-Passwort (für Tresore ohne Auto-Entsperrung)
pub const PASSWORD_ENV: &str = "RM_MASTER_PASSWORD";

const USAGE: &str = "Aufruf: remote-manager-cli [--vault <pfad>] <befehl>. Befehle: status | list connections [--folder <pfad>] | list credentials | list folders | \
add connection --type ssh|rdp --name <n> --host <h> [--port <p>] [--folder <pfad>] [--credential <bezeichnung|id> | --credential-none] [--notes <t>] | \
set connection <name|id> [--name <n>] [--host <h>] [--port <p>] [--folder <pfad>] [--credential <bezeichnung|id> | --credential-default | --credential-none] [--notes <t>] | \
delete connection <name|id> | add credential --label <l> [--user <u>] [--domain <d>] [--key-file <pfad>] [--password-stdin | --bitwarden <id> | --passbolt <id>] | \
set credential <bezeichnung|id> [--label <l>] [--user <u>] [--domain <d>] [--key-file <pfad>] [--password-stdin | --bitwarden <id> | --passbolt <id> | --local] | \
delete credential <bezeichnung|id> [--force] | list bitwarden | list passbolt | backup | export";

// ---------- Ausgabe ----------

/// JSON-Wert mit fester Feldreihenfolge – die Reihenfolge der Felder ist festgelegt (AUTOMATION.md §2.2), `serde_json`
/// würde sie nach Namen sortieren
enum J {
    Null,
    Bool(bool),
    Num(i64),
    Str(String),
    Arr(Vec<J>),
    Obj(Fields),
}

type Fields = Vec<(&'static str, J)>;

impl J {
    fn str(s: &str) -> J {
        J::Str(s.to_string())
    }

    fn count(n: usize) -> J {
        J::Num(n as i64)
    }

    fn path(p: &Path) -> J {
        J::Str(p.to_string_lossy().into_owned())
    }

    /// Eine Zeile: Zeilenumbrüche und Steuerzeichen in Texten werden maskiert, Umlaute bleiben UTF-8
    fn write(&self, out: &mut String) {
        match self {
            J::Null => out.push_str("null"),
            J::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            J::Num(n) => out.push_str(&n.to_string()),
            J::Str(s) => out.push_str(&serde_json::Value::from(s.as_str()).to_string()),
            J::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write(out);
                }
                out.push(']');
            }
            J::Obj(fields) => {
                out.push('{');
                for (i, (name, value)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    out.push_str(&format!("\"{name}\":"));
                    value.write(out);
                }
                out.push('}');
            }
        }
    }

    fn text(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }
}

/// Fehler mit dem Code aus AUTOMATION.md §2 (bestimmt den Exit-Code)
struct Fail {
    code: &'static str,
    message: String,
}

impl Fail {
    fn new(code: &'static str, message: impl Into<String>) -> Fail {
        Fail { code, message: message.into() }
    }

    fn usage(message: impl Into<String>) -> Fail {
        Fail::new("usage", message)
    }

    fn exit_code(&self) -> i32 {
        match self.code {
            "usage" => 2,
            "locked" | "no_vault" => 3,
            "not_found" => 4,
            "ambiguous" => 5,
            "in_use" => 6,
            "busy" => 7,
            _ => 1,
        }
    }
}

impl From<VaultError> for Fail {
    fn from(e: VaultError) -> Fail {
        match e {
            VaultError::Busy => Fail::new("busy", "Die Schreibsperre am Tresor war zu lange belegt (ein anderes Programm schreibt gerade) – bitte noch einmal versuchen."),
            VaultError::WrongPassword => Fail::new("locked", e.to_string()),
            // zwischen Entsperren und Schreiben hat jemand das Master-Passwort geändert
            VaultError::KeyChanged => Fail::new("locked", "Das Master-Passwort des Tresors wurde gerade von einem anderen Programm geändert – nichts wurde geschrieben."),
            VaultError::Other(s) => Fail::new("error", s),
        }
    }
}

// ---------- Aufruf einlesen ----------

enum CredChoice {
    Default,
    None,
    /// Bezeichnung oder Id
    Fixed(String),
}

/// Woher das Kennwort kommt (docs/PASSWORTMANAGER.md §6)
enum SourceChoice {
    /// im Tresor; `true` = Kennwort von stdin, sonst leer
    Local(bool),
    External(Provider, String),
}

enum Command {
    Status,
    ListConnections { folder: Option<String> },
    ListCredentials,
    ListFolders,
    AddConnection { kind: &'static str, name: String, host: String, port: u16, folder: String, credential: CredChoice, notes: String },
    SetConnection { target: String, name: Option<String>, host: Option<String>, port: Option<u16>, folder: Option<String>, credential: Option<CredChoice>, notes: Option<String> },
    DeleteConnection { target: String },
    AddCredential { label: String, user: String, domain: String, key_file: String, source: SourceChoice },
    SetCredential { target: String, label: Option<String>, user: Option<String>, domain: Option<String>, key_file: Option<String>, source: Option<SourceChoice> },
    ListPm(Provider),
    DeleteCredential { target: String, force: bool },
    Backup,
}

/// Argumente eines Befehls: was ohne „--“ davor steht, und die Optionen
struct Parsed {
    positional: Vec<String>,
    options: Vec<(&'static str, String)>,
}

impl Parsed {
    fn take(&mut self, name: &str) -> Option<String> {
        let i = self.options.iter().position(|(n, _)| *n == name)?;
        Some(self.options.remove(i).1)
    }

    fn flag(&mut self, name: &str) -> bool {
        self.take(name).is_some()
    }

    fn required(&mut self, name: &str) -> Result<String, Fail> {
        self.take(name).ok_or_else(|| Fail::usage(format!("Es fehlt die Option „{name}“.")))
    }

    /// Das eine Positionsargument (Name/Bezeichnung oder Id)
    fn target(&mut self, what: &str) -> Result<String, Fail> {
        match self.positional.pop() {
            Some(t) if !t.is_empty() => Ok(t),
            _ => Err(Fail::usage(format!("Es fehlt, welche {what} gemeint ist (Name bzw. Bezeichnung oder Id)."))),
        }
    }
}

/// `allowed`: Optionsname und ob ein Wert folgt. Werte werden nie in Fehlermeldungen wiederholt – wer versehentlich ein
/// Kennwort übergibt („--password=…“ gibt es nicht), soll es nicht in der Ausgabe wiederfinden.
fn parse_args(args: &[String], allowed: &[(&'static str, bool)], positionals: usize) -> Result<Parsed, Fail> {
    let mut parsed = Parsed { positional: Vec::new(), options: Vec::new() };
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg.starts_with("--") {
            let Some(&(name, has_value)) = allowed.iter().find(|(n, _)| n == arg) else {
                let shown: String = arg.split('=').next().unwrap_or_default().chars().take(40).collect();
                return Err(Fail::usage(format!("Unbekannte Option „{shown}“ für diesen Befehl.")));
            };
            if parsed.options.iter().any(|(n, _)| *n == name) {
                return Err(Fail::usage(format!("Die Option „{name}“ ist mehrfach angegeben.")));
            }
            let value = if has_value {
                i += 1;
                args.get(i).cloned().ok_or_else(|| Fail::usage(format!("Nach „{name}“ fehlt der Wert.")))?
            } else {
                String::new()
            };
            parsed.options.push((name, value));
        } else if parsed.positional.len() < positionals {
            parsed.positional.push(arg.clone());
        } else {
            return Err(Fail::usage("Zu viele Argumente (Werte mit Leerzeichen gehören in Anführungszeichen)."));
        }
        i += 1;
    }
    Ok(parsed)
}

fn port_of(text: &str) -> Result<u16, Fail> {
    text.trim().parse::<u16>().map_err(|_| Fail::usage("Der Port muss eine Zahl zwischen 0 und 65535 sein (0 = Standardport)."))
}

fn host_of(text: &str) -> Result<String, Fail> {
    let host = text.trim();
    match host_problem(host) {
        Some(problem) => Err(Fail::usage(problem)),
        None => Ok(host.to_string()),
    }
}

fn not_blank(text: String, what: &str) -> Result<String, Fail> {
    if text.trim().is_empty() { Err(Fail::usage(format!("{what} darf nicht leer sein."))) } else { Ok(text) }
}

/// Höchstens eine der Angaben zur Anmeldung
fn credential_choice(p: &mut Parsed, with_default: bool) -> Result<Option<CredChoice>, Fail> {
    let fixed = p.take("--credential");
    let none = p.flag("--credential-none");
    let default = with_default && p.flag("--credential-default");
    if [fixed.is_some(), none, default].iter().filter(|x| **x).count() > 1 {
        return Err(Fail::usage("Bitte nur eine der Optionen „--credential“, „--credential-default“ und „--credential-none“ angeben."));
    }
    Ok(match fixed {
        Some(f) if f.is_empty() => return Err(Fail::usage("Nach „--credential“ fehlt die Bezeichnung oder Id.")),
        Some(f) => Some(CredChoice::Fixed(f)),
        None if none => Some(CredChoice::None),
        None if default => Some(CredChoice::Default),
        None => None,
    })
}

/// Höchstens eine der Angaben zur Quelle des Kennworts; `with_local`: „--local“ erlaubt (nur bei `set`)
fn source_choice(p: &mut Parsed, with_local: bool) -> Result<Option<SourceChoice>, Fail> {
    let stdin = p.flag("--password-stdin");
    let bw = p.take("--bitwarden");
    let pb = p.take("--passbolt");
    let local = with_local && p.flag("--local");
    if [stdin, bw.is_some(), pb.is_some(), local].iter().filter(|x| **x).count() > 1 {
        return Err(Fail::usage(if with_local {
            "Bitte nur eine der Optionen „--password-stdin“, „--bitwarden“, „--passbolt“ und „--local“ angeben."
        } else {
            "Bitte nur eine der Optionen „--password-stdin“, „--bitwarden“ und „--passbolt“ angeben."
        }));
    }
    let external = |provider: Provider, id: String| -> Result<SourceChoice, Fail> {
        // die Kennung selbst wird nicht wiederholt (AUTOMATION.md §2.4)
        if valid_source_id(&id) {
            Ok(SourceChoice::External(provider, id))
        } else {
            Err(Fail::usage("Die Kennung des Eintrags ist ungültig (erlaubt sind Buchstaben, Ziffern und „-“, nicht am Anfang; höchstens 64 Zeichen)."))
        }
    };
    Ok(match (bw, pb) {
        (Some(id), _) => Some(external(Provider::Bitwarden, id)?),
        (_, Some(id)) => Some(external(Provider::Passbolt, id)?),
        _ if stdin => Some(SourceChoice::Local(true)),
        _ if local => Some(SourceChoice::Local(false)),
        _ => None,
    })
}

/// Aufruf zerlegen: (Tresorpfad aus `--vault`, Befehl). Alle Fehler im Aufruf fallen hier auf, bevor der Tresor angefasst wird.
fn parse(args: &[String]) -> Result<(Option<String>, Command), Fail> {
    let mut rest = args;
    let mut vault = None;
    while rest.first().is_some_and(|a| a == "--vault") {
        if vault.is_some() {
            return Err(Fail::usage("Die Option „--vault“ ist mehrfach angegeben."));
        }
        let path = rest.get(1).filter(|p| !p.is_empty()).ok_or_else(|| Fail::usage("Nach „--vault“ fehlt der Pfad."))?;
        vault = Some(path.clone());
        rest = &rest[2..];
    }
    let Some(command) = rest.first() else { return Err(Fail::usage(USAGE)) };
    let object = rest.get(1).map(String::as_str);
    let tail = rest.get(2..).unwrap_or_default();
    let command = match (command.as_str(), object) {
        ("status", _) => {
            parse_args(&rest[1..], &[], 0)?;
            Command::Status
        }
        ("backup" | "export", _) => {
            parse_args(&rest[1..], &[], 0)?;
            Command::Backup
        }
        ("list", Some("connections")) => {
            let mut p = parse_args(tail, &[("--folder", true)], 0)?;
            Command::ListConnections { folder: p.take("--folder") }
        }
        ("list", Some("credentials")) => {
            parse_args(tail, &[], 0)?;
            Command::ListCredentials
        }
        ("list", Some("folders")) => {
            parse_args(tail, &[], 0)?;
            Command::ListFolders
        }
        ("list", Some("bitwarden")) => {
            parse_args(tail, &[], 0)?;
            Command::ListPm(Provider::Bitwarden)
        }
        ("list", Some("passbolt")) => {
            parse_args(tail, &[], 0)?;
            Command::ListPm(Provider::Passbolt)
        }
        ("add", Some("connection")) => {
            let allowed = [("--type", true), ("--name", true), ("--host", true), ("--port", true), ("--folder", true), ("--credential", true), ("--credential-none", false), ("--notes", true)];
            let mut p = parse_args(tail, &allowed, 0)?;
            let kind = match p.required("--type")?.to_lowercase().as_str() {
                "rdp" => RDP,
                "ssh" => SSH,
                _ => return Err(Fail::usage("„--type“ muss ssh oder rdp sein.")),
            };
            Command::AddConnection {
                kind,
                name: not_blank(p.required("--name")?, "Der Name")?,
                host: host_of(&p.required("--host")?)?,
                port: p.take("--port").map(|t| port_of(&t)).transpose()?.unwrap_or(0),
                folder: normalize_folder(&p.take("--folder").unwrap_or_default()),
                credential: credential_choice(&mut p, false)?.unwrap_or(CredChoice::Default),
                notes: p.take("--notes").unwrap_or_default(),
            }
        }
        ("set", Some("connection")) => {
            let allowed = [
                ("--name", true),
                ("--host", true),
                ("--port", true),
                ("--folder", true),
                ("--credential", true),
                ("--credential-default", false),
                ("--credential-none", false),
                ("--notes", true),
            ];
            let mut p = parse_args(tail, &allowed, 1)?;
            // Ohne ein Feld gäbe es nichts zu ändern – aber ein neues „Modified“, das beim Abgleich eine echte Änderung
            // von einem anderen Rechner verdrängen würde. Zum Nachsehen gibt es „list connections“.
            if p.options.is_empty() {
                return Err(Fail::usage("Bitte mindestens ein Feld angeben, das geändert werden soll (z. B. --host)."));
            }
            Command::SetConnection {
                target: p.target("Verbindung")?,
                name: p.take("--name").map(|n| not_blank(n, "Der Name")).transpose()?,
                host: p.take("--host").map(|h| host_of(&h)).transpose()?,
                port: p.take("--port").map(|t| port_of(&t)).transpose()?,
                folder: p.take("--folder").map(|f| normalize_folder(&f)),
                credential: credential_choice(&mut p, true)?,
                notes: p.take("--notes"),
            }
        }
        ("delete", Some("connection")) => Command::DeleteConnection { target: parse_args(tail, &[], 1)?.target("Verbindung")? },
        ("add", Some("credential")) => {
            let allowed = [("--label", true), ("--user", true), ("--domain", true), ("--key-file", true), ("--password-stdin", false), ("--bitwarden", true), ("--passbolt", true)];
            let mut p = parse_args(tail, &allowed, 0)?;
            let label = not_blank(p.required("--label")?, "Die Bezeichnung")?;
            let source = source_choice(&mut p, false)?.unwrap_or(SourceChoice::Local(false));
            // aus einem Passwortmanager darf der Benutzer fehlen – er kommt beim Verbinden aus dem Eintrag
            let user = if matches!(source, SourceChoice::External(..)) { p.take("--user").unwrap_or_default() } else { p.required("--user")? };
            Command::AddCredential { label, user, domain: p.take("--domain").unwrap_or_default(), key_file: p.take("--key-file").unwrap_or_default(), source }
        }
        ("set", Some("credential")) => {
            let allowed = [
                ("--label", true),
                ("--user", true),
                ("--domain", true),
                ("--key-file", true),
                ("--password-stdin", false),
                ("--bitwarden", true),
                ("--passbolt", true),
                ("--local", false),
            ];
            let mut p = parse_args(tail, &allowed, 1)?;
            if p.options.is_empty() {
                return Err(Fail::usage("Bitte mindestens ein Feld angeben, das geändert werden soll (z. B. --user)."));
            }
            Command::SetCredential {
                target: p.target("Zugangsdaten")?,
                label: p.take("--label").map(|l| not_blank(l, "Die Bezeichnung")).transpose()?,
                user: p.take("--user"),
                domain: p.take("--domain"),
                key_file: p.take("--key-file"),
                source: source_choice(&mut p, true)?,
            }
        }
        ("delete", Some("credential")) => {
            let mut p = parse_args(tail, &[("--force", false)], 1)?;
            Command::DeleteCredential { target: p.target("Zugangsdaten")?, force: p.flag("--force") }
        }
        ("list", _) => return Err(Fail::usage("Nach „list“ gehört connections, credentials, folders, bitwarden oder passbolt.")),
        ("add" | "delete" | "set", _) => return Err(Fail::usage(format!("Nach „{command}“ gehört connection oder credential."))),
        _ => return Err(Fail::usage(format!("Unbekannter Befehl. {USAGE}"))),
    };
    Ok((vault, command))
}

// ---------- Objekte der Ausgabe (AUTOMATION.md §2.2) ----------

/// Fingerabdruck wie im Fenster: SHA-256 des öffentlichen Schlüssels, Base64 ohne Auffüllung, mit Vorsatz „SHA256:“.
/// Leer, wenn kein (lesbarer) öffentlicher Schlüssel im Tresor liegt.
pub fn key_fingerprint(public_key: &str) -> String {
    let Some(blob) = public_key.split_whitespace().nth(1).and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok()) else { return String::new() };
    format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(&blob)))
}

/// Fest zugeordnete Verbindungen einer Anmeldung
fn assigned(d: &VaultData, credential_id: &str) -> usize {
    d.connections.iter().filter(|c| c.credential_id == credential_id).count()
}

/// Zeitpunkt in der Schreibweise aus SYNC.md §1.1 (UTC); „nie“ = null
fn time_json(stamp: &str) -> J {
    let micros = ts(stamp);
    match chrono::DateTime::from_timestamp_micros(micros) {
        Some(t) if micros != i64::MIN => J::Str(t.format("%Y-%m-%dT%H:%M:%S%.6fZ").to_string()),
        _ => J::Null,
    }
}

fn connection_json(d: &VaultData, c: &Connection) -> J {
    // bei „default“ die aktuell als Standard hinterlegte Anmeldung (oder null)
    let (mode, credential) = match c.credential_id.as_str() {
        CRED_DEFAULT => ("default", d.resolve_credential(c)),
        CRED_NONE => ("none", None),
        id => ("fixed", d.find_credential(id)),
    };
    let id = match credential {
        Some(k) => J::str(&k.id),
        None if mode == "fixed" => J::str(&c.credential_id),
        None => J::Null,
    };
    J::Obj(vec![
        ("id", J::str(&c.id)),
        ("name", J::str(&c.name)),
        ("type", J::str(if c.is_rdp() { "rdp" } else { "ssh" })),
        ("host", J::str(&c.host)),
        ("port", J::count(usize::from(if c.port > 0 { c.port } else { c.default_port() }))),
        ("folder", J::Str(normalize_folder(&c.group))),
        ("notes", J::str(&c.notes)),
        ("lastUsed", time_json(&c.last_used)),
        ("credential", J::Obj(vec![("mode", J::str(mode)), ("id", id), ("label", credential.map(|k| J::str(&k.name)).unwrap_or(J::Null))])),
    ])
}

fn credential_json(d: &VaultData, c: &Credential) -> J {
    let default_for = [(&d.default_rdp_credential_id, "rdp"), (&d.default_ssh_credential_id, "ssh")];
    J::Obj(vec![
        ("id", J::str(&c.id)),
        ("label", J::str(&c.name)),
        ("user", J::str(&c.user_name)),
        ("domain", J::str(&c.domain)),
        ("hasPassword", J::Bool(!c.password.is_empty())),
        ("hasKey", J::Bool(c.has_key())),
        ("keyFile", J::str(&c.key_file)),
        ("keyFingerprint", J::Str(key_fingerprint(&c.public_key))),
        ("source", J::str(if c.source.is_empty() { "local" } else { &c.source })),
        ("sourceId", if c.source_id.is_empty() { J::Null } else { J::str(&c.source_id) }),
        ("assigned", J::count(assigned(d, &c.id))),
        ("defaultFor", J::Arr(default_for.iter().filter(|(id, _)| **id == c.id).map(|(_, kind)| J::str(kind)).collect())),
    ])
}

// ---------- Auswahl (AUTOMATION.md §2.1) ----------

/// Zuerst die genaue Id, sonst der ganze Name ohne Rücksicht auf Groß-/Kleinschreibung. Liefert die Stelle in der Liste.
fn pick<T>(items: &[T], target: &str, id: impl Fn(&T) -> &str, name: impl Fn(&T) -> &str, one: &str, many: &str) -> Result<usize, Fail> {
    if let Some(i) = items.iter().position(|x| id(x) == target) {
        return Ok(i);
    }
    let wanted = target.to_lowercase();
    let hits: Vec<usize> = items.iter().enumerate().filter(|(_, x)| name(x).to_lowercase() == wanted).map(|(i, _)| i).collect();
    match hits.as_slice() {
        // die Angabe selbst wird nicht wiederholt (docs/AUTOMATION.md §2.4)
        [] => Err(Fail::new("not_found", format!("{one} mit dieser Id bzw. diesem Namen gibt es nicht."))),
        [i] => Ok(*i),
        _ => {
            let ids: Vec<&str> = hits.iter().map(|i| id(&items[*i])).collect();
            Err(Fail::new("ambiguous", format!("Die Angabe ist nicht eindeutig – {many} mit den Ids {}. Bitte die Id angeben.", ids.join(", "))))
        }
    }
}

fn pick_connection(d: &VaultData, target: &str) -> Result<usize, Fail> {
    pick(&d.connections, target, |c| &c.id, |c| &c.name, "Eine Verbindung", "es gibt mehrere Verbindungen")
}

fn pick_credential(d: &VaultData, target: &str) -> Result<usize, Fail> {
    pick(&d.credentials, target, |c| &c.id, |c| &c.name, "Zugangsdaten", "es gibt mehrere Zugangsdaten")
}

fn credential_id(d: &VaultData, choice: &CredChoice) -> Result<String, Fail> {
    Ok(match choice {
        CredChoice::Default => CRED_DEFAULT.to_string(),
        CredChoice::None => CRED_NONE.to_string(),
        CredChoice::Fixed(target) => d.credentials[pick_credential(d, target)?].id.clone(),
    })
}

/// Der Standardport wird wie im Fenster als „kein Port“ gespeichert
fn stored_port(c: &Connection, port: u16) -> u16 {
    if port == c.default_port() { 0 } else { port }
}

// ---------- Ausführen ----------

/// Entsperren: zuerst die Auto-Entsperrung dieses Tresors (wie das Fenster), sonst das Master-Passwort aus der Umgebung
fn open(path: &Path) -> Result<Vault, Fail> {
    if !path.exists() {
        return Err(Fail::new("no_vault", format!("Unter {} liegt kein Tresor.", path.display())));
    }
    if let Some(v) = Vault::try_auto_unlock(path) {
        return Ok(v);
    }
    let Some(mut password) = std::env::var(PASSWORD_ENV).ok().filter(|p| !p.is_empty()) else {
        return Err(Fail::new("locked", format!("Der Tresor ist gesperrt: Für ihn ist kein automatisches Entsperren eingerichtet und {PASSWORD_ENV} ist nicht gesetzt.")));
    };
    let opened = Vault::unlock_as_is(path, &password);
    password.zeroize();
    opened.map_err(|e| match e {
        VaultError::WrongPassword => Fail::new("locked", format!("Das Master-Passwort aus {PASSWORD_ENV} passt nicht zu diesem Tresor (oder die Tresordatei wurde verändert).")),
        e => Fail::new("error", e.to_string()),
    })
}

/// Eine Zeile von der Standardeingabe (das Kennwort) – bis zum Zeilenende oder Dateiende, UTF-8
fn read_line(stdin: &mut dyn Read) -> Result<String, Fail> {
    const MAX: usize = 4096;
    // feste Größe: beim Wachsen blieben Kopien des Kennworts im freigegebenen Speicher liegen
    let mut bytes: Vec<u8> = Vec::with_capacity(MAX + 1);
    let mut byte = [0u8; 1];
    let problem = loop {
        match stdin.read(&mut byte) {
            Ok(0) => break None,
            Ok(_) if byte[0] == b'\n' => break None,
            Ok(_) if bytes.len() >= MAX => break Some(Fail::usage("Das Kennwort auf der Standardeingabe ist zu lang.")),
            Ok(_) => bytes.push(byte[0]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => break Some(Fail::new("error", format!("Das Kennwort ließ sich nicht von der Standardeingabe lesen ({e})."))),
        }
    };
    byte.zeroize();
    if bytes.last() == Some(&b'\r') {
        bytes.pop();
    }
    let start = if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) { 3 } else { 0 };
    let line = match problem {
        Some(fail) => Err(fail),
        None => std::str::from_utf8(&bytes[start..]).map(str::to_string).map_err(|_| Fail::new("error", "Das Kennwort auf der Standardeingabe ist kein gültiges UTF-8.")),
    };
    bytes.zeroize();
    line
}

/// Ändern unter der Schreibsperre: Stand der Datei hereinholen, `apply` (prüft und ändert), Sicherung der Datei, wie sie
/// noch auf der Platte liegt, schreiben. Scheitert `apply`, entsteht weder eine Sicherung noch wird geschrieben.
fn change(vault: &mut Vault, apply: impl FnOnce(&mut VaultData) -> Result<Fields, Fail>) -> Result<Fields, Fail> {
    let (lock, backup) = vault.lock_for_cli_backup()?;
    vault.refresh_locked(&lock)?;
    let mut fields = apply(&mut vault.data)?;
    vault.cli_backup(&lock, &backup)?;
    vault.save_locked(&lock)?;
    fields.push(("backup", J::path(&backup)));
    Ok(fields)
}

fn execute(vault: Option<String>, command: Command, stdin: &mut dyn Read) -> Result<Fields, Fail> {
    let path = match vault {
        Some(p) => paths::absolute(Path::new(&p)),
        None => paths::default_vault(),
    };
    let mut vault = open(&path)?;
    match command {
        Command::Status => {
            let d = &vault.data;
            Ok(vec![
                ("vault", J::path(&path)),
                ("autoUnlock", J::Bool(auto_unlock_enabled(&path))),
                ("connections", J::count(d.connections.len())),
                ("credentials", J::count(d.credentials.len())),
                ("folders", J::count(d.all_folders().len())),
            ])
        }
        Command::ListConnections { folder } => {
            let d = &vault.data;
            let folder = normalize_folder(&folder.unwrap_or_default());
            let list = d.connections.iter().filter(|c| in_folder(&normalize_folder(&c.group), &folder)).map(|c| connection_json(d, c)).collect();
            Ok(vec![("connections", J::Arr(list))])
        }
        Command::ListCredentials => {
            let d = &vault.data;
            Ok(vec![("credentials", J::Arr(d.credentials.iter().map(|c| credential_json(d, c)).collect()))])
        }
        Command::ListFolders => Ok(vec![("folders", J::Arr(vault.data.all_folders().into_iter().map(J::Str).collect()))]),
        Command::AddConnection { kind, name, host, port, folder, credential, notes } => change(&mut vault, |d| {
            let mut c = Connection::new(kind);
            c.name = name;
            c.host = host;
            c.port = stored_port(&c, port);
            c.group = folder;
            c.credential_id = credential_id(d, &credential)?;
            c.notes = notes;
            d.connections.push(c);
            Ok(vec![("connection", connection_json(d, &d.connections[d.connections.len() - 1]))])
        }),
        Command::SetConnection { target, name, host, port, folder, credential, notes } => change(&mut vault, |d| {
            let i = pick_connection(d, &target)?;
            let credential = credential.map(|choice| credential_id(d, &choice)).transpose()?;
            let c = &mut d.connections[i];
            if let Some(name) = name {
                c.name = name;
            }
            if let Some(host) = host {
                c.host = host;
            }
            if let Some(port) = port {
                c.port = stored_port(c, port);
            }
            if let Some(folder) = folder {
                c.group = folder;
            }
            if let Some(id) = credential {
                c.credential_id = id;
            }
            if let Some(notes) = notes {
                c.notes = notes;
            }
            c.modified = now_after(&c.modified);
            Ok(vec![("connection", connection_json(d, &d.connections[i]))])
        }),
        Command::DeleteConnection { target } => change(&mut vault, |d| {
            let c = &d.connections[pick_connection(d, &target)?];
            let (id, name) = (c.id.clone(), c.name.clone());
            d.delete_connections(std::slice::from_ref(&id));
            Ok(vec![("deleted", J::Obj(vec![("id", J::Str(id)), ("name", J::Str(name))]))])
        }),
        Command::AddCredential { label, user, domain, key_file, source } => {
            // vor der Schreibsperre lesen – die Eingabe kann auf sich warten lassen
            let password = if matches!(source, SourceChoice::Local(true)) { read_line(stdin)? } else { String::new() };
            change(&mut vault, |d| {
                let mut c = Credential { name: label, user_name: user, domain, key_file, password, ..Credential::new() };
                if let SourceChoice::External(provider, id) = source {
                    c.source = provider.source().to_string();
                    c.source_id = id;
                }
                d.credentials.push(c);
                Ok(vec![("credential", credential_json(d, &d.credentials[d.credentials.len() - 1]))])
            })
        }
        Command::SetCredential { target, label, user, domain, key_file, source } => {
            let password = if matches!(source, Some(SourceChoice::Local(true))) { read_line(stdin)? } else { String::new() };
            change(&mut vault, |d| {
                let i = pick_credential(d, &target)?;
                let c = &mut d.credentials[i];
                if let Some(label) = label {
                    c.name = label;
                }
                if let Some(user) = user {
                    c.user_name = user;
                }
                if let Some(domain) = domain {
                    c.domain = domain;
                }
                if let Some(key_file) = key_file {
                    c.key_file = key_file;
                }
                match source {
                    // Umstellen auf einen Passwortmanager löscht ein gespeichertes Kennwort (PASSWORTMANAGER.md §1)
                    Some(SourceChoice::External(provider, id)) => {
                        c.source = provider.source().to_string();
                        c.source_id = id;
                        c.password.clear();
                    }
                    Some(SourceChoice::Local(_)) => {
                        c.source.clear();
                        c.source_id.clear();
                        c.password = password;
                    }
                    None => {}
                }
                c.modified = now_after(&c.modified);
                Ok(vec![("credential", credential_json(d, &d.credentials[i]))])
            })
        }
        Command::ListPm(provider) => list_pm(&path, provider),
        Command::DeleteCredential { target, force } => change(&mut vault, |d| {
            let c = &d.credentials[pick_credential(d, &target)?];
            let (id, label, used) = (c.id.clone(), c.name.clone(), assigned(d, &c.id));
            if used > 0 && !force {
                return Err(Fail::new(
                    "in_use",
                    format!("Die Zugangsdaten „{label}“ sind noch {used} Verbindung(en) fest zugeordnet. Mit --force werden sie trotzdem gelöscht; diese Verbindungen nutzen danach die Standard-Anmeldung."),
                ));
            }
            // wie im Fenster: entfernen, Löschmarke, Verweise auf „Standard“ zurücksetzen
            d.delete_credential(&id);
            Ok(vec![("deleted", J::Obj(vec![("id", J::Str(id)), ("label", J::Str(label)), ("assigned", J::count(used))]))])
        }),
        Command::Backup => {
            let lock = vault.lock_write()?;
            Ok(vec![("backup", J::path(&vault.manual_backup(&lock)?))])
        }
    }
}

/// Einträge eines Passwortmanagers (nie mit Kennwort) – PASSWORTMANAGER.md §6. Reihenfolge der Prüfungen: Programm
/// (error), Passwort bzw. Passphrase (locked, wenn keins), Entsperren und Liste (Anmeldefehler → locked, sonst error).
fn list_pm(vault: &Path, provider: Provider) -> Result<Fields, Fail> {
    let fail = |e: pm::PmError| Fail::new(if e.needs_input() { "locked" } else { "error" }, e.message(provider));
    let cfg = pm::Config::load(vault, provider);
    let tool = pm::Tool::find(provider, &cfg).map_err(fail)?;
    let (var, code_var) = match provider {
        Provider::Bitwarden => ("RM_BITWARDEN_PASSWORD", None),
        Provider::Passbolt => ("RM_PASSBOLT_PASSPHRASE", Some("RM_PASSBOLT_TOTP")),
    };
    let secret = match pm::remembered(vault, provider) {
        Some(s) => s,
        None => match std::env::var(var).ok().filter(|s| !s.is_empty()) {
            Some(s) => zeroize::Zeroizing::new(s),
            None => {
                return Err(Fail::new(
                    "locked",
                    format!("{}: kein gemerktes {} auf diesem Rechner und {var} ist nicht gesetzt.", provider.label(), provider.secret_name()),
                ));
            }
        },
    };
    let code = zeroize::Zeroizing::new(code_var.and_then(|v| std::env::var(v).ok()).unwrap_or_default());
    let access = pm::open(provider, vault, &cfg, tool, &secret, &code).map_err(fail)?;
    let listed = pm::list(&access);
    if provider == Provider::Bitwarden {
        pm::bw_lock(&access.tool, &access.secret);
    }
    let entries = listed.map_err(fail)?;
    let list = entries
        .iter()
        .map(|e| J::Obj(vec![("id", J::str(&e.id)), ("name", J::str(&e.name)), ("user", J::str(&e.user)), ("uri", J::str(&e.uri)), ("type", J::str(if e.ssh_key { "ssh-key" } else { "login" }))]))
        .collect();
    Ok(vec![("entries", J::Arr(list))])
}

/// Einen Aufruf ausführen. `args` ohne den Programmnamen; `stdin` wird nur für `--password-stdin` gelesen.
/// Liefert den Exit-Code und das JSON-Objekt als eine Zeile (ohne Zeilenende).
pub fn run(args: &[String], stdin: &mut dyn Read) -> (i32, String) {
    match parse(args).and_then(|(vault, command)| execute(vault, command, stdin)) {
        Ok(fields) => {
            let mut all: Fields = vec![("ok", J::Bool(true))];
            all.extend(fields);
            (0, J::Obj(all).text())
        }
        Err(fail) => {
            let error = J::Obj(vec![("code", J::str(fail.code)), ("message", J::str(&fail.message))]);
            (fail.exit_code(), J::Obj(vec![("ok", J::Bool(false)), ("error", error)]).text())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    /// Fehler im Aufruf fallen auf, bevor irgendein Tresor angefasst wird (hier gibt es keinen)
    #[test]
    fn usage_errors() {
        let cases: &[&[&str]] = &[
            &[],
            &["help"],
            &["--help"],
            &["frobnicate"],
            &["list"],
            &["list", "things"],
            &["status", "extra"],
            &["--vault"],
            &["--vault", "a.rmv", "--vault", "b.rmv", "status"],
            &["list", "connections", "--vault", "a.rmv"],
            &["list", "connections", "--folder"],
            &["add", "connection", "--name", "a", "--host", "h"],
            &["add", "connection", "--type", "vnc", "--name", "a", "--host", "h"],
            &["add", "connection", "--type", "ssh", "--name", " ", "--host", "h"],
            &["add", "connection", "--type", "ssh", "--name", "a", "--host", "-oProxyCommand=calc"],
            &["add", "connection", "--type", "ssh", "--name", "a", "--host", "h", "--port", "65536"],
            &["add", "connection", "--type", "ssh", "--name", "a", "--host", "h", "--port", "x"],
            &["add", "connection", "--type", "ssh", "--name", "a", "--host", "h", "--credential", "x", "--credential-none"],
            &["add", "connection", "--type", "ssh", "--name", "a", "--host", "h", "--credential-default"],
            &["add", "connection", "--type", "ssh", "--name", "a", "--name", "b", "--host", "h"],
            &["set", "connection"],
            &["set", "connection", "a"],
            &["set", "connection", "a", "b"],
            &["set", "connection", "a", "--type", "rdp"],
            &["set", "connection", "a", "--name", ""],
            &["set", "connection", "a", "--credential-default", "--credential-none"],
            &["delete", "connection"],
            &["delete", "connection", "a", "--force"],
            &["add", "credential", "--user", "u"],
            &["add", "credential", "--label", "l"],
            &["add", "credential", "--label", "", "--user", "u"],
            &["add", "credential", "--label", "l", "--user", "u", "--password", "geheim"],
            &["delete", "credential"],
            &["delete", "credential", "a", "--yes"],
            &["backup", "now"],
            // Passwortmanager (PASSWORTMANAGER.md §6)
            &["add", "credential", "--label", "l", "--bitwarden", "a b"],
            &["add", "credential", "--label", "l", "--bitwarden", "--help"],
            &["add", "credential", "--label", "l", "--passbolt", ""],
            &["add", "credential", "--label", "l", "--bitwarden", "x", "--passbolt", "y"],
            &["add", "credential", "--label", "l", "--user", "u", "--password-stdin", "--passbolt", "y"],
            &["add", "credential", "--label", "l", "--user", "u", "--local"],
            &["set", "credential"],
            &["set", "credential", "a"],
            &["set", "credential", "a", "--label", " "],
            &["set", "credential", "a", "--local", "--bitwarden", "x"],
            &["set", "credential", "a", "--local", "--password-stdin"],
            &["set", "credential", "a", "--passbolt", &"a".repeat(65)],
            &["list", "bitwarden", "--search", "x"],
            &["list", "passbolt", "extra"],
        ];
        for case in cases {
            let (code, out) = run(&args(case), &mut std::io::empty());
            assert_eq!(code, 2, "{case:?} → {out}");
            let v: serde_json::Value = serde_json::from_str(&out).unwrap();
            assert_eq!(v["ok"], false, "{case:?}");
            assert_eq!(v["error"]["code"], "usage", "{case:?}");
            assert!(!v["error"]["message"].as_str().unwrap().is_empty());
            assert!(!out.contains('\n'), "eine Zeile");
        }
    }

    /// Werte unbekannter Optionen tauchen nicht in der Meldung auf
    #[test]
    fn usage_does_not_echo_values() {
        for case in [&["add", "credential", "--label", "l", "--user", "u", "--password=Streng-Geheim-1"][..], &["Streng-Geheim-1"], &["status", "Streng-Geheim-1"]] {
            let (code, out) = run(&args(case), &mut std::io::empty());
            assert_eq!(code, 2);
            assert!(!out.contains("Streng-Geheim-1"), "{out}");
        }
    }

    #[test]
    fn fingerprint_and_json() {
        // Vergleichswert: Blob „hallo“ → SHA-256 → Base64 ohne Auffüllung
        let blob = base64::engine::general_purpose::STANDARD.encode(b"hallo");
        let expected = base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(b"hallo"));
        assert_eq!(key_fingerprint(&format!("ssh-ed25519 {blob} ich@rechner")), format!("SHA256:{expected}"));
        assert!(!key_fingerprint(&format!("ssh-ed25519 {blob}")).ends_with('='));
        assert_eq!(key_fingerprint(""), "");
        assert_eq!(key_fingerprint("ssh-ed25519"), "");
        assert_eq!(key_fingerprint("ssh-ed25519 %%%"), "");

        // Reihenfolge der Felder wie angegeben, alles in einer Zeile
        let j = J::Obj(vec![("z", J::str("Zeile 1\nZeile \"2\" \\ ä")), ("a", J::Arr(vec![J::Null, J::Bool(true), J::Num(-3)]))]);
        let text = j.text();
        assert_eq!(text, "{\"z\":\"Zeile 1\\nZeile \\\"2\\\" \\\\ ä\",\"a\":[null,true,-3]}");
        let back: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(back["z"], "Zeile 1\nZeile \"2\" \\ ä");
    }

    #[test]
    fn password_line() {
        let read = |bytes: &[u8]| read_line(&mut &bytes[..]).map_err(|f| f.code);
        assert_eq!(read(b"geheim\n").unwrap(), "geheim");
        assert_eq!(read(b"geheim\r\nzweite Zeile\n").unwrap(), "geheim");
        assert_eq!(read(b"ohne Zeilenende").unwrap(), "ohne Zeilenende");
        assert_eq!(read("\u{feff}Gëheim".as_bytes()).unwrap(), "Gëheim");
        assert_eq!(read(b"").unwrap(), "");
        assert_eq!(read(&[0xff, 0xfe, b'\n']).unwrap_err(), "error");
        assert_eq!(read(&[b'x'; 5000]).unwrap_err(), "usage");
    }
}
