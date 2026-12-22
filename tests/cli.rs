//! Kommandozeile und gemeinsames Schreiben am Tresor (docs/AUTOMATION.md §1, §2 und §4) – jeder Befehl gegen einen
//! Wegwerf-Tresor in einem temporären Ordner, nie gegen den echten. Die meisten Tests rufen `rmcore::cli::run` im
//! Prozess auf; `binary_output_and_lock_across_processes` startet das fertige Programm.
//!
//! Jeder Aufruf leitet den Schlüssel neu ab (im Debug-Build einige Sekunden) – darum sind die Abläufe auf mehrere Tests
//! verteilt, die nebeneinander laufen, und das „Fenster“ ist der Tresor, den `Vault::create` zurückgibt.

use base64::Engine;
use rmcore::cli;
use rmcore::model::*;
use rmcore::vault::{Vault, VaultError};
use serde_json::Value;
use sha2::Digest;
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Once;
use std::time::{Duration, Instant};

const MASTER: &str = "Cli-Test-Master-1!";
/// Geheimnisse, die im Tresor liegen bzw. über stdin kommen – keines darf je in einer Ausgabe stehen
const SEEDED_PASSWORD: &str = "Kennwort-Geheim-77";
const SEEDED_PASSPHRASE: &str = "Passphrase-Geheim-88";
const SEEDED_KEY_BODY: &str = "GEHEIMERSCHLUESSELINHALT99";
const STDIN_PASSWORD: &str = "Über-stdin-Geheim-66";
const SECRETS: [&str; 5] = [MASTER, SEEDED_PASSWORD, SEEDED_PASSPHRASE, SEEDED_KEY_BODY, STDIN_PASSWORD];
const SEEDED_LABEL: &str = "Tresor-Schlüssel";

static SETUP: Once = Once::new();

/// Einmal je Testlauf: Master-Passwort in die Umgebung (die Tests sind Threads eines Prozesses – jeder ruft das hier
/// zuerst auf, `Once` lässt die anderen so lange warten) und die Wartezeit auf die Schreibsperre von 10 s auf 0,4 s.
fn setup() {
    SETUP.call_once(|| {
        // SAFETY: noch liest kein anderer Thread dieses Tests die Umgebung (siehe oben)
        unsafe { std::env::set_var(cli::PASSWORD_ENV, MASTER) };
        // Linux: die Sperrdateien der Wegwerf-Tresore gehören nicht in den echten lokalen Ordner (~/.local/share/remote-manager)
        #[cfg(unix)]
        unsafe {
            std::env::set_var("XDG_DATA_HOME", std::env::temp_dir().join(format!("rm-cli-local-{}", new_id())));
        }
        rmcore::platform::WRITE_LOCK_WAIT_MS.store(400, Ordering::Relaxed);
    });
}

fn public_key() -> (String, String) {
    let blob = b"nur-ein-oeffentlicher-testschluessel";
    let key = format!("ssh-ed25519 {} test@rechner", base64::engine::general_purpose::STANDARD.encode(blob));
    let fingerprint = format!("SHA256:{}", base64::engine::general_purpose::STANDARD_NO_PAD.encode(sha2::Sha256::digest(blob)));
    (key, fingerprint)
}

/// Neuer Tresor mit einer Anmeldung, die alle Arten von Geheimnissen trägt. Der zurückgegebene Tresor ist das „Fenster“.
fn new_vault(tag: &str) -> (PathBuf, PathBuf, Vault, String) {
    setup();
    let dir = std::env::temp_dir().join(format!("rm-cli-{tag}-{}", new_id()));
    let path = dir.join("tresor.rmv");
    let mut v = Vault::create(&path, MASTER).unwrap();
    let c = Credential {
        name: SEEDED_LABEL.into(),
        user_name: "deploy".into(),
        password: SEEDED_PASSWORD.into(),
        private_key: format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{SEEDED_KEY_BODY}\n-----END OPENSSH PRIVATE KEY-----\n"),
        public_key: public_key().0,
        key_passphrase: SEEDED_PASSPHRASE.into(),
        ..Credential::new()
    };
    let id = c.id.clone();
    v.data.credentials.push(c);
    v.save().unwrap();
    (dir, path, v, id)
}

fn all_strings(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::String(s) => out.push(s.clone()),
        Value::Array(a) => a.iter().for_each(|x| all_strings(x, out)),
        Value::Object(o) => o.iter().for_each(|(k, x)| {
            out.push(k.clone());
            all_strings(x, out);
        }),
        _ => {}
    }
}

/// Was für jede Ausgabe gilt: genau ein JSON-Objekt in einer Zeile, `ok` passt zum Exit-Code, Fehler haben Code und Text,
/// kein Geheimnis – weder im Rohtext noch in einem der Werte
fn check_output(code: i32, out: &str, what: &str) -> Value {
    assert!(!out.contains('\n') && !out.contains('\r') && !out.starts_with('\u{feff}'), "eine Zeile ohne BOM: {out}");
    let v: Value = serde_json::from_str(out).unwrap_or_else(|e| panic!("{what}: kein JSON ({e}): {out}"));
    assert!(v.is_object(), "{what}: {out}");
    assert_eq!(v["ok"], Value::Bool(code == 0), "{what}: {out}");
    if code != 0 {
        assert_eq!(v.as_object().unwrap().len(), 2, "{what}: {out}");
        assert!(v["error"]["code"].is_string() && v["error"]["message"].as_str().is_some_and(|m| !m.is_empty()), "{what}: {out}");
    }
    let mut strings = vec![out.to_string()];
    all_strings(&v, &mut strings);
    for secret in SECRETS {
        assert!(!strings.iter().any(|s| s.contains(secret)), "{what}: ein Geheimnis steht in der Ausgabe");
    }
    v
}

fn run(vault: &Path, args: &[&str], stdin: &str) -> (i32, Value, String) {
    let mut all = vec!["--vault".to_string(), vault.to_string_lossy().into_owned()];
    all.extend(args.iter().map(|s| s.to_string()));
    let (code, out) = cli::run(&all, &mut stdin.as_bytes());
    let v = check_output(code, &out, &format!("{args:?}"));
    (code, v, out)
}

fn ok(vault: &Path, args: &[&str]) -> Value {
    let (code, v, out) = run(vault, args, "");
    assert_eq!(code, 0, "{args:?} → {out}");
    v
}

fn fails(vault: &Path, args: &[&str], code: i32, name: &str) -> Value {
    let (got, v, out) = run(vault, args, "");
    assert_eq!((got, v["error"]["code"].as_str()), (code, Some(name)), "{args:?} → {out}");
    v
}

fn json(v: &Value) -> String {
    serde_json::to_string(v).unwrap()
}

fn text(v: &Value) -> String {
    v.as_str().unwrap_or_else(|| panic!("kein Text: {v}")).to_string()
}

fn names(list: &Value) -> Vec<String> {
    list.as_array().unwrap().iter().map(|c| text(&c["name"])).collect()
}

fn by<'a>(list: &'a Value, field: &str, value: &str) -> &'a Value {
    list.as_array().unwrap().iter().find(|c| c[field] == value).unwrap_or_else(|| panic!("{field}={value} fehlt in {list}"))
}

/// `<ordner>/Sicherungen/<vorsatz>JJJJMMTT-HHMMSS.rmv` und vorhanden?
fn is_backup(path: &Value, dir: &Path, prefix: &str) -> bool {
    let p = PathBuf::from(text(path));
    let name = p.file_name().unwrap().to_string_lossy().to_string();
    let stamp = name.strip_prefix(prefix).and_then(|r| r.strip_suffix(".rmv")).unwrap_or_default();
    p.parent() == Some(dir.join("Sicherungen").as_path()) && p.is_file() && stamp.len() == 15 && stamp.chars().enumerate().all(|(i, c)| if i == 8 { c == '-' } else { c.is_ascii_digit() })
}

fn backups(dir: &Path) -> usize {
    std::fs::read_dir(dir.join("Sicherungen")).map(|d| d.count()).unwrap_or(0)
}

/// Inhalt einer Tresordatei (oder Sicherung), mit dem Schlüssel des Fensters geöffnet
fn names_in(window: &Vault, file: &Path) -> Vec<String> {
    let (d, _) = window.open_foreign(&std::fs::read_to_string(file).unwrap()).unwrap().expect("gleicher Schlüssel");
    d.connections.iter().map(|c| c.name.clone()).collect()
}

#[test]
fn connections() {
    let (dir, vault, mut window, seeded) = new_vault("conn");

    // status – Felder und ihre Reihenfolge
    let (code, status, raw) = run(&vault, &["status"], "");
    assert_eq!(code, 0, "{raw}");
    assert_eq!(raw, format!(r#"{{"ok":true,"vault":{},"autoUnlock":false,"connections":0,"credentials":1,"folders":0}}"#, json(&Value::from(vault.to_string_lossy()))));
    assert_eq!(status["vault"], *vault.to_string_lossy());

    let linux = text(&ok(&vault, &["add", "credential", "--label", "Linux root", "--user", "root"])["credential"]["id"]);

    // add connection: fest zugeordnete Anmeldung (Bezeichnung ohne Rücksicht auf Groß-/Kleinschreibung), Ordner normalisiert
    let (code, added, raw) = run(
        &vault,
        &["add", "connection", "--type", "ssh", "--name", "web02", "--host", " web02.firma.example ", "--port", "2222", "--folder", "Zentrale/Linux", "--credential", "linux ROOT", "--notes", "Zeile 1\nZeile \"2\""],
        "",
    );
    assert_eq!(code, 0, "{raw}");
    let web = text(&added["connection"]["id"]);
    assert_eq!(
        raw,
        format!(
            r#"{{"ok":true,"connection":{{"id":"{web}","name":"web02","type":"ssh","host":"web02.firma.example","port":2222,"folder":"Zentrale / Linux","notes":"Zeile 1\nZeile \"2\"","lastUsed":null,"credential":{{"mode":"fixed","id":"{linux}","label":"Linux root"}}}},"backup":{}}}"#,
            json(&added["backup"])
        ),
        "Felder und Reihenfolge wie in AUTOMATION.md §2.2"
    );
    // die Sicherung ist die Datei von vor der Änderung
    assert!(is_backup(&added["backup"], &dir, "tresor-cli-"), "{}", added["backup"]);
    assert!(!names_in(&window, Path::new(&text(&added["backup"]))).contains(&"web02".to_string()));
    assert!(names_in(&window, &vault).contains(&"web02".to_string()));

    // ohne --credential: Standard-Anmeldung; ohne --port: Standardport
    let dc = ok(&vault, &["add", "connection", "--type", "RDP", "--name", "DC 01", "--host", "10.0.0.5"]);
    assert_eq!(json(&dc["connection"]["credential"]), r#"{"id":null,"label":null,"mode":"default"}"#);
    assert_eq!((&dc["connection"]["type"], &dc["connection"]["port"], &dc["connection"]["folder"], &dc["connection"]["notes"]), (&Value::from("rdp"), &Value::from(3389), &Value::from(""), &Value::from("")));
    assert!(is_backup(&dc["backup"], &dir, "tresor-cli-"));
    let dc = text(&dc["connection"]["id"]);
    let jump = ok(&vault, &["add", "connection", "--type", "ssh", "--name", "jump", "--host", "jump.firma.example", "--port", "22", "--folder", " Zentrale ", "--credential-none"]);
    assert_eq!(json(&jump["connection"]["credential"]), r#"{"id":null,"label":null,"mode":"none"}"#);
    assert_eq!((&jump["connection"]["port"], &jump["connection"]["folder"]), (&Value::from(22), &Value::from("Zentrale")));
    let jump = text(&jump["connection"]["id"]);

    // list connections: alles, ein Ordner samt Unterordnern, ein Unterordner, ein unbekannter Ordner
    assert_eq!(names(&ok(&vault, &["list", "connections"])["connections"]), ["web02", "DC 01", "jump"]);
    assert_eq!(names(&ok(&vault, &["list", "connections", "--folder", "Zentrale"])["connections"]), ["web02", "jump"]);
    assert_eq!(names(&ok(&vault, &["list", "connections", "--folder", "Zentrale /Linux"])["connections"]), ["web02"]);
    assert!(names(&ok(&vault, &["list", "connections", "--folder", "Nirgends"])["connections"]).is_empty());
    assert_eq!(json(&ok(&vault, &["list", "folders"])), r#"{"folders":["Zentrale","Zentrale / Linux"],"ok":true}"#);

    // set connection: nur die angegebenen Felder; Auswahl über den Namen (Groß-/Kleinschreibung egal) oder die Id
    let set = ok(&vault, &["set", "connection", "WEB02", "--port", "0"]);
    let mut expected = added["connection"].clone();
    expected["port"] = Value::from(22);
    assert_eq!(set["connection"], expected, "nur der Port hat sich geändert (0 = Standardport)");
    assert!(is_backup(&set["backup"], &dir, "tresor-cli-"));
    let set = ok(&vault, &["set", "connection", &web, "--name", "web03", "--host", "web03.firma.example", "--folder", "", "--credential-default", "--notes", ""]);
    let c = &set["connection"];
    assert_eq!([text(&c["id"]), text(&c["name"]), text(&c["host"]), text(&c["folder"]), text(&c["notes"])], [web.as_str(), "web03", "web03.firma.example", "", ""]);
    assert_eq!(json(&c["credential"]), r#"{"id":null,"label":null,"mode":"default"}"#);
    let set = ok(&vault, &["set", "connection", "dc 01", "--port", "3390", "--credential", &linux]);
    assert_eq!((&set["connection"]["port"], &set["connection"]["credential"]["mode"], &set["connection"]["credential"]["label"]), (&Value::from(3390), &Value::from("fixed"), &Value::from("Linux root")));
    assert_eq!(ok(&vault, &["set", "connection", &dc, "--port", "3389", "--credential-none"])["connection"]["port"], 3389);

    // Das Fenster lädt nach, hinterlegt eine Standard-Anmeldung für SSH und verbindet einmal: die Kommandozeile zeigt es
    assert!(window.reload_if_changed().unwrap());
    let c = window.data.connections.iter().find(|c| c.id == web).unwrap();
    assert_eq!((c.name.as_str(), c.port, c.group.as_str(), c.credential_id.as_str()), ("web03", 0, "", CRED_DEFAULT), "Standardport wird wie im Fenster als 0 gespeichert");
    assert_eq!(window.data.connections.iter().find(|c| c.id == dc).unwrap().port, 0);
    window.data.default_ssh_credential_id = seeded.clone();
    window.data.settings_modified = now_utc();
    window.data.connections.iter_mut().find(|c| c.id == web).unwrap().touch();
    let used = window.data.connections.iter().find(|c| c.id == web).unwrap().last_used.clone();
    window.save().unwrap();
    let list = ok(&vault, &["list", "connections"]);
    let c = by(&list["connections"], "id", &web);
    assert_eq!(json(&c["credential"]), format!(r#"{{"id":"{seeded}","label":"{SEEDED_LABEL}","mode":"default"}}"#));
    let shown = text(&c["lastUsed"]);
    assert!(shown.ends_with('Z') && ts(&shown) == ts(&used) && ts(&used) != i64::MIN, "{shown} / {used}");
    assert_eq!(by(&list["connections"], "id", &dc)["lastUsed"], Value::Null);

    // delete connection: mit Löschmarke
    let deleted = ok(&vault, &["delete", "connection", "JUMP"]);
    assert_eq!(json(&deleted["deleted"]), format!(r#"{{"id":"{jump}","name":"jump"}}"#));
    assert!(is_backup(&deleted["backup"], &dir, "tresor-cli-"));
    assert!(names_in(&window, Path::new(&text(&deleted["backup"]))).contains(&"jump".to_string()), "die Sicherung enthält die gelöschte Verbindung noch");
    assert_eq!(names(&ok(&vault, &["list", "connections"])["connections"]), ["web03", "DC 01"]);
    assert!(window.reload_if_changed().unwrap());
    assert!(window.data.deleted.iter().any(|t| t.id == jump) && !window.data.connections.iter().any(|c| c.id == jump));
    assert_eq!(ok(&vault, &["status"])["connections"], 2);

    // backup und export: eigene Kopien, kein „-cli-“
    let (a, b) = (ok(&vault, &["backup"]), ok(&vault, &["export"]));
    assert!(is_backup(&a["backup"], &dir, "tresor-") && is_backup(&b["backup"], &dir, "tresor-") && a["backup"] != b["backup"]);
    assert_eq!(names_in(&window, Path::new(&text(&b["backup"]))), ["web03", "DC 01"]);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn credentials() {
    let (dir, vault, mut window, seeded) = new_vault("cred");

    // add credential: Kennwort nur über stdin (eine Zeile), nie in der Ausgabe
    let (code, added, raw) = run(&vault, &["add", "credential", "--label", "Dienstkonto", "--user", "svc.backup", "--domain", "FIRMA", "--password-stdin"], &format!("{STDIN_PASSWORD}\r\nzweite Zeile\n"));
    assert_eq!(code, 0, "{raw}");
    let service = text(&added["credential"]["id"]);
    assert_eq!(
        raw,
        format!(
            r#"{{"ok":true,"credential":{{"id":"{service}","label":"Dienstkonto","user":"svc.backup","domain":"FIRMA","hasPassword":true,"hasKey":false,"keyFile":"","keyFingerprint":"","source":"local","sourceId":null,"assigned":0,"defaultFor":[]}},"backup":{}}}"#,
            json(&added["backup"])
        ),
        "Felder und Reihenfolge wie in AUTOMATION.md §2.2"
    );
    assert!(is_backup(&added["backup"], &dir, "tresor-cli-"));
    assert!(window.reload_if_changed().unwrap());
    let stored = window.data.credentials.iter().find(|c| c.id == service).unwrap();
    assert_eq!((stored.password.as_str(), stored.user_name.as_str(), stored.domain.as_str()), (STDIN_PASSWORD, "svc.backup", "FIRMA"));
    assert!(ts(&stored.modified) != i64::MIN);

    // --key-file wird nur verknüpft; ohne --password-stdin kein Kennwort (stdin wird nicht gelesen)
    let key_file = if cfg!(windows) { r"C:\Schluessel\id_ed25519" } else { "/home/test/.ssh/id_ed25519" };
    let (code, with_file, raw) = run(&vault, &["add", "credential", "--label", "Mit Datei", "--user", "admin", "--key-file", key_file], "nicht gelesen\n");
    assert_eq!(code, 0, "{raw}");
    let c = &with_file["credential"];
    assert_eq!((&c["hasPassword"], &c["hasKey"], &c["keyFile"], &c["keyFingerprint"], &c["domain"]), (&Value::from(false), &Value::from(true), &Value::from(key_file), &Value::from(""), &Value::from("")));

    // list credentials: von Schlüsseln nur der Fingerabdruck
    let list = ok(&vault, &["list", "credentials"]);
    assert_eq!(list["credentials"].as_array().unwrap().iter().map(|c| text(&c["label"])).collect::<Vec<_>>(), [SEEDED_LABEL, "Dienstkonto", "Mit Datei"]);
    let c = by(&list["credentials"], "id", &seeded);
    assert_eq!((&c["user"], &c["hasPassword"], &c["hasKey"], &c["keyFile"], &c["keyFingerprint"]), (&Value::from("deploy"), &Value::from(true), &Value::from(true), &Value::from(""), &Value::from(public_key().1)));
    assert_eq!(c.as_object().unwrap().len(), 12, "keine weiteren Felder: {c}");

    // zwei Verbindungen fest zuordnen (eine über die Kommandozeile, eine im Fenster), das Fenster macht sie zum RDP-Standard
    let a = text(&ok(&vault, &["add", "connection", "--type", "rdp", "--name", "srv-a", "--host", "srv-a", "--credential", &service])["connection"]["id"]);
    assert!(window.reload_if_changed().unwrap());
    let mut b = Connection::new(SSH);
    (b.name, b.host, b.credential_id) = ("srv-b".into(), "srv-b".into(), service.clone());
    let b = {
        let id = b.id.clone();
        window.data.connections.push(b);
        id
    };
    window.data.default_rdp_credential_id = service.clone();
    window.data.settings_modified = now_utc();
    window.save().unwrap();
    let list = ok(&vault, &["list", "credentials"]);
    let c = by(&list["credentials"], "id", &service);
    assert_eq!((&c["assigned"], json(&c["defaultFor"])), (&Value::from(2), r#"["rdp"]"#.to_string()));

    // delete credential: ohne --force verweigert, solange Verbindungen fest zugeordnet sind – nichts ändert sich
    let (before, file) = (backups(&dir), std::fs::read_to_string(&vault).unwrap());
    let refused = fails(&vault, &["delete", "credential", "dienstkonto"], 6, "in_use");
    assert!(text(&refused["error"]["message"]).contains("--force"));
    assert_eq!((backups(&dir), std::fs::read_to_string(&vault).unwrap()), (before, file), "weder Sicherung noch Änderung");

    // mit --force: gelöscht, die Verbindungen nutzen danach den Standard
    let deleted = ok(&vault, &["delete", "credential", "dienstkonto", "--force"]);
    assert_eq!(json(&deleted["deleted"]), format!(r#"{{"assigned":2,"id":"{service}","label":"Dienstkonto"}}"#));
    assert!(is_backup(&deleted["backup"], &dir, "tresor-cli-"));
    let list = ok(&vault, &["list", "connections"]);
    for id in [&a, &b] {
        assert_eq!(by(&list["connections"], "id", id)["credential"]["mode"], "default");
    }
    assert_eq!(by(&list["connections"], "id", &a)["credential"]["label"], Value::Null, "der gelöschte RDP-Standard ist auch weg");

    // nicht zugeordnete gehen ohne --force, auch über die Id
    assert_eq!(ok(&vault, &["delete", "credential", "mit datei"])["deleted"]["assigned"], 0);
    assert_eq!(ok(&vault, &["delete", "credential", &seeded])["deleted"]["label"], SEEDED_LABEL);
    assert_eq!(json(&ok(&vault, &["list", "credentials"])), r#"{"credentials":[],"ok":true}"#);
    assert!(window.reload_if_changed().unwrap());
    assert!(window.data.credentials.is_empty() && window.data.default_rdp_credential_id.is_empty());
    for id in [&service, &seeded] {
        assert!(window.data.deleted.iter().any(|t| &t.id == id), "Löschmarke für {id}");
    }
    assert!(window.data.connections.iter().all(|c| c.credential_id == CRED_DEFAULT));
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn selection_and_errors() {
    let (dir, vault, mut window, _) = new_vault("err");

    // kein Tresor / kein passendes Passwort / keine Tresordatei
    fails(&dir.join("fehlt.rmv"), &["status"], 3, "no_vault");
    fails(&dir.join("fehlt.rmv"), &["add", "connection", "--type", "ssh", "--name", "a", "--host", "h"], 3, "no_vault");
    assert!(!dir.join("fehlt.rmv").exists(), "die Kommandozeile legt keinen Tresor an");
    let other = dir.join("anderes-passwort.rmv");
    drop(Vault::create(&other, "Ein-anderes-Master-2").unwrap());
    let locked = fails(&other, &["status"], 3, "locked");
    assert!(text(&locked["error"]["message"]).contains(cli::PASSWORD_ENV));
    std::fs::write(dir.join("unsinn.rmv"), "kein Tresor").unwrap();
    fails(&dir.join("unsinn.rmv"), &["list", "folders"], 1, "error");

    // falscher Aufruf: fällt auf, bevor der Tresor angefasst wird
    fails(&vault, &["list", "connections", "--alle"], 2, "usage");
    fails(&vault, &["add", "connection", "--type", "ssh", "--name", "x", "--host", "a b"], 2, "usage");
    fails(&vault, &["add", "connection", "--type", "ssh", "--name", "x", "--host", "h", "--port", "70000"], 2, "usage");
    fails(&vault, &["add", "credential", "--label", " ", "--user", "u"], 2, "usage");

    // gleiche Namen (bis auf die Schreibweise) und ein Name, der wie die Id einer anderen Verbindung lautet
    let mut ids = Vec::new();
    for name in ["Doppelt", "doppelt", "Einzeln"] {
        let mut c = Connection::new(SSH);
        (c.name, c.host) = (name.into(), "h".into());
        ids.push(c.id.clone());
        window.data.connections.push(c);
    }
    let mut imposter = Connection::new(SSH);
    (imposter.name, imposter.host) = (ids[2].clone(), "h".into());
    let imposter_id = imposter.id.clone();
    window.data.connections.push(imposter);
    for label in ["Admin", "ADMIN"] {
        window.data.credentials.push(Credential { name: label.into(), ..Credential::new() });
    }
    let admins: Vec<String> = window.data.credentials.iter().filter(|c| c.name.eq_ignore_ascii_case("admin")).map(|c| c.id.clone()).collect();
    window.save().unwrap();
    let (before, file) = (backups(&dir), std::fs::read_to_string(&vault).unwrap());

    // nicht gefunden
    fails(&vault, &["set", "connection", "gibt es nicht", "--host", "h"], 4, "not_found");
    fails(&vault, &["delete", "connection", "Doppel"], 4, "not_found");
    fails(&vault, &["delete", "credential", "gibt es nicht"], 4, "not_found");
    fails(&vault, &["add", "connection", "--type", "ssh", "--name", "x", "--host", "h", "--credential", "gibt es nicht"], 4, "not_found");

    // mehrdeutig: die Meldung nennt die Ids
    let ambiguous = fails(&vault, &["delete", "connection", "DOPPELT"], 5, "ambiguous");
    assert!(ids[..2].iter().all(|id| text(&ambiguous["error"]["message"]).contains(id.as_str())), "{ambiguous}");
    let ambiguous = fails(&vault, &["delete", "credential", "admin"], 5, "ambiguous");
    assert!(admins.len() == 2 && admins.iter().all(|id| text(&ambiguous["error"]["message"]).contains(id.as_str())), "{ambiguous}");
    fails(&vault, &["set", "connection", "einzeln", "--credential", "Admin"], 5, "ambiguous");

    // nichts davon hat etwas geändert oder eine Sicherung angelegt
    assert_eq!((backups(&dir), std::fs::read_to_string(&vault).unwrap()), (before, file));

    // mit der Id geht es; die genaue Id gewinnt gegen einen gleichlautenden Namen
    assert_eq!(ok(&vault, &["delete", "connection", &ids[0]])["deleted"]["name"], "Doppelt");
    assert_eq!(ok(&vault, &["set", "connection", "DOPPELT", "--credential", &admins[1]])["connection"]["credential"]["label"], "ADMIN", "jetzt eindeutig – und die Anmeldung über die Id");
    assert_eq!(ok(&vault, &["delete", "connection", &ids[2]])["deleted"]["name"], "Einzeln");
    let left = ok(&vault, &["list", "connections"]);
    assert_eq!(left["connections"].as_array().unwrap().iter().map(|c| text(&c["id"])).collect::<Vec<_>>(), [ids[1].clone(), imposter_id]);
    let _ = std::fs::remove_dir_all(dir);
}

/// Schnelle Änderungen hintereinander und gleichzeitig: jede bekommt ihre eigene Sicherung mit dem Stand direkt davor
#[test]
fn every_change_has_its_own_backup() {
    let (dir, vault, window, _) = new_vault("quick");
    let add = |name: &str| PathBuf::from(text(&ok(&vault, &["add", "connection", "--type", "ssh", "--name", name, "--host", "h"])["backup"]));

    let mut expected: Vec<String> = Vec::new();
    let mut files = Vec::new();
    for name in ["eins", "zwei", "drei"] {
        let file = add(name);
        assert_eq!(names_in(&window, &file), expected, "Stand direkt vor „{name}“");
        files.push(file);
        expected.push(name.into());
    }

    // gleichzeitig: die Sicherungen enthalten 3, 4 und 5 Verbindungen, keine Änderung geht verloren
    let parallel: Vec<PathBuf> = std::thread::scope(|s| {
        let running: Vec<_> = ["vier", "fünf", "sechs"].into_iter().map(|name| s.spawn(move || add(name))).collect();
        running.into_iter().map(|t| t.join().unwrap()).collect()
    });
    let mut counts: Vec<usize> = parallel.iter().map(|f| names_in(&window, f).len()).collect();
    counts.sort();
    assert_eq!(counts, [3, 4, 5]);
    files.extend(parallel);
    files.sort();
    files.dedup();
    assert_eq!(files.len(), 6);
    assert_eq!(names_in(&window, &vault).len(), 6);
    let _ = std::fs::remove_dir_all(dir);
}

/// Fenster (der entsperrte Tresor) und Kommandozeile schreiben abwechselnd – nichts geht verloren
#[test]
fn window_and_cli_write_together() {
    let (dir, vault, mut window, _) = new_vault("both");
    let add = |name: &str| text(&ok(&vault, &["add", "connection", "--type", "ssh", "--name", name, "--host", "h"])["connection"]["id"]);

    // Die Kommandozeile fügt etwas hinzu; das Fenster speichert danach eine andere Änderung, ohne nachgeladen zu haben
    add("von der Kommandozeile");
    let mut c = Connection::new(RDP);
    (c.name, c.host) = ("aus dem Fenster".into(), "h".into());
    window.data.connections.push(c);
    window.save().unwrap();
    assert_eq!(names(&ok(&vault, &["list", "connections"])["connections"]), ["aus dem Fenster", "von der Kommandozeile"], "die Datei enthält beides");

    // Nachladen holt die Änderung der Kommandozeile ins Fenster
    assert!(window.reload_if_changed().unwrap());
    assert_eq!(window.data.connections.iter().map(|c| c.name.as_str()).collect::<Vec<_>>(), ["aus dem Fenster", "von der Kommandozeile"]);
    assert!(!window.reload_if_changed().unwrap());

    // ändern und löschen über die Kommandozeile kommen ebenfalls an
    ok(&vault, &["set", "connection", "aus dem fenster", "--notes", "von der Kommandozeile geändert", "--folder", "Neu / Ordner"]);
    assert!(window.reload_if_changed().unwrap());
    let c = window.data.connections.iter().find(|c| c.name == "aus dem Fenster").unwrap();
    assert_eq!((c.notes.as_str(), c.group.as_str()), ("von der Kommandozeile geändert", "Neu / Ordner"));
    ok(&vault, &["delete", "connection", "von der Kommandozeile"]);
    assert!(window.reload_if_changed().unwrap());
    assert_eq!(window.data.connections.len(), 1);

    // Das Fenster löscht, die Kommandozeile sieht es
    let id = window.data.connections[0].id.clone();
    window.data.delete_connections(&[id]);
    window.save().unwrap();
    assert_eq!(ok(&vault, &["status"])["connections"], 0);
    let _ = std::fs::remove_dir_all(dir);
}

/// Eine belegte Schreibsperre: Schreiben scheitert mit `busy`, Lesen geht weiter
#[test]
fn held_write_lock_is_busy() {
    let (dir, vault, window, _) = new_vault("busy");
    let (locked_tx, locked) = std::sync::mpsc::channel();
    let (release, release_rx) = std::sync::mpsc::channel::<()>();
    // eigener Thread: der Windows-Mutex gehört dem Thread, der ihn belegt – derselbe bekäme ihn noch einmal
    let other = window.snapshot();
    let holder = std::thread::spawn(move || {
        let _lock = other.lock_write().unwrap();
        locked_tx.send(()).unwrap();
        let _ = release_rx.recv();
    });
    locked.recv().unwrap();
    let add = ["add", "connection", "--type", "ssh", "--name", "wartet", "--host", "h"];
    let file = std::fs::read_to_string(&vault).unwrap();
    let start = Instant::now();
    fails(&vault, &add, 7, "busy");
    assert!(start.elapsed() >= Duration::from_millis(350), "hat auf die Sperre gewartet");
    fails(&vault, &["backup"], 7, "busy");
    assert!(matches!(window.save(), Err(VaultError::Busy)));
    assert_eq!(std::fs::read_to_string(&vault).unwrap(), file);
    assert_eq!(ok(&vault, &["list", "connections"])["connections"], Value::Array(vec![]), "Lesen braucht die Sperre nicht");
    release.send(()).unwrap();
    holder.join().unwrap();
    assert_eq!(ok(&vault, &add)["connection"]["name"], "wartet");
    let _ = std::fs::remove_dir_all(dir);
}

/// Hat jemand das Master-Passwort geändert, überschreibt kein Schreiber mit dem alten Schlüssel die Datei
#[test]
fn rekeyed_vault_is_not_overwritten() {
    let (dir, vault, mut window, _) = new_vault("rekey");
    let mut other = window.snapshot();
    other.change_password("Neues-Master-Passwort-9").unwrap();
    let file = std::fs::read_to_string(&vault).unwrap();

    // das Fenster mit dem alten Schlüssel
    window.data.connections.push(Connection::new(SSH));
    assert!(matches!(window.save(), Err(VaultError::KeyChanged)));
    assert!(matches!(window.reload_if_changed(), Err(VaultError::KeyChanged)));
    // die Kommandozeile mit dem alten Passwort
    fails(&vault, &["add", "connection", "--type", "ssh", "--name", "x", "--host", "h"], 3, "locked");
    fails(&vault, &["status"], 3, "locked");
    assert_eq!(std::fs::read_to_string(&vault).unwrap(), file, "unverändert");
    assert!(Vault::unlock(&vault, "Neues-Master-Passwort-9").unwrap().data.connections.is_empty());
    let _ = std::fs::remove_dir_all(dir);
}

/// Das fertige Programm: genau eine Zeile UTF-8 ohne BOM mit Zeilenende LF, Exit-Codes, Kennwort über stdin – und die
/// Schreibsperre wirkt zwischen Prozessen (hier mit den vollen 10 s Wartezeit).
#[test]
fn binary_output_and_lock_across_processes() {
    use std::io::Write;
    use std::process::{Command, Stdio};
    let (dir, vault, mut window, _) = new_vault("exe");
    let exe = env!("CARGO_BIN_EXE_remote-manager-cli");
    let call = |args: &[&str], stdin: &str, password: Option<&str>| -> (i32, Value) {
        let mut cmd = Command::new(exe);
        cmd.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).env_remove(cli::PASSWORD_ENV);
        if let Some(p) = password {
            cmd.env(cli::PASSWORD_ENV, p);
        }
        let mut child = cmd.spawn().expect("remote-manager-cli starten");
        child.stdin.take().unwrap().write_all(stdin.as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        let code = out.status.code().expect("Exit-Code");
        assert!(out.stderr.is_empty(), "nichts auf stderr: {}", String::from_utf8_lossy(&out.stderr));
        assert!(!out.stdout.starts_with(&[0xEF, 0xBB, 0xBF]) && out.stdout.ends_with(b"\n") && out.stdout.iter().filter(|b| **b == b'\n').count() == 1, "eine Zeile mit LF");
        let line = std::str::from_utf8(&out.stdout[..out.stdout.len() - 1]).expect("UTF-8");
        (code, check_output(code, line, &format!("{args:?}")))
    };
    let path = vault.to_string_lossy().to_string();

    let (code, status) = call(&["--vault", &path, "status"], "", Some(MASTER));
    assert_eq!((code, &status["credentials"], &status["vault"]), (0, &Value::from(1), &Value::from(path.as_str())));
    assert_eq!(call(&["--vault", &path, "status"], "", None).1["error"]["code"], "locked");
    assert_eq!(call(&["--vault", &path, "status"], "", None).0, 3);
    assert_eq!(call(&["--vault", &path, "status"], "", Some("falsches Passwort")).0, 3);
    let missing = dir.join("fehlt.rmv").to_string_lossy().to_string();
    let (code, missing) = call(&["--vault", &missing, "status"], "", Some(MASTER));
    assert_eq!((code, &missing["error"]["code"]), (3, &Value::from("no_vault")));
    assert_eq!(call(&["--vault", &path, "list"], "", Some(MASTER)).0, 2);
    assert_eq!(call(&["--vault", &path, "delete", "connection", "gibt es nicht"], "", Some(MASTER)).0, 4);

    // Kennwort über stdin (mit Umlaut, UTF-8), Bezeichnung mit Umlaut über die Kommandozeile
    let (code, added) = call(&["--vault", &path, "add", "credential", "--label", "Müller (Büro)", "--user", "müller", "--password-stdin"], &format!("{STDIN_PASSWORD}\n"), Some(MASTER));
    assert_eq!((code, &added["credential"]["label"], &added["credential"]["hasPassword"]), (0, &Value::from("Müller (Büro)"), &Value::from(true)));
    assert!(window.reload_if_changed().unwrap());
    assert_eq!(window.data.credentials.iter().find(|c| c.name == "Müller (Büro)").unwrap().password, STDIN_PASSWORD);

    // Dieser Prozess hält die Schreibsperre: das Programm wartet 10 s und meldet dann `busy`
    let add = ["--vault", &path, "add", "connection", "--type", "ssh", "--name", "über Prozesse", "--host", "h"];
    let lock = window.lock_write().unwrap();
    let start = Instant::now();
    let (code, busy) = call(&add, "", Some(MASTER));
    assert_eq!((code, &busy["error"]["code"]), (7, &Value::from("busy")));
    assert!(start.elapsed() >= Duration::from_secs(10), "hat {} ms gewartet", start.elapsed().as_millis());
    drop(lock);
    assert_eq!(call(&add, "", Some(MASTER)).0, 0);
    assert!(window.reload_if_changed().unwrap());
    assert!(window.data.connections.iter().any(|c| c.name == "über Prozesse"));
    let _ = std::fs::remove_dir_all(dir);
}

// ---------- Passwortmanager (docs/PASSWORTMANAGER.md §6) ----------

const BW_ITEM: &str = "11111111-2222-4333-8444-555555555555";
const PB_RESOURCE: &str = "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee";
const BW_MASTER: &str = "Bitwarden-Master-Ä-1";
const BW_ITEM_PASSWORD: &str = "Bitwarden-Kennwort-Ü-1";

/// Hülle um tools/mock_bw.py als „Programm“ (None ohne Python). Liegt unter target/tmp: Skripte aus %TEMP% blockt auf
/// manchen Rechnern eine Gruppenrichtlinie.
fn mock_bw() -> Option<(PathBuf, PathBuf)> {
    let py = ["python", "python3"].iter().filter_map(|n| rmcore::launch::find_in_path(n)).find(|p| std::process::Command::new(p).args(["-c", "pass"]).output().is_ok_and(|o| o.status.success()))?;
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli-pm");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let dir = dir.as_path();
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tools").join("mock_bw.py");
    let state = dir.join("bw-state.json");
    let st = serde_json::json!({
        "server": null, "email": "privat@example.org", "logged_in": true, "password": BW_MASTER, "session": null,
        "items": [
            {"id": BW_ITEM, "type": 1, "name": "Heimserver", "deletedDate": null, "login": {"username": "anna", "password": BW_ITEM_PASSWORD, "uris": [{"uri": "ssh://nas.home"}]}},
            {"id": "22222222-2222-4333-8444-555555555555", "type": 5, "name": "Ed25519", "deletedDate": null, "sshKey": {"privateKey": "x", "publicKey": "ssh-ed25519 AAAA", "keyFingerprint": "SHA256:abc"}}
        ]
    });
    std::fs::write(&state, st.to_string()).unwrap();
    #[cfg(windows)]
    let program = {
        let p = dir.join("bw.cmd");
        std::fs::write(&p, format!("@set \"MOCK_BW_STATE={}\"\r\n@\"{}\" -I \"{}\" %*\r\n", state.display(), py.display(), script.display())).unwrap();
        p
    };
    #[cfg(not(windows))]
    let program = {
        use std::os::unix::fs::PermissionsExt;
        let p = dir.join("bw");
        std::fs::write(&p, format!("#!/bin/sh\nMOCK_BW_STATE='{}' exec '{}' -I '{}' \"$@\"\n", state.display(), py.display(), script.display())).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
        p
    };
    Some((program, state))
}

#[test]
fn password_manager_credentials() {
    use rmcore::pm::{Config, Provider};
    let (dir, vault, mut window, seeded) = new_vault("pm");
    // Einstellungen im lokalen Ordner wieder entfernen – auch wenn der Test unterwegs scheitert
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let (id, _) = rmcore::vault::path_id(&self.0);
            for kind in ["bitwarden", "passbolt"] {
                let _ = std::fs::remove_file(rmcore::paths::local_dir().join(format!("{kind}-{id}.xml")));
            }
        }
    }
    let _cleanup = Cleanup(vault.clone());

    // Verweis auf Bitwarden: ohne Benutzer erlaubt, kein Kennwort im Tresor
    let added = ok(&vault, &["add", "credential", "--label", "Privat NAS", "--bitwarden", BW_ITEM]);
    let c = &added["credential"];
    assert_eq!((&c["user"], &c["hasPassword"], &c["source"], &c["sourceId"]), (&Value::from(""), &Value::from(false), &Value::from("bitwarden"), &Value::from(BW_ITEM)));
    let nas = text(&c["id"]);
    // nur angegebene Felder ändern sich
    let set = ok(&vault, &["set", "credential", "privat nas", "--user", "anna"]);
    assert_eq!((&set["credential"]["user"], &set["credential"]["source"], &set["credential"]["sourceId"]), (&Value::from("anna"), &Value::from("bitwarden"), &Value::from(BW_ITEM)));

    // gespeichertes Kennwort → Passbolt: das Kennwort wird gelöscht
    let to_pb = ok(&vault, &["set", "credential", &seeded, "--passbolt", PB_RESOURCE]);
    assert_eq!((&to_pb["credential"]["hasPassword"], &to_pb["credential"]["source"]), (&Value::from(false), &Value::from("passbolt")));
    assert!(window.reload_if_changed().unwrap());
    let stored = window.data.credentials.iter().find(|c| c.id == seeded).unwrap();
    assert_eq!((stored.password.as_str(), stored.source.as_str(), stored.source_id.as_str()), ("", SOURCE_PASSBOLT, PB_RESOURCE));
    assert_eq!(stored.key_passphrase, SEEDED_PASSPHRASE, "lokale Schlüsselangaben bleiben");
    // zurück in den Tresor, Kennwort über stdin
    let (code, back, raw) = run(&vault, &["set", "credential", &seeded, "--password-stdin"], &format!("{STDIN_PASSWORD}\n"));
    assert_eq!(code, 0, "{raw}");
    assert_eq!((&back["credential"]["hasPassword"], &back["credential"]["source"], &back["credential"]["sourceId"]), (&Value::from(true), &Value::from("local"), &Value::Null));
    let local = ok(&vault, &["set", "credential", &seeded, "--local"]);
    assert_eq!(local["credential"]["hasPassword"], false);
    fails(&vault, &["set", "credential", "gibt es nicht", "--local"], 4, "not_found");

    // list bitwarden: Programm fehlt → error; ohne Passwort → locked; dann die Liste (nie mit Kennwörtern)
    let missing = Config { program: dir.join("fehlt").join("bw.exe").to_string_lossy().into(), ..Default::default() };
    missing.save(&vault, Provider::Bitwarden).unwrap();
    assert!(text(&fails(&vault, &["list", "bitwarden"], 1, "error")["error"]["message"]).starts_with("Bitwarden: Programm nicht gefunden"));
    // Passbolt mit einem Programm, aber ohne Server: erst fehlt die Passphrase (locked), mit ihr der Server (error)
    Config { program: vault.to_string_lossy().into(), ..Default::default() }.save(&vault, Provider::Passbolt).unwrap();
    fails(&vault, &["list", "passbolt"], 3, "locked");
    unsafe { std::env::set_var("RM_PASSBOLT_PASSPHRASE", "egal") };
    assert!(text(&fails(&vault, &["list", "passbolt"], 1, "error")["error"]["message"]).starts_with("Passbolt: noch nicht eingerichtet – bitte unter ‚Passwortmanager‘ die Server-Adresse"));
    unsafe { std::env::remove_var("RM_PASSBOLT_PASSPHRASE") };
    if let Some((program, state)) = mock_bw() {
        Config { program: program.to_string_lossy().into(), ..Default::default() }.save(&vault, Provider::Bitwarden).unwrap();
        fails(&vault, &["list", "bitwarden"], 3, "locked");
        // SAFETY: nur dieser Test liest die Variable
        unsafe { std::env::set_var("RM_BITWARDEN_PASSWORD", "falsch") };
        assert!(text(&fails(&vault, &["list", "bitwarden"], 3, "locked")["error"]["message"]).starts_with("Bitwarden: Entsperren fehlgeschlagen"));
        unsafe { std::env::set_var("RM_BITWARDEN_PASSWORD", BW_MASTER) };
        let (code, listed, raw) = run(&vault, &["list", "bitwarden"], "");
        assert_eq!(code, 0, "{raw}");
        assert_eq!(
            raw,
            format!(r#"{{"ok":true,"entries":[{{"id":"22222222-2222-4333-8444-555555555555","name":"Ed25519","user":"","uri":"SHA256:abc","type":"ssh-key"}},{{"id":"{BW_ITEM}","name":"Heimserver","user":"anna","uri":"ssh://nas.home","type":"login"}}]}}"#)
        );
        assert!(!raw.contains(BW_ITEM_PASSWORD) && !raw.contains(BW_MASTER));
        assert_eq!(listed["entries"].as_array().unwrap().len(), 2);
        let st: Value = serde_json::from_str(&std::fs::read_to_string(&state).unwrap()).unwrap();
        assert!(st["session"].is_null(), "nach der Liste wird Bitwarden wieder gesperrt");
        unsafe { std::env::remove_var("RM_BITWARDEN_PASSWORD") };
    }
    assert_eq!(ok(&vault, &["delete", "credential", &nas])["deleted"]["label"], "Privat NAS");
    let _ = std::fs::remove_dir_all(dir);
}
