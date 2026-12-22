//! Verschlüsselter Tresor – Dateiformat identisch zur C#-Version:
//! PBKDF2-HMAC-SHA256 (600.000 Runden) → Hauptschlüssel → HMAC-abgeleitete Schlüssel für AES-256-CBC und HMAC-SHA256.
//!
//! Mehrere Schreiber an einer Datei (Fenster und Kommandozeile zugleich, docs/AUTOMATION.md §1): Jedes Speichern nimmt die
//! Schreibsperre, liest die Datei und führt zusammen, wenn sie nicht mehr dem entspricht, was dieser Tresor zuletzt
//! geladen oder geschrieben hat – so überschreibt keiner die Änderungen des anderen.

use crate::model::VaultData;
use crate::platform::WriteLock;
use crate::{merge, options, paths, platform, sync, xml};
use aes::cipher::{block_padding::Pkcs7, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::{Mutex, MutexGuard};
use std::time::SystemTime;
use zeroize::Zeroize;

pub const DEFAULT_ITERATIONS: u32 = 600_000;

/// So lange wartet das Nachladen (`reload_if_changed`) höchstens auf die Schreibsperre – es läuft im Fenster alle 2 s und
/// darf die Oberfläche nicht anhalten; ist die Sperre belegt, sieht der nächste Durchlauf das Ergebnis.
const RELOAD_WAIT_MS: u64 = 250;

#[derive(Debug)]
pub enum VaultError {
    WrongPassword,
    /// Die Schreibsperre war zu lange belegt (ein anderes Programm schreibt gerade)
    Busy,
    /// Die Datei liegt inzwischen unter einem anderen Master-Passwort – sie wird nicht überschrieben
    KeyChanged,
    Other(String),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            VaultError::WrongPassword => write!(f, "Das Master-Passwort ist falsch (oder die Tresordatei wurde verändert)."),
            VaultError::Busy => write!(f, "Der Tresor wird gerade von einem anderen Programm geschrieben – bitte gleich noch einmal versuchen."),
            VaultError::KeyChanged => write!(
                f,
                "Das Master-Passwort des Tresors wurde inzwischen von einem anderen Programm geändert. Die Datei wird nicht überschrieben – bitte den Tresor sperren und mit dem neuen Passwort entsperren."
            ),
            VaultError::Other(s) => write!(f, "{s}"),
        }
    }
}

impl From<String> for VaultError {
    fn from(s: String) -> Self {
        VaultError::Other(s)
    }
}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        VaultError::Other(e.to_string())
    }
}

/// Schlüssel samt Salt und Runden, unter dem eine Datei liegt (wird beim Verwerfen genullt)
#[derive(Clone)]
struct Key {
    master: [u8; 32],
    salt: Vec<u8>,
    iterations: u32,
}

impl Drop for Key {
    fn drop(&mut self) {
        self.master.zeroize();
    }
}

/// Änderungszeit und Größe der Tresordatei
type Stamp = (SystemTime, u64);

/// Was dieser Tresor von seiner Datei weiß (docs/AUTOMATION.md §1)
#[derive(Clone, Default)]
struct Disk {
    /// Dateitext, dessen Inhalt hier schon berücksichtigt ist: zuletzt geladen, zusammengeführt oder selbst geschrieben
    /// (None: noch nie). Weicht die Datei davon ab, hat ein anderer geschrieben.
    text: Option<String>,
    /// Schlüssel, unter dem dieser Text liegt. Nach einem Passwortwechsel anderswo (`adopt_key`) ist das noch der alte.
    key: Option<Key>,
    /// Änderungszeit und Größe der Datei zu diesem Text – die billige Prüfung beim Nachladen
    stamp: Option<Stamp>,
    /// Stand eines anderen Schreibers, der beim Speichern in die Datei eingeflossen ist, aber noch nicht in `data` steht:
    /// `save` hat nur `&self`. Jedes weitere Speichern führt ihn wieder mit, `reload_if_changed` übernimmt ihn.
    foreign: Option<VaultData>,
}

pub struct Vault {
    pub path: PathBuf,
    pub data: VaultData,
    master: [u8; 32],
    salt: Vec<u8>,
    iterations: u32,
    /// Schlüssel (Salt, Runden) von vor einer Passwortänderung in dieser Sitzung – die Nextcloud-Datei kann ihn noch haben
    previous: Option<([u8; 32], Vec<u8>, u32)>,
    /// Stand der Datei – veränderlich auch über `&self`, weil `save` an vielen Stellen so aufgerufen wird
    disk: Mutex<Disk>,
}

impl Drop for Vault {
    fn drop(&mut self) {
        self.master.zeroize();
        if let Some((k, _, _)) = &mut self.previous {
            k.zeroize();
        }
    }
}

/// Änderungszeit und Größe (None: die Datei fehlt)
fn stamp_of(path: &Path) -> Option<Stamp> {
    let m = std::fs::metadata(path).ok()?;
    Some((m.modified().ok()?, m.len()))
}

/// Dateitext; None, wenn es die Datei nicht gibt
fn read_text(path: &Path) -> Result<Option<String>, VaultError> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(Some(t)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(VaultError::Other(format!("Die Tresordatei {} lässt sich nicht lesen ({e}).", path.display()))),
    }
}

/// Schreibsperre für einen Tresorpfad holen (wartet höchstens `wait_ms`)
fn lock_path(path: &Path, wait_ms: u64) -> Result<WriteLock, VaultError> {
    match WriteLock::acquire(path, wait_ms) {
        Ok(Some(lock)) => Ok(lock),
        Ok(None) => Err(VaultError::Busy),
        Err(e) => Err(VaultError::Other(e)),
    }
}

fn write_wait_ms() -> u64 {
    platform::WRITE_LOCK_WAIT_MS.load(Ordering::Relaxed)
}

const EXISTS: &str = "liegt bereits ein Tresor – er wird nicht überschrieben.";

struct VaultFile {
    iterations: u32,
    salt: Vec<u8>,
    iv: Vec<u8>,
    data: Vec<u8>,
    mac: Vec<u8>,
}

pub fn derive(password: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), salt, iterations, &mut key);
    key
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC-Schlüssel");
    for p in parts {
        m.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&m.finalize().into_bytes());
    out
}

fn split_keys(master: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    (hmac(master, &[b"RemoteManager vault enc v1"]), hmac(master, &[b"RemoteManager vault mac v1"]))
}

fn compute_mac(mac_key: &[u8], f: &VaultFile) -> [u8; 32] {
    let header = format!("RMV1|{}|{}|{}|", f.iterations, B64.encode(&f.salt), B64.encode(&f.iv));
    hmac(mac_key, &[header.as_bytes(), &f.data])
}

fn fixed_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn random(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    rand::fill(&mut v[..]);
    v
}

impl VaultFile {
    fn parse(text: &str) -> Result<VaultFile, VaultError> {
        let root = xml::parse(text.trim_start_matches('\u{feff}'))?;
        if root.name != "RemoteManagerVault" || root.attr("format") != "1" {
            return Err(VaultError::Other("Keine gültige RemoteManager-Tresordatei.".into()));
        }
        let get = |n: &str| -> Result<Vec<u8>, VaultError> {
            let t = root.child_text(n);
            B64.decode(t.trim()).map_err(|_| VaultError::Other(format!("Tresordatei unvollständig ({n})")))
        };
        // Plausibilität: verhindert, dass eine manipulierte Datei das Entsperren minutenlang blockiert
        let iterations: u32 = root.attr("iterations").parse().map_err(|_| VaultError::Other("Tresordatei: Runden fehlen".into()))?;
        if !(100_000..=10_000_000).contains(&iterations) {
            return Err(VaultError::Other("Tresordatei: ungültige Rundenzahl.".into()));
        }
        Ok(VaultFile {
            iterations,
            salt: get("Salt")?,
            iv: get("IV")?,
            data: get("Data")?,
            mac: get("MAC")?,
        })
    }

    fn to_xml(&self) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<RemoteManagerVault format=\"1\" kdf=\"PBKDF2-HMAC-SHA256\" iterations=\"{}\" cipher=\"AES-256-CBC + HMAC-SHA256\">\r\n  <Salt>{}</Salt>\r\n  <IV>{}</IV>\r\n  <Data>{}</Data>\r\n  <MAC>{}</MAC>\r\n</RemoteManagerVault>",
            self.iterations,
            B64.encode(&self.salt),
            B64.encode(&self.iv),
            B64.encode(&self.data),
            B64.encode(&self.mac)
        )
    }
}

impl Vault {
    pub fn exists(path: &Path) -> bool {
        path.exists()
    }

    pub fn create(path: &Path, password: &str) -> Result<Vault, VaultError> {
        // nie einen vorhandenen Tresor überschreiben (z. B. Netzlaufwerk, das beim Start kurz nicht erreichbar war)
        if path.exists() {
            return Err(VaultError::Other(format!("Unter {} {EXISTS}", path.display())));
        }
        let salt = random(16);
        let mut data = VaultData::default();
        options::fill_factory_defaults(&mut data);
        let v = Vault {
            path: path.to_path_buf(),
            data,
            master: derive(password, &salt, DEFAULT_ITERATIONS),
            salt,
            iterations: DEFAULT_ITERATIONS,
            previous: None,
            disk: Mutex::default(),
        };
        // Prüfen und Anlegen unter der Schreibsperre: die Schlüsselableitung oben dauert, inzwischen kann ein anderer angelegt haben
        let lock = v.lock_write()?;
        if path.exists() {
            return Err(VaultError::Other(format!("Unter {} {EXISTS}", path.display())));
        }
        v.save_locked(&lock)?;
        drop(lock);
        Ok(v)
    }

    pub fn unlock(path: &Path, password: &str) -> Result<Vault, VaultError> {
        let mut v = Self::unlock_as_is(path, password)?;
        // ältere Tresore mit weniger Runden beim Entsperren auf den aktuellen Stand bringen
        if v.iterations < DEFAULT_ITERATIONS {
            v.salt = random(16);
            v.iterations = DEFAULT_ITERATIONS;
            v.master.zeroize();
            v.master = derive(password, &v.salt, v.iterations);
            v.save()?;
        }
        Ok(v)
    }

    /// Entsperren, ohne die Datei anzufassen. Die Kommandozeile hebt die Rundenzahl älterer Tresore nicht an: das gäbe der
    /// Datei einen neuen Schlüssel, und ein daneben offenes Fenster könnte sie nicht mehr mit seinem öffnen.
    pub fn unlock_as_is(path: &Path, password: &str) -> Result<Vault, VaultError> {
        let (text, stamp) = Self::load_text(path)?;
        let f = VaultFile::parse(&text)?;
        let key = derive(password, &f.salt, f.iterations);
        let v = Self::open_with_key(path, f, key)?;
        v.remember(text, stamp);
        Ok(v)
    }

    /// Dateitext zum Entsperren lesen. Änderungszeit und Größe werden VOR dem Lesen genommen: schreibt dazwischen ein
    /// anderer, passt der gemerkte Stand nicht zur Datei und das nächste Nachladen sieht genauer hin (umgekehrt bliebe
    /// dessen Änderung unbemerkt).
    fn load_text(path: &Path) -> Result<(String, Option<Stamp>), VaultError> {
        let stamp = stamp_of(path);
        Ok((std::fs::read_to_string(path)?, stamp))
    }

    /// Merken, dass der Inhalt dieses Dateitexts (unter dem aktuellen Schlüssel) in `data` steht
    fn remember(&self, text: String, stamp: Option<Stamp>) {
        let mut disk = self.disk();
        disk.text = Some(text);
        disk.key = Some(self.key());
        disk.stamp = stamp;
    }

    fn disk(&self) -> MutexGuard<'_, Disk> {
        self.disk.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn key(&self) -> Key {
        Key { master: self.master, salt: self.salt.clone(), iterations: self.iterations }
    }

    fn open_with_key(path: &Path, f: VaultFile, mut key: [u8; 32]) -> Result<Vault, VaultError> {
        let (mut enc, mut mac) = split_keys(&key);
        let expected = compute_mac(&mac, &f);
        mac.zeroize();
        if !fixed_eq(&expected, &f.mac) {
            enc.zeroize();
            key.zeroize();
            return Err(VaultError::WrongPassword);
        }
        let mut plain = cbc::Decryptor::<aes::Aes256>::new(&enc.into(), f.iv.as_slice().try_into().map_err(|_| VaultError::Other("IV ungültig".into()))?)
            .decrypt_padded_vec::<Pkcs7>(&f.data)
            .map_err(|_| VaultError::WrongPassword)?;
        enc.zeroize();
        let mut text = String::from_utf8_lossy(&plain).to_string();
        plain.zeroize();
        let parsed = xml::read_vault_data(text.trim_start_matches('\u{feff}'));
        text.zeroize(); // der Klartext des Tresors soll nicht im freigegebenen Speicher stehen bleiben
        let mut data = parsed?;
        options::upgrade(&mut data);
        Ok(Vault { path: path.to_path_buf(), data, master: key, salt: f.salt, iterations: f.iterations, previous: None, disk: Mutex::default() })
    }

    /// Kopie samt Schlüssel für den Abgleich im Hintergrund (Schlüssel wird beim Verwerfen genullt)
    pub fn snapshot(&self) -> Vault {
        Vault {
            path: self.path.clone(),
            data: self.data.clone(),
            master: self.master,
            salt: self.salt.clone(),
            iterations: self.iterations,
            previous: self.previous.clone(),
            disk: Mutex::new(self.disk().clone()),
        }
    }

    /// Schlüssel (Salt, Runden) eines anderen Stands übernehmen – nach Passwortwechsel auf einem anderen Rechner
    pub fn adopt_key(&mut self, other: &Vault) {
        // Den bisherigen Schlüssel als „eigenen alten“ behalten: bei einem zweiten Abgleichsziel kann die Datei noch
        // unter ihm liegen. Sie wird dann ohne Nachfrage geöffnet und unter dem neuen Schlüssel hochgeladen – statt nach
        // dem „anderen“ (alten) Passwort zu fragen und den Wechsel damit zurückzudrehen.
        if !self.same_key(other) {
            if let Some((k, _, _)) = &mut self.previous {
                k.zeroize();
            }
            self.previous = Some((self.master, self.salt.clone(), self.iterations));
        }
        self.master = other.master;
        self.salt = other.salt.clone();
        self.iterations = other.iterations;
    }

    pub fn same_key(&self, other: &Vault) -> bool {
        self.salt == other.salt && self.iterations == other.iterations && fixed_eq(&self.master, &other.master)
    }

    /// Fremden Stand (z. B. aus der Nextcloud) mit dem eigenen Schlüssel öffnen.
    /// Ok(None): anderes Salt/andere Runden – dann wird das Master-Passwort gebraucht.
    /// Das bool ist true, wenn die Datei noch den eigenen Schlüssel von vor einer Passwortänderung hat
    /// (dann gilt das neue lokale Passwort weiter und die Datei muss neu hochgeladen werden).
    pub fn open_foreign(&self, text: &str) -> Result<Option<(VaultData, bool)>, VaultError> {
        let f = VaultFile::parse(text)?;
        if f.salt == self.salt && f.iterations == self.iterations {
            return Ok(Some((Self::open_with_key(&self.path, f, self.master)?.data.clone(), false)));
        }
        if let Some((key, salt, iterations)) = &self.previous {
            if f.salt == *salt && f.iterations == *iterations {
                return Ok(Some((Self::open_with_key(&self.path, f, *key)?.data.clone(), true)));
            }
        }
        Ok(None)
    }

    /// Fremden Stand mit einem (anderen) Master-Passwort öffnen
    pub fn open_foreign_with_password(&self, text: &str, password: &str) -> Result<Vault, VaultError> {
        let f = VaultFile::parse(text)?;
        let key = derive(password, &f.salt, f.iterations);
        Self::open_with_key(&self.path, f, key)
    }

    /// Verschlüsselter Dateiinhalt des aktuellen Stands (ohne zu schreiben)
    pub fn file_text(&self) -> String {
        self.encrypt(&self.data)
    }

    /// Einen Stand mit dem aktuellen Schlüssel verschlüsseln
    fn encrypt(&self, data: &VaultData) -> String {
        let (mut enc, mut mac_key) = split_keys(&self.master);
        let mut plain = xml::write_vault_data(data).into_bytes();
        let iv = random(16);
        let data = cbc::Encryptor::<aes::Aes256>::new(&enc.into(), iv.as_slice().try_into().unwrap()).encrypt_padded_vec::<Pkcs7>(&plain);
        plain.zeroize();
        enc.zeroize();
        let mut f = VaultFile { iterations: self.iterations, salt: self.salt.clone(), iv, data, mac: Vec::new() };
        f.mac = compute_mac(&mac_key, &f).to_vec();
        mac_key.zeroize();
        f.to_xml()
    }

    /// Datei aus einer anderen Quelle (Nextcloud) als lokalen Tresor ablegen – Prüfung erst beim Entsperren
    pub fn install_file(path: &Path, text: &str) -> Result<(), VaultError> {
        VaultFile::parse(text)?;
        let _lock = lock_path(path, write_wait_ms())?;
        if path.exists() {
            return Err(VaultError::Other(format!("Unter {} {EXISTS}", path.display())));
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        Self::replace_file(path, text)
    }

    /// Datei daneben schreiben und dann ersetzend umbenennen – bei einem Abbruch bleibt die alte Datei stehen
    fn replace_file(path: &Path, text: &str) -> Result<(), VaultError> {
        let tmp = path.with_extension("rmv.tmp");
        let _ = std::fs::remove_file(&tmp);
        // Linux: nur für den Benutzer lesbar (0600), unabhängig von der umask
        crate::sshpkg::write_user_only(&tmp, text.as_bytes())?;
        // Windows: hat gerade jemand die Datei offen (Virenscanner, ein Entsperren), scheitert das Ersetzen kurz mit
        // „Zugriff verweigert“ (5) oder „wird von einem anderen Prozess verwendet“ (32/33)
        let mut tries = 0;
        loop {
            match std::fs::rename(&tmp, path) {
                Ok(()) => return Ok(()),
                Err(e) if tries >= 5 || !cfg!(windows) || !matches!(e.raw_os_error(), Some(5 | 32 | 33)) => {
                    let _ = std::fs::remove_file(&tmp);
                    return Err(e.into());
                }
                Err(_) => {
                    tries += 1;
                    std::thread::sleep(std::time::Duration::from_millis(40));
                }
            }
        }
    }

    // ---------- Speichern und Nachladen bei mehreren Schreibern (docs/AUTOMATION.md §1) ----------

    /// Schreibsperre für „lesen → zusammenführen → schreiben“ holen; wartet höchstens 10 s, sonst `VaultError::Busy`.
    /// Wer mehrere Schritte unter einer Sperre braucht (die Kommandozeile: nachladen, sichern, ändern, schreiben), holt sie
    /// selbst und nimmt `refresh_locked`/`save_locked` – ein zweites Anfordern im selben Programm würde unter Linux warten.
    pub fn lock_write(&self) -> Result<WriteLock, VaultError> {
        lock_path(&self.path, write_wait_ms())
    }

    /// Speichern: Sperre holen, Datei lesen, bei fremden Änderungen zusammenführen (SYNC.md §3), schreiben.
    /// Lässt sich die Datei nicht mit dem eigenen Schlüssel öffnen, wird sie nicht überschrieben (`KeyChanged`).
    /// `data` selbst bleibt hier unverändert (`&self`); was von anderen kam, übernimmt `reload_if_changed`.
    pub fn save(&self) -> Result<(), VaultError> {
        let lock = self.lock_write()?;
        self.save_locked(&lock)
    }

    /// Wie `save`, unter einer schon gehaltenen Schreibsperre
    pub fn save_locked(&self, _lock: &WriteLock) -> Result<(), VaultError> {
        let mut disk = self.disk();
        let theirs = match read_text(&self.path)? {
            Some(text) => self.open_changed(&text, &disk)?,
            None => None,
        };
        let foreign = self.merged_with(&disk, theirs.as_ref()).filter(|m| !sync::same_content(m, &self.data));
        let text = self.encrypt(foreign.as_ref().unwrap_or(&self.data));
        let dir = self.path.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
        std::fs::create_dir_all(&dir)?;
        self.daily_backup(&dir);
        Self::replace_file(&self.path, &text)?;
        disk.text = Some(text);
        disk.key = Some(self.key());
        disk.stamp = stamp_of(&self.path);
        disk.foreign = foreign;
        Ok(())
    }

    /// Unter der Schreibsperre: weicht der Dateitext von dem ab, was hier zuletzt geladen oder geschrieben wurde, hat ein
    /// anderer geschrieben – dann kommt dessen Stand samt dem Schlüssel der Datei zurück (sonst None).
    fn open_changed(&self, text: &str, disk: &Disk) -> Result<Option<(VaultData, Key)>, VaultError> {
        if disk.text.as_deref() == Some(text) {
            return Ok(None);
        }
        let not_readable =
            |why: String| VaultError::Other(format!("Die Tresordatei {} wurde von außen verändert und ist nicht lesbar ({why}) – sie wird nicht überschrieben.", self.path.display()));
        let f = VaultFile::parse(text).map_err(|e| not_readable(e.to_string()))?;
        // Die Datei liegt unter dem aktuellen Schlüssel – oder, nach einem Passwortwechsel anderswo (adopt_key), noch
        // unter dem, mit dem sie zuletzt gelesen wurde. Passt keiner, hat jemand das Master-Passwort geändert.
        let fits = |salt: &[u8], iterations: u32| f.salt == salt && f.iterations == iterations;
        let key = match &disk.key {
            _ if fits(&self.salt, self.iterations) => self.key(),
            Some(k) if fits(&k.salt, k.iterations) => k.clone(),
            _ => return Err(VaultError::KeyChanged),
        };
        match Self::open_with_key(&self.path, f, key.master) {
            Ok(mut v) => Ok(Some((std::mem::take(&mut v.data), key))),
            Err(VaultError::WrongPassword) => Err(not_readable("beschädigt oder manipuliert".into())),
            Err(e) => Err(not_readable(e.to_string())),
        }
    }

    /// Der eigene Stand, zusammengeführt mit dem, was noch nicht in `data` steht: dem beim letzten Speichern
    /// eingeflossenen fremden Stand und dem jetzigen der Datei. None, wenn es nichts Fremdes gibt.
    fn merged_with(&self, disk: &Disk, theirs: Option<&(VaultData, Key)>) -> Option<VaultData> {
        let mut merged: Option<VaultData> = None;
        for other in [disk.foreign.as_ref(), theirs.map(|(d, _)| d)].into_iter().flatten() {
            merged = Some(merge::merge(merged.as_ref().unwrap_or(&self.data), other));
        }
        merged
    }

    /// Unter der Schreibsperre: hat ein anderer geschrieben, dessen Stand in `data` übernehmen – ohne zu schreiben.
    /// true, wenn sich `data` dadurch geändert hat.
    pub fn refresh_locked(&mut self, _lock: &WriteLock) -> Result<bool, VaultError> {
        Ok(self.absorb()?.0)
    }

    /// Liefert (hat sich `data` geändert?, steht in `data` jetzt mehr als in der geänderten Datei?)
    fn absorb(&mut self) -> Result<(bool, bool), VaultError> {
        let mut disk = self.disk.lock().unwrap_or_else(|e| e.into_inner());
        let stamp = stamp_of(&self.path);
        // Lesefehler: nichts merken, der nächste Versuch liest wieder
        let text = read_text(&self.path)?;
        let theirs = match &text {
            Some(t) => match self.open_changed(t, &disk) {
                Ok(theirs) => theirs,
                Err(e) => {
                    // unlesbarer Inhalt oder anderer Schlüssel: das Nachladen meldet es je Dateistand nur einmal;
                    // das Speichern vergleicht weiter den Text und überschreibt die Datei nicht
                    disk.stamp = stamp;
                    return Err(e);
                }
            },
            None => None,
        };
        let mut changed = false;
        if let Some(m) = self.merged_with(&disk, theirs.as_ref()) {
            if !sync::same_content(&m, &self.data) {
                self.data = m;
                changed = true;
            }
        }
        disk.foreign = None;
        disk.stamp = stamp;
        let mut ahead = false;
        if let Some(text) = text {
            if let Some((their_data, key)) = theirs {
                ahead = !sync::same_content(&self.data, &their_data);
                disk.key = Some(key);
            }
            disk.text = Some(text);
        }
        Ok((changed, ahead))
    }

    /// Für das Fenster (alle 2 s und beim Aktivieren): hat ein anderer die Datei geändert? Die Prüfung von Änderungszeit
    /// und Größe kostet fast nichts; nur bei einer Abweichung wird unter der Schreibsperre gelesen und zusammengeführt.
    /// Geschrieben wird nur, wenn hier mehr steht als in der Datei. true, wenn sich `data` geändert hat (neu anzeigen und
    /// für die Abgleichsziele vormerken). Ist die Sperre gerade belegt: false – der nächste Aufruf holt es nach.
    pub fn reload_if_changed(&mut self) -> Result<bool, VaultError> {
        {
            let disk = self.disk();
            if disk.foreign.is_none() && stamp_of(&self.path) == disk.stamp {
                return Ok(false);
            }
        }
        let lock = match lock_path(&self.path, RELOAD_WAIT_MS.min(write_wait_ms())) {
            Ok(lock) => lock,
            Err(VaultError::Busy) => return Ok(false),
            Err(e) => return Err(e),
        };
        let (changed, ahead) = self.absorb()?;
        if ahead {
            self.save_locked(&lock)?;
        }
        Ok(changed)
    }

    fn backup_dir(&self) -> PathBuf {
        self.path.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(".")).join("Sicherungen")
    }

    fn stem(&self) -> String {
        self.path.file_stem().map(|s| s.to_string_lossy().to_string()).unwrap_or_else(|| "vault".into())
    }

    /// Sicherung vor einer Änderung über die Kommandozeile (docs/AUTOMATION.md §2):
    /// `Sicherungen/<tresorname>-cli-<JJJJMMTT-HHMMSS>.rmv`, die 20 neuesten bleiben. Kopiert wird die Datei, wie sie
    /// unter der Schreibsperre auf der Platte liegt; Sperre und Ziel kommen von `lock_for_cli_backup`.
    pub fn cli_backup(&self, _lock: &WriteLock, target: &Path) -> Result<(), VaultError> {
        let (bdir, stem) = (self.prepare_backup_dir()?, self.stem());
        self.copy_to(target)?;
        if let Ok(rd) = std::fs::read_dir(&bdir) {
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| Self::is_stamped_backup(&stem, "-cli-", p)).collect();
            files.sort();
            files.reverse();
            for old in files.into_iter().skip(20) {
                let _ = std::fs::remove_file(old);
            }
        }
        Ok(())
    }

    /// Schreibsperre für eine Änderung über die Kommandozeile, dazu das freie Ziel für deren Sicherung. Gibt es aus dieser
    /// Sekunde schon eine, wartet der Aufruf auf die nächste – ohne die Sperre zu halten, damit das Fenster und andere
    /// Schreiber derweil weiterkommen. Das Ziel bleibt frei, solange die Sperre gehalten wird.
    pub fn lock_for_cli_backup(&self) -> Result<(WriteLock, PathBuf), VaultError> {
        loop {
            let lock = self.lock_write()?;
            let now = chrono::Local::now();
            let target = self.backup_dir().join(format!("{}-cli-{}.rmv", self.stem(), now.format("%Y%m%d-%H%M%S")));
            if !target.exists() {
                return Ok((lock, target));
            }
            drop(lock);
            std::thread::sleep(std::time::Duration::from_millis(1000 - u64::from(now.timestamp_subsec_millis()).min(999)));
        }
    }

    /// Kopie auf Wunsch (Befehl „backup“/„export“): `Sicherungen/<tresorname>-<JJJJMMTT-HHMMSS>.rmv`. Sie wird nie
    /// automatisch entfernt, auch nicht beim Wechsel des Master-Passworts. Ist der Name der Sekunde schon vergeben,
    /// wartet der Aufruf auf die nächste – eine verlangte Kopie überschreibt keine frühere.
    pub fn manual_backup(&self, _lock: &WriteLock) -> Result<PathBuf, VaultError> {
        let (bdir, stem) = (self.prepare_backup_dir()?, self.stem());
        loop {
            let target = bdir.join(format!("{stem}-{}.rmv", chrono::Local::now().format("%Y%m%d-%H%M%S")));
            if !target.exists() {
                self.copy_to(&target)?;
                return Ok(target);
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }

    fn prepare_backup_dir(&self) -> Result<PathBuf, VaultError> {
        let bdir = self.backup_dir();
        std::fs::create_dir_all(&bdir).map_err(|e| VaultError::Other(format!("Der Ordner {} lässt sich nicht anlegen ({e}).", bdir.display())))?;
        #[cfg(unix)]
        crate::platform::restrict_dir_to_user(&bdir);
        Ok(bdir)
    }

    fn copy_to(&self, target: &Path) -> Result<(), VaultError> {
        std::fs::copy(&self.path, target).map(|_| ()).map_err(|e| VaultError::Other(format!("Die Sicherung {} lässt sich nicht anlegen ({e}).", target.display())))
    }

    fn daily_backup(&self, dir: &Path) {
        if !self.path.exists() {
            return;
        }
        let bdir = dir.join("Sicherungen");
        let _ = std::fs::create_dir_all(&bdir);
        #[cfg(unix)]
        crate::platform::restrict_dir_to_user(&bdir);
        let stem = self.stem();
        let target = bdir.join(format!("{stem}-{}.rmv", chrono::Local::now().format("%Y-%m-%d")));
        if !target.exists() {
            let _ = std::fs::copy(&self.path, &target);
        }
        if let Ok(rd) = std::fs::read_dir(&bdir) {
            // nur die Sicherungen DIESES Tresors – im selben Ordner können mehrere Tresore liegen
            let mut files: Vec<PathBuf> = rd.flatten().map(|e| e.path()).filter(|p| Self::is_backup_of(&stem, p)).collect();
            files.sort();
            files.reverse();
            for old in files.into_iter().skip(14) {
                let _ = std::fs::remove_file(old);
            }
        }
    }

    pub fn verify_password(&self, password: &str) -> bool {
        let mut k = derive(password, &self.salt, self.iterations);
        let ok = fixed_eq(&k, &self.master);
        k.zeroize();
        ok
    }

    pub fn change_password(&mut self, new_password: &str) -> Result<(), VaultError> {
        let auto = auto_unlock_enabled(&self.path);
        // Die Ableitung dauert – vor der Schreibsperre erledigen
        let salt = random(16);
        let mut master = derive(new_password, &salt, DEFAULT_ITERATIONS);
        // Alles Weitere unter der Schreibsperre. Zuerst den Stand der Datei hereinholen, solange sie noch unter dem alten
        // Schlüssel liegt: was ein anderer inzwischen geschrieben hat, ginge sonst beim Ersetzen verloren. Liegt sie schon
        // unter einem fremden Schlüssel, bricht das hier ab und nichts wird überschrieben.
        let lock = match self.lock_write().and_then(|lock| self.absorb().map(|_| lock)) {
            Ok(lock) => lock,
            Err(e) => {
                master.zeroize();
                return Err(e);
            }
        };
        let (old_master, old_salt, old_iterations) = (self.master, self.salt.clone(), self.iterations);
        self.salt = salt;
        self.iterations = DEFAULT_ITERATIONS;
        self.master = master;
        // Die Datei entspricht jetzt dem gemerkten Text, also wird nicht noch einmal zusammengeführt – der alte Stand
        // unter dem alten Schlüssel wird ersetzt, nicht als fremder Stand zurückgeholt.
        if let Err(e) = self.save_locked(&lock) {
            // Die Datei liegt unverändert unter dem alten Passwort – dann muss es auch im Speicher das alte bleiben,
            // sonst schriebe das nächste Speichern (oder ein Abgleich) stillschweigend unter dem neuen.
            self.master.zeroize();
            self.master = old_master;
            self.salt = old_salt;
            self.iterations = old_iterations;
            return Err(e);
        }
        if let Some((k, _, _)) = &mut self.previous {
            k.zeroize();
        }
        self.previous = Some((old_master, old_salt, old_iterations));
        // Das Passwort ist geändert. Lässt sich der neue Schlüssel nicht fürs automatische Entsperren ablegen, wird es
        // abgeschaltet (sonst läge dort weiter der alte) – beim nächsten Start fragt das Programm dann nach.
        if auto && self.set_auto_unlock(true).is_err() {
            platform::clear_auto_unlock(&self.path);
        }
        self.replace_backups();
        Ok(())
    }

    /// Ist `file` eine Tagessicherung des Tresors mit diesem Namen (`<name>-JJJJ-MM-TT.rmv`)?
    fn is_backup_of(stem: &str, file: &Path) -> bool {
        let name = file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let date = name.strip_prefix(stem).and_then(|r| r.strip_prefix('-')).and_then(|r| r.strip_suffix(".rmv"));
        date.is_some_and(|d| d.len() == 10 && d.chars().enumerate().all(|(i, c)| if i == 4 || i == 7 { c == '-' } else { c.is_ascii_digit() }))
    }

    /// Ist `file` eine Sicherung dieses Tresors mit Zeitstempel (`<name><infix>JJJJMMTT-HHMMSS.rmv`)? Mit „-cli-“ sind
    /// es die automatischen vor einer Änderung über die Kommandozeile, mit „-“ die auf Wunsch angelegten („backup“).
    fn is_stamped_backup(stem: &str, infix: &str, file: &Path) -> bool {
        let name = file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let stamp = name.strip_prefix(stem).and_then(|r| r.strip_prefix(infix)).and_then(|r| r.strip_suffix(".rmv"));
        stamp.is_some_and(|s| s.len() == 15 && s.chars().enumerate().all(|(i, c)| if i == 8 { c == '-' } else { c.is_ascii_digit() }))
    }

    /// Sicherungen mit dem alten Passwort entfernen (wer das Passwort wegen Verdacht ändert, will alte Kopien nicht behalten):
    /// die Tagessicherungen und die automatischen der Kommandozeile – nicht die, die jemand mit „backup“ verlangt hat
    fn replace_backups(&self) {
        let bdir = self.backup_dir();
        let stem = self.stem();
        if let Ok(rd) = std::fs::read_dir(&bdir) {
            for e in rd.flatten() {
                if Self::is_backup_of(&stem, &e.path()) || Self::is_stamped_backup(&stem, "-cli-", &e.path()) {
                    crate::sshpkg::wipe_and_delete(&e.path());
                }
            }
        }
        let _ = std::fs::copy(&self.path, bdir.join(format!("{stem}-{}.rmv", chrono::Local::now().format("%Y-%m-%d"))));
    }

    // ---------- Automatisch entsperren ----------
    // Windows: DPAPI wie die C#-Version (gleiche Datei, gleiche Entropie). Linux: Secret Service (KWallet/GNOME Keyring) über secret-tool.

    pub fn set_auto_unlock(&self, enabled: bool) -> Result<(), VaultError> {
        if enabled {
            platform::store_auto_unlock(&self.path, &self.master).map_err(VaultError::Other)
        } else {
            platform::clear_auto_unlock(&self.path);
            Ok(())
        }
    }

    pub fn try_auto_unlock(path: &Path) -> Option<Vault> {
        if !path.exists() || !auto_unlock_enabled(path) {
            return None;
        }
        let key = platform::load_auto_unlock(path)?;
        let (text, stamp) = Self::load_text(path).ok()?;
        let v = Self::open_with_key(path, VaultFile::parse(&text).ok()?, key).ok()?;
        v.remember(text, stamp);
        Some(v)
    }
}

pub fn auto_unlock_enabled(path: &Path) -> bool {
    platform::auto_unlock_marker(path).exists()
}

/// Kennung des Tresors wie in der C#-Version: SHA-256 des vollständigen Pfads in Kleinbuchstaben, 8 Bytes als Hex
pub fn path_id(path: &Path) -> (String, String) {
    let full = paths::absolute(path).to_string_lossy().to_lowercase();
    let hash = Sha256::digest(full.as_bytes());
    let id: String = hash[..8].iter().map(|b| format!("{b:02X}")).collect();
    (id, full)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Gleiche Instanz-Kennung wie die C#-Version (Program.cs), sonst sperren sich die beiden nicht gegenseitig
    #[cfg(windows)]
    #[test]
    fn instance_id_like_csharp() {
        assert_eq!(crate::platform::instance_id(Path::new(r"C:\Test\Tresor Ä.rmv")), "26934A893F57");
        // die Schreibsperre nutzt dieselbe Kennung (docs/AUTOMATION.md §1)
        assert_eq!(crate::platform::write_lock_name(Path::new(r"C:\Test\Tresor Ä.rmv")), r"Local\RemoteManager-write-26934A893F57");
    }

    /// Zwei Abgleichsziele: Hat dieser Rechner über das eine Ziel ein neues Master-Passwort übernommen, liegt die Datei
    /// beim anderen Ziel noch unter dem alten. Sie muss sich ohne Nachfrage öffnen lassen (als „eigener alter Schlüssel“,
    /// damit sie unter dem neuen hochgeladen wird) – sonst würde nach dem alten Passwort gefragt und der Wechsel zurückgedreht.
    #[test]
    fn adopted_key_keeps_the_old_one_for_other_targets() {
        let dir = std::env::temp_dir().join(format!("rm-adopt-{}", crate::model::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut a = Vault::create(&dir.join("a.rmv"), "Altes-Passwort-1").unwrap();
        std::fs::copy(dir.join("a.rmv"), dir.join("b.rmv")).unwrap();
        let mut b = Vault::unlock(&dir.join("b.rmv"), "Altes-Passwort-1").unwrap();
        let under_old_key = b.file_text();

        a.change_password("Neues-Passwort-2").unwrap();
        let remote = a.file_text();
        assert!(matches!(b.open_foreign(&remote), Ok(None)), "anderes Passwort: muss nachgefragt werden");
        let theirs = b.open_foreign_with_password(&remote, "Neues-Passwort-2").unwrap();
        b.adopt_key(&theirs);

        assert!(matches!(b.open_foreign(&remote), Ok(Some((_, false)))), "neuer Schlüssel gilt");
        assert!(matches!(b.open_foreign(&under_old_key), Ok(Some((_, true)))), "alter Schlüssel öffnet noch – als eigener alter");
        assert!(matches!(b.snapshot().open_foreign(&under_old_key), Ok(Some((_, true)))), "auch in der Kopie für den Abgleich");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn create_unlock_tamper() {
        let dir = std::env::temp_dir().join(format!("rm-test-{}", crate::model::new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("t.rmv");
        let mut v = Vault::create(&p, "richtig-123").unwrap();
        let mut c = crate::model::Credential::new();
        c.password = "Gëheim!\"<>&".into();
        v.data.credentials.push(c);
        v.save().unwrap();
        assert!(!std::fs::read_to_string(&p).unwrap().contains("Gëheim"));
        assert!(matches!(Vault::unlock(&p, "falsch"), Err(VaultError::WrongPassword)));
        let v2 = Vault::unlock(&p, "richtig-123").unwrap();
        assert_eq!(v2.data.credentials[0].password, "Gëheim!\"<>&");
        let text = std::fs::read_to_string(&p).unwrap();
        let i = text.find("<Data>").unwrap() + 10;
        let mut b = text.into_bytes();
        b[i] = if b[i] == b'A' { b'B' } else { b'A' };
        let t2 = dir.join("x.rmv");
        std::fs::write(&t2, b).unwrap();
        assert!(matches!(Vault::unlock(&t2, "richtig-123"), Err(VaultError::WrongPassword)));

        // unplausible Rundenzahl
        let t3 = dir.join("runden.rmv");
        std::fs::write(&t3, "<RemoteManagerVault format=\"1\" iterations=\"4000000000\"><Salt>AA==</Salt><IV>AA==</IV><Data>AA==</Data><MAC>AA==</MAC></RemoteManagerVault>").unwrap();
        assert!(matches!(Vault::unlock(&t3, "egal"), Err(VaultError::Other(_))));

        // Passwortwechsel ersetzt alte Sicherungen
        let mut v3 = Vault::unlock(&p, "richtig-123").unwrap();
        std::fs::create_dir_all(dir.join("Sicherungen")).unwrap();
        std::fs::copy(&p, dir.join("Sicherungen").join("t-2026-01-01.rmv")).unwrap();
        v3.change_password("neues-Passwort-2").unwrap();
        let backups: Vec<_> = std::fs::read_dir(dir.join("Sicherungen")).unwrap().flatten().map(|e| e.path()).collect();
        assert_eq!(backups.len(), 1);
        assert!(Vault::unlock(&backups[0], "neues-Passwort-2").is_ok());
        let _ = std::fs::remove_dir_all(dir);
    }

    // ---------- mehrere Schreiber (docs/AUTOMATION.md §1) ----------
    // Der zweite Schreiber ist jeweils `snapshot()`: gleicher Schlüssel, gleicher zuletzt gelesener Stand – wie eine
    // Kommandozeile neben dem Fenster, nur ohne die Sekunden der Schlüsselableitung.

    fn temp_vault(password: &str) -> (PathBuf, Vault) {
        let dir = std::env::temp_dir().join(format!("rm-test-{}", crate::model::new_id()));
        let p = dir.join("t.rmv");
        (dir, Vault::create(&p, password).unwrap())
    }

    fn add(v: &mut Vault, name: &str) -> String {
        let mut c = crate::model::Connection::new(crate::model::SSH);
        c.name = name.into();
        c.host = "h".into();
        let id = c.id.clone();
        v.data.connections.push(c);
        id
    }

    fn names(d: &VaultData) -> Vec<String> {
        let mut n: Vec<String> = d.connections.iter().map(|c| c.name.clone()).collect();
        n.sort();
        n
    }

    /// Was in der Datei steht (mit dem Schlüssel von `v` geöffnet)
    fn on_disk(v: &Vault) -> Vec<String> {
        names(&v.open_foreign(&std::fs::read_to_string(&v.path).unwrap()).unwrap().expect("gleicher Schlüssel").0)
    }

    /// Zwei Schreibvorgänge im selben Takt der Systemuhr hätten bei gleicher Größe dieselbe Änderungszeit
    fn tick() {
        std::thread::sleep(std::time::Duration::from_millis(30));
    }

    #[test]
    fn writers_merge_instead_of_overwriting() {
        let (dir, mut a) = temp_vault("Schreiber-12345");
        let basis = add(&mut a, "Basis");
        a.save().unwrap();
        assert!(!a.reload_if_changed().unwrap(), "das eigene Schreiben ist keine fremde Änderung");

        // B schreibt, danach speichert A eine andere Änderung: die Datei enthält beide
        let mut b = a.snapshot();
        add(&mut b, "von B");
        tick();
        b.save().unwrap();
        add(&mut a, "von A");
        a.save().unwrap();
        assert_eq!(on_disk(&a), ["Basis", "von A", "von B"]);
        assert_eq!(names(&a.data), ["Basis", "von A"], "save(&self) lässt den eigenen Stand, wie er ist");

        // noch einmal speichern, ohne nachzuladen: was von B kam, bleibt in der Datei
        add(&mut a, "noch eine von A");
        a.save().unwrap();
        assert_eq!(on_disk(&a), ["Basis", "noch eine von A", "von A", "von B"]);

        // Nachladen übernimmt es in den eigenen Stand und schreibt nicht (die Datei enthält schon alles)
        let text = std::fs::read_to_string(&a.path).unwrap();
        assert!(a.reload_if_changed().unwrap());
        assert_eq!(names(&a.data), ["Basis", "noch eine von A", "von A", "von B"]);
        assert_eq!(std::fs::read_to_string(&a.path).unwrap(), text, "nicht geschrieben");
        assert!(!a.reload_if_changed().unwrap());

        // B löscht (Löschmarke): A sieht es beim Nachladen, wieder ohne zu schreiben
        assert!(b.reload_if_changed().unwrap());
        b.data.delete_connections(&[basis]);
        tick();
        b.save().unwrap();
        let text = std::fs::read_to_string(&a.path).unwrap();
        assert!(a.reload_if_changed().unwrap());
        assert_eq!(names(&a.data), ["noch eine von A", "von A", "von B"]);
        assert_eq!(std::fs::read_to_string(&a.path).unwrap(), text, "nicht geschrieben");

        // A hat etwas noch nicht gespeichert, B schreibt: Nachladen führt zusammen und schreibt, weil hier mehr steht
        add(&mut a, "ungespeichert");
        add(&mut b, "B zwei");
        tick();
        b.save().unwrap();
        assert!(a.reload_if_changed().unwrap());
        assert_eq!(on_disk(&a), ["B zwei", "noch eine von A", "ungespeichert", "von A", "von B"]);
        assert!(!a.reload_if_changed().unwrap());

        // Die Datei fehlt (von außen gelöscht): Nachladen ändert nichts, Speichern legt sie wieder an
        std::fs::remove_file(&a.path).unwrap();
        assert!(!a.reload_if_changed().unwrap());
        a.save().unwrap();
        assert_eq!(on_disk(&a).len(), 5);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rekeyed_file_is_not_overwritten() {
        let (dir, mut a) = temp_vault("Schreiber-12345");
        add(&mut a, "A eins");
        a.save().unwrap();
        let p = a.path.clone();
        // Anlegen und Ablegen überschreiben nie
        assert!(Vault::create(&p, "egal-egal-egal").is_err());
        assert!(Vault::install_file(&p, &a.file_text()).is_err());

        // ein anderer ändert das Master-Passwort
        let mut b = a.snapshot();
        add(&mut b, "von B");
        tick();
        b.change_password("Anderes-Passwort-9").unwrap();
        let text = std::fs::read_to_string(&p).unwrap();

        add(&mut a, "A zwei");
        assert!(matches!(a.save(), Err(VaultError::KeyChanged)));
        assert!(matches!(a.reload_if_changed(), Err(VaultError::KeyChanged)));
        assert!(matches!(a.reload_if_changed(), Ok(false)), "je Dateistand nur einmal gemeldet");
        assert!(matches!(a.save(), Err(VaultError::KeyChanged)), "Speichern verweigert weiter");
        assert!(matches!(a.change_password("Noch-ein-Passwort-3"), Err(VaultError::KeyChanged)));
        assert!(a.verify_password("Schreiber-12345"), "nach dem gescheiterten Wechsel gilt im Speicher das alte Passwort");
        assert_eq!(std::fs::read_to_string(&p).unwrap(), text, "die Datei des anderen ist unberührt");
        assert_eq!(on_disk(&b), ["A eins", "von B"]);

        // eine beschädigte Datei wird auch nicht überschrieben
        std::fs::write(&p, "kaputt").unwrap();
        assert!(matches!(b.save(), Err(VaultError::Other(_))));
        assert!(matches!(b.reload_if_changed(), Err(VaultError::Other(_))));
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "kaputt");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn password_change_and_backups() {
        let (dir, mut a) = temp_vault("Schreiber-12345");
        add(&mut a, "von A");
        a.save().unwrap();
        let mut b = a.snapshot();
        add(&mut b, "von B");
        tick();
        b.save().unwrap();

        // Sicherungen: die automatischen der Kommandozeile (die 20 neuesten bleiben) und die auf Wunsch
        let bdir = dir.join("Sicherungen");
        std::fs::create_dir_all(&bdir).unwrap();
        for i in 0..22 {
            std::fs::write(bdir.join(format!("t-cli-20250101-0000{i:02}.rmv")), "alt").unwrap();
        }
        for other in ["t-2025-01-01.rmv", "t-20250101-000000.rmv", "t2-cli-20250101-000000.rmv", "t-cli-notizen.rmv"] {
            std::fs::write(bdir.join(other), "alt").unwrap();
        }
        let count = |infix: &str| std::fs::read_dir(&bdir).unwrap().flatten().filter(|e| Vault::is_stamped_backup("t", infix, &e.path())).count();
        let (lock, auto) = a.lock_for_cli_backup().unwrap();
        a.cli_backup(&lock, &auto).unwrap();
        assert!(Vault::is_stamped_backup("t", "-cli-", &auto) && auto.exists());
        assert_eq!(std::fs::read_to_string(&auto).unwrap(), std::fs::read_to_string(&a.path).unwrap(), "Kopie der Datei");
        assert_eq!(count("-cli-"), 20);
        assert!(!bdir.join("t-cli-20250101-000002.rmv").exists() && bdir.join("t-cli-20250101-000003.rmv").exists(), "die ältesten fallen weg");
        let (m1, m2) = (a.manual_backup(&lock).unwrap(), a.manual_backup(&lock).unwrap());
        assert!(m1 != m2 && m1.exists() && m2.exists(), "eine verlangte Kopie überschreibt keine frühere");
        assert!(Vault::is_stamped_backup("t", "-", &m1) && !Vault::is_stamped_backup("t", "-cli-", &m1) && !Vault::is_backup_of("t", &m1));
        assert_eq!(count("-"), 3);
        drop(lock);

        // Passwortwechsel: nimmt mit, was B inzwischen geschrieben hat, und ersetzt die Datei unter dem neuen Schlüssel
        a.change_password("Neues-Passwort-77").unwrap();
        assert_eq!(names(&a.data), ["von A", "von B"]);
        assert_eq!(on_disk(&a), ["von A", "von B"]);
        assert!(!a.reload_if_changed().unwrap());

        // Tagessicherungen und automatische Sicherungen (altes Passwort) sind weg, die verlangten bleiben
        assert_eq!(count("-cli-"), 0);
        assert_eq!(count("-"), 3);
        assert!(m1.exists() && m2.exists() && !bdir.join("t-2025-01-01.rmv").exists());
        assert!(bdir.join("t2-cli-20250101-000000.rmv").exists() && bdir.join("t-cli-notizen.rmv").exists(), "fremde Dateien bleiben");
        let today = bdir.join(format!("t-{}.rmv", chrono::Local::now().format("%Y-%m-%d")));
        assert_eq!(std::fs::read_to_string(today).unwrap(), std::fs::read_to_string(&a.path).unwrap(), "neue Tagessicherung unter dem neuen Passwort");

        // A speichert normal weiter; B kennt den neuen Schlüssel nicht und überschreibt nichts
        a.save().unwrap();
        add(&mut b, "zu spät");
        assert!(matches!(b.save(), Err(VaultError::KeyChanged)));
        assert_eq!(on_disk(&a), ["von A", "von B"]);
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Nach einem Passwortwechsel auf einem anderen Rechner übernimmt das Fenster dessen Schlüssel (`adopt_key`) – die
    /// lokale Datei liegt bis zum nächsten Speichern noch unter dem alten. Schreibt in der Zwischenzeit ein anderer mit
    /// dem alten Schlüssel, wird sein Stand trotzdem gelesen und zusammengeführt.
    #[test]
    fn adopted_key_still_reads_the_old_file() {
        let (dir, mut a) = temp_vault("Schreiber-12345");
        let mut cli = a.snapshot();
        let remote = Vault::create(&dir.join("entfernt").join("t.rmv"), "Passwort-vom-anderen-Rechner").unwrap();
        a.adopt_key(&remote);
        add(&mut cli, "mit dem alten Schlüssel");
        tick();
        cli.save().unwrap();
        add(&mut a, "mit dem neuen Schlüssel");
        a.save().unwrap();
        assert!(a.same_key(&remote));
        assert_eq!(on_disk(&a), ["mit dem alten Schlüssel", "mit dem neuen Schlüssel"], "zusammengeführt und unter dem neuen Schlüssel geschrieben");
        assert!(a.reload_if_changed().unwrap());
        assert_eq!(names(&a.data), ["mit dem alten Schlüssel", "mit dem neuen Schlüssel"]);
        // der andere kennt den neuen Schlüssel nicht
        assert!(matches!(cli.save(), Err(VaultError::KeyChanged)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn held_write_lock_means_busy() {
        use std::sync::mpsc::channel;
        platform::WRITE_LOCK_WAIT_MS.store(400, Ordering::Relaxed);
        let (dir, mut a) = temp_vault("Schreiber-12345");
        let mut b = a.snapshot();
        let (locked_tx, locked) = channel();
        let (release, release_rx) = channel::<()>();
        // Ein anderer Schreiber hält die Sperre (eigener Thread: der Windows-Mutex gehört dem Thread, der ihn belegt)
        let holder = std::thread::spawn(move || {
            let lock = b.lock_write().unwrap();
            add(&mut b, "von B");
            b.save_locked(&lock).unwrap();
            locked_tx.send(()).unwrap();
            let _ = release_rx.recv();
        });
        locked.recv().unwrap();
        add(&mut a, "von A");
        let start = std::time::Instant::now();
        assert!(matches!(a.save(), Err(VaultError::Busy)));
        let waited = start.elapsed().as_millis();
        assert!((300..5000).contains(&waited), "gewartet: {waited} ms");
        assert!(matches!(a.lock_write(), Err(VaultError::Busy)));
        assert!(matches!(a.reload_if_changed(), Ok(false)), "Nachladen wartet nur kurz und versucht es beim nächsten Mal wieder");
        release.send(()).unwrap();
        holder.join().unwrap();
        assert!(a.reload_if_changed().unwrap());
        a.save().unwrap();
        assert_eq!(on_disk(&a), ["von A", "von B"]);
        let _ = std::fs::remove_dir_all(dir);
    }
}
