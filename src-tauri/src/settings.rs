//! Desktop-only settings and bookkeeping, in `<app data>/settings.json`.
//! Nothing secret is stored here.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

pub const FILE: &str = "settings.json";

/// Preferred release track for the in-app updater.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UpdateChannel {
    Stable,
    Beta,
}

impl UpdateChannel {
    /// Smart default when the user has not explicitly picked a channel:
    /// prerelease builds default to `Beta`, stable builds to `Stable`.
    pub fn default_for_version(version: &str) -> Self {
        match semver::Version::parse(version.trim().trim_start_matches('v')) {
            Ok(v) if !v.pre.is_empty() => Self::Beta,
            _ => Self::Stable,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    pub export: ExportSettings,
    /// Biometrics / PIN preferences. (The time of the last master-password
    /// unlock is not here but in the OS credential store, `local_unlock.rs`:
    /// editing this file must not extend the 14 days.)
    pub unlock: UnlockSettings,
    /// Check GitHub Releases for a new version once a day.
    pub check_updates: bool,
    /// Explicit update channel preference; `None` falls back to smart default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub update_channel: Option<UpdateChannel>,
    pub last_update_check_at: i64,
    pub ssh_agent: SshAgentSettings,
    pub quick_access: QuickAccessSettings,
    pub browser_bridge: BrowserBridgeSettings,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            export: ExportSettings::default(),
            unlock: UnlockSettings::default(),
            check_updates: true,
            update_channel: None,
            last_update_check_at: 0,
            ssh_agent: SshAgentSettings::default(),
            quick_access: QuickAccessSettings::default(),
            browser_bridge: BrowserBridgeSettings::default(),
        }
    }
}

/// Unlock preferences (design doc §4.5).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct UnlockSettings {
    /// "启动时可直接用生物识别解锁": Windows Hello works after a restart
    /// without a master-password unlock in this run (still within 14 days).
    pub biometric_at_start: bool,
    /// Lock when the session locks, logs off or the computer sleeps (on by
    /// default; the extension and Android have the same switch).
    pub lock_on_session_lock: bool,
}

impl Default for UnlockSettings {
    fn default() -> Self {
        Self {
            biometric_at_start: true,
            lock_on_session_lock: true,
        }
    }
}

/// The built-in ssh-agent (design doc §10.3).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct SshAgentSettings {
    pub enabled: bool,
    /// Windows: the pipe name under `\\.\pipe\` (empty = `openssh-ssh-agent`).
    /// macOS / Linux: the socket path (empty = `<app data>/ssh-agent.sock`).
    pub endpoint: String,
}

/// The global shortcut that opens Quick Access.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct QuickAccessSettings {
    pub enabled: bool,
    pub shortcut: String,
}

/// The shortcut of a new installation. Three modifiers: Ctrl+Shift+Space (the
/// earlier default) collides with IDE parameter hints (VS Code, JetBrains)
/// and some input methods, and Ctrl+Alt+<key> is AltGr+<key> on many European
/// layouts. A shortcut already in settings.json is kept as it is.
pub const DEFAULT_SHORTCUT: &str = "Ctrl+Shift+Alt+Space";

impl Default for QuickAccessSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            shortcut: DEFAULT_SHORTCUT.into(),
        }
    }
}

/// Native messaging with the browser extension ("unlock the extension with the desktop app").
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct BrowserBridgeSettings {
    pub enabled: bool,
    /// Extension IDs allowed to talk to the host (`allowed_origins` of the manifest).
    pub extension_ids: Vec<String>,
    /// Extensions the user paired with this app. Only public keys: nothing secret.
    pub pairings: Vec<Pairing>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Default)]
#[serde(default)]
pub struct Pairing {
    pub id: String,
    /// "Chrome" / "Edge", as the extension reports it.
    pub name: String,
    /// The extension's long-term P-256 public key (SEC1 uncompressed, base64).
    pub public_key: String,
    pub extension_id: String,
    pub account_id: String,
    pub created_at: i64,
    pub last_used_at: i64,
}

/// Scheduled offline export (design doc §8.6).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct ExportSettings {
    pub enabled: bool,
    pub folder: String,
    pub interval_days: u32,
    /// Lossless native export (opens with master password + Secret Key).
    pub native: bool,
    /// KDBX 4 (KeePassXC; protected by the master password only).
    pub kdbx: bool,
    /// Exports of each format to keep in the folder.
    pub keep: u32,
    /// Unix ms of the last successful export.
    pub last_export_at: i64,
    /// Outcome of the last attempt (empty = success).
    pub last_error: String,
}

impl Default for ExportSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            folder: String::new(),
            interval_days: 7,
            native: true,
            kdbx: true,
            keep: 8,
            last_export_at: 0,
            last_error: String::new(),
        }
    }
}

impl Settings {
    pub fn load(dir: &Path) -> Self {
        match std::fs::read(dir.join(FILE)) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|e| {
                log::warn!("settings.json is unreadable ({e}); using defaults");
                Self::default()
            }),
            Err(_) => Self::default(),
        }
    }

    pub fn save(&self, dir: &Path) -> std::io::Result<()> {
        let json = serde_json::to_vec_pretty(self).expect("serializable");
        write_atomic(&dir.join(FILE), &json)
    }

    /// Effective update channel: explicit user choice when persisted, otherwise
    /// derived from `current_version`.
    pub fn effective_update_channel(&self, current_version: &str) -> UpdateChannel {
        self.update_channel
            .unwrap_or_else(|| UpdateChannel::default_for_version(current_version))
    }
}

/// Writes through a temporary file and a rename, so a crash never leaves half a file.
pub fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp: PathBuf = {
        let mut s = path.as_os_str().to_owned();
        s.push(".tmp");
        s.into()
    };
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_and_defaults() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(Settings::load(dir.path()), Settings::default());
        let mut s = Settings::default();
        s.export.enabled = true;
        s.export.folder = "D:\\Backup".into();
        s.unlock.biometric_at_start = false;
        s.save(dir.path()).unwrap();
        assert_eq!(Settings::load(dir.path()), s);
        // unknown / missing keys
        std::fs::write(
            dir.path().join(FILE),
            br#"{"export":{"keep":3},"future":1}"#,
        )
        .unwrap();
        let l = Settings::load(dir.path());
        assert_eq!(l.export.keep, 3);
        assert_eq!(l.export.interval_days, 7);
        assert!(l.check_updates);
        assert!(l.unlock.lock_on_session_lock);
        // settings files written before M5 get the new sections' defaults
        assert!(!l.ssh_agent.enabled);
        assert!(l.quick_access.enabled);
        assert_eq!(l.quick_access.shortcut, DEFAULT_SHORTCUT);
        assert!(!l.browser_bridge.enabled && l.browser_bridge.pairings.is_empty());
        // biometrics at start: on unless turned off; an old file's last_password_unlock_at is ignored
        assert!(l.unlock.biometric_at_start);
        std::fs::write(
            dir.path().join(FILE),
            br#"{"last_password_unlock_at":99,"unlock":{"biometric_at_start":false}}"#,
        )
        .unwrap();
        assert!(!Settings::load(dir.path()).unlock.biometric_at_start);
    }

    #[test]
    fn a_saved_shortcut_is_kept_and_the_default_parses() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join(FILE),
            br#"{"quick_access":{"enabled":true,"shortcut":"Ctrl+Shift+Space"}}"#,
        )
        .unwrap();
        assert_eq!(
            Settings::load(dir.path()).quick_access.shortcut,
            "Ctrl+Shift+Space"
        );
        assert!(crate::quick::parse_shortcut(DEFAULT_SHORTCUT).is_ok());
    }

    #[test]
    fn update_channel_defaults_and_persists() {
        assert_eq!(
            UpdateChannel::default_for_version("0.1.20"),
            UpdateChannel::Stable
        );
        assert_eq!(
            UpdateChannel::default_for_version("0.1.20-beta.1"),
            UpdateChannel::Beta
        );
        assert_eq!(
            UpdateChannel::default_for_version("v0.2.0-rc.1"),
            UpdateChannel::Beta
        );
        assert_eq!(
            UpdateChannel::default_for_version("not-a-version"),
            UpdateChannel::Stable
        );

        let dir = tempfile::tempdir().unwrap();
        let mut s = Settings::default();
        assert_eq!(s.update_channel, None);
        assert_eq!(s.effective_update_channel("0.1.20"), UpdateChannel::Stable);
        assert_eq!(
            s.effective_update_channel("0.1.20-beta.1"),
            UpdateChannel::Beta
        );
        s.save(dir.path()).unwrap();
        let raw = std::fs::read_to_string(dir.path().join(FILE)).unwrap();
        assert!(!raw.contains("update_channel"));

        // Explicit choice overrides smart default even on prerelease or stable builds.
        s.update_channel = Some(UpdateChannel::Stable);
        assert_eq!(
            s.effective_update_channel("0.1.20-beta.1"),
            UpdateChannel::Stable
        );
        s.save(dir.path()).unwrap();
        assert_eq!(
            Settings::load(dir.path()).update_channel,
            Some(UpdateChannel::Stable)
        );

        s.update_channel = Some(UpdateChannel::Beta);
        assert_eq!(s.effective_update_channel("0.1.20"), UpdateChannel::Beta);
        s.save(dir.path()).unwrap();
        assert_eq!(
            Settings::load(dir.path()).update_channel,
            Some(UpdateChannel::Beta)
        );
    }
}
