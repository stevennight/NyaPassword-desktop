//! Self-update & restart engine for macOS (`.dmg` → `.app` atomic swap + rollback + detached HUD).
//!
//! Flow:
//! 1. `updater::download()` downloads the architecture-matched `.dmg`, verifies the minisign
//!    signature over `SHA256SUMS` and checks the `.dmg` SHA-256.
//! 2. `launch_macos_installer()` copies the current binary outside the `.app` bundle as
//!    `npw-updater-<pid>` and launches it as an independent one-shot `launchd` job (`gui/<uid>`,
//!    falling back to a detached process group; or elevated `system` job via `osascript` when the
//!    parent of `.app` is not user-writable). A minimal detached HUD bundle (`NyaPasswordUpdater.app`,
//!    `LSUIElement = true`) stays visible across main-app exit and relaunch.
//! 3. `apply_macos_update()` waits for the old process to exit, silently mounts the DMG read-only,
//!    verifies the new `.app` bundle via `--npw-version`, backs up the existing `.app` via `ditto`,
//!    pre-stages `.<App>.app.new` and clears `com.apple.quarantine`, atomically swaps it in place,
//!    re-verifies `--npw-version` (automatically rolling back `backup.app` on any failure), refreshes
//!    LaunchServices, and relaunches the app via `/usr/bin/open -n`.

use std::ffi::{CStr, CString};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::updater::{self, CURRENT};

const UPDATER_LABEL: &str = "app.nya.password.updater";
const HUD_BUNDLE_NAME: &str = "NyaPasswordUpdater.app";
const HUD_BIN_NAME: &str = "npw-update-hud";
const SYSTEM_UPDATE_DIR: &str = "/Library/Application Support/NyaPassword/update";
const SYSTEM_LOG_DIR: &str = "/Library/Logs/NyaPassword";

fn is_root() -> bool {
    // SAFETY: POSIX geteuid has no preconditions.
    unsafe { libc::geteuid() == 0 }
}

fn current_uid() -> u32 {
    // SAFETY: POSIX geteuid has no preconditions.
    unsafe { libc::geteuid() }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn user_update_dir() -> PathBuf {
    std::env::temp_dir().join(format!("npw-update-{}", current_uid()))
}

pub fn update_lock_path() -> PathBuf {
    user_update_dir().join("updating.lock")
}

pub fn update_status_path() -> PathBuf {
    user_update_dir().join("update-status.json")
}

/// Locates the enclosing `.app` bundle for an executable at `<App>.app/Contents/MacOS/<bin>`.
pub fn find_macos_app_bundle(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name()?.to_str()? != "MacOS" {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name()?.to_str()? != "Contents" {
        return None;
    }
    let app_dir = contents_dir.parent()?;
    if app_dir.extension().and_then(|e| e.to_str()) != Some("app") {
        return None;
    }
    if !app_dir.join("Contents/Info.plist").is_file() {
        return None;
    }
    Some(app_dir.to_path_buf())
}

fn current_exe_and_bundle() -> Result<(PathBuf, PathBuf, String), String> {
    let exe = std::env::current_exe().map_err(|e| format!("找不到程序位置：{e}"))?;
    let canonical = exe.canonicalize().unwrap_or(exe);
    let bundle = find_macos_app_bundle(&canonical)
        .ok_or_else(|| "当前不是 .app 应用包，请到发布页手动下载".to_string())?;
    let exe_name = canonical
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "程序文件名无效".to_string())?
        .to_string();
    Ok((canonical, bundle, exe_name))
}

pub fn is_on_dmg_volume(app_bundle: &Path) -> bool {
    app_bundle.starts_with("/Volumes/")
}

pub fn is_app_translocated(app_bundle: &Path) -> bool {
    app_bundle.to_string_lossy().contains("/AppTranslocation/")
}

pub fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".npw-update-probe-{}", std::process::id()));
    match OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Why this macOS build cannot self-update (`None`: it can).
pub fn install_blocker_macos() -> Option<String> {
    if updater::installer_name(CURRENT).is_none() {
        return Some("当前处理器架构不支持自动更新，请到发布页下载".into());
    }
    let (_, bundle, _) = match current_exe_and_bundle() {
        Ok(v) => v,
        Err(msg) => return Some(msg),
    };
    if is_on_dmg_volume(&bundle) {
        return Some("正在从磁盘映像运行，请先拖到“应用程序”文件夹后再更新".into());
    }
    if is_app_translocated(&bundle) {
        return Some(
            "当前正在临时隔离目录运行，请将 NyaPassword.app 移到“应用程序”文件夹后再更新".into(),
        );
    }
    if bundle.parent().is_none() {
        return Some("无法定位应用所在目录，请到发布页手动下载".into());
    }
    None
}

// ---------------------------------------------------------------- update lock

struct UpdateLockGuard {
    path: PathBuf,
}

impl UpdateLockGuard {
    fn acquire(path: &Path) -> Self {
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(path, std::process::id().to_string());
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o644));
        Self {
            path: path.to_path_buf(),
        }
    }
}

impl Drop for UpdateLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub fn is_update_in_progress() -> bool {
    lock_is_active(&update_lock_path())
}

fn lock_is_active(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if let Ok(modified) = meta.modified() {
        if let Ok(age) = SystemTime::now().duration_since(modified) {
            if age > Duration::from_secs(180) {
                return false;
            }
        }
    }
    let Ok(text) = fs::read_to_string(path) else {
        return false;
    };
    let Ok(pid) = text.trim().parse::<u32>() else {
        return false;
    };
    pid_is_alive(pid)
}

fn pid_is_alive(pid: u32) -> bool {
    if pid == 0 || pid > i32::MAX as u32 {
        return false;
    }
    // SAFETY: kill(pid, 0) checks process existence without sending a signal.
    let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

// ---------------------------------------------------------------- detached HUD

fn spawn_detached_hud(exe: &Path, status_path: &Path, from: &str, to: &str) -> Result<(), String> {
    let helper_app = user_update_dir().join(HUD_BUNDLE_NAME);
    let contents = helper_app.join("Contents");
    let macos_dir = contents.join("MacOS");
    let hud_bin = macos_dir.join(HUD_BIN_NAME);

    let _ = fs::remove_dir_all(&helper_app);
    fs::create_dir_all(&macos_dir).map_err(|e| e.to_string())?;
    fs::copy(exe, &hud_bin).map_err(|e| e.to_string())?;
    fs::set_permissions(&hud_bin, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;

    let plist = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>{HUD_BIN_NAME}</string>
  <key>CFBundleIdentifier</key>
  <string>app.nya.password.updater.hud</string>
  <key>CFBundleName</key>
  <string>NyaPassword Updater</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
"#
    );
    fs::write(contents.join("Info.plist"), plist).map_err(|e| e.to_string())?;
    clear_quarantine(&helper_app);

    Command::new(&hud_bin)
        .arg("--update-hud")
        .arg(status_path)
        .args(["--from", from, "--to", to])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

pub fn cleanup_hud_self() {
    let helper_app = user_update_dir().join(HUD_BUNDLE_NAME);
    if let Ok(exe) = std::env::current_exe() {
        let canonical = exe.canonicalize().unwrap_or(exe);
        let helper_canon = helper_app.canonicalize().unwrap_or(helper_app.clone());
        if canonical.starts_with(&helper_canon) {
            let _ = fs::remove_dir_all(&helper_app);
        }
    }
}

// ---------------------------------------------------------------- launchd & osascript handoff

#[derive(Debug, Clone)]
struct UpdateOpts {
    installer: PathBuf,
    app_bundle: PathBuf,
    work_dir: PathBuf,
    exe_name: String,
    from: String,
    to: String,
    wait_pid: Option<u32>,
    relaunch_uid: Option<u32>,
    status_file: Option<PathBuf>,
    lock_file: PathBuf,
}

fn clean_stale_updater_binaries(work_dir: &Path) {
    let Ok(entries) = fs::read_dir(work_dir) else {
        return;
    };
    let me = std::process::id().to_string();
    for entry in entries.flatten() {
        let path = entry.path();
        if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
            if name.starts_with("npw-updater-") && !name.ends_with(&me) {
                let _ = fs::remove_file(&path);
            }
        }
    }
}

fn prepare_updater_binary(exe: &Path, work_dir: &Path) -> Result<PathBuf, String> {
    fs::create_dir_all(work_dir)
        .map_err(|e| format!("创建更新工作目录 {} 失败：{e}", work_dir.display()))?;
    clean_stale_updater_binaries(work_dir);
    let dst = work_dir.join(format!("npw-updater-{}", std::process::id()));
    fs::copy(exe, &dst).map_err(|e| format!("准备更新程序失败：{e}"))?;
    fs::set_permissions(&dst, fs::Permissions::from_mode(0o755))
        .map_err(|e| format!("设置更新程序权限失败：{e}"))?;
    clear_quarantine(&dst);
    Ok(dst)
}

fn build_subcommand_args(flag: &str, opts: &UpdateOpts) -> Vec<String> {
    let mut args = vec![
        flag.to_owned(),
        "--installer".to_owned(),
        opts.installer.to_string_lossy().into_owned(),
        "--app-bundle".to_owned(),
        opts.app_bundle.to_string_lossy().into_owned(),
        "--work-dir".to_owned(),
        opts.work_dir.to_string_lossy().into_owned(),
        "--exe-name".to_owned(),
        opts.exe_name.clone(),
        "--from".to_owned(),
        opts.from.clone(),
        "--to".to_owned(),
        opts.to.clone(),
        "--lock-file".to_owned(),
        opts.lock_file.to_string_lossy().into_owned(),
    ];
    if let Some(pid) = opts.wait_pid {
        args.push("--wait-pid".into());
        args.push(pid.to_string());
    }
    if let Some(uid) = opts.relaunch_uid {
        args.push("--relaunch-uid".into());
        args.push(uid.to_string());
    }
    if let Some(sf) = &opts.status_file {
        args.push("--status-file".into());
        args.push(sf.to_string_lossy().into_owned());
    }
    args
}

fn parse_update_opts(args: &[String]) -> Result<UpdateOpts, String> {
    let get = |flag: &str| -> Option<String> {
        let i = args.iter().position(|a| a == flag)?;
        args.get(i + 1).cloned()
    };
    let req = |flag: &str| -> Result<String, String> {
        get(flag).ok_or_else(|| format!("缺少参数 {flag}"))
    };
    Ok(UpdateOpts {
        installer: PathBuf::from(req("--installer")?),
        app_bundle: PathBuf::from(req("--app-bundle")?),
        work_dir: PathBuf::from(req("--work-dir")?),
        exe_name: get("--exe-name").unwrap_or_else(|| "nyapassword-desktop".into()),
        from: req("--from")?,
        to: req("--to")?,
        wait_pid: get("--wait-pid").and_then(|s| s.parse().ok()),
        relaunch_uid: get("--relaunch-uid").and_then(|s| s.parse().ok()),
        status_file: get("--status-file").map(PathBuf::from),
        lock_file: get("--lock-file")
            .map(PathBuf::from)
            .unwrap_or_else(update_lock_path),
    })
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn updater_plist_xml(
    updater_bin: &Path,
    apply_args: &[String],
    work_dir: &Path,
    log_path: &Path,
) -> String {
    let mut argv_xml = format!(
        "        <string>{}</string>\n",
        xml_escape(&updater_bin.to_string_lossy())
    );
    for a in apply_args {
        argv_xml.push_str(&format!("        <string>{}</string>\n", xml_escape(a)));
    }
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{UPDATER_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
{argv_xml}    </array>
    <key>WorkingDirectory</key>
    <string>{}</string>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <false/>
    <key>AbandonProcessGroup</key>
    <true/>
    <key>StandardOutPath</key>
    <string>{}</string>
    <key>StandardErrorPath</key>
    <string>{}</string>
</dict>
</plist>
"#,
        xml_escape(&work_dir.to_string_lossy()),
        xml_escape(&log_path.to_string_lossy()),
        xml_escape(&log_path.to_string_lossy()),
    )
}

fn updater_log_path(work_dir: &Path) -> PathBuf {
    if cfg!(test) {
        return work_dir.join("update.log");
    }
    if is_root() {
        let _ = fs::create_dir_all(SYSTEM_LOG_DIR);
        let _ = fs::set_permissions(SYSTEM_LOG_DIR, fs::Permissions::from_mode(0o755));
        Path::new(SYSTEM_LOG_DIR).join("update.log")
    } else if let Ok(home) = std::env::var("HOME") {
        let d = Path::new(&home).join("Library/Logs/app.nya.password");
        let _ = fs::create_dir_all(&d);
        d.join("update.log")
    } else {
        work_dir.join("update.log")
    }
}

fn set_root_wheel_ownership(path: &Path) {
    if is_root() {
        if let Ok(c) = CString::new(path.as_os_str().as_encoded_bytes()) {
            // SAFETY: chown with a valid NUL-terminated path.
            unsafe {
                let _ = libc::chown(c.as_ptr(), 0, 0);
            }
        }
    }
}

fn bootstrap_launchd_updater(
    domain: &str,
    updater_bin: &Path,
    opts: &UpdateOpts,
) -> Result<(), String> {
    fs::create_dir_all(&opts.work_dir).map_err(|e| e.to_string())?;
    if is_root() {
        set_root_wheel_ownership(&opts.work_dir);
        let _ = fs::set_permissions(&opts.work_dir, fs::Permissions::from_mode(0o755));
    }
    let log_path = updater_log_path(&opts.work_dir);
    let apply_args = build_subcommand_args("--apply-macos-update", opts);
    let plist_path = opts.work_dir.join(format!("{UPDATER_LABEL}.plist"));
    let xml = updater_plist_xml(updater_bin, &apply_args, &opts.work_dir, &log_path);
    fs::write(&plist_path, xml).map_err(|e| format!("写入 {} 失败：{e}", plist_path.display()))?;
    fs::set_permissions(&plist_path, fs::Permissions::from_mode(0o644))
        .map_err(|e| e.to_string())?;
    set_root_wheel_ownership(&plist_path);

    let service_target = format!("{domain}/{UPDATER_LABEL}");
    let _ = Command::new("/bin/launchctl")
        .args(["bootout", &service_target])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();

    let out = Command::new("/bin/launchctl")
        .args(["bootstrap", domain])
        .arg(&plist_path)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("调用 launchctl 失败：{e}"))?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        return Err(if err.is_empty() {
            format!(
                "launchctl bootstrap {domain} 失败（退出码 {:?}）",
                out.status.code()
            )
        } else {
            format!("launchctl bootstrap {domain} 失败：{err}")
        });
    }
    Ok(())
}

fn shell_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Requests macOS admin privileges via `osascript` and synchronously stages + bootstraps
/// `system/app.nya.password.updater` under PID 1 (`launchd`).
fn launch_elevated_via_osascript(exe: &Path, opts: &UpdateOpts) -> Result<(), String> {
    let temp_updater = prepare_updater_binary(exe, &opts.work_dir)?;
    let mut parts = vec![shell_single_quote(&temp_updater.to_string_lossy())];
    for a in build_subcommand_args("--stage-macos-update", opts) {
        parts.push(shell_single_quote(&a));
    }
    let shell_cmd = parts.join(" ");
    let escaped = shell_cmd.replace('\\', "\\\\").replace('"', "\\\"");
    let script = format!("do shell script \"{escaped}\" with administrator privileges");
    let out = Command::new("/usr/bin/osascript")
        .args(["-e", &script])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("调用系统管理员授权窗口失败：{e}"))?;
    let _ = fs::remove_file(&temp_updater);
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_owned();
        if err.contains("-128") || err.to_ascii_lowercase().contains("user canceled") {
            return Err("已取消管理员授权".into());
        }
        return Err(if err.is_empty() {
            format!("管理员授权失败（代码 {:?}）", out.status.code())
        } else {
            err
        });
    }
    Ok(())
}

/// Starts the detached macOS updater (and floating progress HUD) for a verified `.dmg`.
pub fn launch_macos_installer(dmg_path: &Path, target_version: &str) -> Result<(), String> {
    let (exe, app_bundle, exe_name) = current_exe_and_bundle()?;
    if is_on_dmg_volume(&app_bundle) {
        return Err("正在从磁盘映像运行，请先拖到“应用程序”文件夹后再更新".into());
    }
    if is_app_translocated(&app_bundle) {
        return Err(
            "当前正在临时隔离目录运行，请将 NyaPassword.app 移到“应用程序”文件夹后再更新".into(),
        );
    }
    let parent = app_bundle
        .parent()
        .ok_or_else(|| "无法定位应用所在目录".to_string())?
        .to_path_buf();

    let work_dir = user_update_dir();
    fs::create_dir_all(&work_dir).map_err(|e| format!("创建更新目录失败：{e}"))?;
    let status_path = update_status_path();
    let lock_path = update_lock_path();
    let uid = current_uid();
    let opts = UpdateOpts {
        installer: dmg_path.to_path_buf(),
        app_bundle,
        work_dir: work_dir.clone(),
        exe_name,
        from: CURRENT.into(),
        to: target_version.trim().trim_start_matches('v').into(),
        wait_pid: Some(std::process::id()),
        relaunch_uid: Some(uid),
        status_file: Some(status_path.clone()),
        lock_file: lock_path,
    };

    updater::write_hud_status(
        &status_path,
        &opts.from,
        &opts.to,
        12,
        "正在准备安装更新…",
        false,
        true,
    );

    if dir_is_writable(&parent) {
        if let Err(e) = spawn_detached_hud(&exe, &status_path, &opts.from, &opts.to) {
            log::warn!("unable to launch update HUD: {e}");
        }
        let updater_bin = match prepare_updater_binary(&exe, &work_dir) {
            Ok(p) => p,
            Err(e) => {
                updater::write_hud_status(&status_path, &opts.from, &opts.to, 100, &e, true, false);
                return Err(e);
            }
        };
        if bootstrap_launchd_updater(&format!("gui/{uid}"), &updater_bin, &opts).is_err() {
            let args = build_subcommand_args("--apply-macos-update", &opts);
            let child = Command::new(&updater_bin)
                .args(&args)
                .current_dir(&work_dir)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn();
            match child {
                Ok(c) => {
                    let _ = fs::write(&opts.lock_file, c.id().to_string());
                }
                Err(e) => {
                    let msg = format!("无法启动更新程序：{e}");
                    updater::write_hud_status(
                        &status_path,
                        &opts.from,
                        &opts.to,
                        100,
                        &msg,
                        true,
                        false,
                    );
                    return Err(msg);
                }
            }
        }
    } else {
        // Parent (e.g. root-owned /Applications on a non-admin account) needs elevation.
        // Ask via osascript BEFORE showing the HUD so canceling leaves no stray window.
        launch_elevated_via_osascript(&exe, &opts)?;
        if let Err(e) = spawn_detached_hud(&exe, &status_path, &opts.from, &opts.to) {
            log::warn!("unable to launch update HUD: {e}");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- CLI entry points

/// Handles updater-only CLI flags before Tauri initializes. Exits the process if handled.
pub fn maybe_handle_macos_cli(args: &[String]) {
    if args.iter().any(|a| a == "--stage-macos-update") {
        let code = match parse_update_opts(args).and_then(stage_elevated_update) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                1
            }
        };
        std::process::exit(code);
    }
    if args.iter().any(|a| a == "--apply-macos-update") {
        let code = match parse_update_opts(args).and_then(apply_macos_update) {
            Ok(()) => 0,
            Err(e) => {
                eprintln!("{e}");
                1
            }
        };
        std::process::exit(code);
    }
    if args.iter().any(|a| a == "--open-bundle") {
        let get = |flag: &str| -> Option<String> {
            let i = args.iter().position(|a| a == flag)?;
            args.get(i + 1).cloned()
        };
        let code = match (
            get("--uid").and_then(|s| s.parse::<u32>().ok()),
            get("--app-bundle").map(PathBuf::from),
        ) {
            (Some(uid), Some(bundle)) => match open_bundle_as_user(uid, &bundle) {
                Ok(()) => 0,
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            },
            _ => {
                eprintln!("--open-bundle 缺少 --uid 或 --app-bundle");
                1
            }
        };
        std::process::exit(code);
    }
}

/// Synchronous root staging entry point run inside `osascript`: copies the verified DMG and
/// updater binary into `/Library/Application Support/NyaPassword/update` and bootstraps
/// `system/app.nya.password.updater` directly under PID 1.
fn stage_elevated_update(opts: UpdateOpts) -> Result<(), String> {
    if !is_root() {
        return Err("--stage-macos-update 需要 root 权限".into());
    }
    let sys_dir = PathBuf::from(SYSTEM_UPDATE_DIR);
    fs::create_dir_all(&sys_dir).map_err(|e| format!("创建系统更新目录失败：{e}"))?;
    set_root_wheel_ownership(&sys_dir);
    let _ = fs::set_permissions(&sys_dir, fs::Permissions::from_mode(0o755));

    let mut log = UpdateLogger::open(&sys_dir);
    log.line(format!(
        "stage-update {} -> {}: installer={}, target={}",
        opts.from,
        opts.to,
        opts.installer.display(),
        opts.app_bundle.display()
    ));

    let staged_dmg = if opts.installer.starts_with(&sys_dir) || opts.installer.is_dir() {
        opts.installer.clone()
    } else {
        let name = opts
            .installer
            .file_name()
            .ok_or_else(|| "无效的 DMG 文件名".to_string())?;
        let dst = sys_dir.join(name);
        fs::copy(&opts.installer, &dst).map_err(|e| format!("复制 DMG 到受保护目录失败：{e}"))?;
        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o600));
        set_root_wheel_ownership(&dst);
        let _ = fs::remove_file(&opts.installer);
        dst
    };

    let exe_src = std::env::current_exe()
        .ok()
        .filter(|p| p.is_file())
        .unwrap_or_else(|| opts.app_bundle.join("Contents/MacOS").join(&opts.exe_name));
    let staged_updater = prepare_updater_binary(&exe_src, &sys_dir)?;
    set_root_wheel_ownership(&staged_updater);

    let sys_opts = UpdateOpts {
        installer: staged_dmg,
        work_dir: sys_dir,
        ..opts
    };
    if let Some(sf) = &sys_opts.status_file {
        updater::write_hud_status(
            sf,
            &sys_opts.from,
            &sys_opts.to,
            15,
            "正在等待旧版本退出…",
            false,
            true,
        );
    }
    bootstrap_launchd_updater("system", &staged_updater, &sys_opts)?;
    log.line("bootstrapped system/app.nya.password.updater under launchd");
    Ok(())
}

// ---------------------------------------------------------------- apply + rollback + relaunch

struct UpdateLogger {
    file: Option<File>,
}

impl UpdateLogger {
    fn open(work_dir: &Path) -> Self {
        let log_path = updater_log_path(work_dir);
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&log_path)
            .or_else(|_| {
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(work_dir.join("update.log"))
            })
            .ok();
        Self { file }
    }

    fn line(&mut self, msg: impl AsRef<str>) {
        let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        if let Some(f) = &mut self.file {
            let _ = writeln!(f, "{ts} {}", msg.as_ref());
            let _ = f.flush();
        }
    }
}

struct DmgMountGuard {
    mount_point: PathBuf,
}

impl Drop for DmgMountGuard {
    fn drop(&mut self) {
        let _ = Command::new("/usr/bin/hdiutil")
            .args(["detach", "-force"])
            .arg(&self.mount_point)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        let _ = fs::remove_dir_all(&self.mount_point);
    }
}

fn clean_hdiutil_stderr(raw: &str) -> String {
    let non_warn: Vec<&str> = raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("hdiutil: WARNING:"))
        .collect();
    if !non_warn.is_empty() {
        return non_warn.join(" ");
    }
    raw.trim().to_owned()
}

fn mount_dmg_readonly(dmg_path: &Path, work_dir: &Path) -> Result<DmgMountGuard, String> {
    let mnt = work_dir.join(format!("mnt-{}-{}", std::process::id(), unix_now()));
    fs::create_dir_all(&mnt).map_err(|e| format!("创建挂载目录失败：{e}"))?;
    let mut child = Command::new("/usr/bin/hdiutil")
        .args([
            "attach",
            "-nobrowse",
            "-readonly",
            "-noverify",
            "-mountpoint",
        ])
        .arg(&mnt)
        .arg(dmg_path)
        // Force English prompts and disable interactive paging so DMGs with an
        // embedded Software License Agreement accept `Y\n` non-interactively.
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .env("PAGER", "cat")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            let _ = fs::remove_dir_all(&mnt);
            format!("调用 hdiutil 挂载 DMG 失败：{e}")
        })?;
    if let Some(mut stdin) = child.stdin.take() {
        // Ignore BrokenPipe when mounting a DMG without an embedded SLA.
        let _ = stdin.write_all(b"Y\n");
    }
    let out = child.wait_with_output().map_err(|e| {
        let _ = fs::remove_dir_all(&mnt);
        format!("等待 hdiutil 挂载 DMG 失败：{e}")
    })?;
    if !out.status.success() {
        let _ = fs::remove_dir_all(&mnt);
        let stderr = clean_hdiutil_stderr(&String::from_utf8_lossy(&out.stderr));
        return Err(format!("挂载 DMG 失败：{stderr}"));
    }
    Ok(DmgMountGuard { mount_point: mnt })
}

fn find_app_in_dir(dir: &Path, preferred_name: Option<&str>) -> Result<PathBuf, String> {
    if let Some(pref) = preferred_name {
        let cand = dir.join(pref);
        if cand.is_dir() && cand.extension().and_then(|e| e.to_str()) == Some("app") {
            return Ok(cand);
        }
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("读取挂载目录失败：{e}"))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() && p.extension().and_then(|e| e.to_str()) == Some("app") {
            return Ok(p);
        }
    }
    Err("DMG 安装包中未找到 .app 应用程序".into())
}

fn verify_app_bundle(app: &Path, exe_name: &str, want_version: &str) -> Result<(), String> {
    if !app.join("Contents/Info.plist").is_file() {
        return Err("安装包缺少 Contents/Info.plist".into());
    }
    let bin = app.join("Contents/MacOS").join(exe_name);
    if !bin.is_file() {
        return Err(format!("安装包缺少主程序 Contents/MacOS/{exe_name}"));
    }
    let out = Command::new(&bin)
        .arg("--npw-version")
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("运行新版本校验失败：{e}"))?;
    if !out.status.success() {
        return Err(format!(
            "新版本程序无法启动（退出码 {:?}）",
            out.status.code()
        ));
    }
    let got = String::from_utf8_lossy(&out.stdout)
        .trim()
        .trim_start_matches('v')
        .to_string();
    let want = want_version.trim().trim_start_matches('v');
    if got != want {
        return Err(format!("安装包版本（{got}）与目标版本（{want}）不一致"));
    }
    Ok(())
}

fn ditto_copy(src: &Path, dst: &Path) -> Result<(), String> {
    let _ = fs::remove_dir_all(dst);
    let out = Command::new("/usr/bin/ditto")
        .arg(src)
        .arg(dst)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("运行 ditto 失败：{e}"))?;
    if !out.status.success() {
        return Err(format!(
            "复制应用包失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn clear_quarantine(path: &Path) {
    let _ = Command::new("/usr/bin/xattr")
        .args(["-dr", "com.apple.quarantine"])
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn atomic_swap_staged_bundle(staged_app: &Path, dst_app: &Path) -> Result<(), String> {
    let parent = dst_app
        .parent()
        .ok_or_else(|| format!("目标路径没有父目录：{}", dst_app.display()))?;
    let base = dst_app
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "无效的 .app 名称".to_string())?;
    let prev = parent.join(format!(".{base}.old"));
    let _ = fs::remove_dir_all(&prev);

    let had_dst = dst_app.exists();
    if had_dst {
        fs::rename(dst_app, &prev).map_err(|e| format!("移开旧版本失败：{e}"))?;
    }
    if let Err(e) = fs::rename(staged_app, dst_app) {
        if had_dst {
            let _ = fs::rename(&prev, dst_app);
        }
        let _ = fs::remove_dir_all(staged_app);
        return Err(format!("替换新版本失败：{e}"));
    }
    let _ = fs::remove_dir_all(&prev);
    Ok(())
}

fn replace_app_bundle_from(src_app: &Path, dst_app: &Path) -> Result<(), String> {
    let parent = dst_app
        .parent()
        .ok_or_else(|| format!("目标路径没有父目录：{}", dst_app.display()))?;
    let base = dst_app
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(|| "无效的 .app 名称".to_string())?;
    let staged = parent.join(format!(".{base}.new"));
    let _ = fs::remove_dir_all(&staged);
    ditto_copy(src_app, &staged)?;
    clear_quarantine(&staged);
    atomic_swap_staged_bundle(&staged, dst_app)
}

fn wait_pid_exit(pid: u32, timeout: Duration) -> bool {
    if pid == 0 {
        return true;
    }
    let deadline = Instant::now() + timeout;
    loop {
        // SAFETY: kill(pid, 0) checks process existence without sending a signal.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        if rc != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn terminate_processes_under(bundle: &Path) -> usize {
    let prefix = format!("{}/", bundle.to_string_lossy().trim_end_matches('/'));
    let Ok(out) = Command::new("/bin/ps")
        .args(["-axo", "pid=,comm="])
        .stdin(Stdio::null())
        .output()
    else {
        return 0;
    };
    let me = std::process::id();
    let mut victims = Vec::new();
    for raw in String::from_utf8_lossy(&out.stdout).lines() {
        let line = raw.trim();
        let Some((pid_s, comm)) = line.split_once(char::is_whitespace) else {
            continue;
        };
        let Ok(pid) = pid_s.trim().parse::<u32>() else {
            continue;
        };
        if pid <= 1 || pid == me {
            continue;
        }
        if comm.trim().starts_with(&prefix) {
            // SAFETY: SIGTERM to an identified child/sibling process inside the target bundle.
            if unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) } == 0 {
                victims.push(pid);
            }
        }
    }
    if victims.is_empty() {
        return 0;
    }
    let deadline = Instant::now() + Duration::from_secs(8);
    for pid in &victims {
        let rem = deadline.saturating_duration_since(Instant::now());
        if !wait_pid_exit(*pid, rem) {
            // SAFETY: SIGKILL fallback after SIGTERM timeout.
            unsafe {
                let _ = libc::kill(*pid as libc::pid_t, libc::SIGKILL);
            }
            let _ = wait_pid_exit(*pid, Duration::from_secs(2));
        }
    }
    victims.len()
}

fn refresh_launch_services(app_bundle: &Path) {
    let lsreg = "/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister";
    if Path::new(lsreg).is_file() {
        let _ = Command::new(lsreg)
            .arg("-f")
            .arg(app_bundle)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

fn open_bundle_as_user(uid: u32, app_bundle: &Path) -> Result<(), String> {
    if is_root() && uid > 0 {
        // SAFETY: Standard POSIX privilege drop using getpwuid/initgroups/setgid/setuid.
        unsafe {
            let pw = libc::getpwuid(uid as libc::uid_t);
            if !pw.is_null() {
                let gid = (*pw).pw_gid;
                let name_ptr = (*pw).pw_name;
                let dir_ptr = (*pw).pw_dir;
                let _ = libc::initgroups(name_ptr, gid as libc::c_int);
                if libc::setgid(gid) != 0 {
                    return Err(format!(
                        "setgid({gid}) 失败：{}",
                        std::io::Error::last_os_error()
                    ));
                }
                if libc::setuid(uid as libc::uid_t) != 0 {
                    return Err(format!(
                        "setuid({uid}) 失败：{}",
                        std::io::Error::last_os_error()
                    ));
                }
                if !name_ptr.is_null() {
                    if let Ok(u_str) = CStr::from_ptr(name_ptr).to_str() {
                        std::env::set_var("USER", u_str);
                        std::env::set_var("LOGNAME", u_str);
                    }
                }
                if !dir_ptr.is_null() {
                    if let Ok(h_str) = CStr::from_ptr(dir_ptr).to_str() {
                        std::env::set_var("HOME", h_str);
                    }
                }
            } else if libc::setuid(uid as libc::uid_t) != 0 {
                return Err(format!(
                    "setuid({uid}) 失败：{}",
                    std::io::Error::last_os_error()
                ));
            }
        }
    }
    let out = Command::new("/usr/bin/open")
        .arg("-n")
        .arg(app_bundle)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("运行 /usr/bin/open 失败：{e}"))?;
    if !out.status.success() {
        return Err(format!(
            "/usr/bin/open 失败：{}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(())
}

fn relaunch_app_bundle(
    app_bundle: &Path,
    exe_name: &str,
    preferred_uid: Option<u32>,
    log: &mut UpdateLogger,
) {
    refresh_launch_services(app_bundle);
    if is_root() {
        if let Some(u) = preferred_uid.filter(|&u| u > 0) {
            let helper = app_bundle.join("Contents/MacOS").join(exe_name);
            if helper.is_file() {
                if let Ok(o) = Command::new("/bin/launchctl")
                    .args(["asuser", &u.to_string()])
                    .arg(&helper)
                    .args(["--open-bundle", "--uid", &u.to_string(), "--app-bundle"])
                    .arg(app_bundle)
                    .stdin(Stdio::null())
                    .output()
                {
                    if o.status.success() {
                        log.line(format!(
                            "relaunched {} via launchctl asuser + --open-bundle (uid {u})",
                            app_bundle.display()
                        ));
                        return;
                    }
                    log.line(format!(
                        "--open-bundle fallback: {}",
                        String::from_utf8_lossy(&o.stderr).trim()
                    ));
                }
            }
            if let Ok(o) = Command::new("/bin/launchctl")
                .args([
                    "asuser",
                    &u.to_string(),
                    "/usr/bin/sudo",
                    "-n",
                    "-u",
                    &format!("#{u}"),
                    "/usr/bin/open",
                    "-n",
                ])
                .arg(app_bundle)
                .stdin(Stdio::null())
                .output()
            {
                if o.status.success() {
                    log.line(format!(
                        "relaunched {} via launchctl asuser + sudo (uid {u})",
                        app_bundle.display()
                    ));
                    return;
                }
            }
        }
    }
    match Command::new("/usr/bin/open")
        .arg("-n")
        .arg(app_bundle)
        .stdin(Stdio::null())
        .output()
    {
        Ok(o) if o.status.success() => log.line(format!("relaunched {}", app_bundle.display())),
        Ok(o) => log.line(format!(
            "relaunch failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        )),
        Err(e) => log.line(format!("relaunch spawn error: {e}")),
    }
}

fn apply_macos_update(opts: UpdateOpts) -> Result<(), String> {
    apply_macos_update_inner(opts, true)
}

fn apply_macos_update_inner(opts: UpdateOpts, relaunch: bool) -> Result<(), String> {
    let _ = fs::create_dir_all(&opts.work_dir);
    let lock_guard = UpdateLockGuard::acquire(&opts.lock_file);
    let mut log = UpdateLogger::open(&opts.work_dir);
    let status = |progress: u8, step: &str, done: bool, ok: bool| {
        if let Some(sf) = &opts.status_file {
            updater::write_hud_status(sf, &opts.from, &opts.to, progress, step, done, ok);
        }
    };

    log.line(format!(
        "apply-update {} -> {}: installer={}, target={}, wait_pid={:?}",
        opts.from,
        opts.to,
        opts.installer.display(),
        opts.app_bundle.display(),
        opts.wait_pid
    ));

    if let Some(pid) = opts.wait_pid {
        status(18, "正在等待旧版本退出…", false, true);
        if !wait_pid_exit(pid, Duration::from_secs(30)) {
            log.line(format!(
                "pid {pid} did not exit within 30s; proceeding to terminate bundle processes"
            ));
        }
    }

    let backup_app = opts.work_dir.join("backup.app");
    let res = (|| -> Result<(), String> {
        if opts.app_bundle.extension().and_then(|e| e.to_str()) != Some("app")
            || !opts.app_bundle.join("Contents/Info.plist").is_file()
        {
            return Err(format!(
                "目标路径不是有效的 .app 应用包：{}",
                opts.app_bundle.display()
            ));
        }
        let parent = opts
            .app_bundle
            .parent()
            .ok_or_else(|| "目标 .app 缺少父目录".to_string())?;
        let base = opts
            .app_bundle
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| "目标 .app 名称无效".to_string())?;

        // 1. Mount DMG (or accept a directory containing `.app` in tests) & verify new bundle.
        status(30, "正在挂载并校验安装包…", false, true);
        let (_guard, src_app) = if opts.installer.is_dir() {
            (None, find_app_in_dir(&opts.installer, Some(base))?)
        } else {
            let g = mount_dmg_readonly(&opts.installer, &opts.work_dir)?;
            let app = find_app_in_dir(&g.mount_point, Some(base))?;
            (Some(g), app)
        };
        verify_app_bundle(&src_app, &opts.exe_name, &opts.to)?;
        log.line(format!("verified new bundle: {}", src_app.display()));

        // 2. Back up current `.app` and pre-stage `.<App>.app.new`.
        status(48, "正在备份当前版本…", false, true);
        ditto_copy(&opts.app_bundle, &backup_app)?;
        log.line("backed up current .app bundle");

        status(64, "正在准备新版本应用…", false, true);
        let staged_new = parent.join(format!(".{base}.new"));
        ditto_copy(&src_app, &staged_new)?;
        clear_quarantine(&staged_new);
        log.line("pre-staged new .app bundle and cleared quarantine xattr");

        // 3. Stop any remaining processes under the target bundle and swap atomically.
        status(78, "正在替换应用程序…", false, true);
        let killed = terminate_processes_under(&opts.app_bundle);
        if killed > 0 {
            log.line(format!(
                "terminated {killed} lingering process(es) under target bundle"
            ));
        }
        atomic_swap_staged_bundle(&staged_new, &opts.app_bundle)?;
        log.line("atomically swapped .app bundle");

        // 4. Verify the installed bundle responds with the target version.
        verify_app_bundle(&opts.app_bundle, &opts.exe_name, &opts.to)?;
        log.line("verified installed .app bundle");
        Ok(())
    })();

    let (ok, final_msg) = match res {
        Ok(()) => {
            log.line("update succeeded");
            let _ = fs::remove_dir_all(&backup_app);
            if opts.installer.is_file() {
                let _ = fs::remove_file(&opts.installer);
            }
            (true, format!("已更新到 {}，正在启动…", opts.to))
        }
        Err(e) => {
            log.line(format!("update failed: {e}; rolling back"));
            let mut msg = format!("更新失败：{e}");
            if backup_app.join("Contents/Info.plist").is_file() {
                let _ = terminate_processes_under(&opts.app_bundle);
                match replace_app_bundle_from(&backup_app, &opts.app_bundle) {
                    Ok(()) => {
                        msg.push_str(&format!("（已自动恢复到 {}）", opts.from));
                        log.line("rollback succeeded");
                    }
                    Err(rb_err) => {
                        msg.push_str(&format!("（恢复旧版本也失败：{rb_err}）"));
                        log.line(format!("rollback failed: {rb_err}"));
                    }
                }
            }
            (false, msg)
        }
    };

    // Release the lock BEFORE relaunching so the new process won't see updating.lock and exit.
    drop(lock_guard);

    if relaunch {
        status(
            92,
            if ok {
                "正在重新打开 NyaPassword…"
            } else {
                "正在重新打开旧版本…"
            },
            false,
            ok,
        );
        relaunch_app_bundle(
            &opts.app_bundle,
            &opts.exe_name,
            opts.relaunch_uid,
            &mut log,
        );
    }

    status(100, &final_msg, true, ok);

    // Best-effort cleanup of our one-shot launchd plist and staged updater binary.
    let _ = fs::remove_file(opts.work_dir.join(format!("{UPDATER_LABEL}.plist")));
    if let Ok(me) = std::env::current_exe() {
        if me.starts_with(&opts.work_dir) {
            let _ = fs::remove_file(&me);
        }
    }

    if ok {
        Ok(())
    } else {
        Err(final_msg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn make_fake_app(dir: &Path, name: &str, version: &str, broken: bool) -> PathBuf {
        let app = dir.join(name);
        let macos = app.join("Contents/MacOS");
        fs::create_dir_all(&macos).unwrap();
        fs::write(
            app.join("Contents/Info.plist"),
            format!("<plist><dict><key>CFBundleShortVersionString</key><string>{version}</string></dict></plist>"),
        )
        .unwrap();
        let bin = macos.join("nyapassword-desktop");
        let script = if broken {
            "#!/bin/sh\nexit 42\n".to_string()
        } else {
            format!("#!/bin/sh\nif [ \"$1\" = \"--npw-version\" ]; then echo \"{version}\"; exit 0; fi\nexit 0\n")
        };
        fs::write(&bin, script).unwrap();
        fs::set_permissions(&bin, fs::Permissions::from_mode(0o755)).unwrap();
        app
    }

    #[test]
    fn clean_hdiutil_stderr_strips_deprecation_warning() {
        let raw = "hdiutil: WARNING: 'hdiutil attach ...' is deprecated. Please use 'diskutil image attach ...' instead.\nhdiutil: attach canceled\n";
        assert_eq!(clean_hdiutil_stderr(raw), "hdiutil: attach canceled");
        assert_eq!(
            clean_hdiutil_stderr("hdiutil: WARNING: only warning\n"),
            "hdiutil: WARNING: only warning"
        );
    }

    #[test]
    fn finds_app_bundle_and_detects_readonly_locations() {
        let tmp = tempdir().unwrap();
        let app = make_fake_app(tmp.path(), "NyaPassword.app", "0.1.17", false);
        let exe = app.join("Contents/MacOS/nyapassword-desktop");
        assert_eq!(find_macos_app_bundle(&exe), Some(app));
        assert_eq!(
            find_macos_app_bundle(Path::new("/usr/local/bin/nyapassword-desktop")),
            None
        );

        assert!(is_on_dmg_volume(Path::new(
            "/Volumes/NyaPassword/NyaPassword.app"
        )));
        assert!(!is_on_dmg_volume(Path::new(
            "/Applications/NyaPassword.app"
        )));
        assert!(is_app_translocated(Path::new(
            "/private/var/folders/ab/cd/T/AppTranslocation/1234/d/NyaPassword.app"
        )));
        assert!(!is_app_translocated(Path::new(
            "/Applications/NyaPassword.app"
        )));
    }

    #[test]
    fn lock_detects_live_and_dead_pids() {
        let tmp = tempdir().unwrap();
        let lock = tmp.path().join("updating.lock");
        assert!(!lock_is_active(&lock));
        {
            let _g = UpdateLockGuard::acquire(&lock);
            assert!(lock_is_active(&lock));
        }
        assert!(!lock_is_active(&lock));

        fs::write(&lock, "99999999").unwrap();
        assert!(!lock_is_active(&lock));
        fs::write(&lock, "garbage").unwrap();
        assert!(!lock_is_active(&lock));
    }

    #[test]
    fn apply_update_swaps_bundle_and_writes_status() {
        let tmp = tempdir().unwrap();
        let apps = tmp.path().join("apps");
        let dmg_dir = tmp.path().join("dmg");
        let work = tmp.path().join("work");
        fs::create_dir_all(&apps).unwrap();
        fs::create_dir_all(&dmg_dir).unwrap();
        fs::create_dir_all(&work).unwrap();

        let target = make_fake_app(&apps, "NyaPassword.app", "0.1.17", false);
        make_fake_app(&dmg_dir, "NyaPassword.app", "0.1.18", false);
        let status_file = work.join("status.json");
        let lock_file = work.join("updating.lock");

        let opts = UpdateOpts {
            installer: dmg_dir,
            app_bundle: target.clone(),
            work_dir: work,
            exe_name: "nyapassword-desktop".into(),
            from: "0.1.17".into(),
            to: "0.1.18".into(),
            wait_pid: None,
            relaunch_uid: None,
            status_file: Some(status_file.clone()),
            lock_file: lock_file.clone(),
        };
        apply_macos_update_inner(opts, false).unwrap();

        // Swapped binary now reports 0.1.18, lock is removed, status is done & ok.
        verify_app_bundle(&target, "nyapassword-desktop", "0.1.18").unwrap();
        assert!(!lock_file.exists());
        let st = updater::read_hud_status(&status_file, "0.1.17", "0.1.18");
        assert!(st.done && st.ok && st.progress == 100);
    }

    #[test]
    fn apply_update_rejects_broken_bundle_and_keeps_old_version() {
        let tmp = tempdir().unwrap();
        let apps = tmp.path().join("apps");
        let dmg_dir = tmp.path().join("dmg");
        let work = tmp.path().join("work");
        fs::create_dir_all(&apps).unwrap();
        fs::create_dir_all(&dmg_dir).unwrap();
        fs::create_dir_all(&work).unwrap();

        let target = make_fake_app(&apps, "NyaPassword.app", "0.1.17", false);
        make_fake_app(&dmg_dir, "NyaPassword.app", "0.1.18", true);
        let status_file = work.join("status.json");
        let lock_file = work.join("updating.lock");

        let opts = UpdateOpts {
            installer: dmg_dir,
            app_bundle: target.clone(),
            work_dir: work,
            exe_name: "nyapassword-desktop".into(),
            from: "0.1.17".into(),
            to: "0.1.18".into(),
            wait_pid: None,
            relaunch_uid: None,
            status_file: Some(status_file.clone()),
            lock_file: lock_file.clone(),
        };
        assert!(apply_macos_update_inner(opts, false).is_err());
        verify_app_bundle(&target, "nyapassword-desktop", "0.1.17").unwrap();
        assert!(!lock_file.exists());
        let st = updater::read_hud_status(&status_file, "0.1.17", "0.1.18");
        assert!(st.done && !st.ok);
    }
}
