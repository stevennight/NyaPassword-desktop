//! NyaPassword desktop: the shared vault UI (common/web, built with
//! `vite --mode desktop`) over the native client core (npw-core + SQLite).
//! See README.md and the design doc §10.3.

mod autotype;
mod browser_bridge;
mod clipboard;
mod commands;
mod device_key;
mod error;
mod export;
mod ipc;
mod local_unlock;
mod platform;
mod prompts;
mod pure;
mod quick;
mod quick_unlock;
mod settings;
mod ssh_agent;
mod state;
mod tray;
mod updater;
#[cfg(target_os = "macos")]
mod updater_macos;
mod verify;

use std::sync::Arc;
use std::time::Duration;

use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};
use tauri_plugin_autostart::MacosLauncher;

use crate::state::{hide_main, lock_all, now_ms, show_main, AppState, EVENT_UPDATE};

use crate::platform::MINIMIZED_ARG;

/// Started by Chrome / Edge as the native messaging host: the first argument
/// is the extension origin (`chrome-extension://<id>/`; Windows adds
/// `--parent-window=<n>`). `--native-messaging <origin>` does the same by hand.
fn native_host_origin() -> Option<String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(o) = args.iter().find(|a| a.starts_with("chrome-extension://")) {
        return Some(o.clone());
    }
    let i = args.iter().position(|a| a == "--native-messaging")?;
    Some(args.get(i + 1).cloned().unwrap_or_default())
}

#[tauri::command]
fn hud_status(hud: tauri::State<'_, updater::HudLaunchArgs>) -> updater::HudStatus {
    updater::read_hud_status(&hud.status_path, &hud.from, &hud.to)
}

#[tauri::command]
fn hud_close(app: AppHandle) {
    app.exit(0);
}

fn run_update_hud(hud: updater::HudLaunchArgs, ctx: tauri::Context) {
    let app = tauri::Builder::default()
        .manage(hud)
        .invoke_handler(tauri::generate_handler![hud_status, hud_close])
        .setup(|app| {
            #[cfg(target_os = "macos")]
            app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            if let Some(main_win) = app.get_webview_window("main") {
                let _ = main_win.destroy();
            }

            let _ = tauri::WebviewWindowBuilder::new(
                app,
                "update-hud",
                tauri::WebviewUrl::App("desktop.html#update-hud".into()),
            )
            .title("正在更新 NyaPassword")
            .inner_size(396.0, 140.0)
            .resizable(false)
            .decorations(false)
            .always_on_top(true)
            .skip_taskbar(true)
            .center()
            .visible(true)
            .shadow(true)
            .build()?;

            Ok(())
        })
        .build(ctx)
        .expect("error while building the NyaPassword update HUD");

    app.run(|_app, event| {
        if let RunEvent::Exit = event {
            updater::cleanup_hud_self();
        }
    });
}

pub fn run() {
    // updater CLI modes (`--npw-version`, `--apply-macos-update`, `--stage-macos-update`, `--open-bundle`)
    updater::maybe_handle_cli();

    // host mode: no window, no single-instance check, just the relay to the running app
    if let Some(origin) = native_host_origin() {
        std::process::exit(browser_bridge::run_host(&origin));
    }

    let mut ctx = tauri::generate_context!();
    if let Some(a) = prompts::test_webview_args() {
        for w in &mut ctx.config_mut().app.windows {
            w.additional_browser_args = Some(a.clone());
        }
    }

    // detached floating progress window shown while an unattended update swaps the app
    if let Some(hud) = updater::parse_hud_args() {
        run_update_hud(hud, ctx);
        return;
    }

    // avoid racing an active in-place update for the single-instance lock
    if updater::is_update_in_progress() {
        return;
    }

    let app = tauri::Builder::default()
        // first: a second launch only focuses the running window
        .plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            show_main(app)
        }))
        .plugin(
            tauri_plugin_log::Builder::new()
                .level(log::LevelFilter::Info)
                .max_file_size(2 * 1024 * 1024)
                .build(),
        )
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_global_shortcut::Builder::new().build())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            Some(vec![MINIMIZED_ARG]),
        ))
        .register_uri_scheme_protocol(pure::SCHEME, |_ctx, req| pure::handle(req))
        .setup(|app| {
            let dir = app.path().app_local_data_dir()?;
            app.manage(AppState::init(dir));
            tray::create(app.handle())?;

            let handle = app.handle().clone();
            platform::native().watch_session_lock(Arc::new(move || {
                if handle
                    .state::<AppState>()
                    .settings()
                    .unlock
                    .lock_on_session_lock
                {
                    lock_all(&handle, "session");
                }
            }));

            if !std::env::args().any(|a| a == MINIMIZED_ARG) {
                show_main(app.handle());
            } else {
                #[cfg(target_os = "macos")]
                {
                    let main_visible = app
                        .get_webview_window("main")
                        .and_then(|w| w.is_visible().ok())
                        .unwrap_or(false);
                    if !main_visible {
                        app.set_activation_policy(tauri::ActivationPolicy::Accessory);
                    }
                }
            }
            background_update_check(app.handle().clone());
            start_services(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            // the close button keeps the app running in the tray
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == "main" {
                    api.prevent_close();
                    hide_main(window.app_handle());
                } else if window.label() == quick::LABEL {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
            // closing a confirmation window = deny
            if let WindowEvent::Destroyed = event {
                if window.label().starts_with(prompts::LABEL_PREFIX) {
                    if let Some(st) = window.app_handle().try_state::<AppState>() {
                        st.prompts.respond(window.label(), prompts::Decision::Deny);
                    }
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            commands::lock_state,
            commands::register,
            commands::sign_in,
            commands::unlock,
            commands::lock,
            commands::verify_user_options,
            commands::verify_user,
            commands::sign_out,
            commands::emergency_kit,
            commands::quick_unlock_status,
            commands::set_quick_unlock,
            commands::quick_unlock,
            commands::pin_unlock,
            commands::set_pin,
            commands::remove_pin,
            commands::set_biometric_at_start,
            commands::set_lock_on_session_lock,
            commands::sync,
            commands::events_token,
            commands::vaults,
            commands::create_vault,
            commands::rename_vault,
            commands::list_items,
            commands::item,
            commands::tags,
            commands::tag_counts,
            commands::bulk_update,
            commands::rename_tag,
            commands::delete_tag,
            commands::duplicates,
            commands::merge_items,
            commands::new_item,
            commands::save_item,
            commands::delete_item,
            commands::restore_item,
            commands::resolve_conflict,
            commands::attention,
            commands::item_history,
            commands::item_revision,
            commands::restore_revision,
            commands::purge,
            commands::add_attachment,
            commands::attachment,
            commands::remove_attachment,
            commands::import_preview,
            commands::import_commit,
            commands::import_batches,
            commands::undo_import,
            commands::export_vault,
            commands::security_report,
            commands::health_check,
            commands::change_password,
            commands::devices,
            commands::revoke_device,
            commands::audit_log,
            commands::templates,
            commands::field_presets,
            commands::copy,
            commands::save_file,
            commands::desktop_info,
            commands::desktop_settings,
            commands::set_desktop_settings,
            commands::set_update_channel,
            commands::set_autostart,
            commands::pick_export_folder,
            commands::export_now,
            commands::update_check,
            commands::update_install,
            commands::open_release_page,
            commands::open_url,
            commands::set_ssh_agent,
            commands::set_quick_access,
            commands::set_browser_bridge,
            commands::remove_pairing,
            commands::quick_context,
            commands::quick_search,
            commands::quick_hide,
            commands::quick_show_main,
            commands::quick_autotype,
            commands::quick_copy,
            commands::quick_verify,
            commands::check_auto_type,
            commands::prompt_info,
            commands::prompt_respond,
            commands::prompt_verify,
        ])
        .build(ctx)
        .expect("error while building the NyaPassword app");

    app.run(|app, event| match event {
        RunEvent::Exit => {
            if let Some(st) = app.try_state::<AppState>() {
                st.lock();
                st.clipboard.clear_pending(st.platform);
            }
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen { .. } => show_main(app),
        _ => {}
    });
}

/// Quits for real (tray "quit", before an update): the close button only hides.
pub(crate) fn quit(app: &AppHandle) {
    if let Some(st) = app.try_state::<AppState>() {
        st.lock();
        st.clipboard.clear_pending(st.platform);
    }
    app.exit(0);
}

/// The ssh-agent, the browser bridge and the Quick Access shortcut, per the settings.
fn start_services(app: AppHandle) {
    let _ = quick::apply_shortcut(&app);
    tauri::async_runtime::spawn(async move {
        ssh_agent::apply(&app).await;
        // re-registering keeps the manifest pointing at this executable after an update
        browser_bridge::apply(&app, false).await;
    });
}

/// Once a day (if enabled), a minute after start: tell the UI about a new version.
fn background_update_check(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        tokio_sleep(Duration::from_secs(60)).await;
        let Some(st) = app.try_state::<AppState>() else {
            return;
        };
        let s = st.settings();
        if !s.check_updates || now_ms() - s.last_update_check_at < 24 * 60 * 60 * 1000 {
            return;
        }
        let channel = s.effective_update_channel(updater::CURRENT);
        st.update_settings(|s| s.last_update_check_at = now_ms());
        match updater::check(channel).await {
            Ok(c) if c.latest.is_some() => {
                let _ = app.emit(EVENT_UPDATE, c);
            }
            Ok(_) => {}
            Err(e) => log::info!("update check failed: {e}"),
        }
    });
}

async fn tokio_sleep(d: Duration) {
    // no direct tokio dependency: sleep on a blocking thread
    let _ = tauri::async_runtime::spawn_blocking(move || std::thread::sleep(d)).await;
}
