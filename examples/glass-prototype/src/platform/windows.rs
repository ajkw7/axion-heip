use window_vibrancy::{apply_acrylic, apply_blur, apply_mica};

/// Windows backdrop fallback chain, newest/best effect first: Mica
/// (Windows 11 22H2+, via `DWMWA_SYSTEMBACKDROP_TYPE`) -> Acrylic
/// (Windows 10 1809+, via the undocumented `SetWindowCompositionAttribute`)
/// -> classic blur-behind (Windows 7, Windows 10). Each `apply_*` call
/// checks the running OS version itself and returns `Err` if unsupported,
/// so trying them in order and taking the first success is the entire
/// fallback — no manual `GetVersionEx`/build-number sniffing needed here.
pub(super) fn apply(window: &slint::Window, dark: bool) -> bool {
    let handle = window.window_handle();
    apply_mica(handle.clone(), Some(dark)).is_ok()
        || apply_acrylic(handle.clone(), Some((18, 18, 18, 125))).is_ok()
        || apply_blur(handle, Some((18, 18, 18, 125))).is_ok()
}
