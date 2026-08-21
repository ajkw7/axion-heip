/// Deliberately a no-op — Linux has no cross-desktop, app-requestable
/// backdrop-blur API:
///
/// - X11 has no standard for it at all. KWin exposes a proprietary
///   `_KDE_NET_WM_BLUR_BEHIND_REGION` window property; GNOME/Mutter and
///   most other window managers expose nothing.
/// - Wayland's closest equivalent, KDE's `org_kde_kwin_blur_manager`
///   protocol, was *removed* in KDE Plasma 6.7 (2025) in favor of the new
///   standardized `ext_background_effect_manager_v1` — which is itself
///   brand new and, as of this writing, not implemented by GNOME/Mutter or
///   the wlroots compositors (Sway, etc.).
///
/// Hand-rolling either path means maintaining a Wayland protocol client
/// (wayland-client + generated protocol bindings) or raw Xlib/XCB calls
/// for a KDE-only, still-shifting target. That's not a fit for this
/// prototype's maintainability goals — the Slint-rendered glass material
/// (`ui/glass.slint`) is the deliberate, permanent visual for Linux here,
/// not a stopgap waiting on a native call that may never land.
pub(super) fn apply(_window: &slint::Window, _dark: bool) -> bool {
    false
}
