use crate::MainWindow;
use slint::ComponentHandle;

/// Application/business logic, separate from `ui/glass.slint` (how
/// surfaces are painted) and `platform/` (native OS backdrop
/// integration). In a real app using a C++ backend — the way this
/// workspace's own `heip-ffi` crate wraps OpenFHE via `cxx` — this is
/// where that bridge would be called from, keeping the UI layer entirely
/// ignorant of the backend.
pub fn wire_up(ui: &MainWindow) {
    let weak = ui.as_weak();
    ui.on_toggle_theme(move || {
        let ui = weak.unwrap();
        ui.set_dark_mode(!ui.get_dark_mode());
    });

    let weak = ui.as_weak();
    ui.on_material_selected(move |material| {
        let ui = weak.unwrap();
        ui.set_selected_material(material);
    });
}
