slint::include_modules!();

mod app;
mod platform;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ui = MainWindow::new()?;
    app::wire_up(&ui);

    ui.show()?;

    // Window::window_handle() may not resolve to a real native handle
    // until the OS window manager has actually created the window, which
    // Slint's own docs note "typically occurs after at least one
    // iteration of the event loop following a call to show()" — so the
    // native-backdrop attempt is deferred one tick via a zero-delay
    // single-shot timer instead of running synchronously right here.
    let weak = ui.as_weak();
    let backdrop_timer = slint::Timer::default();
    backdrop_timer.start(slint::TimerMode::SingleShot, std::time::Duration::ZERO, move || {
        if let Some(ui) = weak.upgrade() {
            let dark = ui.get_dark_mode();
            let native_ok = platform::apply_native_backdrop(&ui.window(), dark);
            ui.set_native_backdrop_active(native_ok);
        }
    });

    ui.run()?;
    Ok(())
}
