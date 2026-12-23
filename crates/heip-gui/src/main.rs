//! Axion HEIP desktop dashboard (Iced).
//!
//! Three tabs — Workspace, PPML Demos, Pipeline Builder — plus an execution
//! log and a Ctrl+K command palette, matching the earlier Slint and Tauri
//! versions of this app. All HE computation happens in `heip-server`; the
//! actions in `actions.rs` reach it over HTTP via `backend.rs`.

// Release builds are GUI-subsystem apps on Windows (no console window).
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod actions;
mod backend;
mod win11;

use std::sync::Arc;

use iced::keyboard::{self, Key, Modifiers};
use iced::widget::{
    button, column, container, operation, row, scrollable, stack, text, text_input, Column,
};
use iced::{Color, Element, Fill, Length, Subscription, Task, Theme};
use serde_json::Value;

const PRESETS: [&str; 4] = ["FastDemo", "Balanced", "DeepCircuit", "HighSecurity"];
const PIPELINE_OPS: [(&str, &str); 3] = [
    ("mul_self", "+ Multiply (self)"),
    ("rotate1", "+ Rotate"),
    ("add_self", "+ Add (self)"),
];
const PALETTE_INPUT: &str = "command-palette-input";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tab {
    Workspace,
    Ppml,
    Pipeline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Action {
    CreateContext,
    EncryptA,
    EncryptB,
    Add,
    Multiply,
    Dot,
    Benchmark,
    PpmlLinear,
    PpmlLogistic,
    PpmlNeural,
    RunPipeline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Command {
    GoTo(Tab),
    Run(Action),
    ClearPipeline,
    ToggleTheme,
    ClearLog,
}

const PALETTE_COMMANDS: [(&str, Command); 17] = [
    ("Go to: Workspace tab", Command::GoTo(Tab::Workspace)),
    ("Go to: PPML Demos tab", Command::GoTo(Tab::Ppml)),
    ("Go to: Pipeline Builder tab", Command::GoTo(Tab::Pipeline)),
    ("Create Context", Command::Run(Action::CreateContext)),
    ("Encrypt A", Command::Run(Action::EncryptA)),
    ("Encrypt B", Command::Run(Action::EncryptB)),
    ("Add (A + B)", Command::Run(Action::Add)),
    ("Multiply (A * B)", Command::Run(Action::Multiply)),
    ("Dot Product (A . B)", Command::Run(Action::Dot)),
    ("Run Benchmark Suite", Command::Run(Action::Benchmark)),
    (
        "Run Linear Regression Demo",
        Command::Run(Action::PpmlLinear),
    ),
    (
        "Run Logistic Regression Demo",
        Command::Run(Action::PpmlLogistic),
    ),
    ("Run Neural Net Demo", Command::Run(Action::PpmlNeural)),
    ("Clear Pipeline", Command::ClearPipeline),
    ("Run Pipeline", Command::Run(Action::RunPipeline)),
    ("Toggle Dark/Light Theme", Command::ToggleTheme),
    ("Clear Execution Log", Command::ClearLog),
];

#[derive(Debug, Clone)]
enum Message {
    Tab(Tab),
    Preset(&'static str),
    VectorA(String),
    VectorB(String),
    AddOp(&'static str),
    Command(Command),
    Finished(Value),
    PaletteOpen,
    PaletteClose,
    PaletteQuery(String),
    PaletteMove(i32),
    PaletteSubmit,
}

struct App {
    session: Arc<actions::Session>,
    tab: Tab,
    dark: bool,
    preset: &'static str,
    vector_a: String,
    vector_b: String,
    pipeline: Vec<String>,
    busy: bool,
    context_ready: bool,
    can_compute: bool,
    context_info: String,
    ct_a_info: String,
    ct_b_info: String,
    log: Vec<String>,
    palette_open: bool,
    palette_query: String,
    palette_highlight: usize,
}

impl App {
    fn new() -> Self {
        Self {
            session: Arc::new(actions::Session::default()),
            tab: Tab::Workspace,
            dark: true,
            preset: "Balanced",
            vector_a: "1.0, 2.0, 3.0, 4.0".into(),
            vector_b: "0.5, 1.5, 2.5, 3.5".into(),
            pipeline: Vec::new(),
            busy: false,
            context_ready: false,
            can_compute: false,
            context_info: "(no context yet)".into(),
            ct_a_info: "(not encrypted)".into(),
            ct_b_info: "(not encrypted)".into(),
            log: vec![format!(
                "Start heip-server, then create a CKKS context to begin (server: {}).",
                backend::server_url()
            )],
            palette_open: false,
            palette_query: String::new(),
            palette_highlight: 0,
        }
    }

    fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::Tab(tab) => self.tab = tab,
            Message::Preset(preset) => self.preset = preset,
            Message::VectorA(value) => self.vector_a = value,
            Message::VectorB(value) => self.vector_b = value,
            Message::AddOp(op) => self.pipeline.push(op.to_owned()),
            Message::Command(command) => return self.dispatch(command),
            Message::Finished(result) => {
                self.busy = false;
                self.apply_result(&result);
            }
            Message::PaletteOpen => {
                self.palette_open = true;
                self.palette_query.clear();
                self.palette_highlight = 0;
                return operation::focus(PALETTE_INPUT);
            }
            Message::PaletteClose => self.palette_open = false,
            Message::PaletteQuery(query) => {
                self.palette_query = query;
                self.palette_highlight = 0;
            }
            Message::PaletteMove(delta) => {
                let len = self.palette_matches().len();
                if len > 0 {
                    let next =
                        (self.palette_highlight as i64 + i64::from(delta)).rem_euclid(len as i64);
                    self.palette_highlight = next as usize;
                }
            }
            Message::PaletteSubmit => {
                let chosen = self
                    .palette_matches()
                    .get(self.palette_highlight)
                    .map(|(_, c)| *c);
                self.palette_open = false;
                if let Some(command) = chosen {
                    return self.dispatch(command);
                }
            }
        }
        Task::none()
    }

    fn dispatch(&mut self, command: Command) -> Task<Message> {
        self.palette_open = false;
        match command {
            Command::GoTo(tab) => self.tab = tab,
            Command::ClearPipeline => self.pipeline.clear(),
            Command::ToggleTheme => self.dark = !self.dark,
            Command::ClearLog => self.log.clear(),
            // Palette-run actions go straight to the action even when its
            // button is disabled, so the user gets the same "create a context
            // first"-style error a real click would produce, not silence.
            Command::Run(action) => return self.run(action),
        }
        Task::none()
    }

    fn run(&mut self, action: Action) -> Task<Message> {
        if self.busy {
            return Task::none();
        }
        self.busy = true;
        let session = Arc::clone(&self.session);
        let preset = self.preset;
        let (a, b) = (self.vector_a.clone(), self.vector_b.clone());
        let pipeline = self.pipeline.clone();
        Task::perform(
            async move {
                // ureq is blocking: keep it off the UI thread.
                std::thread::spawn(move || perform(action, &session, preset, &a, &b, &pipeline))
                    .join()
                    .unwrap_or_else(
                        |_| serde_json::json!({"log_lines": ["[error] worker thread panicked"]}),
                    )
            },
            Message::Finished,
        )
    }

    fn apply_result(&mut self, result: &Value) {
        if let Some(lines) = result["log_lines"].as_array() {
            self.log
                .extend(lines.iter().filter_map(Value::as_str).map(str::to_owned));
        }
        if let Some(info) = result["context_info"].as_str() {
            self.context_info = info.to_owned();
        }
        if let Some(ready) = result["context_ready"].as_bool() {
            self.context_ready = ready;
        }
        if let Some(can) = result["can_compute"].as_bool() {
            self.can_compute = can;
        }
        if let Some(info) = result["ct_a_info"].as_str() {
            self.ct_a_info = info.to_owned();
        }
        if let Some(info) = result["ct_b_info"].as_str() {
            self.ct_b_info = info.to_owned();
        }
    }

    fn palette_matches(&self) -> Vec<(&'static str, Command)> {
        let query = self.palette_query.to_lowercase();
        PALETTE_COMMANDS
            .iter()
            .copied()
            .filter(|(label, _)| query.is_empty() || label.to_lowercase().contains(&query))
            .collect()
    }

    fn subscription(&self) -> Subscription<Message> {
        keyboard::listen().filter_map(|event| match event {
            keyboard::Event::KeyPressed { key, modifiers, .. } => match key.as_ref() {
                Key::Character(c)
                    if modifiers.contains(Modifiers::CTRL) && c.eq_ignore_ascii_case("k") =>
                {
                    Some(Message::PaletteOpen)
                }
                Key::Named(keyboard::key::Named::Escape) => Some(Message::PaletteClose),
                Key::Named(keyboard::key::Named::ArrowDown) => Some(Message::PaletteMove(1)),
                Key::Named(keyboard::key::Named::ArrowUp) => Some(Message::PaletteMove(-1)),
                _ => None,
            },
            _ => None,
        })
    }

    fn theme(&self) -> Theme {
        win11::theme(self.dark)
    }

    fn view(&self) -> Element<'_, Message> {
        let tab_button = |label: &'static str, tab: Tab| {
            let b = button(text(label));
            let b = if self.tab == tab {
                b.style(button::primary)
            } else {
                b.style(button::secondary)
            };
            b.on_press(Message::Tab(tab))
        };
        let header = row![
            column![
                text("Axion HEIP").size(28),
                text(format!(
                    "Encrypted computation dashboard · heip-server at {}",
                    backend::server_url()
                ))
                .size(13),
            ]
            .width(Fill),
            button(text(if self.dark { "☀ Light" } else { "🌙 Dark" }))
                .style(button::secondary)
                .on_press(Message::Command(Command::ToggleTheme)),
            button("⌘ Commands (Ctrl+K)")
                .style(button::secondary)
                .on_press(Message::PaletteOpen),
        ]
        .spacing(10)
        .align_y(iced::Center);
        let tabs = row![
            tab_button("Workspace", Tab::Workspace),
            tab_button("PPML Demos", Tab::Ppml),
            tab_button("Pipeline Builder", Tab::Pipeline),
        ]
        .spacing(8);
        let panel = match self.tab {
            Tab::Workspace => self.workspace_view(),
            Tab::Ppml => self.ppml_view(),
            Tab::Pipeline => self.pipeline_view(),
        };
        let log_header = row![
            text(if self.busy {
                "Execution log — working…"
            } else {
                "Execution log"
            })
            .size(18)
            .width(Fill),
            button("Clear")
                .style(button::secondary)
                .on_press(Message::Command(Command::ClearLog)),
        ]
        .align_y(iced::Center);
        let log_lines =
            Column::with_children(self.log.iter().map(|line| log_line(line))).spacing(2);
        let main = container(
            column![
                header,
                tabs,
                scrollable(panel).height(Length::FillPortion(3)),
                log_header,
                container(scrollable(log_lines).anchor_bottom().width(Fill))
                    .padding(10)
                    .height(Length::FillPortion(2))
                    .style(container::bordered_box),
            ]
            .spacing(14)
            .padding(20),
        )
        .width(Fill)
        .height(Fill);

        if self.palette_open {
            stack![main, self.palette_view()].into()
        } else {
            main.into()
        }
    }

    fn action_button(
        &self,
        label: &'static str,
        action: Action,
        enabled: bool,
    ) -> button::Button<'_, Message> {
        button(text(label)).on_press_maybe(
            (enabled && !self.busy).then_some(Message::Command(Command::Run(action))),
        )
    }

    fn workspace_view(&self) -> Element<'_, Message> {
        let presets = PRESETS.iter().fold(row![].spacing(8), |r, &preset| {
            let b = button(text(preset)).on_press(Message::Preset(preset));
            r.push(if self.preset == preset {
                b.style(button::primary)
            } else {
                b.style(button::secondary)
            })
        });
        column![
            section("1 · CKKS context"),
            row![presets, self.action_button("Create Context", Action::CreateContext, true).style(button::success)]
                .spacing(16),
            text(&self.context_info).size(13),
            section("2 · Encrypt vectors"),
            row![
                column![
                    text("Vector A"),
                    text_input("1.0, 2.0, 3.0", &self.vector_a).on_input(Message::VectorA),
                    self.action_button("Encrypt", Action::EncryptA, self.context_ready),
                    text(&self.ct_a_info).size(13),
                ]
                .spacing(6)
                .width(Fill),
                column![
                    text("Vector B"),
                    text_input("4.0, 5.0, 6.0", &self.vector_b).on_input(Message::VectorB),
                    self.action_button("Encrypt", Action::EncryptB, self.context_ready),
                    text(&self.ct_b_info).size(13),
                ]
                .spacing(6)
                .width(Fill),
            ]
            .spacing(16),
            section("3 · Encrypted arithmetic"),
            row![
                self.action_button("Add", Action::Add, self.can_compute),
                self.action_button("Multiply", Action::Multiply, self.can_compute),
                self.action_button("Dot Product", Action::Dot, self.can_compute),
            ]
            .spacing(8),
            section("4 · Benchmark"),
            text("Encrypts A and B fresh, then times add / mul / dot_product with error vs. plaintext.").size(13),
            self.action_button("Run Benchmark Suite", Action::Benchmark, self.context_ready),
        ]
        .spacing(10)
        .into()
    }

    fn ppml_view(&self) -> Element<'_, Message> {
        column![
            section("Privacy-preserving ML"),
            text("The server evaluates each model on encrypted features. In this demo it also holds the secret key, so it can see the plaintext.").size(13),
            card(
                "Linear regression",
                "Encrypted dot product with plaintext weights plus bias.",
                self.action_button("Run Linear Demo", Action::PpmlLinear, true)
            ),
            card(
                "Logistic regression",
                "Sigmoid approximated by a degree-3 polynomial.",
                self.action_button("Run Logistic Demo", Action::PpmlLogistic, true)
            ),
            card(
                "2-layer neural network",
                "dense → sigmoid → dense, entirely under encryption.",
                self.action_button("Run Neural Net Demo", Action::PpmlNeural, true)
            ),
        ]
        .spacing(12)
        .into()
    }

    fn pipeline_view(&self) -> Element<'_, Message> {
        let palette = PIPELINE_OPS
            .iter()
            .fold(row![].spacing(8), |r, &(op, label)| {
                r.push(
                    button(text(label))
                        .style(button::secondary)
                        .on_press_maybe((!self.busy).then_some(Message::AddOp(op))),
                )
            });
        let ops: Element<'_, Message> = if self.pipeline.is_empty() {
            text("(empty — add ops from the palette above)")
                .size(13)
                .into()
        } else {
            text(format!("encrypt → {}", self.pipeline.join(" → "))).into()
        };
        column![
            section("Pipeline builder"),
            text("Chain homomorphic operations on one ciphertext and watch level, depth and error per step.").size(13),
            row![
                palette,
                button("Clear")
                    .style(button::danger)
                    .on_press_maybe((!self.pipeline.is_empty() && !self.busy).then_some(Message::Command(Command::ClearPipeline))),
            ]
            .spacing(16),
            ops,
            self.action_button("Run Pipeline", Action::RunPipeline, !self.pipeline.is_empty()).style(button::success),
        ]
        .spacing(12)
        .into()
    }

    fn palette_view(&self) -> Element<'_, Message> {
        let matches = self.palette_matches();
        let list: Element<'_, Message> =
            if matches.is_empty() {
                text("No matching commands").into()
            } else {
                Column::with_children(matches.into_iter().enumerate().map(
                    |(i, (label, command))| {
                        button(text(label))
                            .width(Fill)
                            .style(if i == self.palette_highlight {
                                button::primary
                            } else {
                                button::text
                            })
                            .on_press(Message::Command(command))
                            .into()
                    },
                ))
                .spacing(2)
                .into()
            };
        let panel = container(
            column![
                text_input("Type a command… (Esc to close)", &self.palette_query)
                    .id(PALETTE_INPUT)
                    .on_input(Message::PaletteQuery)
                    .on_submit(Message::PaletteSubmit),
                scrollable(list).height(Length::Shrink),
            ]
            .spacing(8),
        )
        .padding(12)
        .max_width(520)
        .style(container::bordered_box);
        let backdrop = button(container(panel).center_x(Fill).padding(80))
            .style(|_, _| button::Style {
                background: Some(Color::from_rgba(0.0, 0.0, 0.0, 0.45).into()),
                ..button::Style::default()
            })
            .width(Fill)
            .height(Fill)
            .on_press(Message::PaletteClose);
        backdrop.into()
    }
}

fn section(title: &str) -> Element<'_, Message> {
    text(title).size(20).into()
}

fn card<'a>(
    title: &'a str,
    body: &'a str,
    action: button::Button<'a, Message>,
) -> Element<'a, Message> {
    container(column![text(title).size(17), text(body).size(13), action].spacing(6))
        .padding(12)
        .width(Fill)
        .style(container::bordered_box)
        .into()
}

fn log_line(line: &str) -> Element<'_, Message> {
    let style: fn(&Theme) -> text::Style = if line.starts_with("[error]") {
        text::danger
    } else if line.starts_with("[ok]") {
        text::success
    } else if ["[ppml]", "[benchmark]", "[pipeline]"]
        .iter()
        .any(|p| line.starts_with(p))
    {
        text::primary
    } else {
        text::default
    };
    text(line)
        .size(13)
        .font(iced::Font::MONOSPACE)
        .style(style)
        .into()
}

fn perform(
    action: Action,
    session: &actions::Session,
    preset: &str,
    a: &str,
    b: &str,
    pipeline: &[String],
) -> Value {
    match action {
        Action::CreateContext => actions::create_context(session, preset),
        Action::EncryptA => actions::encrypt_a(session, a),
        Action::EncryptB => actions::encrypt_b(session, b),
        Action::Add => actions::op_add(session),
        Action::Multiply => actions::op_mul(session),
        Action::Dot => actions::op_dot(session),
        Action::Benchmark => actions::run_benchmark(session, a, b),
        Action::PpmlLinear => actions::run_ppml_linear(),
        Action::PpmlLogistic => actions::run_ppml_logistic(),
        Action::PpmlNeural => actions::run_ppml_nn(),
        Action::RunPipeline => actions::run_pipeline(pipeline),
    }
}

fn main() -> iced::Result {
    iced::application(App::new, App::update, App::view)
        .title("Axion HEIP")
        .theme(App::theme)
        .default_font(win11::FONT)
        .subscription(App::subscription)
        .window_size((1100.0, 820.0))
        .run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parse_vector_accepts_whitespace_and_decimals() {
        assert_eq!(
            actions::parse_vector(" 1, 2.5 , -3.25 ").unwrap(),
            vec![1.0, 2.5, -3.25]
        );
    }

    #[test]
    fn parse_vector_rejects_empty_and_non_finite() {
        assert!(actions::parse_vector("").is_err());
        assert!(actions::parse_vector("1, NaN").is_err());
        assert!(actions::parse_vector("inf").is_err());
        assert!(actions::parse_vector("1, abc").is_err());
    }

    #[test]
    fn preset_slug_maps_known_and_default_presets() {
        assert_eq!(backend::preset_slug("FastDemo"), "fast-demo");
        assert_eq!(backend::preset_slug("DeepCircuit"), "deep-circuit");
        assert_eq!(backend::preset_slug("HighSecurity"), "high-security");
        assert_eq!(backend::preset_slug("Balanced"), "balanced");
        assert_eq!(backend::preset_slug("anything-else"), "balanced");
    }

    #[test]
    fn actions_require_context_before_encrypting() {
        let session = actions::Session::default();
        let result = actions::encrypt_a(&session, "1, 2");
        assert!(result["log_lines"][0]
            .as_str()
            .unwrap()
            .starts_with("[error] create a context first"));
        let result = actions::op_add(&session);
        assert!(result["log_lines"][0]
            .as_str()
            .unwrap()
            .contains("encrypt both A and B first"));
        assert!(actions::run_pipeline(&[])["log_lines"][0]
            .as_str()
            .unwrap()
            .contains("pipeline is empty"));
    }

    #[test]
    fn results_update_status_fields_and_log() {
        let mut app = App::new();
        app.busy = true;
        let _ = app.update(Message::Finished(json!({
            "log_lines": ["[ok] context created"],
            "context_info": "ring_dim=16384",
            "context_ready": true,
            "can_compute": false,
            "ct_a_info": "(not encrypted)",
        })));
        assert!(!app.busy);
        assert!(app.context_ready);
        assert_eq!(app.context_info, "ring_dim=16384");
        assert_eq!(app.log.last().unwrap(), "[ok] context created");
    }

    #[test]
    fn pipeline_palette_and_command_palette() {
        let mut app = App::new();
        let _ = app.update(Message::AddOp("mul_self"));
        let _ = app.update(Message::AddOp("rotate1"));
        assert_eq!(app.pipeline, vec!["mul_self", "rotate1"]);
        let _ = app.update(Message::PaletteOpen);
        let _ = app.update(Message::PaletteQuery("clear pipe".into()));
        assert_eq!(app.palette_matches().len(), 1);
        let _ = app.update(Message::PaletteSubmit);
        assert!(app.pipeline.is_empty());
        assert!(!app.palette_open);
        let _ = app.update(Message::Command(Command::GoTo(Tab::Ppml)));
        assert_eq!(app.tab, Tab::Ppml);
    }
}
