use std::time::{Duration, Instant};

/// Accumulates timing for a sequence of labeled steps and renders them as
/// a plain-text report. Not meant to be pretty — this is the CLI's raw
/// output; the dashboard's visualization engine is what renders charts.
pub struct Bench {
    title: String,
    steps: Vec<(String, Duration)>,
}

impl Bench {
    pub fn new(title: &str) -> Self {
        Self {
            title: title.to_string(),
            steps: Vec::new(),
        }
    }

    pub fn time<T, E>(&mut self, label: &str, f: impl FnOnce() -> Result<T, E>) -> Result<T, E> {
        let start = Instant::now();
        let result = f();
        self.steps.push((label.to_string(), start.elapsed()));
        result
    }

    pub fn print_timings(&self) {
        println!("\n=== {} timings ===", self.title);
        let width = self.steps.iter().map(|(l, _)| l.len()).max().unwrap_or(0);
        for (label, dur) in &self.steps {
            println!("{label:width$}  {}", format_duration(*dur), width = width);
        }
    }
}

fn format_duration(d: Duration) -> String {
    let micros = d.as_micros();
    if micros < 1_000 {
        format!("{micros} us")
    } else if micros < 1_000_000 {
        format!("{:.3} ms", micros as f64 / 1_000.0)
    } else {
        format!("{:.3} s", d.as_secs_f64())
    }
}

pub fn print_check(label: &str, ok: bool, detail: &str) {
    let mark = if ok { "OK  " } else { "FAIL" };
    println!("[{mark}] {label}: {detail}");
}
