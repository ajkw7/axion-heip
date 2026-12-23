//! A from-scratch, minimal PDF writer for the benchmark report.
//!
//! Deliberately doesn't pull in a PDF library: the report is plain text
//! laid out on a grid, which the PDF spec supports natively via one of its
//! 14 built-in "standard" fonts (Helvetica here) — no font file to embed,
//! no image/graphics handling, so the whole format fits in ~150 lines of
//! straightforward object/xref bookkeeping.

use std::path::Path;

use crate::error::{BenchError, BenchResult};
use crate::model::BenchReport;

const PAGE_WIDTH: f32 = 612.0; // US Letter, points
const PAGE_HEIGHT: f32 = 792.0;
const MARGIN: f32 = 50.0;
const FONT_SIZE: f32 = 9.0;
const LEADING: f32 = 12.0;
const LINES_PER_PAGE: usize = ((PAGE_HEIGHT - 2.0 * MARGIN) / LEADING) as usize;

pub fn write(report: &BenchReport, path: impl AsRef<Path>) -> BenchResult<()> {
    let bytes = render(report);
    std::fs::write(path, bytes).map_err(BenchError::Io)
}

fn render(report: &BenchReport) -> Vec<u8> {
    let lines = report_lines(report);
    let pages: Vec<&[String]> = lines.chunks(LINES_PER_PAGE).collect();
    let pages: Vec<&[String]> = if pages.is_empty() { vec![&[]] } else { pages };

    let mut w = PdfWriter::new();
    let catalog_id = 1;
    let pages_id = 2;
    let font_id = 3;
    w.reserve(3); // catalog, pages, font

    let mut page_ids = Vec::with_capacity(pages.len());
    let mut content_ids = Vec::with_capacity(pages.len());
    for _ in &pages {
        page_ids.push(w.reserve(1));
        content_ids.push(w.reserve(1));
    }

    w.set_object(
        catalog_id,
        format!("<< /Type /Catalog /Pages {pages_id} 0 R >>"),
    );
    let kids: String = page_ids.iter().map(|id| format!("{id} 0 R ")).collect();
    w.set_object(
        pages_id,
        format!("<< /Type /Pages /Kids [ {kids}] /Count {} >>", pages.len()),
    );
    w.set_object(
        font_id,
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
    );

    for (i, page_lines) in pages.iter().enumerate() {
        let page_id = page_ids[i];
        let content_id = content_ids[i];
        w.set_object(
            page_id,
            format!(
                "<< /Type /Page /Parent {pages_id} 0 R /Resources << /Font << /F1 {font_id} 0 R >> >> \
                 /MediaBox [0 0 {PAGE_WIDTH} {PAGE_HEIGHT}] /Contents {content_id} 0 R >>"
            ),
        );
        w.set_stream(content_id, page_content(page_lines));
    }

    w.finish(catalog_id)
}

fn report_lines(report: &BenchReport) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push("HEIP Benchmark Report".to_string());
    lines.push(format!(
        "generated_at_ms={}  heip_version={}  samples={}",
        report.generated_at_ms,
        report.heip_version,
        report.samples.len()
    ));
    lines.push(String::new());

    lines.push("== Methodology & Reproducibility ==".to_string());
    lines.push(format!(
        "Environment: os={} arch={} cpu_count={} heip_version={}",
        report.environment.os,
        report.environment.arch,
        report.environment.cpu_count,
        report.environment.heip_version
    ));
    let schemes: std::collections::BTreeSet<&str> =
        report.samples.iter().map(|s| s.scheme.as_str()).collect();
    let presets: std::collections::BTreeSet<&str> =
        report.samples.iter().map(|s| s.preset.as_str()).collect();
    let vector_lens: std::collections::BTreeSet<usize> =
        report.samples.iter().map(|s| s.vector_len).collect();
    let iterations: std::collections::BTreeSet<u32> =
        report.samples.iter().map(|s| s.iterations).collect();
    lines.push(format!(
        "Workload: scheme(s)={:?} preset(s)={:?} vector_lens={:?} iterations/sample={:?}",
        schemes, presets, vector_lens, iterations
    ));
    let security: std::collections::BTreeSet<u32> =
        report.samples.iter().map(|s| s.security_bits).collect();
    lines.push(format!("Cryptographic parameters per sample: ring_dimension, mult_depth, security_bits={security:?} (see table below, per row)"));
    lines.push(
        "Security assumptions: security_bits reflects OpenFHE's own RLWE hardness estimate for the \
         chosen ring dimension/modulus chain (IND-CPA). CKKS results are approximate by design; BFV/BGV \
         are exact. This report does not model implementation-level or side-channel security — see \
         `heip_advisor::security_lab` / `heip_analysis::side_channel` for that.".to_string(),
    );
    lines.push(
        "Statistical methodology: each row is a MEAN over `iterations` repeated runs, not a full \
         distribution — no percentiles, confidence intervals, or outlier detection are computed here. \
         For that, re-run the specific scheme/preset/vector_len via `heip_bench::stats::run_op_stats`, \
         which reports mean/median/stddev/p95/95%-CI/outlier count from many independent trials.".to_string(),
    );
    lines.push(String::new());

    lines.push("== Raw Measurements ==".to_string());
    lines.push(
        "scheme    preset         n     enc      dec      add      mul      rot      dot      \
         throughput   ct_size   mem       cpu"
            .to_string(),
    );
    for s in &report.samples {
        lines.push(format!(
            "{:<9} {:<14} {:<5} {:<8} {:<8} {:<8} {:<8} {:<8} {:<8} {:<12} {:<9} {:<9} {:.1}%",
            s.scheme,
            s.preset,
            s.vector_len,
            fmt_ns(s.encrypt_time_ns),
            fmt_ns(s.decrypt_time_ns),
            fmt_ns(s.add_time_ns),
            fmt_ns(s.mul_time_ns),
            fmt_ns(s.rotate_time_ns),
            fmt_ns(s.dot_product_time_ns),
            format!("{:.1}/s", s.throughput_ops_per_sec),
            fmt_bytes(s.ciphertext_size_bytes as u64),
            fmt_bytes(s.memory_rss_bytes),
            s.cpu_percent,
        ));
    }
    lines
}

fn fmt_ns(ns: u64) -> String {
    if ns < 1_000 {
        format!("{ns}ns")
    } else if ns < 1_000_000 {
        format!("{:.1}us", ns as f64 / 1_000.0)
    } else {
        format!("{:.1}ms", ns as f64 / 1_000_000.0)
    }
}

fn fmt_bytes(bytes: u64) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn page_content(lines: &[String]) -> Vec<u8> {
    let mut s = String::new();
    s.push_str(&format!(
        "BT /F1 {FONT_SIZE} Tf {LEADING} TL {MARGIN} {} Td\n",
        PAGE_HEIGHT - MARGIN
    ));
    for (i, line) in lines.iter().enumerate() {
        if i > 0 {
            s.push_str("T*\n");
        }
        s.push('(');
        s.push_str(&escape(line));
        s.push_str(") Tj\n");
    }
    s.push_str("ET");
    s.into_bytes()
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\\' => out.push_str("\\\\"),
            c if c.is_ascii() => out.push(c),
            _ => out.push('?'), // standard fonts only cover ASCII/Latin-1
        }
    }
    out
}

/// Tracks PDF object bodies by object number so cross-references (`N 0 R`)
/// can be resolved before every object's final byte offset is known.
struct PdfWriter {
    next_id: u32,
    objects: Vec<Option<Vec<u8>>>,
}

impl PdfWriter {
    fn new() -> Self {
        Self {
            next_id: 1,
            objects: vec![None],
        } // index 0 unused (object numbers start at 1)
    }

    /// Reserves `n` sequential object ids, returning the first.
    fn reserve(&mut self, n: u32) -> u32 {
        let id = self.next_id;
        self.next_id += n;
        while (self.objects.len() as u32) < self.next_id {
            self.objects.push(None);
        }
        id
    }

    fn set_object(&mut self, id: u32, dict: String) {
        let body = format!("{id} 0 obj\n{dict}\nendobj\n");
        self.objects[id as usize] = Some(body.into_bytes());
    }

    fn set_stream(&mut self, id: u32, data: Vec<u8>) {
        let mut body = format!("{id} 0 obj\n<< /Length {} >>\nstream\n", data.len()).into_bytes();
        body.extend_from_slice(&data);
        body.extend_from_slice(b"\nendstream\nendobj\n");
        self.objects[id as usize] = Some(body);
    }

    fn finish(self, root_id: u32) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");

        let mut offsets = vec![0u64; self.objects.len()];
        for (id, obj) in self.objects.iter().enumerate() {
            let Some(body) = obj else { continue };
            offsets[id] = out.len() as u64;
            out.extend_from_slice(body);
        }

        let xref_offset = out.len();
        out.extend_from_slice(format!("xref\n0 {}\n", self.objects.len()).as_bytes());
        out.extend_from_slice(b"0000000000 65535 f \n");
        for off in &offsets[1..] {
            out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
        }
        out.extend_from_slice(
            format!(
                "trailer\n<< /Size {} /Root {root_id} 0 R >>\nstartxref\n{xref_offset}\n%%EOF",
                self.objects.len()
            )
            .as_bytes(),
        );
        out
    }
}
