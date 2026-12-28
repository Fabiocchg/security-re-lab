#![forbid(unsafe_code)]

use rust_gate::{scan, Report, Verdict};
use std::ffi::OsString;
use std::io::{self, Write};
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "\
Usage: rust-gate [--json] [--summary-only] <file-or-directory>
       rust-gate --help

Read-only, offline checks for a local skill. Use a stable directory without
concurrent writers. Use a direct path without symlinks or parent components.
Scans up to 500 files through 8 directory levels below the root. Truncated
scans block. Empty scans and files over 1 MiB return ERROR. Links are
never followed. Entries named fin-* are skipped. Locations are anonymous
entry numbers assigned in sorted traversal order.
A pass cannot guarantee safety.

  --json          Print one deterministic JSON report
  --summary-only  Omit individual findings and keep the verdict and counts
  -h, --help      Print this help

Exit codes: 0 PASS, 2 REVIEW, 3 BLOCK, 4 ERROR";

fn render(report: &Report, json: bool, summary: bool) -> (Verdict, String) {
    let verdict = report.verdict();
    let status = verdict.name();
    let files = report.files_scanned;
    let count = report.findings.len();
    let skipped = report
        .findings
        .iter()
        .any(|f| f.rule == "finance_scope_skipped");
    const NOTICE: &str = "finance scope: skipped, not checked";
    if !json {
        let mut table = format!("VERDICT: {status} (files={files}, findings={count})");
        if skipped {
            table.push('\n');
            table.push_str(NOTICE);
        }
        if !summary && count > 0 {
            table.push_str(&format!("\n{:<24} {:>7}  FILE", "RULE", "LINE"));
            for f in &report.findings {
                let line = f.line.map_or_else(|| "-".into(), |n| n.to_string());
                table.push_str(&format!("\n{:<24} {:>7}  {}", f.rule, line, f.path));
            }
        }
        return (verdict, table);
    }

    // Only constants and anonymous entry numbers reach the renderer.
    let first = report
        .findings
        .iter()
        .find(|f| f.severity == verdict)
        .map(|f| format!(r#""FIRST_FAIL":"{}","#, f.rule.to_ascii_uppercase()))
        .unwrap_or_default();
    let mut rows = String::new();
    if !summary {
        rows.push_str(r#""findings":["#);
        for (i, f) in report.findings.iter().enumerate() {
            if i != 0 {
                rows.push(',');
            }
            let line = f.line.map_or_else(|| "null".into(), |n| n.to_string());
            rows.push_str(&format!(
                r#"{{"line":{line},"path":"{}","rule":"{}"}}"#,
                f.path, f.rule
            ));
        }
        rows.push_str("],");
        if skipped {
            rows.push_str(&format!(r#""notice":"{NOTICE}","#));
        }
    }
    (
        verdict,
        format!(
            r#"{{{first}"exit_code":{},"files_scanned":{files},"finding_count":{count},{rows}"status":"{status}","verdict":"{status}"}}"#,
            verdict as u8
        ),
    )
}

fn error(json: bool, code: &'static str) -> (Verdict, String) {
    let message = if json {
        format!(r#"{{"FIRST_FAIL":"{code}","exit_code":4,"status":"ERROR","verdict":"ERROR"}}"#)
    } else {
        format!("ERROR: {code}")
    };
    (Verdict::Error, message)
}

fn run(args: &[OsString], json: bool) -> (Verdict, String) {
    if matches!(args, [arg] if arg == "--help" || arg == "-h") {
        return (Verdict::Pass, HELP.into());
    }
    let mut target = None;
    let mut seen_json = false;
    let mut summary = false;
    for arg in args {
        if arg == "--json" && !seen_json {
            seen_json = true;
        } else if arg == "--summary-only" && !summary {
            summary = true;
        } else if target.is_none() && !arg.is_empty() && !arg.as_encoded_bytes().starts_with(b"-") {
            target = Some(arg);
        } else {
            return error(json, "USAGE");
        }
    }
    let Some(target) = target else {
        return error(json, "USAGE");
    };
    match scan(Path::new(target)) {
        Ok(report) => render(&report, json, summary),
        Err(_) => error(json, "IO"),
    }
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let json = args.iter().any(|arg| arg == "--json");
    let (verdict, output) =
        std::panic::catch_unwind(|| run(&args, json)).unwrap_or_else(|_| error(json, "INTERNAL"));
    let mut out = io::stdout().lock();
    if writeln!(out, "{output}").and_then(|_| out.flush()).is_err() {
        return ExitCode::from(Verdict::Error as u8);
    }
    ExitCode::from(verdict as u8)
}
