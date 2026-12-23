//! Passive SKILL.md linter. The only output derived from input is a list of fixed codes.
use std::env;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::ExitCode;

const HELP: &str = "Usage: skill-forge [--json] SKILL.md|-
Read one regular SKILL.md in a trusted directory or use - for stdin.
UTF-8, at most 256 KiB. No commands or referenced paths are followed.

---
name: check-index
description: Check the sample index.
---
## Write scope
- `out/index.json`
## Verification
Run the offline checks and stop on failure.

Use only name (lowercase slug, 1-64) and description (one line, 1-1024).
Declare None or 1-16 distinct relative files with extensions, 240 bytes each.
Use ASCII letters, digits, underscores, dots and hyphens. No hidden paths.
Start a verification line with Run, Check, Verify, Test, Assert, Confirm,
Compare, Validate or Ensure and say what to check. Avoid secrets and home paths.
JSON exits with 0 for PASS, 1 for FAIL or 2 for ERROR. Issues are fixed codes.";

const LIMIT: usize = 256 * 1024;
const PLACEHOLDERS: &[&str] = &[
    "", "todo", "tbd", "none", "n/a", "null", "true", "false", "skip", "nothing", "later",
];

fn scalar(value: &str) -> Option<&str> {
    let value = value.trim();
    let first = value.chars().next()?;
    if matches!(first, '\'' | '"') {
        let inner = value.strip_prefix(first)?.strip_suffix(first)?;
        return (inner == inner.trim() && !inner.contains([first, '\\'])).then_some(inner);
    }
    if "#[]{}!&*|>@`%~-?,:".contains(first)
        || value.ends_with(':')
        || value.contains(": ")
        || value.contains(" #")
    {
        return None;
    }
    Some(value)
}

fn valid_header(lines: &[&str]) -> bool {
    let (mut name, mut description) = ("", "");
    for line in lines {
        let Some((key, raw)) = line.split_once(": ") else {
            return false;
        };
        let Some(value) = scalar(raw) else {
            return false;
        };
        match key {
            "name" => name = value,
            "description" => description = value,
            _ => return false,
        }
    }
    lines.len() == 2
        && name.len() <= 64
        && name.starts_with(|c: char| c.is_ascii_lowercase())
        && name.split('-').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        })
        && !PLACEHOLDERS.contains(&name)
        && description.chars().count() <= 1024
        && description.chars().any(char::is_alphabetic)
        && !PLACEHOLDERS.contains(
            &description
                .to_ascii_lowercase()
                .trim_matches([' ', '.', '!', '…']),
        )
}

fn bounded(entries: &[String]) -> bool {
    if entries.len() == 1 && matches!(entries[0].as_str(), "none" | "- none") {
        return true;
    }
    if !(1..=16).contains(&entries.len()) {
        return false;
    }
    let mut seen = Vec::new();
    for line in entries {
        let Some(path) = line.strip_prefix("- ").map(str::trim) else {
            return false;
        };
        let path = path
            .strip_prefix('`')
            .and_then(|p| p.strip_suffix('`'))
            .unwrap_or(path);
        if path.len() > 240
            || seen.contains(&path)
            || !path.rsplit('/').next().is_some_and(|p| p.contains('.'))
            || !path.split('/').all(|part| {
                !part.is_empty()
                    && !part.starts_with(['.', '-'])
                    && !part.ends_with('.')
                    && part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            })
        {
            return false;
        }
        seen.push(path);
    }
    true
}

fn check_line(line: &str) -> bool {
    let Some((action, target)) = line.strip_prefix("- ").unwrap_or(line).split_once(' ') else {
        return false;
    };
    let target = target.trim_matches([' ', '.', '!', '`', '…']);
    matches!(
        action,
        "run"
            | "check"
            | "verify"
            | "test"
            | "assert"
            | "confirm"
            | "compare"
            | "validate"
            | "ensure"
    ) && !PLACEHOLDERS.contains(&target)
        && target.chars().any(char::is_alphanumeric)
}

fn uncomment(mut raw: &str, hidden: &mut bool) -> String {
    let mut visible = String::new();
    loop {
        let marker = if *hidden { "-->" } else { "<!--" };
        let Some((before, after)) = raw.split_once(marker) else {
            if !*hidden {
                visible.push_str(raw);
            }
            return visible;
        };
        if !*hidden {
            visible.push_str(before);
            visible.push(' ');
        }
        *hidden = !*hidden;
        raw = after;
    }
}

fn sections<'a>(lines: impl Iterator<Item = &'a str>) -> (bool, bool) {
    enum Section {
        Other,
        Scope,
        Gate,
    }
    let mut section = Section::Other;
    let (mut scopes, mut gates) = (0, 0);
    let mut entries = Vec::new();
    let mut checked = false;
    let mut fence = String::new();
    let mut comment = false;
    for raw in lines {
        let line = raw.trim();
        if !fence.is_empty() {
            if line.starts_with(&fence) && line.bytes().all(|b| b == fence.as_bytes()[0]) {
                fence.clear();
            }
            continue;
        }
        let cleaned;
        let raw = if comment || line.contains("<!--") {
            cleaned = uncomment(raw, &mut comment);
            cleaned.as_str()
        } else {
            raw
        };
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if raw.starts_with("    ") || raw.starts_with('\t') {
            if matches!(section, Section::Scope) {
                entries.push(raw.to_owned());
            }
            continue;
        }
        if line.starts_with("```") || line.starts_with("~~~") {
            let width = line
                .bytes()
                .take_while(|&b| b == line.as_bytes()[0])
                .count();
            fence.push_str(&line[..width]);
            continue;
        }
        match line {
            "## write scope" => {
                scopes += 1;
                section = Section::Scope;
            }
            "## verification" | "## verification gate" => {
                gates += 1;
                section = Section::Gate;
            }
            _ if line.starts_with("# ") || line.starts_with("## ") => section = Section::Other,
            _ => match section {
                Section::Scope => entries.push(line.to_owned()),
                Section::Gate => checked |= check_line(line),
                Section::Other => {}
            },
        }
    }
    (scopes == 1 && bounded(&entries), gates == 1 && checked)
}

fn assignment(left: &str, right: &str) -> bool {
    const KEYS: &[&str] = &[
        "apikey",
        "api_key",
        "api-key",
        "api key",
        "accesskey",
        "access_key",
        "access-key",
        "access key",
        "privatekey",
        "private_key",
        "private-key",
        "private key",
        "token",
        "password",
        "passwd",
        "secret",
    ];
    let key = left.trim_end_matches([' ', '\t']);
    let key = key.strip_suffix(['\'', '"']).unwrap_or(key);
    let value = right.trim_start_matches([' ', '\t']);
    let value = value
        .strip_prefix(['\'', '"'])
        .unwrap_or(value)
        .trim_start_matches([' ', '\t']);
    !value.is_empty()
        && !value.starts_with(['\'', '"', ' ', '\t', '\n', '\r', '\x0b', '\x0c'])
        && KEYS.iter().any(|k| key.ends_with(k))
}

fn has_secret(text: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "sk-",
        "xoxb-",
        "xoxa-",
        "xoxp-",
        "xoxr-",
        "xoxs-",
    ];
    for (i, c) in text.char_indices() {
        let rest = &text[i..];
        if matches!(c, ':' | '=') && assignment(&text[..i], &rest[1..]) {
            return true;
        }
        if let Some(label) = rest.strip_prefix("-----begin ") {
            let end = label
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b' ')
                .count();
            if label[..end].ends_with("private key") && label[end..].starts_with("-----") {
                return true;
            }
        }
        if i > 0 {
            let prev = text.as_bytes()[i - 1];
            if prev.is_ascii_alphanumeric() || prev == b'_' {
                continue;
            }
        }
        if rest.starts_with("akia") || rest.starts_with("asia") {
            if rest
                .as_bytes()
                .get(4..20)
                .is_some_and(|s| s.iter().all(u8::is_ascii_alphanumeric))
            {
                return true;
            }
        }
        if let Some(value) = rest.strip_prefix("bearer") {
            if value.starts_with([' ', '\t'])
                && value
                    .trim_start_matches([' ', '\t'])
                    .as_bytes()
                    .get(..8)
                    .is_some_and(|s| {
                        s.iter()
                            .all(|b| b.is_ascii_alphanumeric() || b"_./+=-".contains(b))
                    })
            {
                return true;
            }
        }
        if matches!(c, 'g' | 's' | 'x')
            && PREFIXES.iter().any(|prefix| {
                rest.strip_prefix(prefix)
                    .and_then(|v| v.as_bytes().get(..16))
                    .is_some_and(|s| {
                        s.iter()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b))
                    })
            })
        {
            return true;
        }
    }
    false
}

fn lint(text: &str) -> Vec<&'static str> {
    let lines: Vec<_> = text.split('\n').collect();
    let end = lines
        .iter()
        .enumerate()
        .skip(1)
        .find(|(_, line)| **line == "---");
    let (valid, start) = match end {
        Some((i, _)) if lines[0] == "---" => (valid_header(&lines[1..i]), i + 1),
        _ => (false, 0),
    };
    let lower = text.to_ascii_lowercase();
    let (scope, gate) = sections(lower.split('\n').skip(start));
    let paths = lower.replace('\\', "/");
    let homes = [
        concat!("/", "users/"),
        concat!("/", "home/"),
        "/root/",
        "~/",
        "$home/",
        "${home}/",
        "%userprofile%/",
    ];
    let mut issues = Vec::new();
    if !valid {
        issues.push("FRONTMATTER");
    }
    if !scope {
        issues.push("WRITE_SCOPE");
    }
    if has_secret(&lower) {
        issues.push("SECRET");
    }
    if homes.iter().any(|p| paths.contains(p)) {
        issues.push("HOME_PATH");
    }
    if !gate {
        issues.push("VERIFICATION");
    }
    issues
}

fn read_bounded(input: impl Read) -> Result<String, &'static str> {
    let mut data = Vec::new();
    input
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut data)
        .map_err(|_| "INPUT")?;
    if data.len() > LIMIT {
        return Err("TOO_LARGE");
    }
    let text = String::from_utf8(data)
        .map_err(|_| "INVALID_TEXT")?
        .replace("\r\n", "\n");
    if text
        .bytes()
        .any(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\t'))
    {
        return Err("INVALID_TEXT");
    }
    Ok(text)
}

fn read_document(source: &OsStr) -> Result<String, &'static str> {
    if source == "-" {
        return read_bounded(io::stdin().lock());
    }
    let path = Path::new(source);
    if path.file_name() != Some(OsStr::new("SKILL.md")) {
        return Err("INPUT");
    }
    let before = fs::symlink_metadata(path).map_err(|_| "INPUT")?;
    if !before.is_file() || before.nlink() != 1 {
        return Err("INPUT");
    }
    let file = File::open(path).map_err(|_| "INPUT")?;
    let after = file.metadata().map_err(|_| "INPUT")?;
    if before.dev() != after.dev() || before.ino() != after.ino() {
        return Err("INPUT");
    }
    read_bounded(file)
}

fn report(status: &'static str, issues: &[&'static str], code: u8) -> ExitCode {
    // Both arguments are fixed ASCII codes. No user text enters the JSON.
    let codes = issues
        .iter()
        .map(|s| format!("\"{s}\""))
        .collect::<Vec<_>>()
        .join(",");
    println!("{{\"status\":\"{status}\",\"issues\":[{codes}]}}");
    ExitCode::from(code)
}

fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len() == 1 && (args[0] == "-h" || args[0] == "--help") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    let skip = usize::from(args.first().is_some_and(|s| s == "--json"));
    let [source] = &args[skip..] else {
        return report("ERROR", &["USAGE"], 2);
    };
    if source != "-" && source.to_string_lossy().starts_with('-') {
        return report("ERROR", &["USAGE"], 2);
    }
    let text = match read_document(source) {
        Ok(text) => text,
        Err(code) => return report("ERROR", &[code], 2),
    };
    let issues = lint(&text);
    if issues.is_empty() {
        report("PASS", &[], 0)
    } else {
        report("FAIL", &issues, 1)
    }
}
