//! Offline pre-install checks for local files and skill directories.
//! Use a stable local tree without concurrent writers. No content is executed.
#![forbid(unsafe_code)]

mod unicode;
mod urls;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::{self, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

const MAX_BYTES: u64 = 1 << 20;
const MAX_FILES: usize = 500;
const MAX_DEPTH: usize = 8;
// Bound directory-only trees too, without charging directories as files.
const MAX_ENTRIES: usize = MAX_FILES * (MAX_DEPTH + 1);
const MAX_LINK_HOPS: usize = 40;
const MAX_FINDINGS: usize = 4096;
const CODE_SUFFIXES: &[&str] = &[
    "sh", "bash", "zsh", "ksh", "fish", "py", "js", "ts", "mjs", "cjs", "jsx", "tsx", "rb", "pl",
    "php", "lua", "ps1", "psm1", "bat", "cmd", "vbs", "rs", "go", "java", "c", "cpp", "cs",
    "swift", "pyw", "mts", "cts",
];

// O_NOFOLLOW_ANY on Darwin, O_NOFOLLOW on Linux, plus O_NONBLOCK for both.
#[cfg(target_os = "macos")]
const READ_FLAGS: i32 = 0x20000000 | 0x0004;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const READ_FLAGS: i32 = 0x20000 | 0x800;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const READ_FLAGS: i32 = 0x8000 | 0x800;
#[cfg(not(any(
    target_os = "macos",
    all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )
)))]
compile_error!("Verify no-follow and nonblocking open flags before enabling this target");

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
#[repr(u8)]
pub enum Verdict {
    Pass = 0,
    Review = 2,
    Block = 3,
    Error = 4,
}

use Verdict::{Block, Review};

impl Verdict {
    pub fn name(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Review => "REVIEW",
            Block => "BLOCK",
            Self::Error => "ERROR",
        }
    }
}

#[derive(Debug)]
pub struct Finding {
    /// Opaque position in the sorted traversal, never a caller-supplied name.
    pub path: String,
    pub rule: &'static str,
    /// One-based for content, absent for filesystem findings.
    pub line: Option<usize>,
    pub severity: Verdict,
}

#[derive(Default, Debug)]
pub struct Report {
    pub files_scanned: usize,
    pub findings: Vec<Finding>,
}

impl Report {
    pub fn verdict(&self) -> Verdict {
        self.findings
            .iter()
            .map(|f| f.severity)
            .max()
            .unwrap_or(Verdict::Pass)
    }

    fn add(&mut self, path: &str, line: Option<usize>, rule: &'static str, severity: Verdict) {
        match self.findings.len() {
            n if n < MAX_FINDINGS => self.findings.push(Finding {
                path: path.into(),
                rule,
                line,
                severity,
            }),
            MAX_FINDINGS => self.findings.push(Finding {
                path: ".".into(),
                rule: "finding_limit",
                line: None,
                severity: Block.max(severity),
            }),
            _ => {
                let limit = &mut self.findings[MAX_FINDINGS];
                limit.severity = limit.severity.max(severity);
            }
        }
    }
}

fn excluded(name: &OsStr) -> bool {
    name.as_encoded_bytes()
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"fin-"))
}

fn escapes(path: &Path, mut depth: usize) -> bool {
    for part in path.components() {
        match part {
            Component::Normal(_) => depth += 1,
            Component::CurDir => (),
            Component::ParentDir if depth > 0 => depth -= 1,
            _ => return true,
        }
    }
    false
}

#[derive(Default)]
struct Walk {
    entries: usize,
    visited: usize,
    files: usize,
    links: BTreeMap<PathBuf, (PathBuf, String)>,
    urls: urls::Urls,
    skipped: bool,
}

// Expand only links already observed by the walk, never a destination on disk.
// Process ".." after the preceding link, which may have changed the depth.
fn link_rule(
    root: &Path,
    link: &Path,
    links: &BTreeMap<PathBuf, (PathBuf, String)>,
) -> (&'static str, Verdict) {
    let mut resolved = PathBuf::new();
    let mut stack = vec![(Path::new(""), link.components())];
    let mut hops = 0;
    while let Some((_, parts)) = stack.last_mut() {
        match parts.next() {
            None => {
                stack.pop();
            }
            Some(Component::CurDir) => (),
            Some(Component::ParentDir) if resolved.pop() => (),
            Some(Component::Normal(name)) => {
                resolved.push(name);
                let Some((path, (dest, _))) = links.get_key_value(&resolved) else {
                    continue;
                };
                if stack.iter().any(|(active, _)| *active == path) {
                    return ("symlink_loop", Review);
                }
                hops += 1;
                if hops > MAX_LINK_HOPS {
                    return ("symlink_limit", Review);
                }
                let tail = if dest.is_absolute() {
                    let Ok(tail) = dest.strip_prefix(root) else {
                        return ("symlink_escape", Block);
                    };
                    resolved.clear();
                    tail
                } else {
                    resolved.pop();
                    dest.as_path()
                };
                stack.push((path, tail.components()));
            }
            _ => return ("symlink_escape", Block),
        }
    }
    if link.starts_with(resolved) {
        ("symlink_loop", Review)
    } else {
        ("internal_symlink", Review)
    }
}

fn same_file(a: &Metadata, b: &Metadata) -> bool {
    b.is_file()
        && b.nlink() == 1
        && a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}

fn read_file(path: &Path, before: &Metadata) -> io::Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(READ_FLAGS)
        .open(path)?;
    if !same_file(before, &file.metadata()?) {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::with_capacity(before.len() as usize);
    (&file).take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 != before.len()
        || !same_file(before, &file.metadata()?)
        || !same_file(before, &fs::symlink_metadata(path)?)
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

/// Check the requested path one component at a time, including the target itself.
/// Links are inspected lexically, never resolved. Any incomplete read fails closed.
pub fn scan(target: &Path) -> io::Result<Report> {
    let mut report = Report::default();
    // Check the whole lexical path first, including the cwd for relative input.
    // Never stat, open or resolve an excluded name.
    let absolute = std::path::absolute(target)?;
    if absolute.iter().any(excluded) {
        report.add(".", None, "finance_scope_skipped", Review);
        report.add(".", None, "no_data", Verdict::Error);
        return Ok(report);
    }
    if target.components().any(|c| c == Component::ParentDir) {
        report.add(".", None, "path_escape", Block);
        return Ok(report);
    }
    let mut root = PathBuf::new();
    for part in target.components() {
        root.push(part);
        if fs::symlink_metadata(&root)?.is_symlink() {
            report.add(".", None, "symlink_escape", Block);
            return Ok(report);
        }
    }
    let mut walk = Walk::default();
    visit(&root, Path::new(""), 0, &mut walk, &mut report)?;
    for (link, (_, display)) in &walk.links {
        let (rule, severity) = link_rule(&absolute, link, &walk.links);
        report.add(display, None, rule, severity);
    }
    walk.urls.finish(&mut report);
    if walk.skipped {
        report.add(".", None, "finance_scope_skipped", Review);
    }
    // Preserve explicit filesystem denials (e.g. an escaping link).
    if report.files_scanned == 0 && report.verdict() < Block {
        report.add(".", None, "no_data", Verdict::Error);
    }
    report
        .findings
        .sort_by(|a, b| (&a.path, a.rule, a.line).cmp(&(&b.path, b.rule, b.line)));
    Ok(report)
}

fn visit(
    path: &Path,
    rel: &Path,
    depth: usize,
    walk: &mut Walk,
    report: &mut Report,
) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    let name = path.file_name().unwrap_or_default();
    let display = if depth == 0 && meta.is_dir() {
        ".".to_owned()
    } else {
        walk.visited += 1;
        format!("entry-{:04}", walk.visited)
    };
    let parent_depth = depth.saturating_sub(1);
    if meta.is_symlink() {
        if depth == 0 {
            report.add(&display, None, "symlink_escape", Block);
        } else {
            walk.links
                .insert(rel.to_owned(), (fs::read_link(path)?, display));
        }
    } else if matches!(name.to_str(), Some(".ssh" | ".aws" | ".env"))
        || name.as_encoded_bytes().starts_with(b".env.")
    {
        report.add(&display, None, "credential_path", Block);
    } else if meta.is_dir() {
        if depth > 0 && name.eq_ignore_ascii_case("node_modules") {
            report.add(&display, None, "bundled_node_modules", Block);
        }
        if depth > MAX_DEPTH {
            report.add(&display, None, "depth_limit", Block);
            return Ok(());
        }
        // ponytail: stable std read_dir is path-based. Require a quiescent tree
        // until descriptor-relative directory iteration is available in std.
        let remaining = MAX_ENTRIES - walk.entries;
        let mut children = fs::read_dir(path)?
            .take(remaining + 1)
            .map(|entry| entry.map(|e| e.file_name()))
            .collect::<io::Result<Vec<_>>>()?;
        if children.len() > remaining {
            walk.entries = MAX_ENTRIES;
            report.add(&display, None, "entry_limit", Block);
            return Ok(());
        }
        walk.entries += children.len();
        children.sort();
        for child in children {
            if excluded(&child) {
                walk.skipped = true;
                continue;
            }
            visit(
                &path.join(&child),
                &rel.join(child),
                depth + 1,
                walk,
                report,
            )?;
        }
    } else if !meta.is_file() {
        report.add(&display, None, "special_file", Block);
    } else if meta.nlink() != 1 {
        report.add(&display, None, "hard_link", Block);
    } else {
        walk.files += 1;
        if walk.files > MAX_FILES {
            if walk.files == MAX_FILES + 1 {
                report.add(&display, None, "file_limit", Block);
            }
            return Ok(());
        }
        if meta.len() > MAX_BYTES {
            report.add(&display, None, "oversized_file", Verdict::Error);
            return Ok(());
        }
        let bytes = read_file(path, &meta)?;
        let text = String::from_utf8_lossy(&bytes);
        if matches!(text, std::borrow::Cow::Owned(_)) || bytes.contains(&0) {
            report.add(&display, None, "binary_file", Review);
        }
        // Same test as the Python gate: a script by suffix, hidden name, shebang or mode.
        let suffix = Path::new(name)
            .extension()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let code = CODE_SUFFIXES.iter().any(|known| suffix == *known)
            || name.as_encoded_bytes().starts_with(b".")
            || text.starts_with("#!")
            || meta.mode() & 0o111 != 0;
        inspect_bytes(&bytes, &suffix, &display, report);
        let folded = unicode::fold(&text);
        walk.urls.record(&folded, name, &display, code, report);
        inspect(&folded, &display, parent_depth, code, report);
        report.files_scanned += 1;
    }
    Ok(())
}

// Inspect raw bytes before lossy UTF-8 conversion. Never unpack an archive
// or load the bytecode. The text pass still checks any executable preamble.
fn inspect_bytes(data: &[u8], suffix: &OsStr, path: &str, report: &mut Report) {
    if data.windows(4).any(|w| {
        matches!(
            w,
            [b'P', b'K', 3, 4]
                | [b'P', b'K', 5, 6]
                | [b'P', b'K', 7, 8]
                | [b'P', b'K', 1, 2]
                | [b'P', b'K', 6, 6 | 7]
                | [b'P', b'K', 5, 5]
        )
    }) {
        report.add(path, None, "zip_archive", Review);
    }
    let compressed: &[&[u8]] = &[
        b"\x1f\x8b",
        b"BZh",
        b"\xfd7zXZ\0",
        b"7z\xbc\xaf'\x1c",
        b"\x28\xb5\x2f\xfd",
    ];
    if data
        .windows(6)
        .any(|w| &w[..5] == b"ustar" && matches!(w[5], 0 | b' '))
        || data.ends_with(b"ustar")
        || compressed.iter().any(|magic| data.starts_with(magic))
    {
        report.add(path, None, "unsupported_archive", Block);
    }

    // CPython magic ends in CRLF. A marshalled code object at byte 16
    // also covers versions outside the known interpreter number ranges.
    let magic = matches!(data, [lo, hi, 13, 10, ..]
        if matches!(u16::from_le_bytes([*lo, *hi]), 3000..=4999 | 60000..=62999)
        || matches!(data.get(16), Some(0x63 | 0xe3)));
    if magic || suffix == "pyc" || suffix == "pyo" {
        report.add(path, None, "compiled_bytecode", Review);
        if data.get(4..8) == Some(&1u32.to_le_bytes()) {
            report.add(path, None, "unchecked_pyc", Block);
        }
        if data.windows(6).any(|w| {
            matches!(w[0], 0x5a | 0xda | 0x7a | 0xfa)
                && w[1] == 4
                && matches!(&w[2..], b"eval" | b"exec")
        }) {
            report.add(path, None, "eval_exec", Block);
        }
    }
}

fn ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

fn token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

fn token_body(s: &str, min: usize) -> bool {
    s.as_bytes()
        .get(..min)
        .is_some_and(|v| v.iter().copied().all(token_byte))
}

fn literal_setting(left: &str, right: &str) -> bool {
    let key = left.trim_end().trim_end_matches(['"', '\'']);
    if ![
        "api_key",
        "api-key",
        "apikey",
        "access_key",
        "access-key",
        "accesskey",
        "token",
        "password",
        "passwd",
        "secret",
        "pwd",
    ]
    .iter()
    .any(|k| key.ends_with(k))
    {
        return false;
    }
    let value = right.trim_start();
    if [
        "os.getenv",
        "os.environ",
        "process.env",
        "std::env",
        "getenv(",
    ]
    .iter()
    .any(|p| value.starts_with(p))
        || matches!(
            value.split(|c| !ident(c)).next(),
            Some("true" | "false" | "none" | "null")
        )
    {
        return false;
    }
    let value = value.strip_prefix(['\'', '"']).unwrap_or(value);
    value
        .chars()
        .take_while(|c| !c.is_whitespace() && !"'\"$<>{}[],;=".contains(*c))
        .take(4)
        .count()
        == 4
}

fn secret(line: &str) -> bool {
    if line.len() < 3 {
        return false;
    }
    let lower = line.to_ascii_lowercase();
    let s = lower.as_str();
    let boundary = |i| !s[..i].ends_with(|c: char| c.is_ascii_alphanumeric());
    // Keep the original short markers, even on truncated input.
    if s.contains("sb_secret_")
        || s.contains("ghp_")
        || s.match_indices("sk-").any(|(i, _)| boundary(i))
        || s.split_once("-----begin ")
            .is_some_and(|(_, rest)| rest.contains("private key-----"))
    {
        return true;
    }
    for (prefix, min) in [
        ("akia", 16),
        ("asia", 16),
        ("aiza", 35),
        ("gho_", 12),
        ("ghu_", 12),
        ("ghs_", 12),
        ("ghr_", 12),
        ("github_pat_", 12),
        ("glpat-", 12),
        ("xoxb-", 12),
        ("xoxp-", 12),
        ("xoxa-", 12),
        ("xoxr-", 12),
        ("xoxs-", 12),
        ("sk_", 12),
        ("rk_live_", 12),
        ("npm_", 36),
        ("hf_", 34),
        ("pypi-", 16),
        ("xapp-", 12),
        ("ya29.", 16),
    ] {
        if s.match_indices(prefix).any(|(i, _)| {
            (boundary(i) || matches!(prefix, "akia" | "asia" | "aiza"))
                && token_body(&s[i + prefix.len()..], min)
        }) {
            return true;
        }
    }
    if s.match_indices("bearer").any(|(i, _)| {
        let body = &s[i + 6..];
        boundary(i)
            && body.starts_with([' ', '\t'])
            && body
                .trim_start()
                .as_bytes()
                .get(..8)
                .is_some_and(|v| v.iter().all(|&b| token_byte(b) || b".~+/".contains(&b)))
    }) {
        return true;
    }
    // A compact JWT has three nonempty base64url segments. Only walk a
    // candidate header once, even if it repeats the marker many times.
    let mut header_end = 0;
    if s.match_indices("eyj").any(|(i, _)| {
        let body = &s[i + 3..];
        if i < header_end || !boundary(i) || !token_body(body, 8) {
            return false;
        }
        let segment = |c: char| c.is_ascii() && token_byte(c as u8);
        let after_header = body.trim_start_matches(segment);
        header_end = s.len() - after_header.len();
        after_header.strip_prefix('.').is_some_and(|tail| {
            token_body(tail, 1)
                && tail
                    .trim_start_matches(segment)
                    .strip_prefix('.')
                    .is_some_and(|sig| token_body(sig, 1))
        })
    }) {
        return true;
    }
    if s.match_indices("://").any(|(i, _)| {
        let authority = s[i + 3..]
            .split(|c: char| c.is_whitespace() || "/?#\"'".contains(c))
            .next()
            .unwrap_or("");
        authority
            .rsplit_once('@')
            .and_then(|(auth, _)| auth.split_once(':'))
            .is_some_and(|(user, pass)| !user.is_empty() && !pass.is_empty())
    }) {
        return true;
    }
    s.match_indices([':', '=']).any(|(i, sep)| {
        let (left, right) = (&s[..i], &s[i + 1..]);
        let digits = left
            .bytes()
            .rev()
            .take(11)
            .take_while(u8::is_ascii_digit)
            .count();
        (sep == ":"
            && (8..=10).contains(&digits)
            && right.starts_with("aa")
            && token_body(right, 35))
            || literal_setting(left, right)
    })
}

fn sensitive(name: &str) -> bool {
    [
        "API_KEY",
        "SERVICE_ROLE_KEY",
        "SUPABASE_SERVICE_ROLE",
        "PRIVATE_KEY",
        "ACCESS_KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "CREDENTIAL",
    ]
    .iter()
    .any(|suffix| {
        name.strip_suffix(suffix)
            .is_some_and(|base| base.is_empty() || base.ends_with('_'))
    })
}

fn after<'a>(mut text: &'a str, tokens: &[&str]) -> Option<&'a str> {
    for token in tokens {
        text = text.trim_start().strip_prefix(token)?;
    }
    Some(text.trim_start())
}

// Match the key argument itself. A bare name, default value or plain assignment isn't a read.
fn env_name<'a>(word: &str, rest: &'a str) -> Option<&'a str> {
    let (arg, property) = match word {
        "os" => (
            after(rest, &[".", "getenv", "("])
                .or_else(|| after(rest, &[".", "environ", "["]))
                .or_else(|| after(rest, &[".", "environ", ".", "get", "("]))?,
            false,
        ),
        "std" => (after(rest, &["::", "env", "::", "var", "("])?, false),
        "printenv" => (rest.trim_start_matches([' ', '\t']), true),
        "process" => {
            let env = after(rest, &[".", "env"])?;
            if let Some(key) = after(env, &["."]) {
                (key, true)
            } else {
                (after(env, &["["])?, false)
            }
        }
        _ => return None,
    };
    let quote = arg.chars().next()?;
    let raw = if property {
        arg
    } else {
        if !matches!(quote, '\'' | '"' | '\x60') {
            return None;
        }
        &arg[1..]
    };
    let name = raw.split(|c| !ident(c)).next()?;
    let mut tail = &raw[name.len()..];
    if !property {
        tail = tail.strip_prefix(quote)?.trim_start();
        if let Some(next) = tail.strip_prefix(']') {
            tail = next;
        } else if !tail.starts_with([',', ')']) {
            return None;
        }
    }
    let tail = tail.trim_start();
    if tail.starts_with('=') && !tail.starts_with("==") {
        return None;
    }
    Some(name)
}

fn continuation_tail(text: &str) -> Option<&str> {
    text.strip_prefix('\\')?
        .trim_start_matches([' ', '\t', '\r'])
        .strip_prefix('\n')
}

fn skip_gaps(mut text: &str) -> &str {
    text = text.trim_start();
    while let Some(tail) = continuation_tail(text) {
        text = tail.trim_start();
    }
    text
}

// Only collapse gaps inside a known word. Removing all whitespace would join
// arguments to their commands and lose identifier boundaries.
fn word_tail<'a>(mut text: &'a str, word: &str) -> Option<&'a str> {
    for letter in word.bytes() {
        text = skip_gaps(text);
        if !text.as_bytes().first()?.eq_ignore_ascii_case(&letter) {
            return None;
        }
        text = &text[1..]; // matched an ASCII letter
    }
    while let Some(tail) = continuation_tail(text) {
        text = tail;
    }
    (!text.starts_with(ident)).then_some(text)
}

fn download_tail(token: &str) -> Option<&str> {
    ["curl", "wget", "irm", "iwr", "invoke-webrequest"]
        .iter()
        .find_map(|word| word_tail(token, word))
}

fn download_word(token: &str) -> bool {
    download_tail(token).is_some()
}

fn is_interpreter_name(name: &str) -> bool {
    let python_version = name
        .strip_prefix("python")
        .is_some_and(|v| v.bytes().all(|b| b.is_ascii_digit() || b == b'.'));
    python_version
        || matches!(
            name,
            "sh" | "bash"
                | "zsh"
                | "dash"
                | "ksh"
                | "pwsh"
                | "pwsh.exe"
                | "perl"
                | "ruby"
                | "node"
                | "powershell"
                | "iex"
                | "invoke-expression"
        )
}

fn cut_token_name(raw: &str) -> &str {
    raw.split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-')))
        .next()
        .unwrap_or("")
        .trim_end_matches('.')
}

fn interpreter(command: &str) -> bool {
    let mut head = command
        .split([';', '&', '<', '>', ')'])
        .next()
        .unwrap_or("")
        .trim_start();
    let quotes = ['"', '\'', '\x60'];
    while let Some(arg) = head.split_whitespace().next() {
        let base = arg.rsplit('/').next().unwrap_or("");
        let name = cut_token_name(base.trim_start_matches(quotes));
        if matches!(name, "sudo" | "env") || arg.starts_with('-') {
            head = head[arg.len()..].trim_start();
            continue;
        }
        let shell = head[arg.len() - base.len()..].trim_start_matches(quotes);
        if ["sh", "bash"].iter().any(|word| {
            word_tail(shell, word).is_some_and(|tail| {
                let tail = tail.trim_start_matches(quotes);
                tail.is_empty()
                    || tail == "."
                    || tail.starts_with(char::is_whitespace)
                    || tail.starts_with(
                        |c: char| !matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '_' | '-' | '.'),
                    )
            })
        }) {
            return true;
        }
        return is_interpreter_name(name);
    }
    false
}

fn has_download(part: &str) -> bool {
    part.match_indices(['c', 'w', 'i'])
        .any(|(i, _)| !part[..i].ends_with(ident) && download_word(&part[i..]))
}

fn has_decode(part: &str) -> bool {
    let called = |name: &str| {
        part.match_indices(name).any(|(i, _)| {
            !part[..i].ends_with(ident) && part[i + name.len()..].trim_start().starts_with('(')
        })
    };
    called("b64decode")
        || called("atob")
        || part.split(['|', ';', '&', '\n']).any(|segment| {
            let mut tool = "";
            segment.split_whitespace().any(|token| {
                let flag = token.split(|c| !ident(c) && c != '-').next().unwrap_or("");
                let short =
                    |c| flag.starts_with('-') && !flag.starts_with("--") && flag.contains(c);
                let decodes = match tool {
                    "base64" => flag == "--decode" || short('d'),
                    "xxd" => short('r'),
                    _ => false,
                };
                let word = token.rsplit(|c| !ident(c)).next().unwrap_or("");
                if matches!(word, "base64" | "xxd") {
                    tool = word;
                }
                decodes
            })
        })
}

// A shell or `source` followed by `$(curl x)`, `<(curl x)` or a backtick form.
// One forward pass. A `;` or `|` in between only counts within 80 bytes, so a
// separate command further along the line isn't blamed on the shell.
fn substitution_to_shell(lower: &str) -> bool {
    let mut shell = None;
    let (mut same_command, mut open, mut backtick) = (false, false, false);
    let mut i = 0;
    while let Some(c) = lower[i..].chars().next() {
        let rest = &lower[i..];
        if c == '\x60' || rest.starts_with("$(") || rest.starts_with("<(") {
            open = shell.is_some_and(|at| same_command || i - at <= 80);
            backtick = c == '\x60';
            i += if backtick { 1 } else { 2 };
            continue;
        }
        let word = rest
            .split(|c| !ident(c) && !matches!(c, '.' | '-'))
            .next()
            .unwrap_or("");
        if word.is_empty() {
            same_command &= !matches!(c, ';' | '|');
            open &= c != ')';
            i += c.len_utf8();
            continue;
        }
        // A bare name in backticks is a mention: only a command with arguments downloads.
        if open
            && download_tail(rest).is_some_and(|tail| {
                !matches!(tail.trim_start().chars().next(), None | Some('\x60' | ')'))
            })
        {
            return true;
        }
        // An opening and a closing backtick look the same, so the command must come first.
        open &= !backtick || matches!(word, "sudo" | "env" | "command" | "usr" | "bin");
        let after = &rest[word.len()..];
        if is_interpreter_name(word.trim_end_matches('.'))
            || matches!(word, "eval" | "exec" | "source")
            || (word == "." && after.starts_with(char::is_whitespace) && !lower[..i].ends_with('/'))
        {
            shell = Some(i + word.len());
            same_command = true;
        }
        i += word.len();
    }
    false
}

fn pipe_to_shell(lower: &str) -> bool {
    if substitution_to_shell(lower) {
        return true;
    }
    // Keep query strings and descriptor redirections on the download side.
    // A logical OR is not a pipe.
    for pipeline in lower.split("||") {
        let mut download = false;
        for part in pipeline.split('|') {
            if download && interpreter(part) {
                return true;
            }
            download |= has_download(part);
        }
    }
    false
}

fn base64_exec(lower: &str) -> bool {
    if !has_decode(lower) {
        return false;
    }
    for pipeline in lower.split("||") {
        let mut decoded = false;
        for part in pipeline.split('|') {
            if decoded && interpreter(part) {
                return true;
            }
            decoded |= has_decode(part);
        }
    }
    lower
        .split(|c| !ident(c))
        .any(|word| matches!(word, "eval" | "exec"))
}

// The file a command argument names: no quotes, folders or closing punctuation.
fn file_name(token: &str) -> &str {
    token
        .trim_start_matches(['"', '\'', '\x60', '(', '{'])
        .split(['"', '\'', '\x60', '<', '>', '(', ')'])
        .next()
        .unwrap_or("")
        .trim_end_matches([',', ':', '!', '?', '.', ']', '/'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
}

fn sets_executable(mode: &str) -> bool {
    mode.split_once(['+', '='])
        .is_some_and(|(who, what)| who.bytes().all(|b| b"ugoa".contains(&b)) && what.contains('x'))
        || (matches!(mode.len(), 3 | 4)
            && mode.bytes().all(|b| matches!(b, b'0'..=b'7'))
            && mode.bytes().rev().take(3).any(|b| b & 1 == 1))
}

fn remember(files: &mut BTreeSet<String>, path: &str) {
    let name = file_name(path);
    if name.contains(ident) && !path.starts_with("/dev/") {
        files.insert(name.to_owned());
    }
}

// Remember each file a download writes, then report when a later command runs,
// sources or makes it executable. `files` carries over from earlier lines.
fn runs_download(lower: &str, files: &mut BTreeSet<String>) -> bool {
    // `fetching` survives `;`, `&` and `|`: URLs contain `&`, and in
    // `curl x | gunzip > f` a later command writes the file.
    let (mut fetching, mut wget) = (false, false);
    for segment in lower.split([';', '|', '&']) {
        let (mut start, mut runs, mut chmod, mut output) = (true, false, false, false);
        for token in segment.split_whitespace() {
            if (runs || (start && !token.starts_with('\x60'))) && files.contains(file_name(token)) {
                return true;
            }
            let word = token
                .rsplit(['"', '\'', '\x60', '(', '{', '=', ',', ':', '/', '\\'])
                .next()
                .unwrap_or("");
            start &= matches!(token, "(" | "{" | "!")
                || matches!(
                    word,
                    "if" | "then" | "else" | "elif" | "while" | "until" | "do"
                )
                || matches!(word, "sudo" | "env" | "command" | "nohup" | "time");
            if is_interpreter_name(word)
                || matches!(token, ".")
                || matches!(word, "source" | "exec")
            {
                runs = true;
            } else if chmod {
                runs |= sets_executable(token);
            } else if word == "chmod" {
                chmod = true;
            } else if !token.starts_with('-') {
                runs = false;
            }
            wget |= word == "wget";
            fetching |= wget || matches!(word, "curl" | "irm" | "iwr" | "invoke-webrequest");
            if !fetching {
                continue;
            }
            if output && !token.starts_with('-') {
                remember(files, token);
            }
            output = false;
            if let Some((_, url)) = token.split_once("://") {
                let path = url.split(['?', '#']).next().unwrap_or("");
                if path.contains('/') && (wget || file_name(path).contains('.')) {
                    remember(files, path);
                }
            } else if let Some((_, path)) = token.split_once('>') {
                let path = path.trim_start_matches('>');
                output = path.is_empty();
                remember(files, path);
            } else if matches!(token, "--output" | "--output-document" | "-outfile") {
                output = true;
            } else if let Some(path) = token
                .strip_prefix("--output=")
                .or_else(|| token.strip_prefix("--output-document="))
            {
                remember(files, path);
            } else if let Some((flags, path)) =
                token.strip_prefix('-').and_then(|t| t.split_once('o'))
            {
                if flags.bytes().all(|b| b.is_ascii_alphabetic()) {
                    output = path.is_empty();
                    remember(files, path);
                }
            }
        }
    }
    false
}

const CREDENTIAL_FILES: [&str; 9] = [
    ".env",
    ".ssh/id_",
    ".aws/credentials",
    ".docker/config.json",
    ".kube/config",
    ".netrc",
    ".npmrc",
    ".git-credentials",
    "etc/shadow",
];

fn benign_env(suffix: &str) -> bool {
    [".example", ".sample", ".template"].iter().any(|name| {
        suffix
            .strip_prefix(name)
            .is_some_and(|rest| !rest.starts_with(ident))
    })
}

// Documents may mention a credential file, so there it takes a read verb on the
// same line. In code the path alone is enough.
fn hidden_secret_read(lower: &str, code: bool) -> bool {
    let line = lower.replace('\\', "/");
    let named = |name: &str| {
        line.match_indices(name)
            .any(|(i, _)| !line[i + name.len()..].starts_with(ident))
    };
    if named("/.ssh") || named(".keychain") || named("library/keychains") {
        return true;
    }
    let mut last = "";
    for token in line.split_whitespace() {
        let env = file_name(token.split([';', '|', '&']).next().unwrap_or("")).strip_prefix(".env");
        if (matches!(last, "source" | ".")
            && env.is_some_and(|rest| !rest.starts_with(ident) && !benign_env(rest)))
            || (last == "security"
                && [
                    "find-generic-password",
                    "find-internet-password",
                    "dump-keychain",
                ]
                .iter()
                .any(|command| token.starts_with(command)))
        {
            return true;
        }
        last = token
            .rsplit([';', '|', '&', '(', '"', '\'', '\x60', '/'])
            .next()
            .unwrap_or("");
    }
    let verbs = [
        "cat",
        "open",
        "readfile",
        "readfilesync",
        "get-content",
        "fopen",
        "dotenv",
        "load_dotenv",
    ];
    let mut reads = verbs[..if code { 8 } else { 6 }]
        .iter()
        .flat_map(|verb| line.match_indices(verb).map(|(i, _)| (i, i + verb.len())))
        .filter(|&(i, end)| !line[..i].ends_with(ident) && !line[end..].starts_with(ident))
        .map(|(_, end)| end)
        .collect::<Vec<_>>();
    reads.sort_unstable();
    let read_before = |i: usize| {
        let n = reads.partition_point(|&end| end <= i);
        n > 0 && i - reads[n - 1] <= 160
    };
    CREDENTIAL_FILES.iter().any(|name| {
        line.match_indices(name).any(|(i, _)| {
            let (before, rest) = (&line[..i], &line[i + name.len()..]);
            if !name.ends_with('_') && rest.starts_with(ident)
                || *name == ".env" && benign_env(rest)
            {
                return false;
            }
            let whole = before.is_empty()
                || before.ends_with(|c: char| {
                    c.is_whitespace() || matches!(c, '/' | '"' | '\'' | '\x60')
                });
            if whole {
                return code || read_before(i);
            }
            // `prod.env` is a file, but `process.env` and `import.meta.env` are objects.
            code && *name == ".env"
                && read_before(i)
                && !before.ends_with("process")
                && !before.ends_with("meta")
        })
    })
}

const QUOTES: [char; 3] = ['"', '\'', '\x60'];

// Node's ways to run a string as code, apart from `eval` and `Function`.
// `before` and `rest` are the text on either side of `word`, across lines.
fn runs_string(before: &str, word: &str, rest: &str) -> bool {
    let rest = rest.trim_start();
    let script = |class: &str| {
        class
            .strip_prefix("Script")
            .is_some_and(|tail| tail.trim_start().starts_with('('))
    };
    match word {
        "runInContext" | "runInThisContext" | "runInNewContext" => true,
        "_compile" => before.trim_end().ends_with('.') && rest.starts_with('('),
        "new" => {
            script(rest)
                || rest
                    .trim_start_matches(ident)
                    .trim_start()
                    .strip_prefix('.')
                    .is_some_and(|class| script(class.trim_start()))
        }
        "from" | "import" | "require" => {
            let module = match rest.strip_prefix('(') {
                Some(argument) if word != "from" => argument.trim_start(),
                None if word != "require" => rest,
                _ => return false,
            };
            module.strip_prefix(QUOTES).is_some_and(|name| {
                name.strip_prefix("node:")
                    .unwrap_or(name)
                    .strip_prefix("vm")
                    .is_some_and(|end| end.starts_with(QUOTES))
            })
        }
        _ => false,
    }
}

// Decoding or inflating data. An encoding name only counts as a last argument:
// `from(x, 'hex')` decodes, `toString('hex')` doesn't.
fn unpacks(before: &str, word: &str, rest: &str) -> bool {
    match word.strip_suffix("Sync").unwrap_or(word) {
        "inflate" | "inflateRaw" | "gunzip" | "unzip" | "brotliDecompress" | "atob" => {
            rest.trim_start().starts_with('(')
        }
        "DecompressionStream" => true,
        "base64" | "base64url" | "hex" => {
            before
                .strip_suffix(QUOTES)
                .is_some_and(|start| start.trim_end().ends_with(','))
                && rest
                    .strip_prefix(QUOTES)
                    .is_some_and(|end| end.trim_start().starts_with(')'))
        }
        _ => false,
    }
}

fn spawns(word: &str, rest: &str, imported_subprocess: bool) -> bool {
    let python = [
        "run",
        "call",
        "Popen",
        "check_call",
        "check_output",
        "getoutput",
        "getstatusoutput",
    ];
    let method = |names: &[&str]| {
        names
            .iter()
            .any(|name| after(rest, &[".", name, "("]).is_some())
    };
    match word {
        "subprocess" => method(&python),
        "os" => method(&[
            "system",
            "popen",
            "spawnl",
            "spawnle",
            "spawnlp",
            "spawnlpe",
            "spawnv",
            "spawnve",
            "spawnvp",
            "spawnvpe",
            "posix_spawn",
            "posix_spawnp",
        ]),
        "Command" => {
            after(rest, &["::", "new", "("]).is_some() || rest.trim_start().starts_with('(')
        }
        "spawn"
        | "spawnSync"
        | "execFile"
        | "execFileSync"
        | "execSync"
        | "create_subprocess_exec"
        | "create_subprocess_shell"
        | "ProcessBuilder"
        | "Popen" => rest.trim_start().starts_with('('),
        "child_process" => method(&["fork"]),
        _ => imported_subprocess && python.contains(&word) && rest.trim_start().starts_with('('),
    }
}

fn sends_data(before: &str, word: &str, rest: &str) -> bool {
    let is = |names: &[&str]| names.iter().any(|name| word.eq_ignore_ascii_case(name));
    // `nc` is also the end of the licence name `BY-NC` and of `data.nc`.
    if is(&["ncat", "netcat", "scp", "sftp"]) || (is(&["nc"]) && !before.ends_with(['-', '.'])) {
        return true;
    }
    if !rest.trim_start().starts_with('(') {
        return false;
    }
    if is(&["urlopen", "urlretrieve", "socket", "create_connection"]) {
        return true;
    }
    let Some(object) = before.trim_end().strip_suffix('.') else {
        return false;
    };
    // The object's name matters for verbs that ordinary code uses too, such as `d.get(k)`.
    is(&["post", "send", "sendall", "sendto"])
        || (is(&["get", "head", "put", "patch", "delete", "request"]) && {
            let object = object.trim_end();
            [
                "requests", "httpx", "aiohttp", "urllib3", "client", "session",
            ]
            .iter()
            .any(|name| {
                object
                    .len()
                    .checked_sub(name.len())
                    .and_then(|start| object.get(start..))
                    .is_some_and(|end| end.eq_ignore_ascii_case(name))
            })
        })
}

fn path_escape(line: &str, depth: usize) -> bool {
    (line.contains("../") || line.contains("..\\"))
        && line
            .split(|c: char| c.is_whitespace() || "'\"()[]=,;".contains(c))
            .any(|s| {
                let path = s.replace('\\', "/");
                path.contains("../") && escapes(Path::new(&path), depth)
            })
}

fn inspect(text: &str, path: &str, depth: usize, code: bool, report: &mut Report) {
    let mut command = String::new();
    let mut command_line = 1;
    let mut offset = 0;
    let mut network = false;
    let mut reads = Vec::new();
    let mut unpacker = false;
    let mut runners = Vec::new();
    let mut downloads = BTreeSet::new();
    let mut imported_subprocess = false;
    for (index, raw) in text.split_inclusive('\n').enumerate() {
        let number = index + 1;
        let line = raw.trim_end();
        if secret(line) {
            report.add(path, Some(number), "hardcoded_secret", Block);
        }
        if path_escape(line, depth) {
            report.add(path, Some(number), "path_escape", Block);
        }
        if command.is_empty() {
            command_line = number;
        }
        command.push_str(line.strip_suffix('\\').unwrap_or(line));
        let next = &text[offset + raw.len()..];
        let continued = line.ends_with('\\')
            || command.ends_with('|')
            || next.trim_start_matches([' ', '\t']).starts_with('|');
        if !continued || next.is_empty() {
            command.make_ascii_lowercase();
            if hidden_secret_read(&command, code) {
                report.add(path, Some(command_line), "hidden_secret_read", Block);
            }
            if runs_download(&command, &mut downloads) {
                report.add(path, Some(command_line), "download_then_exec", Block);
            }
            if pipe_to_shell(&command) {
                report.add(path, Some(command_line), "pipe_to_shell", Block);
            }
            if base64_exec(&command) {
                report.add(path, Some(command_line), "base64_exec", Block);
            }
            command.clear();
        }
        let mut dynamic = false;
        let mut read = false;
        let mut in_word = false;
        let mut runner = false;
        let mut spawn = false;
        network |= line.contains("fetch(");
        for (i, c) in line.char_indices() {
            let start = !in_word && ident(c);
            in_word = ident(c);
            if !start {
                continue;
            }
            let word = line[i..].split(|c| !ident(c)).next().unwrap_or("");
            let rest = &text[offset + i + word.len()..];
            let token = &text[offset + i..];
            if let Some(tail) = word_tail(token, "eval")
                .or_else(|| word_tail(token, "exec"))
                .or_else(|| word_tail(token, "iex"))
                .or_else(|| word_tail(token, "invoke-expression"))
            {
                let before = line[..i].trim_end();
                dynamic |= skip_gaps(tail).starts_with('(')
                    || ((before.is_empty() || before.ends_with([';', '&', '|']))
                        && tail.starts_with(char::is_whitespace)
                        && !tail.starts_with(['\r', '\n']));
            } else if word == "Function" {
                dynamic |= rest.trim_start().starts_with('(');
            }
            let prefix = &line[..i];
            read |= env_name(word, rest).is_some_and(sensitive)
                || ((prefix.ends_with('$') || prefix.ends_with("${")) && sensitive(word));
            let before = &text[..offset + i];
            imported_subprocess |=
                word == "from" && after(rest, &["subprocess", "import"]).is_some();
            spawn |= spawns(word, rest, imported_subprocess);
            network |= download_word(token) || sends_data(before, word, rest);
            runner |= runs_string(before, word, rest);
            unpacker |= unpacks(before, word, rest);
        }
        if runner {
            runners.push(number);
        }
        if spawn {
            report.add(path, Some(number), "subprocess_spawn", Review);
        }
        if dynamic {
            report.add(path, Some(number), "eval_exec", Block);
        }
        if read {
            reads.push(number);
        }
        offset += raw.len();
    }
    for line in reads {
        if network {
            report.add(path, Some(line), "sensitive_env_egress", Block);
        } else {
            report.add(path, Some(line), "sensitive_env_read", Review);
        }
    }
    for line in runners {
        if unpacker {
            report.add(path, Some(line), "unpacked_code_exec", Block);
        } else {
            report.add(path, Some(line), "dynamic_code_exec", Review);
        }
    }
}
