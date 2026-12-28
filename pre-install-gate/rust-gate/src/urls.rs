//! Compare declarations after the walk so ordering cannot change a verdict.
//! Untrusted URL strings stay in this bounded, scan-local index.
use super::{Block, Report, Review, MAX_BYTES, MAX_FINDINGS};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::net::{Ipv4Addr, Ipv6Addr};

struct Use {
    url: String,
    path: String,
    line: usize,
    code: bool,
}

#[derive(Default)]
pub(super) struct Urls {
    declared: BTreeSet<String>,
    uses: Vec<Use>,
    bytes: usize,
    limited: bool,
}

fn manifest(name: &OsStr) -> bool {
    matches!(
        name.to_str(),
        Some(
            "SKILL.md"
                | "README.md"
                | "skill.json"
                | "manifest.json"
                | "package.json"
                | "pyproject.toml"
        )
    )
}

enum Kind {
    Local,
    Suspicious,
    External,
}

fn classify(scheme: &str, rest: &str) -> Kind {
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains(['@', '\\']) {
        return Kind::Suspicious;
    }
    let (host, tail) = if let Some(v6) = authority.strip_prefix('[') {
        let Some((host, tail)) = v6.split_once(']') else {
            return Kind::Suspicious;
        };
        if host.parse() != Ok(Ipv6Addr::LOCALHOST) {
            return Kind::Suspicious;
        }
        (host, tail)
    } else {
        authority.split_at(authority.find(':').unwrap_or(authority.len()))
    };
    if host.is_empty()
        || host.contains(['[', ']'])
        || (!tail.is_empty()
            && !tail
                .strip_prefix(':')
                .is_some_and(|p| p.parse::<u16>().is_ok()))
    {
        return Kind::Suspicious;
    }
    if host.eq_ignore_ascii_case("localhost")
        || host.parse() == Ok(Ipv4Addr::LOCALHOST)
        || host.parse() == Ok(Ipv6Addr::LOCALHOST)
    {
        return Kind::Local;
    }
    let numeric = host.trim_end_matches('.').split('.').all(|part| {
        part.strip_prefix("0x")
            .or_else(|| part.strip_prefix("0X"))
            .map_or_else(
                || part.bytes().all(|b| b.is_ascii_digit()),
                |s| s.bytes().all(|b| b.is_ascii_hexdigit()),
            )
    });
    if numeric || matches!(scheme, "http" | "ftp" | "ws") {
        Kind::Suspicious
    } else {
        Kind::External
    }
}

impl Urls {
    pub(super) fn record(
        &mut self,
        text: &str,
        name: &OsStr,
        path: &str,
        code: bool,
        report: &mut Report,
    ) {
        if self.limited || !text.contains("://") {
            return;
        }
        let declaration = manifest(name) && !code;
        for (i, line) in text.lines().enumerate() {
            let mut remaining = line;
            while let Some((left, right)) = remaining.split_once("://") {
                remaining = right;
                let raw = left
                    .rsplit(|c: char| !c.is_ascii_alphabetic())
                    .next()
                    .unwrap_or("");
                if raw.len() > 5 {
                    continue;
                }
                let scheme = raw.to_ascii_lowercase();
                if !matches!(
                    scheme.as_str(),
                    "http" | "https" | "ftp" | "ftps" | "ws" | "wss"
                ) {
                    continue;
                }
                let end = right
                    .find(|c: char| {
                        c.is_whitespace()
                            || c.is_control()
                            || matches!(c, '<' | '>' | '"' | '\'' | '\x60' | ')' | '}' | ',')
                    })
                    .unwrap_or(right.len());
                remaining = &right[end..];
                let body = right[..end].trim_end_matches(['.', ';']);
                match classify(&scheme, body) {
                    Kind::Local => continue,
                    Kind::Suspicious => {
                        report.add(path, Some(i + 1), "suspicious_url", Review);
                        continue;
                    }
                    Kind::External => (),
                }
                self.bytes += body.len() + scheme.len() + 3;
                if self.bytes > MAX_BYTES as usize
                    || self.uses.len() + self.declared.len() >= MAX_FINDINGS
                {
                    report.add(path, Some(i + 1), "url_limit", Block);
                    self.limited = true;
                    return;
                }
                let url = format!("{scheme}://{body}");
                if declaration {
                    self.declared.insert(url);
                } else {
                    self.uses.push(Use {
                        url,
                        path: path.into(),
                        line: i + 1,
                        code,
                    });
                }
            }
        }
    }

    pub(super) fn finish(self, report: &mut Report) {
        for item in self.uses {
            let rule = if !self.declared.contains(&item.url) {
                "undeclared_external_url"
            } else if item.code {
                "declared_external_url"
            } else {
                continue;
            };
            report.add(&item.path, Some(item.line), rule, Review);
        }
    }
}
