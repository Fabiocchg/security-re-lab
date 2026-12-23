use std::io::Write;
use std::process::{Command, Stdio};

const GOOD: &str = "---\nname: check-index\ndescription: Check the sample index.\n---\n\
                    ## Write scope\n- `out/index.json`\n## Verification\nRun the offline checks.\n";

fn expect(args: &[&str], input: &[u8], code: i32, json: &str) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_skill-forge"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert_eq!(output.status.code(), Some(code));
    assert!(output.stderr.is_empty());
    assert_eq!(output.stdout, format!("{json}\n").as_bytes());
}

#[test]
fn accepts_exact_scope_and_read_only() {
    for doc in [GOOD.to_owned(), GOOD.replace("- `out/index.json`", "None")] {
        expect(
            &["--json", "-"],
            doc.as_bytes(),
            0,
            r#"{"status":"PASS","issues":[]}"#,
        );
    }
}

#[test]
fn rejects_overbroad_or_duplicate_scope() {
    for path in ["../bad.py", "docs/*.md", "/tmp/file.py", "a.md`\n- `A.md"] {
        let doc = GOOD.replace("out/index.json", path);
        expect(
            &["-"],
            doc.as_bytes(),
            1,
            r#"{"status":"FAIL","issues":["WRITE_SCOPE"]}"#,
        );
    }
}

#[test]
fn hides_values_and_keeps_rule_order() {
    expect(
        &["-"],
        b"password=demo ~/sample\n```md\n## Verification\nRun tests.\n```",
        1,
        r#"{"status":"FAIL","issues":["FRONTMATTER","WRITE_SCOPE","SECRET","HOME_PATH","VERIFICATION"]}"#,
    );
}

#[test]
fn errors_are_distinct_from_findings() {
    expect(&[], b"", 2, r#"{"status":"ERROR","issues":["USAGE"]}"#);
    expect(
        &["wrong.txt"],
        b"",
        2,
        r#"{"status":"ERROR","issues":["INPUT"]}"#,
    );
    expect(
        &["-"],
        &[0xff],
        2,
        r#"{"status":"ERROR","issues":["INVALID_TEXT"]}"#,
    );
    expect(
        &["-"],
        &vec![b'a'; 256 * 1024 + 1],
        2,
        r#"{"status":"ERROR","issues":["TOO_LARGE"]}"#,
    );
}
