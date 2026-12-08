//! Stand-in for `claude` / `codex` / `gemini` in the subscription CLI tests.
//!
//! The driver scrubs the environment and fixes the argv, so the tests steer this program through
//! files next to the executable: it reads `scenario` and writes `spawns`, `record.json` and
//! `heartbeat`. It answers in the format of the CLI whose name it was given.
//!
//! `tests/support/mod.rs` compiles this file with plain `rustc`, so it can only use `std`.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;
use std::process::{exit, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

/// Upper bound on "hanging", so that a failing test cannot leave processes behind for long.
const HANG: Duration = Duration::from_secs(60);

fn main() {
    let exe = std::env::current_exe().expect("current exe");
    let dir = exe.parent().expect("exe dir").to_path_buf();
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.first().is_some_and(|arg| arg == "heartbeat") {
        beat(&dir);
        return;
    }

    append(&dir.join("spawns"), b"x");
    let scenario = fs::read_to_string(dir.join("scenario")).expect("scenario");
    let is_version_check = args == ["--version"];
    let stdin = if is_version_check || scenario == "deaf" {
        Vec::new()
    } else {
        let mut input = Vec::new();
        io::stdin().read_to_end(&mut input).expect("read stdin");
        input
    };
    record(&dir, &args, &stdin);

    if is_version_check {
        match scenario.as_str() {
            "hang" => sleep(HANG),
            "broken" => exit(1),
            _ => println!("1.2.3 (Fake CLI)\x1b[0m\nsecond line"),
        }
        return;
    }

    let provider = exe
        .file_stem()
        .and_then(|stem| stem.to_str())
        .expect("exe name")
        .to_owned();
    match scenario.as_str() {
        "reply" => {
            start(&provider);
            for part in ["Hello ", "from ", "the CLI"] {
                say(&provider, part);
                sleep(Duration::from_millis(20));
            }
            finish(&provider);
        }
        "hang" => {
            start(&provider);
            say(&provider, "partial");
            // Like an npm-installed CLI, the real work happens in a second process, which also
            // holds the output pipes open.
            let mut grandchild = Command::new(&exe)
                .arg("heartbeat")
                .stdin(Stdio::null())
                .spawn()
                .expect("spawn grandchild");
            grandchild.wait().expect("wait for grandchild");
        }
        "linger" => {
            start(&provider);
            say(&provider, "done");
            finish(&provider);
            sleep(HANG);
        }
        "late-failure" => {
            start(&provider);
            say(&provider, "done");
            finish(&provider);
            exit(9);
        }
        "early-failure" => {
            start(&provider);
            say(&provider, "half a rep");
            exit(9);
        }
        "truncated" => {
            start(&provider);
            say(&provider, "half a rep");
        }
        "echo-error" => {
            let mut stderr = io::stderr();
            stderr.write_all(&stdin).expect("write stderr");
            // Far more than a pipe holds: blocks here unless the driver keeps draining stderr.
            stderr
                .write_all(&vec![b'.'; 512 * 1024])
                .expect("write stderr");
            exit(3);
        }
        "rate-limited" => {
            // Each CLI's own way of reporting an exhausted subscription, before any text.
            start(&provider);
            match provider.as_str() {
                "claude" => emit(
                    r#"{"type":"result","subtype":"success","is_error":true,"result":"Claude AI usage limit reached|1767225600"}"#,
                ),
                "codex" => emit(
                    r#"{"type":"turn.failed","error":{"message":"You've hit your usage limit. Try again later."}}"#,
                ),
                _ => {
                    eprintln!("[API Error: 429 RESOURCE_EXHAUSTED: Quota exceeded]");
                    exit(1);
                }
            }
            exit(1);
        }
        "limit-echo" => {
            // A limit message that quotes the prompt and a local path, with a reset time.
            start(&provider);
            let mut stderr = io::stderr();
            stderr.write_all(&stdin).expect("write stderr");
            stderr
                .write_all(b"\nC:\\Users\\me\\.claude-work You've hit your usage limit. Try again in 3h 5m.\n")
                .expect("write stderr");
            exit(1);
        }
        "not-signed-in" => {
            eprintln!("Please sign in first");
            exit(41);
        }
        "tools-enabled" => {
            emit(r#"{"type":"system","subtype":"init","tools":["Bash"],"mcp_servers":[]}"#);
            say(&provider, "should never be seen");
            finish(&provider);
            sleep(HANG);
        }
        "endless-line" => {
            let chunk = vec![b'x'; 64 * 1024];
            let deadline = Instant::now() + HANG;
            while Instant::now() < deadline && io::stdout().write_all(&chunk).is_ok() {}
        }
        "deaf" => {
            start(&provider);
            say(&provider, "I did not listen");
            finish(&provider);
        }
        // Issue #96: a turn that searches the web first, thinks, then answers. Like the real
        // CLIs, Claude reports `WebSearch` as its tool only when it was given it.
        "web-search" => {
            match provider.as_str() {
                "claude" => {
                    start_claude(&args);
                    emit(r#"{"type":"stream_event","event":{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_1","name":"WebSearch","input":{}}}}"#);
                    emit(r#"{"type":"assistant","message":{"content":[{"type":"tool_use","id":"toolu_1","name":"WebSearch","input":{"query":"weather"}}]}}"#);
                    emit(r#"{"type":"user","message":{"content":[{"type":"tool_result","tool_use_id":"toolu_1","content":"Web search results: sunny"}]}}"#);
                    emit(r#"{"type":"stream_event","event":{"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"The results say sunny."}}}"#);
                }
                "codex" => {
                    start(&provider);
                    emit(r#"{"type":"item.started","item":{"id":"ws_1","type":"web_search","query":"weather"}}"#);
                    emit(r#"{"type":"item.completed","item":{"id":"ws_1","type":"web_search","query":"weather"}}"#);
                    emit(r#"{"type":"item.completed","item":{"id":"r_1","type":"reasoning","text":"The results say sunny."}}"#);
                }
                _ => start(&provider),
            }
            say(&provider, "It is sunny.");
            finish(&provider);
        }
        // Issue #96: tools that are never allowed, used before any text.
        "tool-WebFetch" | "tool-Bash" | "tool-Read" => {
            let name = &scenario["tool-".len()..];
            start_claude(&args);
            emit(&format!(
                r#"{{"type":"stream_event","event":{{"type":"content_block_start","index":0,"content_block":{{"type":"tool_use","id":"toolu_x","name":"{name}","input":{{}}}}}}}}"#
            ));
            say(&provider, "should never be seen");
            finish(&provider);
            sleep(HANG);
        }
        "mcp-servers" => {
            emit(r#"{"type":"system","subtype":"init","tools":["WebSearch"],"mcp_servers":[{"name":"files","status":"connected"}]}"#);
            say(&provider, "should never be seen");
            finish(&provider);
            sleep(HANG);
        }
        "item-command_execution" | "item-mcp_tool_call" | "item-file_change" => {
            let kind = &scenario["item-".len()..];
            start(&provider);
            emit(&format!(r#"{{"type":"item.started","item":{{"id":"x","type":"{kind}"}}}}"#));
            say(&provider, "should never be seen");
            finish(&provider);
            sleep(HANG);
        }
        other => panic!("unknown scenario {other:?}"),
    }
}

fn beat(dir: &Path) {
    let deadline = Instant::now() + HANG;
    while Instant::now() < deadline {
        append(&dir.join("heartbeat"), b"x");
        sleep(Duration::from_millis(20));
    }
}

fn record(dir: &Path, args: &[String], stdin: &[u8]) {
    let cwd = std::env::current_dir().expect("cwd");
    let names = |dir: &Path| -> Vec<String> {
        fs::read_dir(dir)
            .expect("read dir")
            .map(|entry| entry.expect("entry").file_name().to_string_lossy().into())
            .collect()
    };
    let scratch = cwd.parent().expect("scratch dir");
    // Files next to the working directory. For the version check and Claude there are none.
    let scratch_files = object(names(scratch).into_iter().filter_map(|name| {
        let content = fs::read_to_string(scratch.join(&name)).ok()?;
        Some((name, content))
    }));
    let env = object(std::env::vars_os().map(|(name, value)| {
        (
            name.to_string_lossy().into_owned(),
            value.to_string_lossy().into_owned(),
        )
    }));
    let record = format!(
        r#"{{"args":{},"stdin":{},"cwd":{},"cwd_entries":{},"scratch_files":{scratch_files},"env":{env}}}"#,
        array(args),
        quote(&String::from_utf8_lossy(stdin)),
        quote(&cwd.to_string_lossy()),
        array(&names(&cwd)),
    );
    fs::write(dir.join("record.json"), record).expect("write record");
}

/// Encodes a JSON string.
fn quote(text: &str) -> String {
    let mut out = String::from('"');
    for c in text.chars() {
        match c {
            '"' | '\\' => out.extend(['\\', c]),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn array(items: &[String]) -> String {
    let items: Vec<String> = items.iter().map(|item| quote(item)).collect();
    format!("[{}]", items.join(","))
}

fn object(entries: impl Iterator<Item = (String, String)>) -> String {
    let entries: Vec<String> = entries
        .map(|(name, value)| format!("{}:{}", quote(&name), quote(&value)))
        .collect();
    format!("{{{}}}", entries.join(","))
}

fn append(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .expect("append");
}

fn emit(line: &str) {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}").expect("write stdout");
    stdout.flush().expect("flush stdout");
}

fn start(provider: &str) {
    emit(match provider {
        "claude" => r#"{"type":"system","subtype":"init","tools":[],"mcp_servers":[]}"#,
        "codex" => r#"{"type":"thread.started","thread_id":"t"}"#,
        _ => r#"{"type":"init","session_id":"s","model":"m"}"#,
    });
}

/// Claude's `init`, listing `WebSearch` when the argv offered it (`--tools WebSearch`).
fn start_claude(args: &[String]) {
    let offered = args.windows(2).any(|pair| pair[0] == "--tools" && pair[1] == "WebSearch");
    if offered {
        emit(r#"{"type":"system","subtype":"init","tools":["WebSearch"],"mcp_servers":[]}"#);
    } else {
        start("claude");
    }
}

fn say(provider: &str, text: &str) {
    let text = quote(text);
    emit(&match provider {
        "claude" => format!(
            r#"{{"type":"stream_event","event":{{"type":"content_block_delta","index":0,"delta":{{"type":"text_delta","text":{text}}}}}}}"#
        ),
        "codex" => format!(
            r#"{{"type":"item.completed","item":{{"id":"i","type":"agent_message","text":{text}}}}}"#
        ),
        _ => format!(r#"{{"type":"message","role":"assistant","content":{text},"delta":true}}"#),
    });
}

fn finish(provider: &str) {
    emit(match provider {
        "claude" => {
            r#"{"type":"result","subtype":"success","is_error":false,"result":"ignored because text was streamed","usage":{"input_tokens":11,"output_tokens":5}}"#
        }
        "codex" => r#"{"type":"turn.completed","usage":{"input_tokens":11,"output_tokens":5}}"#,
        _ => {
            r#"{"type":"result","status":"success","stats":{"input_tokens":11,"output_tokens":5}}"#
        }
    });
}
