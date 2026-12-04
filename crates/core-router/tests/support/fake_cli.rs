//! Stand-in for `claude` / `codex` / `gemini` in the subscription CLI tests.
//!
//! The driver scrubs the environment and fixes the argv, so the tests steer this program through
//! files next to the executable: it reads `scenario` and writes `spawns`, `record.json` and
//! `heartbeat`. It answers in the format of the CLI whose name it was given.

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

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
        "not-signed-in" => {
            eprintln!("Please sign in first");
            exit(41);
        }
        "tools-enabled" => {
            emit(
                &json!({"type": "system", "subtype": "init", "tools": ["Bash"], "mcp_servers": []}),
            );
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
    let cwd_entries: Vec<PathBuf> = fs::read_dir(&cwd)
        .expect("read cwd")
        .map(|entry| entry.expect("entry").path())
        .collect();
    let env: serde_json::Map<String, Value> = std::env::vars_os()
        .map(|(name, value)| {
            (
                name.to_string_lossy().into_owned(),
                value.to_string_lossy().into(),
            )
        })
        .collect();
    let record = json!({
        "args": args,
        "stdin": String::from_utf8_lossy(stdin),
        "cwd": cwd,
        "cwd_entries": cwd_entries,
        "env": env,
    });
    fs::write(dir.join("record.json"), record.to_string()).expect("write record");
}

fn append(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(bytes))
        .expect("append");
}

fn emit(line: &Value) {
    let mut stdout = io::stdout().lock();
    writeln!(stdout, "{line}").expect("write stdout");
    stdout.flush().expect("flush stdout");
}

fn start(provider: &str) {
    emit(&match provider {
        "claude" => json!({"type": "system", "subtype": "init", "tools": [], "mcp_servers": []}),
        "codex" => json!({"type": "thread.started", "thread_id": "t"}),
        _ => json!({"type": "init", "session_id": "s", "model": "m"}),
    });
}

fn say(provider: &str, text: &str) {
    emit(&match provider {
        "claude" => json!({"type": "stream_event", "event": {"type": "content_block_delta",
                           "index": 0, "delta": {"type": "text_delta", "text": text}}}),
        "codex" => json!({"type": "item.completed",
                          "item": {"id": "i", "type": "agent_message", "text": text}}),
        _ => json!({"type": "message", "role": "assistant", "content": text, "delta": true}),
    });
}

fn finish(provider: &str) {
    emit(&match provider {
        "claude" => json!({"type": "result", "subtype": "success", "is_error": false,
                           "result": "ignored because text was streamed",
                           "usage": {"input_tokens": 11, "output_tokens": 5}}),
        "codex" => json!({"type": "turn.completed",
                          "usage": {"input_tokens": 11, "output_tokens": 5}}),
        _ => json!({"type": "result", "status": "success",
                    "stats": {"input_tokens": 11, "output_tokens": 5}}),
    });
}
