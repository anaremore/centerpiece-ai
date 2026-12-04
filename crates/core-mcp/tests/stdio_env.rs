//! Kept in its own binary with a single test, because it changes the process environment.

mod support;

use core_mcp::{LocalMcpTransport, StdioTransport};
use core_types::env_var_name;
use serde_json::json;
use support::{call, FakeServer};
use zeroize::Zeroizing;

#[test]
fn a_server_gets_its_own_variables_and_none_of_the_daemons() {
    let db_key = env_var_name("DB_KEY");
    let secrets = [
        db_key.as_str(),
        "OPENAI_API_KEY",
        "GITHUB_TOKEN",
        "DATABASE_URL",
        "NODE_OPTIONS",
    ];
    // No other thread exists yet, so nothing can be reading the environment.
    for name in secrets {
        std::env::set_var(name, "leaked-secret");
    }

    let server = FakeServer::new();
    let mut config = server.config();
    config.env.insert(
        "HASS_TOKEN".to_owned(),
        Zeroizing::new("own-token".to_owned()),
    );
    let program_dir = config.program.parent().expect("dir").to_owned();

    let runtime = tokio::runtime::Runtime::new().expect("runtime");
    let output = runtime.block_on(async {
        let transport = StdioTransport::new(config).expect("transport");
        let output = transport
            .call_tool(&call("s", "env", json!({})))
            .await
            .expect("env");
        transport.shutdown().await;
        output.text()
    });

    assert!(!output.contains("leaked-secret"), "{output}");
    for name in secrets {
        assert!(!output.contains(&format!("{name}=")), "{name}");
    }
    assert!(output.contains("HASS_TOKEN=own-token"));
    assert!(output.to_uppercase().contains("\nPATH="));
    assert!(output.starts_with(&format!("cwd={}\n", program_dir.display())));
}
