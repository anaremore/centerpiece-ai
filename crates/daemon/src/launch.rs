//! `#launch=` links and the `open` and `pair` commands, which talk to the running daemon on loopback
//! with the bootstrap token (ADR-014).

use std::{io::IsTerminal, net::SocketAddr, time::Duration};

use anyhow::{bail, ensure, Context};
use serde_json::Value;
use zeroize::Zeroizing;

/// `http://localhost:<port>/#launch=<ticket>`. Only [`LaunchUrl::new`] makes one, from a real port
/// and a ticket of exactly 32 bytes in base64url, so the browser opener can be handed nothing else:
/// no extra arguments, no other host.
pub struct LaunchUrl(Zeroizing<String>);

impl LaunchUrl {
    pub fn new(port: u16, ticket: &str) -> Option<Self> {
        if port == 0 || !core_api::is_secret_shaped(ticket) {
            return None;
        }
        let host = if port == 80 {
            "localhost".to_owned()
        } else {
            format!("localhost:{port}")
        };
        Some(Self(Zeroizing::new(format!(
            "http://{host}/#launch={ticket}"
        ))))
    }

    /// The link itself. Secret for a minute: print it only on request, never log it.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The browser could not be started. Says nothing more: the opener's own errors contain the
/// command line, and with it the live ticket.
#[derive(Debug, thiserror::Error)]
#[error("cannot start the web browser")]
pub struct BrowserFailed;

/// Opens `url` in the default browser.
pub fn open_browser(url: &LaunchUrl) -> Result<(), BrowserFailed> {
    open::that_detached(url.as_str()).map_err(|_| BrowserFailed)
}

/// Whether `serve` should open the browser by itself: someone is at a terminal with a graphical
/// session, and it is no CI run.
pub fn interactive_desktop() -> bool {
    if std::env::var_os("CI").is_some() {
        return false;
    }
    if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
        return false;
    }
    if cfg!(any(target_os = "windows", target_os = "macos")) {
        return true;
    }
    // Over SSH or on a server without a display there is nothing to open.
    std::env::var_os("SSH_CONNECTION").is_none()
        && (std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some())
}

/// Client for the daemon on `addr`. Loopback only, no proxy, no redirects.
pub struct LocalClient {
    http: reqwest::Client,
    base: String,
    token: Zeroizing<String>,
}

impl LocalClient {
    pub fn new(addr: SocketAddr, token: Zeroizing<String>) -> anyhow::Result<Self> {
        ensure!(
            addr.ip().is_loopback(),
            "the daemon only listens on loopback"
        );
        ensure!(
            addr.port() != 0,
            "the configured port is 0, so the running daemon's port is unknown; pass --bind"
        );
        let http = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .build()?;
        Ok(Self {
            http,
            base: format!("http://{addr}"),
            token,
        })
    }

    /// `POST` with the bearer token. The token never appears in an error.
    pub async fn post(&self, path: &str) -> anyhow::Result<Value> {
        let response = self
            .http
            .post(format!("{}{path}", self.base))
            .bearer_auth(self.token.as_str())
            .send()
            .await
            .map_err(|err| err.without_url())
            .with_context(|| {
                format!(
                    "the daemon is not answering on {}; is it running?",
                    self.base
                )
            })?;
        let status = response.status();
        let body: Value = response.json().await.unwrap_or(Value::Null);
        if !status.is_success() {
            let message = body["error"]["message"].as_str().unwrap_or("no details");
            if status == reqwest::StatusCode::UNAUTHORIZED {
                bail!(
                    "the daemon refused the access token ({message}); is this its data directory?"
                );
            }
            bail!("the daemon answered {status}: {message}");
        }
        Ok(body)
    }

    /// A launch link from a fresh ticket.
    pub async fn launch_url(&self, port: u16) -> anyhow::Result<LaunchUrl> {
        let body = self.post("/api/v1/auth/launch-ticket").await?;
        let ticket = body["ticket"].as_str().unwrap_or_default();
        LaunchUrl::new(port, ticket).context("the daemon sent a malformed launch ticket")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_urls_take_well_formed_tickets_only() {
        let ticket = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234";
        assert_eq!(ticket.len(), 43);
        let url = |port, ticket| LaunchUrl::new(port, ticket).map(|url| url.as_str().to_owned());
        assert_eq!(
            url(8420, ticket).as_deref(),
            Some("http://localhost:8420/#launch=abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234")
        );
        assert_eq!(
            url(80, ticket).as_deref(),
            Some("http://localhost/#launch=abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_01234")
        );
        assert!(url(0, ticket).is_none());
        for bad in [
            "",
            &ticket[1..],
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_0123&",
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_0123 ",
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_0123\"",
            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJ-_0123=",
        ] {
            assert!(url(8420, bad).is_none(), "{bad:?}");
        }
        // The error carries no link, so printing it cannot leak the ticket.
        assert_eq!(BrowserFailed.to_string(), "cannot start the web browser");
    }
}
