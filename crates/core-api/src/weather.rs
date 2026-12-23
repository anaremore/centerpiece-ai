//! Zero-key local weather via Open-Meteo (Issue #109):
//! - `GET /api/v1/weather/geocode?q=...` (loopback-only helper for explicit city lookup in Settings),
//! - built-in remote `weather` MCP server (`weather__get_forecast`, `EffectClass::ReadOnly`,
//!   `DomainTag::Public`),
//! - pre-hydration of `ResponseCard::Weather` on weather queries and morning briefings when
//!   `VaultSettings::weather_location` is configured and `DomainTag::Public` is `CloudAllowed`.
//!
//! Privacy invariants:
//! - Never auto-GPS, never IP-geolocate, never send personal user text or history to Open-Meteo.
//! - Every outbound request goes over `https://` through [`PinnedPublicResolver`] pinned to
//!   [`WEATHER_HOSTS`], with no proxy, no redirects, no `Referer`, a 5s timeout, and a bounded body.
//! - Every chat/briefing weather call passes the `TaintedContext` -> `CloudCleared` privacy gate
//!   and is checked again here to carry strictly `{DomainTag::Public}` taint.

use std::collections::BTreeSet;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use axum::{
    extract::{Query, State},
    http::StatusCode,
    response::IntoResponse,
    Json,
};
use core_connectors::netguard::PinnedPublicResolver;
use core_mcp::{
    EffectClass, GateContext, McpError, McpHost, McpInvokeOutcome, McpResult, McpServerConfig,
    McpToolCall, McpToolOutput, RemoteMcpTransport, ToolDescriptor,
};
use core_router::{LocalPriority, RouteRequest, RouteTarget, ToolDefinition};
use core_store::SqliteStore;
use core_types::{
    CloudCleared, DomainPolicy, DomainSyncState, DomainTag, HardPiiScrub, HydratedCard,
    PrivacyPolicy, ResponseCard, TaintedContext, TemperatureUnit, TrustTaint, WeatherDayItem,
    WeatherLocation, APP_NAME, MAX_WEATHER_DAYS, MAX_WEATHER_LABEL_CHARS,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use url::Url;

use crate::{
    auth::Actor,
    error::ApiError,
    setup::load_vault_settings,
    web_images::{check_fetch_url, get_capped, with_web_card, WebImageError},
    AppState,
};

/// The built-in MCP server id: the tool is offered as `weather__get_forecast`.
pub const WEATHER_SERVER_ID: &str = "weather";
/// The built-in tool name.
pub const GET_FORECAST: &str = "get_forecast";
/// Longest an Open-Meteo request may take, connection included.
pub const WEATHER_TIMEOUT: Duration = Duration::from_secs(5);
/// Largest Open-Meteo JSON response read.
pub const MAX_WEATHER_BODY_BYTES: usize = 256 * 1024;
/// Most city candidates returned by `GET /api/v1/weather/geocode`.
pub const MAX_GEOCODE_RESULTS: usize = 5;
/// Keeps `weather__get_forecast` out of the keyword ranker; offered only by [`weather_offered`].
pub(crate) const NEVER_RANKED: &str = "weather__get_forecast";

pub(crate) const WEATHER_FORECAST_HOST: &str = "api.open-meteo.com";
pub(crate) const WEATHER_GEOCODE_HOST: &str = "geocoding-api.open-meteo.com";
/// The only public hosts the weather client can ever reach.
pub(crate) const WEATHER_HOSTS: &[&str] = &[WEATHER_FORECAST_HOST, WEATHER_GEOCODE_HOST];

/// A city candidate returned by `GET /api/v1/weather/geocode`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct GeocodeCandidate {
    pub label: String,
    pub latitude: f64,
    pub longitude: f64,
}

impl fmt::Debug for GeocodeCandidate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeocodeCandidate")
            .field("label", &"[REDACTED]")
            .field("latitude", &"[REDACTED]")
            .field("longitude", &"[REDACTED]")
            .finish()
    }
}

// ---------------------------------------------------------------------------------------------
// Network
// ---------------------------------------------------------------------------------------------

/// How the daemon reaches Open-Meteo. Production uses [`HttpsWeatherNet`]; tests use a fake.
#[async_trait]
pub trait WeatherNet: Send + Sync {
    /// `GET`s a JSON response from one of [`WEATHER_HOSTS`].
    async fn get_json(&self, url: &Url) -> Result<Value, WebImageError>;
}

/// The production Open-Meteo network: `https` only, pinned DNS to [`WEATHER_HOSTS`], no proxy,
/// no redirects, no `Referer`, 5s timeout, bounded body.
pub struct HttpsWeatherNet {
    client: reqwest::Client,
}

fn user_agent() -> String {
    format!(
        "{APP_NAME}/{} (self-hosted personal assistant; weather)",
        env!("CARGO_PKG_VERSION")
    )
}

impl HttpsWeatherNet {
    pub fn new() -> Result<Self, WebImageError> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .no_proxy()
            .dns_resolver(Arc::new(PinnedPublicResolver::new(WEATHER_HOSTS)))
            .redirect(reqwest::redirect::Policy::none())
            .referer(false)
            .connect_timeout(WEATHER_TIMEOUT)
            .timeout(WEATHER_TIMEOUT)
            .user_agent(user_agent())
            .build()
            .map_err(|_| WebImageError::Network)?;
        Ok(Self { client })
    }
}

#[async_trait]
impl WeatherNet for HttpsWeatherNet {
    async fn get_json(&self, url: &Url) -> Result<Value, WebImageError> {
        let pinned = url
            .host_str()
            .is_some_and(|host| WEATHER_HOSTS.contains(&host));
        if !pinned {
            return Err(WebImageError::Refused);
        }
        check_fetch_url(url)?;
        let request = self
            .client
            .get(url.clone())
            .header(reqwest::header::ACCEPT, "application/json");
        let body = get_capped(request, MAX_WEATHER_BODY_BYTES).await?;
        serde_json::from_slice(&body).map_err(|_| WebImageError::Malformed)
    }
}

/// Fallback when TLS client construction fails.
struct Unavailable;

#[async_trait]
impl WeatherNet for Unavailable {
    async fn get_json(&self, _: &Url) -> Result<Value, WebImageError> {
        Err(WebImageError::Network)
    }
}

// ---------------------------------------------------------------------------------------------
// Open-Meteo protocol & WMO mapping
// ---------------------------------------------------------------------------------------------

/// Maps an Open-Meteo WMO 4677 weather interpretation code to a clean plain-English condition.
#[must_use]
pub const fn wmo_condition(code: i64) -> &'static str {
    match code {
        0 => "Clear",
        1 => "Mostly clear",
        2 => "Partly cloudy",
        3 => "Overcast",
        45 | 48 => "Fog",
        51 | 53 | 55 => "Drizzle",
        56 | 57 => "Freezing drizzle",
        61 | 63 | 65 => "Rain",
        66 | 67 => "Freezing rain",
        71 | 73 | 75 => "Snow",
        77 => "Snow grains",
        80..=82 => "Rain showers",
        85 | 86 => "Snow showers",
        95 => "Thunderstorm",
        96 | 99 => "Thunderstorm with hail",
        _ => "Unknown",
    }
}

/// Formats a temperature reading rounded to whole degrees with its unit symbol (`72°F`, `22°C`).
fn format_temp(value: f64, units: TemperatureUnit) -> Option<String> {
    if !value.is_finite() || !(-150.0..=200.0).contains(&value) {
        return None;
    }
    #[allow(clippy::cast_possible_truncation)]
    let rounded = value.round() as i64;
    Some(format!("{rounded}{}", units.symbol()))
}

/// Builds the Open-Meteo forecast URL for a validated [`WeatherLocation`].
/// Sends ONLY coordinates, units, and fixed parameter names — never user text or history.
#[must_use]
pub fn forecast_url(location: &WeatherLocation) -> Option<Url> {
    let loc = location.validated().ok()?;
    let lat = format!("{:.4}", loc.latitude);
    let lon = format!("{:.4}", loc.longitude);
    Url::parse_with_params(
        "https://api.open-meteo.com/v1/forecast",
        [
            ("latitude", lat.as_str()),
            ("longitude", lon.as_str()),
            ("current", "temperature_2m,apparent_temperature,weather_code"),
            ("daily", "weather_code,temperature_2m_max,temperature_2m_min"),
            ("temperature_unit", loc.units.as_str()),
            ("forecast_days", "5"),
            ("timezone", "auto"),
        ],
    )
    .ok()
}

/// Builds the Open-Meteo geocoding URL for a sanitized city query.
#[must_use]
pub fn geocode_url(query: &str) -> Option<Url> {
    let count = MAX_GEOCODE_RESULTS.to_string();
    Url::parse_with_params(
        "https://geocoding-api.open-meteo.com/v1/search",
        [
            ("name", query),
            ("count", count.as_str()),
            ("language", "en"),
            ("format", "json"),
        ],
    )
    .ok()
}

/// Sanitizes an explicit city search query: hard-PII scrubbed, controls removed, whitespace
/// squeezed, non-empty and at most [`MAX_WEATHER_LABEL_CHARS`] characters.
#[must_use]
pub fn sanitize_city_query(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.chars().count() > MAX_WEATHER_LABEL_CHARS {
        return None;
    }
    let mut query = trimmed.to_owned();
    let redactions = query.scrub_hard_pii();
    for kind in redactions {
        query = query.replace(kind.placeholder(), " ");
    }
    let cleaned: String = query
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|c| !matches!(c, '<' | '>' | '\u{FF1C}' | '\u{FF1E}'))
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let len = cleaned.chars().count();
    (len > 0 && len <= MAX_WEATHER_LABEL_CHARS).then_some(cleaned)
}

fn is_iso_date(date: &str) -> bool {
    let bytes = date.as_bytes();
    bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes[..4].iter().all(u8::is_ascii_digit)
        && bytes[5..7].iter().all(u8::is_ascii_digit)
        && bytes[8..10].iter().all(u8::is_ascii_digit)
}

/// Parses an Open-Meteo `/v1/forecast` JSON payload into a bounded [`ResponseCard::Weather`].
///
/// # Errors
/// [`WebImageError::Malformed`] if required current-condition fields are absent or non-finite.
pub fn parse_forecast(
    answer: &Value,
    label: &str,
    units: TemperatureUnit,
) -> Result<ResponseCard, WebImageError> {
    let current = answer.get("current").ok_or(WebImageError::Malformed)?;
    let current_temp = current
        .get("temperature_2m")
        .and_then(Value::as_f64)
        .and_then(|v| format_temp(v, units))
        .ok_or(WebImageError::Malformed)?;
    let feels_like = current
        .get("apparent_temperature")
        .and_then(Value::as_f64)
        .and_then(|v| format_temp(v, units))
        .unwrap_or_else(|| current_temp.clone());
    let condition = current
        .get("weather_code")
        .and_then(Value::as_i64)
        .map_or("Unknown", wmo_condition)
        .to_owned();

    let mut daily = Vec::new();
    if let Some(daily_obj) = answer.get("daily") {
        let times = daily_obj.get("time").and_then(Value::as_array);
        let codes = daily_obj.get("weather_code").and_then(Value::as_array);
        let highs = daily_obj.get("temperature_2m_max").and_then(Value::as_array);
        let lows = daily_obj.get("temperature_2m_min").and_then(Value::as_array);
        if let (Some(times), Some(codes), Some(highs), Some(lows)) = (times, codes, highs, lows) {
            let count = times
                .len()
                .min(codes.len())
                .min(highs.len())
                .min(lows.len());
            for i in 0..count {
                if daily.len() >= MAX_WEATHER_DAYS {
                    break;
                }
                let Some(date) = times[i].as_str().filter(|d| is_iso_date(d)) else {
                    continue;
                };
                let Some(high) = highs[i].as_f64().and_then(|v| format_temp(v, units)) else {
                    continue;
                };
                let Some(low) = lows[i].as_f64().and_then(|v| format_temp(v, units)) else {
                    continue;
                };
                let day_condition = codes[i]
                    .as_i64()
                    .map_or("Unknown", wmo_condition)
                    .to_owned();
                daily.push(WeatherDayItem {
                    date: date.to_owned(),
                    condition: day_condition,
                    high,
                    low,
                });
            }
        }
    }

    let high = daily.first().map(|d| d.high.clone()).unwrap_or_default();
    let low = daily.first().map(|d| d.low.clone()).unwrap_or_default();
    let mut card = ResponseCard::Weather {
        location: label.to_owned(),
        current_temp,
        feels_like,
        condition,
        high,
        low,
        daily,
    };
    card.enforce_bounds();
    Ok(card)
}

fn clean_label_part(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .filter(|c| !matches!(c, '<' | '>' | '\u{FF1C}' | '\u{FF1E}'))
        .collect::<String>()
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Parses an Open-Meteo `/v1/search` geocoding payload into up to [`MAX_GEOCODE_RESULTS`]
/// validated candidates.
#[must_use]
pub fn parse_geocode(answer: &Value) -> Vec<GeocodeCandidate> {
    let Some(list) = answer.get("results").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in list {
        if out.len() >= MAX_GEOCODE_RESULTS {
            break;
        }
        let Some(name) = item.get("name").and_then(Value::as_str).map(clean_label_part) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let Some(latitude) = item.get("latitude").and_then(Value::as_f64) else {
            continue;
        };
        let Some(longitude) = item.get("longitude").and_then(Value::as_f64) else {
            continue;
        };
        let mut parts = vec![name];
        if let Some(admin1) = item
            .get("admin1")
            .and_then(Value::as_str)
            .map(clean_label_part)
            .filter(|s| !s.is_empty())
        {
            if !parts.iter().any(|p| p.eq_ignore_ascii_case(&admin1)) {
                parts.push(admin1);
            }
        }
        if let Some(country) = item
            .get("country")
            .and_then(Value::as_str)
            .map(clean_label_part)
            .filter(|s| !s.is_empty())
        {
            if !parts.iter().any(|p| p.eq_ignore_ascii_case(&country)) {
                parts.push(country);
            }
        }
        let label: String = parts
            .join(", ")
            .chars()
            .take(MAX_WEATHER_LABEL_CHARS)
            .collect();
        let candidate = WeatherLocation {
            label,
            latitude,
            longitude,
            units: TemperatureUnit::Fahrenheit,
        };
        if let Ok(valid) = candidate.validated() {
            out.push(GeocodeCandidate {
                label: valid.label,
                latitude: valid.latitude,
                longitude: valid.longitude,
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------
// The service
// ---------------------------------------------------------------------------------------------

/// Whether a cleared call's taint is strictly `{DomainTag::Public}`.
fn strictly_public(domains: &BTreeSet<DomainTag>) -> bool {
    domains.len() == 1 && domains.contains(&DomainTag::Public)
}

/// Daemon-side Open-Meteo weather client and registration state for the built-in `weather` server.
pub struct WeatherService {
    net: Arc<dyn WeatherNet>,
    registered: AtomicBool,
}

impl fmt::Debug for WeatherService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WeatherService")
            .field("registered", &self.registered.load(Ordering::SeqCst))
            .finish_non_exhaustive()
    }
}

impl WeatherService {
    #[must_use]
    pub fn new(net: Arc<dyn WeatherNet>) -> Self {
        Self {
            net,
            registered: AtomicBool::new(false),
        }
    }

    #[must_use]
    pub fn unavailable() -> Self {
        Self::new(Arc::new(Unavailable))
    }

    #[must_use]
    pub fn production() -> Self {
        match HttpsWeatherNet::new() {
            Ok(net) => Self::new(Arc::new(net)),
            Err(err) => {
                tracing::warn!(error = %err, "weather service is unavailable");
                Self::unavailable()
            }
        }
    }

    pub(crate) fn is_registered(&self) -> bool {
        self.registered.load(Ordering::SeqCst)
    }

    /// Fetches the current weather and up to 5-day forecast for a `CloudCleared` location.
    /// Refuses anything whose domains are not strictly `{DomainTag::Public}`.
    pub async fn fetch_forecast(
        &self,
        location: CloudCleared<WeatherLocation>,
    ) -> Result<ResponseCard, WebImageError> {
        let loc = location.payload().clone();
        self.fetch_forecast_for_cleared(&location, &loc).await
    }

    /// Fetches a forecast authorized by a strictly-`{Public}` `CloudCleared` proof token.
    async fn fetch_forecast_for_cleared<T>(
        &self,
        clearance: &CloudCleared<T>,
        location: &WeatherLocation,
    ) -> Result<ResponseCard, WebImageError> {
        if !strictly_public(clearance.domains()) {
            return Err(WebImageError::Refused);
        }
        let loc = location.validated().map_err(|_| WebImageError::Refused)?;
        let url = forecast_url(&loc).ok_or(WebImageError::Refused)?;
        let answer = self.net.get_json(&url).await?;
        parse_forecast(&answer, &loc.label, loc.units)
    }

    /// Looks up a public city name via Open-Meteo geocoding authorized by a strictly-`{Public}`
    /// `CloudCleared` proof token.
    async fn geocode_for_cleared<T>(
        &self,
        clearance: &CloudCleared<T>,
        query: &str,
    ) -> Result<Vec<GeocodeCandidate>, WebImageError> {
        if !strictly_public(clearance.domains()) {
            return Err(WebImageError::Refused);
        }
        let cleaned = sanitize_city_query(query).ok_or(WebImageError::Refused)?;
        self.geocode_raw(&cleaned).await
    }

    /// Looks up an explicit public city name from the loopback-only Settings geocode helper.
    async fn geocode_raw(&self, query: &str) -> Result<Vec<GeocodeCandidate>, WebImageError> {
        let url = geocode_url(query).ok_or(WebImageError::Refused)?;
        let answer = self.net.get_json(&url).await?;
        Ok(parse_geocode(&answer))
    }
}

// ---------------------------------------------------------------------------------------------
// The built-in `weather` MCP server
// ---------------------------------------------------------------------------------------------

#[must_use]
pub fn weather_server_config() -> McpServerConfig {
    McpServerConfig::new(WEATHER_SERVER_ID, DomainTag::Public)
        .with_effect(GET_FORECAST, EffectClass::ReadOnly)
        .with_keywords([NEVER_RANKED])
        .with_tool_required_keywords(GET_FORECAST, [NEVER_RANKED])
}

pub(crate) fn descriptor() -> ToolDescriptor {
    ToolDescriptor {
        name: GET_FORECAST.to_owned(),
        description: "Get the current weather conditions and up to 5-day forecast from Open-Meteo. \
            Omit location to use the user's configured weather location, or pass a public city \
            name (e.g. 'Seattle' or 'Tokyo'). Never include personal details."
            .to_owned(),
        input_schema: json!({
            "type": "object",
            "properties": {
                "location": {
                    "type": "string",
                    "description": "Optional public city name (e.g. Seattle or Tokyo). Omit to use the configured location.",
                    "maxLength": MAX_WEATHER_LABEL_CHARS
                },
                "units": {
                    "type": "string",
                    "enum": ["fahrenheit", "celsius"],
                    "description": "Optional temperature unit. Omit to use the configured unit."
                }
            },
            "additionalProperties": false
        }),
    }
}

pub(crate) fn tool_definition() -> ToolDefinition {
    let tool = descriptor();
    ToolDefinition {
        name: format!("{WEATHER_SERVER_ID}__{}", tool.name),
        description: tool.description,
        parameters: tool.input_schema,
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ForecastArgs {
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    units: Option<TemperatureUnit>,
}

fn answer(text: impl Into<String>, is_error: bool) -> McpToolOutput {
    McpToolOutput {
        content: vec![json!({ "type": "text", "text": text.into() })],
        structured_content: None,
        is_error,
    }
}

/// The in-process remote transport behind `weather__get_forecast`.
/// Accepts only `CloudCleared<McpToolCall>` from the privacy gate.
pub struct WeatherTools {
    service: Arc<WeatherService>,
    store: Arc<SqliteStore>,
}

#[async_trait]
impl RemoteMcpTransport for WeatherTools {
    fn fingerprint(&self) -> String {
        "builtin:weather:v1".to_owned()
    }

    async fn list_tools(&self) -> McpResult<Vec<ToolDescriptor>> {
        Ok(vec![descriptor()])
    }

    async fn call_tool(&self, call: CloudCleared<McpToolCall>) -> McpResult<McpToolOutput> {
        if !strictly_public(call.domains()) {
            return Ok(answer(
                "Weather lookup is only used on public questions; nothing was fetched.",
                true,
            ));
        }
        let inner = call.payload();
        if inner.tool_name() != GET_FORECAST {
            return Err(McpError::UnknownTool);
        }
        let Ok(args) = serde_json::from_str::<ForecastArgs>(inner.arguments_json()) else {
            return Ok(answer("The arguments of get_forecast are not valid.", true));
        };
        let saved = match load_vault_settings(&self.store).await {
            Ok(Some(settings)) => settings.weather_location,
            Ok(None) => None,
            Err(_) => {
                return Ok(answer(
                    "The saved weather settings could not be read.",
                    true,
                ));
            }
        };
        let units = args
            .units
            .or_else(|| saved.as_ref().map(|loc| loc.units))
            .unwrap_or_default();

        // Resolve either an explicit public city lookup or the user's saved opt-in
        // WeatherLocation, authorized by the strictly-{Public} `CloudCleared` call token.
        let target = if let Some(raw_city) = args
            .location
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let Some(query) = sanitize_city_query(raw_city) else {
                return Ok(answer(
                    "That city name is not valid; nothing was fetched.",
                    true,
                ));
            };
            let candidates = match self.service.geocode_for_cleared(&call, &query).await {
                Ok(list) => list,
                Err(err) => {
                    tracing::warn!(error = %err, "weather geocoding failed");
                    return Ok(answer(
                        "Open-Meteo geocoding could not be reached right now.",
                        true,
                    ));
                }
            };
            let Some(first) = candidates.into_iter().next() else {
                return Ok(answer(
                    format!("No matching location was found for \"{query}\"."),
                    true,
                ));
            };
            WeatherLocation {
                label: first.label,
                latitude: first.latitude,
                longitude: first.longitude,
                units,
            }
        } else {
            let Some(mut loc) = saved else {
                return Ok(answer(
                    "No weather location is configured on this machine. Add one in Settings → \
                     Connections or ask about a specific city.",
                    true,
                ));
            };
            loc.units = units;
            loc
        };

        let card = match self.service.fetch_forecast_for_cleared(&call, &target).await {
            Ok(card) => card,
            Err(err) => {
                tracing::warn!(error = %err, "weather forecast fetch failed");
                return Ok(answer(
                    "Open-Meteo weather could not be reached right now.",
                    true,
                ));
            }
        };
        let ResponseCard::Weather {
            location,
            current_temp,
            feels_like,
            condition,
            high,
            low,
            daily,
        } = &card
        else {
            return Ok(answer("Weather returned an unexpected result.", true));
        };
        let mut text = format!(
            "Weather for {location} (shown to the user as a card): {current_temp}, {condition} \
             (feels like {feels_like}), high {high} / low {low}."
        );
        for day in daily {
            text.push_str(&format!(
                "\n- {}: {}, high {} / low {}",
                day.date, day.condition, day.high, day.low
            ));
        }
        Ok(McpToolOutput {
            content: vec![json!({ "type": "text", "text": text })],
            structured_content: Some(json!({ "card": card })),
            is_error: false,
        })
    }
}

/// Registers the built-in `weather` server on `mcp`, unless a `config.toml` server already uses
/// that id.
pub async fn register_weather_tools(
    mcp: &McpHost,
    service: Arc<WeatherService>,
    store: Arc<SqliteStore>,
) -> McpResult<bool> {
    if mcp.locality(WEATHER_SERVER_ID).is_some() {
        tracing::warn!(
            "an MCP server named weather is configured; the built-in weather tool is not added"
        );
        return Ok(false);
    }
    mcp.register_remote(
        weather_server_config(),
        Arc::new(WeatherTools {
            service: Arc::clone(&service),
            store,
        }),
    )?;
    mcp.refresh_tools(WEATHER_SERVER_ID).await?;
    service.registered.store(true, Ordering::SeqCst);
    Ok(true)
}

/// Adds the built-in `weather` MCP server to the daemon's MCP host.
pub async fn start_weather_tools(state: &AppState) -> bool {
    match register_weather_tools(
        &state.mcp,
        Arc::clone(&state.weather),
        Arc::clone(&state.store),
    )
    .await
    {
        Ok(true) => {
            tracing::info!("built-in Open-Meteo weather tool added");
            true
        }
        Ok(false) => false,
        Err(err) => {
            tracing::warn!(error = %err, "built-in weather tool could not be added");
            false
        }
    }
}

/// Whether `call` is the built-in `weather__get_forecast`.
pub(crate) fn is_weather_tool(call: &McpToolCall) -> bool {
    call.server_id() == WEATHER_SERVER_ID && call.tool_name() == GET_FORECAST
}

// ---------------------------------------------------------------------------------------------
// Query detection, capability gating & pre-hydration
// ---------------------------------------------------------------------------------------------

const WEATHER_WORDS: &[&str] = &[
    "weather",
    "forecast",
    "forecasts",
    "raining",
    "rainy",
    "rainfall",
    "snowing",
    "snowy",
    "snowfall",
    "sleet",
    "hail",
    "thunderstorm",
    "thunderstorms",
    "drizzle",
    "overcast",
    "humidity",
    "humid",
    "windchill",
    "heatwave",
    "umbrella",
    "sunscreen",
    "fahrenheit",
    "celsius",
];

/// Issue #109 review (SF2): ambiguous words (`temperature`, `rain`, `snow`) that require a
/// weather-context cue (and must not match LLM/music/OS noise like "model temperature" or
/// "Purple Rain").
const CONTEXTUAL_WEATHER_WORDS: &[&str] = &["temperature", "temperatures", "rain", "snow"];

const WEATHER_CONTEXT_CUES: &[&str] = &[
    "outside", "today", "tomorrow", "tonight", "this", "next", "week", "weekend", "forecast",
    "weather", "currently", "current", "high", "low", "chance", "expect", "expected", "will",
    "going", "degrees", "in",
];

const WEATHER_NOISE_WORDS: &[&str] = &[
    "model", "llm", "ollama", "prompt", "sampling", "folder", "directory", "dir", "file",
    "purple", "song", "album", "track", "play", "prince",
];

const WEATHER_PHRASES: &[&[&str]] = &[
    &["how", "hot"],
    &["how", "cold"],
    &["how", "warm"],
    &["how", "chilly"],
    &["how", "freezing"],
    &["hot", "outside"],
    &["cold", "outside"],
    &["warm", "outside"],
    &["chilly", "outside"],
    &["freezing", "outside"],
    &["nice", "outside"],
    &["like", "outside"],
    &["sunny", "today"],
    &["sunny", "tomorrow"],
    &["cloudy", "today"],
    &["cloudy", "tomorrow"],
    &["windy", "today"],
    &["windy", "tomorrow"],
    &["need", "a", "jacket"],
    &["need", "a", "coat"],
    &["bring", "a", "jacket"],
    &["wear", "a", "jacket"],
];

fn tokenize_lower(message: &str) -> Vec<String> {
    message
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Deterministic check for whether `message` asks about the weather.
/// Avoids false positives on common tech/chat words like `"cloud"`, `"cold start"`, `"hot take"`,
/// `"model temperature"`, `"temp folder"`, or `"Purple Rain"`.
#[must_use]
pub fn asks_for_weather(message: &str) -> bool {
    let tokens = tokenize_lower(message);
    if tokens.iter().any(|t| WEATHER_WORDS.contains(&t.as_str())) {
        return true;
    }
    if tokens
        .iter()
        .any(|t| CONTEXTUAL_WEATHER_WORDS.contains(&t.as_str()))
        && tokens
            .iter()
            .any(|t| WEATHER_CONTEXT_CUES.contains(&t.as_str()))
        && !tokens
            .iter()
            .any(|t| WEATHER_NOISE_WORDS.contains(&t.as_str()))
    {
        return true;
    }
    WEATHER_PHRASES.iter().any(|phrase| {
        tokens
            .windows(phrase.len())
            .any(|w| w.iter().zip(*phrase).all(|(a, b)| a == b))
    })
}

const NON_CITY_FOLLOWERS: &[&str] = &[
    "today",
    "tomorrow",
    "tonight",
    "this",
    "next",
    "the",
    "my",
    "our",
    "here",
    "now",
    "currently",
    "outside",
    "fahrenheit",
    "celsius",
    "degrees",
    "morning",
    "afternoon",
    "evening",
    "weekend",
    "week",
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
    "a",
    "an",
    "town",
    "area",
];

/// Whether `message` appears to ask about a specific city other than `configured_label`
/// (e.g. `"weather in Tokyo"` when configured for `"Austin, Texas"`).
#[must_use]
pub(crate) fn mentions_other_city(message: &str, configured_label: &str) -> bool {
    let tokens = tokenize_lower(message);
    let configured_tokens: Vec<String> = tokenize_lower(configured_label);
    for (idx, tok) in tokens.iter().enumerate() {
        if !matches!(tok.as_str(), "in" | "for" | "at") {
            continue;
        }
        let Some(next) = tokens.get(idx + 1) else {
            continue;
        };
        if NON_CITY_FOLLOWERS.contains(&next.as_str()) {
            continue;
        }
        if next.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        if configured_tokens.iter().any(|c| c == next) {
            continue;
        }
        return true;
    }
    false
}

/// Inputs deciding whether one new turn is offered `weather__get_forecast`.
pub(crate) struct WeatherTurn<'a> {
    pub registered: bool,
    pub location_configured: bool,
    pub policy: &'a PrivacyPolicy,
    pub cloud_takes_tools: Option<bool>,
    pub thread_locked: bool,
    pub thread_taint: &'a BTreeSet<DomainTag>,
    pub request: &'a RouteRequest,
}

/// Capability-gated offer predicate for `weather__get_forecast` (Issue #109).
///
/// Offered ONLY when:
/// - the built-in `weather` server is registered,
/// - `DomainTag::Public` is `CloudAllowed` (refused under `StrictLocal` or stricter),
/// - the thread is not locked, no attachments, not `answer_only`, not background, not
///   `public_search_blocked`,
/// - every domain the turn and its thread carry is strictly `{DomainTag::Public}` (never leaking
///   private turn taint),
/// - the user asks about the weather (`asks_for_weather`) AND either `weather_location` is
///   configured OR the query names a specific public city (`mentions_other_city`),
/// - and the turn will run on a backend that supports tools (local or tool-capable cloud; a
///   text-only subscription CLI keeps its `auto` turn and uses pre-hydration instead).
#[must_use]
pub(crate) fn weather_offered(turn: &WeatherTurn<'_>) -> bool {
    let request = turn.request;
    if !turn.registered
        || turn.thread_locked
        || request.force_local_only
        || request.public_search_blocked
        || request.attachments.is_some()
        || request.answer_only
        || request.priority == LocalPriority::Background
        || turn.policy.policy_for(DomainTag::Public) != DomainPolicy::CloudAllowed
        || request.input_domains.is_empty()
    {
        return false;
    }
    if !asks_for_weather(&request.user_message) {
        return false;
    }
    if !turn.location_configured && !mentions_other_city(&request.user_message, "") {
        return false;
    }
    let only_public = turn.thread_taint.iter().all(|d| *d == DomainTag::Public)
        && request.input_domains.iter().all(|d| *d == DomainTag::Public)
        && request
            .retrieved_memories
            .iter()
            .all(|m| m.domain == DomainTag::Public)
        && request
            .verified_cards
            .iter()
            .all(|c| c.taint_domains().into_iter().all(|d| d == DomainTag::Public));
    if !only_public {
        return false;
    }
    match turn.cloud_takes_tools {
        None | Some(true) => true,
        Some(false) => request.target == RouteTarget::ForceLocal,
    }
}

/// Runtime check before executing a model-proposed `weather__get_forecast` call.
#[must_use]
pub(crate) fn call_allowed(
    policy: &PrivacyPolicy,
    decision: &core_router::RoutingDecision,
    is_background: bool,
) -> bool {
    !decision.locked_local
        && (!is_background || policy.background_allow_cloud)
        && policy.policy_for(DomainTag::Public) == DomainPolicy::CloudAllowed
        && strictly_public(&decision.domains)
}

/// Extracts the `weather` card from a turn's finished tool calls, if `weather__get_forecast` ran.
pub(crate) fn card_from_results(
    service: &WeatherService,
    results: &[(McpToolCall, TaintedContext<McpToolOutput>)],
) -> Option<HydratedCard> {
    if !service.is_registered() {
        return None;
    }
    let card = results
        .iter()
        .rev()
        .filter(|(call, _)| is_weather_tool(call))
        .map(|(_, output)| output.as_local_ref())
        .filter(|output| !output.is_error)
        .filter_map(|output| {
            let card = output.structured_content.as_ref()?.get("card")?.clone();
            let mut card: ResponseCard = serde_json::from_value(card).ok()?;
            card.enforce_bounds();
            (matches!(card, ResponseCard::Weather { .. }) && !card.is_empty()).then_some(card)
        })
        .next()?;
    Some(HydratedCard {
        domain: DomainTag::Public,
        trust: TrustTaint::UntrustedExternal,
        sync: DomainSyncState::LiveWeb,
        card,
    })
}

/// Pre-hydrates `ResponseCard::Weather` for an interactive weather query when `weather_location`
/// is configured, `DomainTag::Public` is `CloudAllowed`, and the turn is strictly `{Public}`.
pub(crate) async fn prehydrate_weather_card(
    state: &AppState,
    request: &RouteRequest,
) -> Option<HydratedCard> {
    if !state.weather.is_registered()
        || request.attachments.is_some()
        || request.force_local_only
        || request.public_search_blocked
        || request.answer_only
        || request.priority == LocalPriority::Background
        || !asks_for_weather(&request.user_message)
    {
        return None;
    }
    let policy = state.router.policy().await;
    if policy.policy_for(DomainTag::Public) != DomainPolicy::CloudAllowed {
        return None;
    }
    let thread = match core_store::ThreadStore::get_thread(state.store.as_ref(), request.thread_id).await {
        Ok(Some(thread)) => thread,
        _ => return None,
    };
    let space_blocks = match thread.space_id {
        Some(space_id) => {
            match core_store::SpaceStore::get_space(state.store.as_ref(), space_id).await {
                Ok(Some(space)) => space.is_local_only(&policy) || space.domain != DomainTag::Public,
                Ok(None) | Err(_) => true,
            }
        }
        None => false,
    };
    if thread.locked_local
        || space_blocks
        || !thread.taint_domains.iter().all(|d| *d == DomainTag::Public)
    {
        return None;
    }
    let only_public = !request.input_domains.is_empty()
        && request.input_domains.iter().all(|d| *d == DomainTag::Public)
        && request
            .retrieved_memories
            .iter()
            .all(|m| m.domain == DomainTag::Public)
        && request
            .verified_cards
            .iter()
            .all(|c| c.taint_domains().into_iter().all(|d| d == DomainTag::Public));
    if !only_public {
        return None;
    }
    let saved = load_vault_settings(&state.store)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.weather_location)?;
    // If the user explicitly asked about a different city (e.g. "weather in Tokyo"), let the
    // `weather__get_forecast` tool fetch that city instead of pre-hydrating the saved home city.
    if mentions_other_city(&request.user_message, &saved.label) {
        return None;
    }
    let call = McpToolCall::new(WEATHER_SERVER_ID, GET_FORECAST, &serde_json::Map::new()).ok()?;
    let tainted = TaintedContext::new_multi(
        call.clone(),
        request.input_domains.iter().copied(),
        request.input_trust,
    )
    .with_thread_id(request.thread_id);
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    match state.mcp.invoke(tainted, gate).await {
        Ok(McpInvokeOutcome::Completed { output }) => {
            card_from_results(&state.weather, &[(call, output)])
        }
        Ok(McpInvokeOutcome::ApprovalRequired { .. }) => None,
        Err(err) => {
            tracing::debug!(error = %err, "weather card pre-hydration skipped");
            None
        }
    }
}

/// Attaches a pre-hydrated `ResponseCard::Weather` to a voice satellite `request` when
/// `asks_for_weather(&request.user_message)` is true, `DomainTag::Public` is `CloudAllowed`, and
/// `VaultSettings::weather_location` is configured. The Open-Meteo call carries strictly
/// `{DomainTag::Public}` taint with empty arguments (sending only the saved home coordinates —
/// never room audio, transcript text, or conversation history), while the LLM turn itself stays
/// `RouteTarget::ForceLocal`.
pub(crate) async fn with_satellite_weather_card(
    state: &AppState,
    mut request: RouteRequest,
) -> RouteRequest {
    if !asks_for_weather(&request.user_message) {
        return request;
    }
    let policy = state.router.policy().await;
    if policy.policy_for(DomainTag::Public) != DomainPolicy::CloudAllowed {
        return request;
    }
    let Some(saved) = load_vault_settings(&state.store)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.weather_location)
    else {
        return request;
    };
    if mentions_other_city(&request.user_message, &saved.label) {
        return request;
    }
    let Ok(call) = McpToolCall::new(WEATHER_SERVER_ID, GET_FORECAST, &serde_json::Map::new())
    else {
        return request;
    };
    let tainted = TaintedContext::new_multi(
        call.clone(),
        [DomainTag::Public],
        TrustTaint::TrustedUser,
    )
    .with_thread_id(request.thread_id);
    let gate = GateContext {
        policy: &policy,
        consent: None,
        is_unattended: false,
    };
    if let Ok(McpInvokeOutcome::Completed { output }) = state.mcp.invoke(tainted, gate).await {
        if let Some(card) = card_from_results(&state.weather, &[(call, output)]) {
            request.verified_cards = with_web_card(&request.verified_cards, card);
        }
    }
    request
}

/// Attaches a pre-hydrated `ResponseCard::Weather` to `request` when eligible and drops the
/// redundant `weather__get_forecast` tool offer so the model answers directly from `<verified_cards>`.
pub(crate) async fn with_prehydrated_card(
    state: &AppState,
    mut request: RouteRequest,
) -> RouteRequest {
    if let Some(card) = prehydrate_weather_card(state, &request).await {
        request.verified_cards = with_web_card(&request.verified_cards, card);
        let weather_tool = tool_definition().name;
        request.tools.retain(|tool| tool.name != weather_tool);
    }
    request
}

/// Hydrates `ResponseCard::Weather` for scheduled morning briefings (#101) when
/// `VaultSettings::weather_location` is configured, `allow_cloud` is enabled for the job,
/// `policy.background_allow_cloud` is true, and `DomainTag::Public` is `CloudAllowed`.
/// Never fails the briefing on network error; returns `None` when background cloud is off or under
/// `StrictLocal` (Issue #109 review B1).
pub(crate) async fn hydrate_morning_briefing_card(
    service: &WeatherService,
    store: &SqliteStore,
    policy: &PrivacyPolicy,
    allow_cloud: bool,
) -> Option<HydratedCard> {
    if !allow_cloud
        || !policy.background_allow_cloud
        || policy.policy_for(DomainTag::Public) != DomainPolicy::CloudAllowed
    {
        return None;
    }
    let loc = load_vault_settings(store)
        .await
        .ok()
        .flatten()
        .and_then(|s| s.weather_location)?
        .validated()
        .ok()?;
    let cleared = TaintedContext::new(loc, DomainTag::Public, TrustTaint::TrustedUser)
        .as_background()
        .try_into_cloud_payload(policy, None)
        .ok()?;
    match service.fetch_forecast(cleared).await {
        Ok(card) if !card.is_empty() => Some(HydratedCard {
            domain: DomainTag::Public,
            trust: TrustTaint::UntrustedExternal,
            sync: DomainSyncState::LiveWeb,
            card,
        }),
        Ok(_) => None,
        Err(err) => {
            tracing::warn!(error = %err, "morning briefing weather fetch failed");
            None
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Loopback-only Settings geocode route
// ---------------------------------------------------------------------------------------------

fn this_machine_only(actor: Actor) -> Result<(), ApiError> {
    match actor {
        Actor::Device(_) => Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this_machine_only",
            "Weather location lookup is available on this machine only.",
        )),
        Actor::LocalUser | Actor::ConfigFile => Ok(()),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GeocodeQuery {
    q: String,
}

/// `GET /api/v1/weather/geocode?q=...` (loopback-only): looks up up to 5 city candidates via
/// Open-Meteo's geocoding API when the user explicitly searches in Settings.
pub async fn geocode(
    State(state): State<AppState>,
    actor: Actor,
    Query(params): Query<GeocodeQuery>,
) -> Result<impl IntoResponse, ApiError> {
    this_machine_only(actor)?;
    let query = sanitize_city_query(&params.q).ok_or_else(|| {
        ApiError::invalid("q must be 1 to 80 printable characters")
    })?;
    let results = state.weather.geocode_raw(&query).await.map_err(|err| {
        tracing::warn!(error = %err, "weather geocode lookup failed");
        ApiError::new(
            StatusCode::BAD_GATEWAY,
            "weather_geocode_failed",
            "Open-Meteo city search could not be reached right now.",
        )
    })?;
    Ok(Json(json!({ "results": results })))
}

#[cfg(test)]
#[path = "weather_tests.rs"]
mod tests;
