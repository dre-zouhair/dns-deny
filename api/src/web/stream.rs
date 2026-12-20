use super::*;
use filter::FilterVerdict;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use tokio::time::MissedTickBehavior;

static STREAM_NONCE: AtomicU64 = AtomicU64::new(0);

fn filters(fields: &Fields) -> LogQueryRequest {
    LogQueryRequest {
        q: (!fields.get("q").is_empty()).then(|| fields.get("q").into()),
        verdict: (!fields.get("verdict").is_empty()).then(|| fields.get("verdict").into()),
        client: (!fields.get("client").is_empty()).then(|| fields.get("client").into()),
        limit: Some(100),
        offset: Some(
            fields
                .get("page")
                .parse::<usize>()
                .unwrap_or(1)
                .clamp(1, 1_000_000)
                .saturating_sub(1)
                * 100,
        ),
    }
}

/// Mirrors the history query: "Pass" means every verdict except `Block`,
/// including explicit allowlist hits.
fn verdict_matches(filter: &str, verdict: &FilterVerdict) -> bool {
    match filter {
        "Block" => *verdict == FilterVerdict::Block,
        "Pass" => *verdict != FilterVerdict::Block,
        _ => true,
    }
}

fn params(fields: &Fields) -> String {
    serde_urlencoded::to_string([
        ("q", fields.get("q")),
        ("verdict", fields.get("verdict")),
        ("client", fields.get("client")),
    ])
    .unwrap_or_default()
}

fn stream_key(url: &str) -> String {
    let mut hash = 0xcbf2_9ce4_8422_2325u64;
    for byte in url.bytes() {
        hash ^= u64::from(byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{hash:016x}")
}

pub(super) async fn history(
    state: &ApiState,
    fields: &Fields,
    context: &mut Value,
) -> WebResult<()> {
    let mode = if ["history", "paused"].contains(&fields.get("mode")) {
        fields.get("mode")
    } else {
        "live"
    };
    let query_params = params(fields);
    let stream_url = format!("/ui/queries/stream?{query_params}");
    context["mode"] = json!(mode);
    context["logging_enabled"] = json!(state.logger.is_some());
    context["params"] = json!(query_params);
    let nonce = STREAM_NONCE.fetch_add(1, Ordering::Relaxed);
    context["stream_key"] = json!(format!("{}-{nonce}", stream_key(&stream_url)));
    context["stream_url"] = json!(stream_url);
    let config = state.config.load();
    let client_filter = fields.get("client").trim();
    let devices = state.network_tracker.get_devices().await;
    let mut has_selected_client = false;
    let mut clients: Vec<Value> = devices
        .into_iter()
        .map(|device| {
            let ip = device.ip.to_string();
            let name = alias_for(&config.client_aliases, &ip, device.mac.as_deref());
            let selected = !client_filter.is_empty()
                && core_dns::config::device_identifiers_match(&ip, client_filter);
            if selected {
                has_selected_client = true;
            }
            json!({"ip": ip, "name": name, "selected": selected})
        })
        .collect();
    if !client_filter.is_empty() && !has_selected_client {
        let name = alias_for(&config.client_aliases, client_filter, None);
        clients.push(json!({"ip": client_filter, "name": name, "selected": true}));
    }
    context["clients"] = json!(clients);
    context["page_number"] = json!(
        fields
            .get("page")
            .parse::<usize>()
            .unwrap_or(1)
            .clamp(1, 1_000_000)
    );
    context["rows"] = json!("");
    context["count"] = json!(0);
    if mode == "history" {
        match get_logs(State(state.clone()), Query(filters(fields))).await {
            Ok(Json(data)) => {
                context["count"] = json!(data.logs.len());
                let mut rows = String::new();
                for entry in data.logs {
                    let mac = entry
                        .client_ip
                        .parse::<IpAddr>()
                        .ok()
                        .and_then(|ip| state.network_tracker.find_mac(&ip));
                    rows.push_str(&row(&config, &entry, mac.as_deref())?);
                }
                context["rows"] = json!(rows);
            }
            Err(error) => context["error"] = json!(api_error(error)),
        }
    }
    Ok(())
}

fn alias_for(aliases: &[core_dns::config::ClientAlias], ip: &str, mac: Option<&str>) -> String {
    aliases
        .iter()
        .find(|alias| {
            core_dns::config::device_identifiers_match(&alias.identifier, ip)
                || mac.is_some_and(|mac| {
                    core_dns::config::device_identifiers_match(&alias.identifier, mac)
                })
        })
        .map(|alias| alias.name.clone())
        .unwrap_or_default()
}

fn row(config: &Config, entry: &HistoricalLogEntry, mac: Option<&str>) -> WebResult<String> {
    let timestamp = chrono::DateTime::<chrono::Utc>::from_timestamp_millis(entry.timestamp)
        .map(|time| time.format("%H:%M:%S").to_string())
        .unwrap_or_default();
    let duration = if entry.duration_ns >= 1_000_000 {
        format!("{:.1}ms", entry.duration_ns as f64 / 1_000_000.0)
    } else {
        format!("{}µs", entry.duration_ns / 1000)
    };
    render::template(
        "row.html",
        json!({"entry": entry, "time": timestamp, "duration": duration, "alias": alias_for(&config.client_aliases, &entry.client_ip, mac)}),
    )
}

fn patch_data(selector: &str, mode: &str, html: &str) -> String {
    let elements = html
        .split(['\n', '\r'])
        .filter(|line| !line.is_empty())
        .map(|line| format!("elements {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    if elements.is_empty() {
        format!("selector {selector}\nmode {mode}")
    } else {
        format!("selector {selector}\nmode {mode}\n{elements}")
    }
}

fn patch(selector: &str, mode: &str, html: &str) -> Event {
    Event::default()
        .event("datastar-patch-elements")
        .data(patch_data(selector, mode, html))
}
fn signals(value: Value) -> Event {
    Event::default()
        .event("datastar-patch-signals")
        .data(format!("signals {value}"))
}

fn session_expired_html() -> &'static str {
    "<div id=\"ui-error\" class=\"rules-error\" role=\"alert\" data-init=\"window.location.replace('/login.html?next=' + encodeURIComponent(window.location.pathname + window.location.search))\">Your session expired. Sign in again.</div>"
}

fn session_expired_event() -> Event {
    patch("#ui-error", "outer", session_expired_html())
}

pub(super) async fn queries(
    State(state): State<ApiState>,
    headers: HeaderMap,
    Query(fields): Query<Vec<(String, String)>>,
) -> Response {
    if headers
        .get("x-stop-live")
        .is_some_and(|value| value == "true")
    {
        return StatusCode::NO_CONTENT.into_response();
    }
    let Some(logger) = state.logger.clone() else {
        return Sse::new(tokio_stream::iter([Ok::<_, Infallible>(signals(
            json!({"live": false, "logging_enabled": false, "stream_status": "Query logging is disabled", "active_stream_url": ""}),
        ))]))
        .into_response();
    };
    let fields = Fields(fields);
    let query = fields.get("q").to_lowercase();
    let verdict = fields.get("verdict").to_owned();
    let client = fields.get("client").trim().to_owned();
    let client_ip_filter: Option<IpAddr> = client.parse().ok();
    let token = cookie_session(&headers).unwrap_or_default().to_owned();
    let mut receiver = logger.subscribe();
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<Event, Infallible>>(4);
    tokio::spawn(async move {
        const VERIFY_INTERVAL: Duration = Duration::from_secs(2);
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        tick.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut pending = VecDeque::with_capacity(500);
        let mut sequence = 0u64;
        let mut sent_rows = 0usize;
        let mut pruned_initial = false;
        let mut warning = false;
        if !state.sessions.verify(&token) {
            let _ = tx.send(Ok(session_expired_event())).await;
            return;
        }
        let mut last_verify = std::time::Instant::now();
        if tx
            .send(Ok(signals(
                json!({"stream_status": "connected (live)", "stream_tick": 0}),
            )))
            .await
            .is_err()
        {
            return;
        }
        loop {
            tokio::select! {
                _ = tx.closed() => break,
                received = receiver.recv() => match received {
                    Ok(entry) => {
                        let client_matches = client.is_empty()
                            || client_ip_filter.is_some_and(|ip| ip == entry.client_ip);
                        if entry.name.to_lowercase().contains(&query) && verdict_matches(&verdict, &entry.verdict) && client_matches {
                            if pending.len() == 500 { pending.pop_front(); warning = true; }
                            pending.push_back(entry);
                        }
                    },
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => warning = true,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
                _ = tick.tick() => {
                    if !pending.is_empty() || last_verify.elapsed() >= VERIFY_INTERVAL {
                        last_verify = std::time::Instant::now();
                        if !state.sessions.verify(&token) {
                            let _ = tx.send(Ok(session_expired_event())).await;
                            break;
                        }
                    }
                    if warning {
                        if tx.send(Ok(patch("#query-warning", "outer", "<p id=\"query-warning\" class=\"settings-note\">Some live queries were missed. Search history for the complete log.</p>"))).await.is_err() { break; }
                        warning = false;
                    }
                    if pending.is_empty() { continue; }
                    let config = state.config.load();
                    let mut html = String::new();
                    let mut batch_len = 0usize;
                    while let Some(entry) = pending.pop_back() {
                        let mac = state.network_tracker.find_mac(&entry.client_ip);
                        let historical = HistoricalLogEntry {
                            timestamp: entry.timestamp.duration_since(UNIX_EPOCH).map_or(0, |duration| duration.as_millis().min(i64::MAX as u128) as i64),
                            client_ip: entry.client_ip.to_string(), name: entry.name, qtype: entry.qtype.to_string(),
                            response_code: entry.response_code.to_string(), duration_ns: entry.duration_ns,
                            verdict: format!("{:?}", entry.verdict), resolver: entry.resolver.into_owned(),
                        };
                        if let Ok(markup) = row(&config, &historical, mac.as_deref()) {
                            html.push_str(&markup);
                            batch_len += 1;
                        }
                    }
                    if batch_len == 0 { continue; }
                    if tx.send(Ok(patch("#query-rows", "prepend", &html))).await.is_err() { return; }
                    sent_rows = sent_rows.saturating_add(batch_len);
                    // CSS selection bounds the DOM across pause/resume and filter
                    // switches without a browser row model or per-session snapshot cache.
                    if (!pruned_initial || sent_rows > 500)
                        && tx
                            .send(Ok(patch("#query-rows > :nth-child(n + 501)", "remove", "")))
                            .await
                            .is_err()
                    {
                        return;
                    }
                    pruned_initial = true;
                    sequence = sequence.wrapping_add(1);
                    if tx.send(Ok(signals(json!({"stream_tick": sequence})))).await.is_err() { break; }
                }
            }
        }
    });
    Sse::new(tokio_stream::wrappers::ReceiverStream::new(rx))
        .keep_alive(KeepAlive::default())
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn live_verdict_filter_matches_history_semantics() {
        assert!(verdict_matches("", &FilterVerdict::Allow));
        assert!(verdict_matches("Block", &FilterVerdict::Block));
        assert!(!verdict_matches("Block", &FilterVerdict::Allow));
        assert!(verdict_matches("Pass", &FilterVerdict::Pass));
        assert!(verdict_matches("Pass", &FilterVerdict::Allow));
        assert!(!verdict_matches("Pass", &FilterVerdict::Block));
    }

    #[test]
    fn patch_data_neutralizes_bare_cr_and_omits_empty_elements() {
        let data = patch_data("#x", "outer", "<a>\rselector #y\rmode replace\r\n<b>");
        assert!(!data.contains('\r'));
        for line in data.lines().skip(2) {
            assert!(line.starts_with("elements "), "unprefixed line: {line:?}");
        }
        assert_eq!(patch_data("#x", "remove", ""), "selector #x\nmode remove");
    }

    #[test]
    fn alias_for_matches_compressed_ipv6_and_mac() {
        let aliases = [
            core_dns::config::ClientAlias {
                identifier: "2001:0DB8::0001".into(),
                name: "Desktop".into(),
            },
            core_dns::config::ClientAlias {
                identifier: "aa-bb-cc-dd-ee-ff".into(),
                name: "Phone".into(),
            },
        ];
        assert_eq!(alias_for(&aliases, "2001:db8::1", None), "Desktop");
        assert_eq!(
            alias_for(&aliases, "192.168.1.10", Some("AA:BB:CC:DD:EE:FF")),
            "Phone"
        );
        assert_eq!(alias_for(&aliases, "192.168.1.11", None), "");
    }

    #[test]
    fn session_expired_html_preserves_alert_classes_and_next_param() {
        let html = session_expired_html();
        assert!(html.contains(r#"id="ui-error""#));
        assert!(html.contains(r#"class="rules-error""#));
        assert!(html.contains(r#"role="alert""#));
        assert!(html.contains("/login.html?next="));
    }

    #[test]
    fn stream_key_changes_with_filter_url() {
        let a = stream_key("/ui/queries/stream?q=&verdict=&client=");
        let b = stream_key("/ui/queries/stream?q=example.com&verdict=&client=");
        assert_eq!(a.len(), 16);
        assert_ne!(a, b);
        assert_eq!(a, stream_key("/ui/queries/stream?q=&verdict=&client="));
    }
}
