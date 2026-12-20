use std::fmt;
use std::time::Duration;

use futures_util::{StreamExt, stream::BoxStream};
use hickory_proto::op::{DnsRequest, DnsRequestOptions, DnsResponse};
use hickory_proto::op::{Message, MessageType};
use hickory_proto::serialize::binary::BinDecodable;
use hickory_resolver::net::{
    NetError, dnssec::DnssecDnsHandle, runtime::TokioRuntimeProvider, xfer::DnsHandle,
};
use reqwest::Client;
use tracing::debug;

pub const MAX_DOH_MESSAGE_BYTES: usize = 65_535;
const DOH_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const DOH_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const DOH_VALIDATION_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DohConfigError {
    InvalidUrl(String),
    ClientBuild(String),
}

impl fmt::Display for DohConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidUrl(reason) => write!(f, "invalid DoH URL: {reason}"),
            Self::ClientBuild(reason) => write!(f, "failed to build DoH client: {reason}"),
        }
    }
}

impl std::error::Error for DohConfigError {}

#[derive(Clone)]
pub struct DohClient {
    transport: DohTransport,
    validator: DnssecDnsHandle<DohTransport>,
}

impl fmt::Debug for DohClient {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DohClient")
            .field("urls", &self.transport.urls)
            .finish()
    }
}

#[derive(Clone, Debug)]
struct DohTransport {
    client: Client,
    urls: Vec<String>,
}

impl DnsHandle for DohTransport {
    type Response = BoxStream<'static, Result<DnsResponse, NetError>>;
    type Runtime = TokioRuntimeProvider;

    fn send(&self, request: DnsRequest) -> Self::Response {
        let transport = self.clone();
        Box::pin(futures_util::stream::once(async move {
            let wire = request.to_vec()?;
            let response = transport
                .query_encoded(&request, wire)
                .await
                .map_err(|error| NetError::from(error.to_string()))?;
            Ok(DnsResponse::from_message(response)?)
        }))
    }
}

fn validate_doh_url(url: &str) -> Result<(), DohConfigError> {
    let parsed =
        reqwest::Url::parse(url).map_err(|error| DohConfigError::InvalidUrl(error.to_string()))?;
    if parsed.scheme() != "https" {
        return Err(DohConfigError::InvalidUrl(
            "scheme must be https".to_string(),
        ));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(DohConfigError::InvalidUrl("host is required".to_string()));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(DohConfigError::InvalidUrl(
            "embedded username/password are not allowed".to_string(),
        ));
    }
    Ok(())
}

impl DohClient {
    pub fn new(url: String) -> Result<Self, DohConfigError> {
        Self::with_upstreams(vec![url])
    }

    pub fn with_upstreams(urls: Vec<String>) -> Result<Self, DohConfigError> {
        let mut unique_urls = Vec::new();
        for url in urls {
            validate_doh_url(&url)?;
            if !unique_urls.contains(&url) {
                unique_urls.push(url);
            }
        }
        if unique_urls.is_empty() {
            return Err(DohConfigError::InvalidUrl(
                "at least one DoH URL is required".to_string(),
            ));
        }
        let client = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(DOH_CONNECT_TIMEOUT)
            .timeout(DOH_REQUEST_TIMEOUT)
            .build()
            .map_err(|error| DohConfigError::ClientBuild(error.to_string()))?;
        let transport = DohTransport {
            client,
            urls: unique_urls,
        };
        let validator = DnssecDnsHandle::new(transport.clone());
        Ok(Self {
            transport,
            validator,
        })
    }

    pub fn url(&self) -> &str {
        self.transport
            .urls
            .first()
            .map(String::as_str)
            .unwrap_or_default()
    }

    pub fn urls(&self) -> &[String] {
        &self.transport.urls
    }

    pub async fn query_validated(&self, request: Message) -> Result<Message, NetError> {
        let dnssec_ok = request
            .edns
            .as_ref()
            .is_some_and(|edns| edns.flags().dnssec_ok);
        let result = tokio::time::timeout(
            DOH_VALIDATION_TIMEOUT,
            self.validator
                .send(DnsRequest::new(request, DnsRequestOptions::default()))
                .next(),
        )
        .await
        .map_err(|_| NetError::from("DoH DNSSEC validation timed out"))?
        .ok_or_else(|| NetError::from("DoH validator returned no response"))?;
        Ok(crate::dnssec::validated_message(result)?.maybe_strip_dnssec_records(dnssec_ok))
    }

    pub async fn query_message(
        &self,
        request: &Message,
    ) -> Result<Message, Box<dyn std::error::Error + Send + Sync>> {
        let wire = request.to_vec()?;
        self.transport.query_encoded(request, wire).await
    }

    pub async fn query(
        &self,
        request_bytes: &[u8],
    ) -> Result<Message, Box<dyn std::error::Error + Send + Sync>> {
        self.transport.query(request_bytes).await
    }
}

impl DohTransport {
    /// Queries the DoH server with a DNS wire-format request.
    pub async fn query(
        &self,
        request_bytes: &[u8],
    ) -> Result<Message, Box<dyn std::error::Error + Send + Sync>> {
        let request = Message::from_bytes(request_bytes)?;
        self.query_encoded(&request, request_bytes.to_vec()).await
    }

    async fn query_encoded(
        &self,
        request: &Message,
        request_bytes: Vec<u8>,
    ) -> Result<Message, Box<dyn std::error::Error + Send + Sync>> {
        if request.message_type != MessageType::Query || request.queries.len() != 1 {
            return Err("DoH request must be a single DNS query".into());
        }
        let mut last_error: Option<Box<dyn std::error::Error + Send + Sync>> = None;
        let last_index = self.urls.len().saturating_sub(1);
        let mut request_bytes = Some(request_bytes);
        for (idx, url) in self.urls.iter().enumerate() {
            let body = if idx == last_index {
                request_bytes.take().unwrap_or_default()
            } else {
                request_bytes.as_ref().cloned().unwrap_or_default()
            };
            match self.query_single(url, request, body).await {
                Ok(response) => return Ok(response),
                Err(error) => {
                    debug!("DoH request to {} failed: {}", url, error);
                    last_error = Some(error);
                }
            }
        }
        Err(last_error.unwrap_or_else(|| "no DoH upstream configured".into()))
    }

    async fn query_single(
        &self,
        url: &str,
        request: &Message,
        request_bytes: Vec<u8>,
    ) -> Result<Message, Box<dyn std::error::Error + Send + Sync>> {
        debug!("Sending DoH request to {}", url);

        let response = self
            .client
            .post(url)
            .header("content-type", "application/dns-message")
            .header("accept", "application/dns-message")
            .body(request_bytes)
            .send()
            .await?;

        if !response.status().is_success() {
            return Err(format!("DoH server returned status: {}", response.status()).into());
        }
        if let Some(content_type) = response.headers().get(reqwest::header::CONTENT_TYPE) {
            let content_type = content_type.to_str()?;
            let media_type = content_type.split(';').next().unwrap_or_default().trim();
            if !media_type.eq_ignore_ascii_case("application/dns-message") {
                return Err(format!("unexpected DoH content type: {content_type}").into());
            }
        } else {
            return Err("DoH response is missing Content-Type".into());
        }
        if let Some(content_length) = response.content_length()
            && content_length > MAX_DOH_MESSAGE_BYTES as u64
        {
            return Err("DoH response exceeds the DNS wire-size limit".into());
        }

        let mut body = Vec::new();
        let mut response = response;
        while let Some(chunk) = response.chunk().await? {
            if body.len() + chunk.len() > MAX_DOH_MESSAGE_BYTES {
                return Err("DoH response exceeds the DNS wire-size limit".into());
            }
            body.extend_from_slice(&chunk);
        }
        let response = Message::from_bytes(&body)?;
        validate_response(request, response)
    }
}

fn validate_response(
    request: &Message,
    response: Message,
) -> Result<Message, Box<dyn std::error::Error + Send + Sync>> {
    if response.message_type != MessageType::Response {
        return Err("DoH response is not a DNS response".into());
    }
    if response.metadata.id != request.metadata.id {
        return Err("DoH response transaction ID does not match".into());
    }
    if response.metadata.op_code != request.metadata.op_code {
        return Err("DoH response opcode does not match".into());
    }
    if response.queries.len() != 1 {
        return Err("DoH response must contain exactly one question".into());
    }
    let expected = &request.queries[0];
    let actual = &response.queries[0];
    if actual.name != expected.name
        || actual.query_type != expected.query_type
        || actual.query_class != expected.query_class
    {
        return Err("DoH response question does not match the request".into());
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_https_and_embedded_credentials() {
        assert!(DohClient::new("http://dns.example/dns-query".to_string()).is_err());
        assert!(DohClient::new("https://user:pass@dns.example/dns-query".to_string()).is_err());
        assert!(DohClient::new("https://".to_string()).is_err());
        assert!(DohClient::new("https://dns.example/dns-query".to_string()).is_ok());
    }

    #[test]
    fn with_upstreams_validates_all_and_deduplicates() {
        assert!(DohClient::with_upstreams(vec![]).is_err());
        assert!(
            DohClient::with_upstreams(vec![
                "https://dns1.example/dns-query".to_string(),
                "http://insecure.example/dns-query".to_string(),
            ])
            .is_err()
        );
        let client = DohClient::with_upstreams(vec![
            "https://dns1.example/dns-query".to_string(),
            "https://dns1.example/dns-query".to_string(),
            "https://dns2.example/dns-query".to_string(),
        ])
        .unwrap();
        assert_eq!(client.url(), "https://dns1.example/dns-query");
        assert_eq!(client.urls().len(), 2);
    }

    #[test]
    fn rejects_mismatched_dns_response() {
        let mut request = Message::query();
        request.add_query(hickory_proto::op::Query::query(
            "example.com.".parse().unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        let mut response = Message::response(request.metadata.id, request.metadata.op_code);
        response.add_query(hickory_proto::op::Query::query(
            "other.example.".parse().unwrap(),
            hickory_proto::rr::RecordType::A,
        ));
        assert!(validate_response(&request, response).is_err());
    }
}

#[cfg(test)]
#[path = "doh_tests.rs"]
pub(crate) mod validation_tests;
