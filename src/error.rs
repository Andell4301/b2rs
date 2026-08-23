use reqwest::header::{InvalidHeaderName, InvalidHeaderValue};
use reqwest::{Error as ReqwestError, Response, StatusCode};
use serde_json::Value;
use thiserror::Error;

pub type B2Result<T> = Result<T, B2Error>;

#[derive(Debug, Error)]
pub enum B2Error {
    #[error("API error: {0}")]
    Api(#[from] B2APIError),
    #[error("not yet authorized: call authorize() or ensure() first")]
    NotYetAuthorized,
    #[error("invalid input: {0}")]
    InvalidInput(String),
    #[error("HTTP error: {0}")]
    Http(#[from] ReqwestError),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("invalid HTTP header value: {0}")]
    HeaderValue(#[from] InvalidHeaderValue),
    #[error("invalid HTTP header name: {0}")]
    HeaderName(#[from] InvalidHeaderName),
}

impl B2Error {
    /// The API error inside this error, if it is one.
    pub fn api(&self) -> Option<&B2APIError> {
        match self {
            Self::Api(err) => Some(err),
            _ => None,
        }
    }

    /// Seconds the server asked us to wait, from the Retry-After header.
    pub fn retry_after(&self) -> Option<u64> {
        self.api().and_then(|err| err.retry_after)
    }

    /// True when the remedy is to call b2_authorize_account again.
    pub fn is_auth_expired(&self) -> bool {
        self.api().is_some_and(B2APIError::is_auth_expired)
    }

    /// True for a transport-level failure worth another attempt: the
    /// connection never opened, timed out, or broke while the request was
    /// being sent or the response body read.
    pub fn is_transport(&self) -> bool {
        match self {
            Self::Http(err) => err.is_timeout() || err.is_connect() || err.is_request() || (err.is_decode() && is_wire_failure(err)),
            _ => false,
        }
    }

    /// True when an API call (anything but an upload) is worth repeating
    /// after a backoff. See [`B2APIError::is_retryable`].
    pub fn is_retryable(&self) -> bool {
        self.api().is_some_and(B2APIError::is_retryable) || self.is_transport()
    }

    /// True when an upload is worth repeating. See
    /// [`B2APIError::is_upload_retryable`].
    pub fn is_upload_retryable(&self) -> bool {
        self.api().is_some_and(B2APIError::is_upload_retryable) || self.is_transport()
    }

    /// True when a failed upload must be retried against a *fresh* upload
    /// URL rather than the one it just used. See
    /// [`B2APIError::requires_new_upload_url`]; a broken connection always
    /// qualifies.
    pub fn requires_new_upload_url(&self) -> bool {
        self.api().is_some_and(B2APIError::requires_new_upload_url) || self.is_transport()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum B2APIErrorKind {
    BadRequest,
    InvalidBucketName,
    DuplicateBucketName,
    Unauthorized,
    BadAuthToken,
    ExpiredAuthToken,
    Forbidden,
    CapExceeded,
    NotFound,
    RequestTimeout,
    TooManyRequests,
    Internal,
    ServiceUnavailable,
    Unknown(String),
}

impl B2APIErrorKind {
    fn from_code_status(code: &str, status: u16) -> Self {
        match (code, status) {
            ("bad_request", _) => Self::BadRequest,
            ("invalid_bucket_name", _) => Self::InvalidBucketName,
            ("duplicate_bucket_name", _) => Self::DuplicateBucketName,
            ("bad_auth_token", _) => Self::BadAuthToken,
            ("expired_auth_token", _) => Self::ExpiredAuthToken,
            ("unauthorized" | "unsupported", _) => Self::Unauthorized,
            ("cap_exceeded" | "storage_cap_exceeded" | "transaction_cap_exceeded" | "download_cap_exceeded", _) => Self::CapExceeded,
            ("not_found" | "file_not_present", _) => Self::NotFound,
            ("request_timeout", _) => Self::RequestTimeout,
            ("too_many_requests", _) => Self::TooManyRequests,
            ("internal_error", _) => Self::Internal,
            ("service_unavailable", _) => Self::ServiceUnavailable,
            (_, 400) => Self::BadRequest,
            (_, 401) => Self::Unauthorized,
            (_, 403) => Self::Forbidden,
            (_, 404) => Self::NotFound,
            (_, 408) => Self::RequestTimeout,
            (_, 429) => Self::TooManyRequests,
            (_, 500) => Self::Internal,
            (_, 503) => Self::ServiceUnavailable,
            _ => Self::Unknown(code.to_string()),
        }
    }
}

#[derive(Debug, Clone, Error)]
#[error("[{status} {code}] {message}")]
pub struct B2APIError {
    pub kind: B2APIErrorKind,
    pub status: StatusCode,
    pub code: String,
    pub message: String,
    pub raw: Value,
    pub retry_after: Option<u64>,
}

impl B2APIError {
    /// True when the remedy is a fresh authorization token: for an API call
    /// that means `b2_authorize_account` again, for an upload it means a new
    /// upload URL.
    pub fn is_auth_expired(&self) -> bool {
        matches!(self.kind, B2APIErrorKind::BadAuthToken | B2APIErrorKind::ExpiredAuthToken)
    }

    /// The B2 integration checklist asks clients to back off and retry on
    /// 429 (honouring `Retry-After`) and on every 5xx; a 408 is the server
    /// giving up on a slow request and is retried the same way.
    pub fn is_retryable(&self) -> bool {
        matches!(self.status.as_u16(), 408 | 429) || self.status.is_server_error()
    }

    /// Uploads retry everything [`is_retryable`](Self::is_retryable) does,
    /// plus a 401, which for an upload URL means its token expired.
    pub fn is_upload_retryable(&self) -> bool {
        self.status.as_u16() == 401 || self.is_retryable()
    }

    /// Per the B2 upload rules, a 401, a 408, or any 5xx means the upload URL
    /// is spent and the retry needs a new one from `b2_get_upload_url`. A 429
    /// is the one retryable failure that leaves the URL usable: the client
    /// only has to wait.
    pub fn requires_new_upload_url(&self) -> bool {
        self.is_upload_retryable() && self.status.as_u16() != 429
    }
}

/// reqwest reports a connection that died while the response body was being
/// read as a decode error, the same kind it uses when the body is not valid
/// JSON. The two are told apart by what caused them: a malformed body carries
/// a serde error in its source chain, and every other decode error reqwest
/// produces (a body read cut short, a decompression failure) is the wire.
fn is_wire_failure(err: &reqwest::Error) -> bool {
    let mut source = std::error::Error::source(err);
    while let Some(cause) = source {
        if cause.is::<serde_json::Error>() {
            return false;
        }
        source = cause.source();
    }
    true
}

fn parse_retry_after(value: Option<&reqwest::header::HeaderValue>) -> Option<u64> {
    value?.to_str().ok()?.trim().parse::<u64>().ok()
}

fn from_response(status: StatusCode, body: Value, retry_after: Option<u64>) -> B2APIError {
    let code = body.get("code").and_then(Value::as_str).unwrap_or("").to_string();
    let message = body.get("message").and_then(Value::as_str).unwrap_or_else(|| status.canonical_reason().unwrap_or("")).to_string();
    let kind = B2APIErrorKind::from_code_status(&code, status.as_u16());
    B2APIError { kind, status, code, message, raw: body, retry_after }
}

pub(crate) async fn raise_if_error(resp: Response) -> B2Result<Response> {
    match error_from_response(resp).await? {
        Ok(resp) => Ok(resp),
        Err(err) => Err(err.into()),
    }
}

pub(crate) async fn error_from_response(resp: Response) -> B2Result<Result<Response, B2APIError>> {
    let status = resp.status();
    if status.is_success() {
        return Ok(Ok(resp));
    }
    let retry_after = parse_retry_after(resp.headers().get(reqwest::header::RETRY_AFTER));
    let text = resp.text().await?;
    let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| Value::String(text));
    Ok(Err(from_response(status, body, retry_after)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn api_error(status: u16, code: &str) -> B2Error {
        B2Error::Api(from_response(StatusCode::from_u16(status).unwrap(), serde_json::json!({ "code": code, "message": "" }), None))
    }

    #[test]
    fn api_calls_retry_on_timeout_throttle_and_server_errors() {
        for (status, code) in [(408, "request_timeout"), (429, "too_many_requests"), (500, "internal_error"), (502, "bad_gateway"), (503, "service_unavailable"), (504, "gateway_timeout")] {
            assert!(api_error(status, code).is_retryable(), "{status} {code}");
        }
        for (status, code) in [(400, "bad_request"), (401, "unauthorized"), (403, "cap_exceeded"), (404, "not_found")] {
            assert!(!api_error(status, code).is_retryable(), "{status} {code}");
        }
    }

    #[test]
    fn uploads_also_retry_on_expired_upload_tokens() {
        assert!(api_error(401, "expired_auth_token").is_upload_retryable());
        assert!(api_error(401, "unauthorized").is_upload_retryable());
        assert!(api_error(503, "service_unavailable").is_upload_retryable());
        assert!(!api_error(400, "bad_request").is_upload_retryable());
        assert!(!api_error(403, "storage_cap_exceeded").is_upload_retryable());
    }

    #[test]
    fn only_a_throttle_keeps_the_upload_url() {
        assert!(!api_error(429, "too_many_requests").requires_new_upload_url());
        for (status, code) in [(401, "expired_auth_token"), (408, "request_timeout"), (500, "internal_error"), (503, "service_unavailable")] {
            assert!(api_error(status, code).requires_new_upload_url(), "{status} {code}");
        }
        assert!(!api_error(400, "bad_request").requires_new_upload_url());
    }

    #[test]
    fn only_token_errors_are_auth_expired() {
        assert!(api_error(401, "expired_auth_token").is_auth_expired());
        assert!(api_error(401, "bad_auth_token").is_auth_expired());
        assert!(!api_error(401, "unauthorized").is_auth_expired());
        assert!(!api_error(503, "service_unavailable").is_auth_expired());
    }

    #[test]
    fn retry_after_is_read_from_api_errors_only() {
        let throttled = B2Error::Api(from_response(StatusCode::TOO_MANY_REQUESTS, serde_json::json!({ "code": "too_many_requests" }), Some(7)));
        assert_eq!(throttled.retry_after(), Some(7));
        assert_eq!(api_error(503, "service_unavailable").retry_after(), None);
        assert_eq!(B2Error::InvalidInput(String::new()).retry_after(), None);
    }

    #[test]
    fn retry_after_header_is_parsed_as_seconds() {
        assert_eq!(parse_retry_after(Some(&reqwest::header::HeaderValue::from_static("7"))), Some(7));
        assert_eq!(parse_retry_after(Some(&reqwest::header::HeaderValue::from_static(" 12 "))), Some(12));
        assert_eq!(parse_retry_after(Some(&reqwest::header::HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"))), None);
        assert_eq!(parse_retry_after(None), None);
    }
}
