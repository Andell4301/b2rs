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
            ("cap_exceeded" | "storage_cap_exceeded" | "transaction_cap_exceeded", _) => Self::CapExceeded,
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
}

fn from_response(status: StatusCode, body: Value) -> B2APIError {
    let code = body.get("code").and_then(Value::as_str).unwrap_or("").to_string();
    let message = body.get("message").and_then(Value::as_str).unwrap_or_else(|| status.canonical_reason().unwrap_or("")).to_string();
    let kind = B2APIErrorKind::from_code_status(&code, status.as_u16());
    B2APIError { kind, status, code, message, raw: body }
}

pub(crate) async fn raise_if_error(resp: Response) -> B2Result<Response> {
    let status = resp.status();
    if status.is_success() {
        return Ok(resp);
    }
    let text = resp.text().await?;
    let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| Value::String(text));
    Err(from_response(status, body).into())
}
