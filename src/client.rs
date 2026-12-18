use crate::auth::B2Auth;
use crate::constants::USER_AGENT;
use crate::enums::{BucketType, BucketTypeFilter, Capability, LegalHoldStatus};
use crate::error::{B2Error, B2Result, error_from_response};
use crate::models::*;
use async_stream::try_stream;
use bytes::Bytes;
use futures_core::stream::Stream;
use mime_guess;
use reqwest::header::{CONTENT_TYPE, HeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, Response};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use url_escape;

const NO_QUERY: &[(&str, String)] = &[];

#[derive(Clone, Copy)]
enum RequestTarget<'a> {
    Api(&'a str),
    Download(&'a str),
    Upload(&'a str),
}

// The copy and notification endpoints also document their single result
// wrapped in an array. Never silently discard additional results.
#[derive(serde::Deserialize)]
#[serde(untagged)]
enum SingleResponse<T> {
    Wrapped([T; 1]),
    Object {
        #[serde(flatten)]
        value: T,
    },
}

impl<T> SingleResponse<T> {
    fn into_inner(self) -> T {
        match self {
            Self::Wrapped([value]) | Self::Object { value } => value,
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct BucketOptions {
    pub bucket_info: Option<HashMap<String, Value>>,
    pub cors_rules: Option<Vec<CORSRule>>,
    pub lifecycle_rules: Option<Vec<LifecycleRule>>,
    pub file_lock_enabled: Option<bool>,
    pub default_server_side_encryption: Option<ServerSideEncryptionValue>,
    pub replication_configuration: Option<ReplicationConfigurationValue>,
}

impl BucketOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct UpdateBucketOptions {
    pub bucket_type: Option<BucketType>,
    pub bucket_info: Option<HashMap<String, Value>>,
    pub cors_rules: Option<Vec<CORSRule>>,
    pub lifecycle_rules: Option<Vec<LifecycleRule>>,
    pub default_server_side_encryption: Option<ServerSideEncryptionValue>,
    pub default_retention: Option<DefaultFileRetentionConfiguration>,
    pub replication_configuration: Option<ReplicationConfigurationValue>,
    pub if_revision_is: Option<i64>,
    pub file_lock_enabled: Option<bool>,
}

impl UpdateBucketOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct UploadFileOptions {
    pub data: Option<Bytes>,
    pub file_path: Option<PathBuf>,
    pub content_type: Option<String>,
    pub content_sha1: Option<String>,
    pub file_info: Option<HashMap<String, String>>,
    pub last_modified_millis: Option<i64>,
    pub content_disposition: Option<String>,
    pub content_language: Option<String>,
    pub expires: Option<String>,
    pub cache_control: Option<String>,
    pub content_encoding: Option<String>,
    pub custom_upload_timestamp: Option<i64>,
    pub legal_hold: Option<String>,
    pub retention_mode: Option<String>,
    pub retention_retain_until_timestamp: Option<i64>,
    pub server_side_encryption: Option<String>,
    pub sse_c_algorithm: Option<String>,
    pub sse_c_key_b64: Option<String>,
    pub sse_c_key_md5_b64: Option<String>,
}

impl UploadFileOptions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn new_from_path(path: &Path) -> Self {
        Self { file_path: Some(path.to_path_buf()), ..Default::default() }
    }

    pub fn new_from_data(data: impl Into<Bytes>) -> Self {
        Self { data: Some(data.into()), ..Default::default() }
    }
}

#[derive(Debug, Clone, Default)]
pub struct DownloadAuthorizationOptions {
    pub b2_content_disposition: Option<String>,
    pub b2_content_language: Option<String>,
    pub b2_expires: Option<String>,
    pub b2_cache_control: Option<String>,
    pub b2_content_encoding: Option<String>,
    pub b2_content_type: Option<String>,
}

impl DownloadAuthorizationOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct DownloadOptions {
    pub byte_range: Option<String>,
    pub download_auth_token: Option<String>,
    pub sse_c_algorithm: Option<String>,
    pub sse_c_key_b64: Option<String>,
    pub sse_c_key_md5_b64: Option<String>,
    pub b2_content_disposition: Option<String>,
    pub b2_content_language: Option<String>,
    pub b2_expires: Option<String>,
    pub b2_cache_control: Option<String>,
    pub b2_content_encoding: Option<String>,
    pub b2_content_type: Option<String>,
}

impl DownloadOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct StartLargeFileOptions {
    pub content_type: Option<String>,
    pub file_info: Option<HashMap<String, String>>,
    pub custom_upload_timestamp: Option<i64>,
    pub legal_hold: Option<String>,
    pub file_retention: Option<FileRetentionValue>,
    pub server_side_encryption: Option<ServerSideEncryptionValue>,
}

impl StartLargeFileOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct UploadPartOptions {
    pub content_sha1: Option<String>,
    pub sse_c_algorithm: Option<String>,
    pub sse_c_key_b64: Option<String>,
    pub sse_c_key_md5_b64: Option<String>,
}

impl UploadPartOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct CopyPartOptions {
    pub byte_range: Option<String>,
    pub source_server_side_encryption: Option<ServerSideEncryptionValue>,
    pub destination_server_side_encryption: Option<ServerSideEncryptionValue>,
}

impl CopyPartOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone, Default)]
pub struct CopyFileOptions {
    pub destination_bucket_id: Option<String>,
    pub byte_range: Option<String>,
    pub metadata_directive: Option<String>,
    pub content_type: Option<String>,
    pub file_info: Option<HashMap<String, String>>,
    pub file_retention: Option<FileRetentionValue>,
    pub legal_hold: Option<String>,
    pub source_server_side_encryption: Option<ServerSideEncryptionValue>,
    pub destination_server_side_encryption: Option<ServerSideEncryptionValue>,
}

impl CopyFileOptions {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug, Clone)]
pub struct B2Client {
    pub auth: B2Auth,
    pub api_version: String,
    pub max_retries: u32,
    pub backoff_base_secs: u64,
    pub backoff_max_secs: u64,
    client: Client,
}

impl B2Client {
    pub fn new(auth: B2Auth) -> B2Result<Self> {
        Self::new_with_timeout(auth, Duration::from_secs(600))
    }

    pub fn new_with_timeout(auth: B2Auth, timeout: Duration) -> B2Result<Self> {
        let client = Client::builder().timeout(timeout).user_agent(USER_AGENT).build()?;
        let api_version = auth.api_version().to_string();
        Ok(Self { auth, api_version, max_retries: 4, backoff_base_secs: 1, backoff_max_secs: 64, client })
    }

    pub fn new_with_client(auth: B2Auth, client: Client) -> Self {
        let api_version = auth.api_version().to_string();
        Self { auth, api_version, max_retries: 4, backoff_base_secs: 1, backoff_max_secs: 64, client }
    }

    pub fn reqwest_client(&self) -> &Client {
        &self.client
    }

    pub async fn account_id(&self) -> B2Result<String> {
        self.auth.account_id().await
    }

    pub async fn authorize_account(&self) -> B2Result<AuthorizeAccountResponse> {
        self.auth.authorize(Some(&self.client)).await
    }

    pub async fn ensure_authorized(&self) -> B2Result<AuthorizeAccountResponse> {
        self.auth.ensure(Some(&self.client)).await
    }

    /// How long to wait before retry number `attempt` (counting from zero):
    /// the server's `Retry-After` when it sent one, otherwise exponential
    /// backoff from `backoff_base_secs`, either way capped at
    /// `backoff_max_secs`.
    pub fn backoff_delay(&self, attempt: u32, retry_after: Option<u64>) -> Duration {
        let secs = match retry_after {
            Some(secs) => secs,
            None => self.backoff_base_secs.saturating_mul(1u64 << attempt.min(16)),
        };
        Duration::from_secs(secs.min(self.backoff_max_secs))
    }

    async fn send<Q>(&self, method: Method, target: RequestTarget<'_>, query: &Q, headers: HeaderMap, body: Option<Bytes>) -> B2Result<Response>
    where
        Q: Serialize + ?Sized,
    {
        let mut attempt: u32 = 0;
        let mut reauthorized = false;

        loop {
            let mut headers = headers.clone();
            // Resolve the URL and token from the same authorization on every attempt.
            // Upload targets and scoped downloads already supply their own tokens.
            let (url, token) = match target {
                RequestTarget::Upload(url) => (url.to_owned(), None),
                RequestTarget::Api(endpoint) => {
                    let auth = self.ensure_authorized().await?;
                    let url = format!("{}/b2api/{}/{endpoint}", auth.api_info.storage_api.api_url, self.api_version);
                    (url, Some(auth.authorization_token))
                }
                RequestTarget::Download(path) => {
                    let auth = self.ensure_authorized().await?;
                    let url = format!("{}{path}", auth.api_info.storage_api.download_url);
                    let token = (!headers.contains_key("Authorization")).then_some(auth.authorization_token);
                    (url, token)
                }
            };
            if let Some(token) = &token {
                insert_header(&mut headers, "Authorization", token)?;
            }

            let mut builder = self.client.request(method.clone(), url).headers(headers).query(query);
            if let Some(body) = &body {
                if matches!(target, RequestTarget::Api(_)) {
                    builder = builder.header(CONTENT_TYPE, "application/json");
                }
                builder = builder.body(body.clone());
            }

            let err: B2Error = match builder.send().await {
                Ok(resp) => match error_from_response(resp).await? {
                    Ok(resp) => return Ok(resp),
                    Err(api_err) => api_err.into(),
                },
                Err(transport) => B2Error::Http(transport),
            };

            // HEAD has no JSON body to distinguish an expired token from a permission failure.
            let head_unauthorized = method == Method::HEAD && err.api().is_some_and(|api| api.status == reqwest::StatusCode::UNAUTHORIZED && api.code.is_empty());
            if let Some(token) = token.filter(|_| !reauthorized && (err.is_auth_expired() || head_unauthorized)) {
                reauthorized = true;
                self.auth.clear_auth_if_token(&token).await;
                continue;
            }

            if !matches!(target, RequestTarget::Upload(_)) && attempt < self.max_retries && err.is_retryable() {
                tokio::time::sleep(self.backoff_delay(attempt, err.retry_after())).await;
                attempt += 1;
                continue;
            }

            return Err(err);
        }
    }

    async fn post_json<B, R>(&self, endpoint: &str, body: &B) -> B2Result<R>
    where
        B: Serialize,
        R: DeserializeOwned,
    {
        let payload = Bytes::from(serde_json::to_vec(body)?);
        let resp = self.send(Method::POST, RequestTarget::Api(endpoint), NO_QUERY, HeaderMap::new(), Some(payload)).await?;
        Ok(resp.json::<R>().await?)
    }

    async fn get_json<Q, R>(&self, endpoint: &str, query: &Q) -> B2Result<R>
    where
        Q: Serialize,
        R: DeserializeOwned,
    {
        let resp = self.send(Method::GET, RequestTarget::Api(endpoint), query, HeaderMap::new(), None).await?;
        Ok(resp.json::<R>().await?)
    }

    pub async fn list_buckets(&self, bucket_id: Option<&str>, bucket_name: Option<&str>, bucket_types: Option<Vec<BucketTypeFilter>>) -> B2Result<Vec<Bucket>> {
        let account_id = self.ensure_authorized().await?.account_id;
        let body = ListBucketsRequest { account_id, bucket_id: bucket_id.map(str::to_owned), bucket_name: bucket_name.map(str::to_owned), bucket_types };
        let data: ListBucketsResponse = self.post_json("b2_list_buckets", &body).await?;
        Ok(data.buckets)
    }

    pub async fn delete_bucket(&self, bucket_id: &str) -> B2Result<Bucket> {
        let account_id = self.ensure_authorized().await?.account_id;
        let body = DeleteBucketRequest { account_id, bucket_id: bucket_id.to_string() };
        self.post_json("b2_delete_bucket", &body).await
    }

    pub async fn create_bucket(&self, bucket_name: &str, public: bool, options: BucketOptions) -> B2Result<Bucket> {
        let account_id = self.ensure_authorized().await?.account_id;
        let body = CreateBucketRequest {
            account_id,
            bucket_name: bucket_name.to_string(),
            bucket_type: if public { BucketType::AllPublic } else { BucketType::AllPrivate },
            bucket_info: options.bucket_info,
            cors_rules: options.cors_rules,
            lifecycle_rules: options.lifecycle_rules,
            file_lock_enabled: options.file_lock_enabled,
            default_server_side_encryption: options.default_server_side_encryption,
            replication_configuration: options.replication_configuration,
        };
        self.post_json("b2_create_bucket", &body).await
    }

    pub async fn update_bucket(&self, bucket_id: &str, options: UpdateBucketOptions) -> B2Result<Bucket> {
        let account_id = self.ensure_authorized().await?.account_id;
        let body = UpdateBucketRequest {
            account_id,
            bucket_id: bucket_id.to_string(),
            bucket_type: options.bucket_type,
            bucket_info: options.bucket_info,
            cors_rules: options.cors_rules,
            lifecycle_rules: options.lifecycle_rules,
            default_server_side_encryption: options.default_server_side_encryption,
            default_retention: options.default_retention,
            replication_configuration: options.replication_configuration,
            if_revision_is: options.if_revision_is,
            file_lock_enabled: options.file_lock_enabled,
        };
        self.post_json("b2_update_bucket", &body).await
    }

    pub async fn list_file_names(&self, bucket_id: &str, start_file_name: Option<&str>, max_file_count: Option<i32>, prefix: Option<&str>, delimiter: Option<&str>) -> B2Result<FileListResponse> {
        let query = FileListRequest {
            bucket_id: bucket_id.to_string(),
            start_file_name: start_file_name.map(str::to_owned),
            start_file_id: None,
            max_file_count: max_file_count.or(Some(1000)),
            prefix: prefix.map(str::to_owned),
            delimiter: delimiter.map(str::to_owned),
        };
        self.get_json("b2_list_file_names", &query).await
    }

    pub fn iter_file_names(&self, bucket_id: &str, prefix: Option<&str>, delimiter: Option<&str>, page_size: i32) -> impl Stream<Item = B2Result<FileVersion>> {
        try_stream! {
            let mut start: Option<String> = None;
            loop {
                let page = self.list_file_names(bucket_id, start.as_deref(), Some(page_size), prefix, delimiter).await?;
                for file in page.files {
                    yield file;
                }
                match page.next_file_name {
                    Some(next) if !next.is_empty() => start = Some(next),
                    _ => break,
                }
            }
        }
    }

    pub async fn list_file_versions(
        &self,
        bucket_id: &str,
        start_file_name: Option<&str>,
        start_file_id: Option<&str>,
        max_file_count: Option<i32>,
        prefix: Option<&str>,
        delimiter: Option<&str>,
    ) -> B2Result<FileListResponse> {
        let query = FileListRequest {
            bucket_id: bucket_id.to_string(),
            start_file_name: start_file_name.map(str::to_owned),
            start_file_id: start_file_id.map(str::to_owned),
            max_file_count: max_file_count.or(Some(1000)),
            prefix: prefix.map(str::to_owned),
            delimiter: delimiter.map(str::to_owned),
        };
        self.get_json("b2_list_file_versions", &query).await
    }

    pub fn iter_file_versions(&self, bucket_id: &str, prefix: Option<&str>, delimiter: Option<&str>, page_size: i32) -> impl Stream<Item = B2Result<FileVersion>> {
        try_stream! {
            let mut start_name: Option<String> = None;
            let mut start_id: Option<String> = None;
            loop {
                let page = self.list_file_versions(bucket_id, start_name.as_deref(), start_id.as_deref(), Some(page_size), prefix, delimiter).await?;
                for file in page.files {
                    yield file;
                }
                match page.next_file_name {
                    Some(next_name) if !next_name.is_empty() => {
                        start_name = Some(next_name);
                        start_id = page.next_file_id.filter(|id| !id.is_empty());
                    }
                    _ => break,
                }
            }
        }
    }

    pub async fn get_file_info(&self, file_id: &str) -> B2Result<FileVersion> {
        let query = FileIdRequest { file_id: file_id.to_string() };
        self.get_json("b2_get_file_info", &query).await
    }

    pub async fn list_keys(&self, max_key_count: Option<i32>, start_application_key_id: Option<&str>) -> B2Result<ApplicationKeyListResponse> {
        let account_id = self.ensure_authorized().await?.account_id;
        let query = ListKeysRequest { account_id, max_key_count, start_application_key_id: start_application_key_id.map(str::to_owned) };
        self.get_json("b2_list_keys", &query).await
    }

    pub fn iter_keys(&self, page_size: i32) -> impl Stream<Item = B2Result<ApplicationKey>> {
        try_stream! {
            let mut start_id: Option<String> = None;
            loop {
                let page = self.list_keys(Some(page_size), start_id.as_deref()).await?;
                for key in page.keys {
                    yield key;
                }
                match page.next_application_key_id {
                    Some(next) if !next.is_empty() => start_id = Some(next),
                    _ => break,
                }
            }
        }
    }

    pub async fn create_key(
        &self,
        key_name: &str,
        capabilities: Vec<Capability>,
        valid_duration_in_seconds: Option<i64>,
        bucket_ids: Option<Vec<String>>,
        name_prefix: Option<&str>,
    ) -> B2Result<ApplicationKey> {
        let account_id = self.ensure_authorized().await?.account_id;
        let body = CreateKeyRequest { account_id, key_name: key_name.to_string(), capabilities, valid_duration_in_seconds, bucket_ids, name_prefix: name_prefix.map(str::to_owned) };
        self.post_json("b2_create_key", &body).await
    }

    pub async fn delete_key(&self, application_key_id: &str) -> B2Result<ApplicationKey> {
        let body = DeleteKeyRequest { application_key_id: application_key_id.to_string() };
        self.post_json("b2_delete_key", &body).await
    }

    pub async fn get_bucket_notification_rules(&self, bucket_id: &str) -> B2Result<BucketNotificationRulesResponse> {
        let query = vec![("bucketId", bucket_id.to_string())];
        let response: SingleResponse<_> = self.get_json("b2_get_bucket_notification_rules", &query).await?;
        Ok(response.into_inner())
    }

    pub async fn set_bucket_notification_rules(&self, bucket_id: &str, rules: Vec<BucketEventNotificationRule>) -> B2Result<BucketNotificationRulesResponse> {
        let body = BucketNotificationRulesRequest { bucket_id: bucket_id.to_string(), event_notification_rules: rules };
        let response: SingleResponse<_> = self.post_json("b2_set_bucket_notification_rules", &body).await?;
        Ok(response.into_inner())
    }

    pub async fn get_upload_url(&self, bucket_id: &str) -> B2Result<UploadUrl> {
        let query = vec![("bucketId", bucket_id.to_string())];
        self.get_json("b2_get_upload_url", &query).await
    }

    /// One attempt against one upload URL. A failure here is not retried
    /// because the remedy usually involves a different URL; use
    /// [`upload_file_with_retry`](Self::upload_file_with_retry) or an
    /// [`UploadUrlPool`](crate::UploadUrlPool) for that.
    /// B2 stores `file_name` literally, including any backslashes.
    pub async fn upload_file(&self, upload_url: &UploadUrl, file_name: &str, options: UploadFileOptions) -> B2Result<FileVersion> {
        let (headers, data) = Self::prepare_upload(upload_url, file_name, options).await?;
        let resp = self.send(Method::POST, RequestTarget::Upload(&upload_url.upload_url), NO_QUERY, headers, Some(data)).await?;
        Ok(resp.json::<FileVersion>().await?)
    }

    async fn prepare_upload(upload_url: &UploadUrl, file_name: &str, options: UploadFileOptions) -> B2Result<(HeaderMap, Bytes)> {
        let data = match options.data {
            Some(data) => data,
            None => match options.file_path {
                Some(path) => Bytes::from(tokio::fs::read(path).await?),
                None => return Err(B2Error::InvalidInput("upload_file requires either data or file_path".to_string())),
            },
        };

        let content_type = options.content_type.unwrap_or_else(|| guess_mimetype(file_name));
        let content_sha1 = options.content_sha1.unwrap_or_else(|| sha1_hex(&data));

        let mut headers = HeaderMap::new();
        insert_header(&mut headers, "Authorization", &upload_url.authorization_token)?;
        insert_header(&mut headers, "X-Bz-File-Name", &percent_encode(file_name, true))?;
        insert_header(&mut headers, "Content-Type", &content_type)?;
        insert_header(&mut headers, "Content-Length", &data.len().to_string())?;
        insert_header(&mut headers, "X-Bz-Content-Sha1", &content_sha1)?;
        insert_optional_header_i64(&mut headers, "X-Bz-Info-src_last_modified_millis", options.last_modified_millis)?;
        insert_optional_encoded_header(&mut headers, "X-Bz-Info-b2-content-disposition", options.content_disposition)?;
        insert_optional_encoded_header(&mut headers, "X-Bz-Info-b2-content-language", options.content_language)?;
        insert_optional_encoded_header(&mut headers, "X-Bz-Info-b2-expires", options.expires)?;
        insert_optional_encoded_header(&mut headers, "X-Bz-Info-b2-cache-control", options.cache_control)?;
        insert_optional_encoded_header(&mut headers, "X-Bz-Info-b2-content-encoding", options.content_encoding)?;
        insert_optional_header_i64(&mut headers, "X-Bz-Custom-Upload-Timestamp", options.custom_upload_timestamp)?;
        insert_optional_header(&mut headers, "X-Bz-File-Legal-Hold", options.legal_hold)?;
        insert_optional_header(&mut headers, "X-Bz-File-Retention-Mode", options.retention_mode)?;
        insert_optional_header_i64(&mut headers, "X-Bz-File-Retention-Retain-Until-Timestamp", options.retention_retain_until_timestamp)?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption", options.server_side_encryption)?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption-Customer-Algorithm", options.sse_c_algorithm)?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption-Customer-Key", options.sse_c_key_b64)?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption-Customer-Key-Md5", options.sse_c_key_md5_b64)?;
        insert_file_info_headers(&mut headers, options.file_info.as_ref())?;
        Ok((headers, data))
    }

    /// Upload with the B2 retry rules applied: fetch an upload URL, and on a
    /// retryable failure back off (honouring `Retry-After`) and try again,
    /// replacing the URL when the failure says it is spent. The file's bytes
    /// are read once and shared across attempts.
    pub async fn upload_file_with_retry(&self, bucket_id: &str, file_name: &str, options: UploadFileOptions, max_attempts: u32) -> B2Result<FileVersion> {
        self.upload_url_pool(bucket_id, 1).upload_file(file_name, options, max_attempts).await
    }

    pub async fn delete_file_version(&self, file_name: &str, file_id: &str, bypass_governance: bool) -> B2Result<DeletedFileResponse> {
        let body = DeleteFileVersionRequest { file_name: file_name.to_string(), file_id: file_id.to_string(), bypass_governance: if bypass_governance { Some(true) } else { None } };
        self.post_json("b2_delete_file_version", &body).await
    }

    pub async fn hide_file(&self, bucket_id: &str, file_name: &str) -> B2Result<FileVersion> {
        let body = HideFileRequest { bucket_id: bucket_id.to_string(), file_name: file_name.to_string() };
        self.post_json("b2_hide_file", &body).await
    }

    pub async fn get_download_authorization(&self, bucket_id: &str, file_name_prefix: &str, valid_duration_in_seconds: i64, options: DownloadAuthorizationOptions) -> B2Result<DownloadAuthorization> {
        let body = DownloadAuthorizationRequest {
            bucket_id: bucket_id.to_string(),
            file_name_prefix: file_name_prefix.to_string(),
            valid_duration_in_seconds,
            b2_content_disposition: options.b2_content_disposition,
            b2_content_language: options.b2_content_language,
            b2_expires: options.b2_expires,
            b2_cache_control: options.b2_cache_control,
            b2_content_encoding: options.b2_content_encoding,
            b2_content_type: options.b2_content_type,
        };
        self.post_json("b2_get_download_authorization", &body).await
    }

    fn download_headers(options: &DownloadOptions) -> B2Result<HeaderMap> {
        let mut headers = HeaderMap::new();
        insert_optional_header(&mut headers, "Authorization", options.download_auth_token.as_deref())?;
        insert_optional_header(&mut headers, "Range", options.byte_range.as_deref())?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption-Customer-Algorithm", options.sse_c_algorithm.as_deref())?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption-Customer-Key", options.sse_c_key_b64.as_deref())?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption-Customer-Key-Md5", options.sse_c_key_md5_b64.as_deref())?;
        Ok(headers)
    }

    async fn request_download_by_id(&self, method: Method, file_id: &str, options: DownloadOptions) -> B2Result<Response> {
        if options.download_auth_token.is_some() {
            return Err(B2Error::InvalidInput("download_auth_token is scoped to b2_download_file_by_name".to_string()));
        }
        let path = format!("/b2api/{}/b2_download_file_by_id", self.api_version);
        let mut params = download_params(&options);
        params.push(("fileId", file_id.to_string()));
        let headers = Self::download_headers(&options)?;
        self.send(method, RequestTarget::Download(&path), &params, headers, None).await
    }

    async fn request_download_by_name(&self, method: Method, bucket_name: &str, file_name: &str, options: DownloadOptions) -> B2Result<Response> {
        let path = format!("/file/{}/{}", percent_encode(bucket_name, false), percent_encode(file_name, true));
        let params = download_params(&options);
        let headers = Self::download_headers(&options)?;
        self.send(method, RequestTarget::Download(&path), &params, headers, None).await
    }

    pub async fn download_file_by_id(&self, file_id: &str, options: DownloadOptions) -> B2Result<DownloadedFile> {
        let resp = self.request_download_by_id(Method::GET, file_id, options).await?;
        downloaded_file_from_response(resp).await
    }

    pub async fn download_file_by_name(&self, bucket_name: &str, file_name: &str, options: DownloadOptions) -> B2Result<DownloadedFile> {
        let resp = self.request_download_by_name(Method::GET, bucket_name, file_name, options).await?;
        downloaded_file_from_response(resp).await
    }

    pub async fn head_file_by_id(&self, file_id: &str, options: DownloadOptions) -> B2Result<FileHeaders> {
        let resp = self.request_download_by_id(Method::HEAD, file_id, options).await?;
        Ok(file_headers_from_response(&resp))
    }

    pub async fn head_file_by_name(&self, bucket_name: &str, file_name: &str, options: DownloadOptions) -> B2Result<FileHeaders> {
        let resp = self.request_download_by_name(Method::HEAD, bucket_name, file_name, options).await?;
        Ok(file_headers_from_response(&resp))
    }

    pub async fn stream_download_by_id(&self, file_id: &str, destination: &Path, options: DownloadOptions) -> B2Result<StreamedFile> {
        let resp = self.request_download_by_id(Method::GET, file_id, options).await?;
        stream_response_to_file(resp, destination).await
    }

    pub async fn stream_download_by_name(&self, bucket_name: &str, file_name: &str, destination: &Path, options: DownloadOptions) -> B2Result<StreamedFile> {
        let resp = self.request_download_by_name(Method::GET, bucket_name, file_name, options).await?;
        stream_response_to_file(resp, destination).await
    }

    /// Start a multipart upload using the exact B2 object name supplied in `file_name`.
    pub async fn start_large_file(&self, bucket_id: &str, file_name: &str, options: StartLargeFileOptions) -> B2Result<FileVersion> {
        let body = Self::start_large_file_request(bucket_id, file_name, options);
        self.post_json("b2_start_large_file", &body).await
    }

    fn start_large_file_request(bucket_id: &str, file_name: &str, options: StartLargeFileOptions) -> StartLargeFileRequest {
        StartLargeFileRequest {
            bucket_id: bucket_id.to_string(),
            file_name: file_name.to_string(),
            content_type: options.content_type.unwrap_or_else(|| guess_mimetype(file_name)),
            file_info: options.file_info,
            custom_upload_timestamp: options.custom_upload_timestamp,
            legal_hold: options.legal_hold,
            file_retention: options.file_retention,
            server_side_encryption: options.server_side_encryption,
        }
    }

    pub async fn get_upload_part_url(&self, file_id: &str) -> B2Result<UploadPartUrl> {
        let query = FileIdRequest { file_id: file_id.to_string() };
        self.get_json("b2_get_upload_part_url", &query).await
    }

    /// One attempt against one upload-part URL; see [`upload_file`](Self::upload_file)
    /// for why this does not retry.
    pub async fn upload_part(&self, upload_part_url: &UploadPartUrl, part_number: i32, data: impl Into<Bytes>, options: UploadPartOptions) -> B2Result<Part> {
        let data = data.into();
        let content_sha1 = options.content_sha1.unwrap_or_else(|| sha1_hex(&data));
        let mut headers = HeaderMap::new();
        insert_header(&mut headers, "Authorization", &upload_part_url.authorization_token)?;
        insert_header(&mut headers, "X-Bz-Part-Number", &part_number.to_string())?;
        insert_header(&mut headers, "Content-Length", &data.len().to_string())?;
        insert_header(&mut headers, "X-Bz-Content-Sha1", &content_sha1)?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption-Customer-Algorithm", options.sse_c_algorithm.as_deref())?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption-Customer-Key", options.sse_c_key_b64.as_deref())?;
        insert_optional_header(&mut headers, "X-Bz-Server-Side-Encryption-Customer-Key-Md5", options.sse_c_key_md5_b64.as_deref())?;

        let resp = self.send(Method::POST, RequestTarget::Upload(&upload_part_url.upload_url), NO_QUERY, headers, Some(data)).await?;
        Ok(resp.json::<Part>().await?)
    }

    /// Upload one part with the B2 retry rules applied; see
    /// [`upload_file_with_retry`](Self::upload_file_with_retry).
    pub async fn upload_part_with_retry(&self, file_id: &str, part_number: i32, data: impl Into<Bytes>, options: UploadPartOptions, max_attempts: u32) -> B2Result<Part> {
        let data = data.into();
        let mut options = options;
        if options.content_sha1.is_none() {
            options.content_sha1 = Some(sha1_hex(&data));
        }
        let max_attempts = max_attempts.max(1);
        let mut upload_url: Option<UploadPartUrl> = None;

        for attempt in 0..max_attempts {
            let url = match upload_url.take() {
                Some(url) => url,
                None => self.get_upload_part_url(file_id).await?,
            };
            match self.upload_part(&url, part_number, data.clone(), options.clone()).await {
                Ok(part) => return Ok(part),
                Err(err) => {
                    if attempt + 1 == max_attempts || !err.is_upload_retryable() {
                        return Err(err);
                    }
                    if !err.requires_new_upload_url() {
                        upload_url = Some(url);
                    }
                    // An expired upload token is not a sign of server stress,
                    // so a fresh URL is fetched right away.
                    if !err.is_auth_expired() {
                        tokio::time::sleep(self.backoff_delay(attempt, err.retry_after())).await;
                    }
                }
            }
        }

        Err(B2Error::InvalidInput("unreachable: upload part retry loop exited without returning".to_string()))
    }

    pub async fn copy_part(&self, source_file_id: &str, large_file_id: &str, part_number: i32, options: CopyPartOptions) -> B2Result<Part> {
        let body = CopyPartRequest {
            source_file_id: source_file_id.to_string(),
            large_file_id: large_file_id.to_string(),
            part_number,
            byte_range: options.byte_range,
            source_server_side_encryption: options.source_server_side_encryption,
            destination_server_side_encryption: options.destination_server_side_encryption,
        };
        self.post_json("b2_copy_part", &body).await
    }

    pub async fn finish_large_file(&self, file_id: &str, part_sha1_array: Vec<String>) -> B2Result<FileVersion> {
        let body = FinishLargeFileRequest { file_id: file_id.to_string(), part_sha1_array };
        self.post_json("b2_finish_large_file", &body).await
    }

    pub async fn cancel_large_file(&self, file_id: &str) -> B2Result<CancelLargeFileResponse> {
        let body = CancelLargeFileRequest { file_id: file_id.to_string() };
        self.post_json("b2_cancel_large_file", &body).await
    }

    pub async fn list_parts(&self, file_id: &str, start_part_number: Option<i32>, max_part_count: Option<i32>) -> B2Result<PartsListPage> {
        let query = PartListRequest { file_id: file_id.to_string(), start_part_number, max_part_count: max_part_count.or(Some(1000)) };
        self.get_json("b2_list_parts", &query).await
    }

    pub fn iter_parts(&self, file_id: &str, page_size: i32) -> impl Stream<Item = B2Result<Part>> {
        try_stream! {
            let mut start: Option<i32> = None;
            loop {
                let page = self.list_parts(file_id, start, Some(page_size)).await?;
                for part in page.parts {
                    yield part;
                }
                match page.next_part_number {
                    Some(next) => start = Some(next),
                    None => break,
                }
            }
        }
    }

    pub async fn list_unfinished_large_files(&self, bucket_id: &str, name_prefix: Option<&str>, start_file_id: Option<&str>, max_file_count: Option<i32>) -> B2Result<FileListResponse> {
        let query = ListUnfinishedLargeFilesRequest {
            bucket_id: bucket_id.to_string(),
            max_file_count: max_file_count.unwrap_or(100),
            name_prefix: name_prefix.map(str::to_owned),
            start_file_id: start_file_id.map(str::to_owned),
        };
        self.get_json("b2_list_unfinished_large_files", &query).await
    }

    pub fn iter_unfinished_large_files(&self, bucket_id: &str, name_prefix: Option<&str>, page_size: i32) -> impl Stream<Item = B2Result<FileVersion>> {
        try_stream! {
            let mut start: Option<String> = None;
            loop {
                let page = self.list_unfinished_large_files(bucket_id, name_prefix, start.as_deref(), Some(page_size)).await?;
                for file in page.files {
                    yield file;
                }
                match page.next_file_id {
                    Some(next) if !next.is_empty() => start = Some(next),
                    _ => break,
                }
            }
        }
    }

    pub async fn copy_file(&self, source_file_id: &str, new_file_name: &str, options: CopyFileOptions) -> B2Result<FileVersion> {
        let body = CopyFileRequest {
            source_file_id: source_file_id.to_string(),
            file_name: new_file_name.to_string(),
            destination_bucket_id: options.destination_bucket_id,
            byte_range: options.byte_range,
            metadata_directive: options.metadata_directive,
            content_type: options.content_type,
            file_info: options.file_info,
            file_retention: options.file_retention,
            legal_hold: options.legal_hold,
            source_server_side_encryption: options.source_server_side_encryption,
            destination_server_side_encryption: options.destination_server_side_encryption,
        };
        let response: SingleResponse<_> = self.post_json("b2_copy_file", &body).await?;
        Ok(response.into_inner())
    }

    pub async fn update_file_legal_hold(&self, file_name: &str, file_id: &str, legal_hold: LegalHoldStatus) -> B2Result<Value> {
        let body = UpdateFileLegalHoldRequest { file_name: file_name.to_string(), file_id: file_id.to_string(), legal_hold };
        self.post_json("b2_update_file_legal_hold", &body).await
    }

    pub async fn update_file_retention(&self, file_name: &str, file_id: &str, file_retention: FileRetentionValue, bypass_governance: bool) -> B2Result<Value> {
        let body = UpdateFileRetentionRequest { file_name: file_name.to_string(), file_id: file_id.to_string(), file_retention, bypass_governance: if bypass_governance { Some(true) } else { None } };
        self.post_json("b2_update_file_retention", &body).await
    }
}

fn insert_header(headers: &mut HeaderMap, name: &str, value: &str) -> B2Result<()> {
    headers.insert(HeaderName::from_bytes(name.as_bytes())?, HeaderValue::from_str(value)?);
    Ok(())
}

fn insert_optional_header(headers: &mut HeaderMap, name: &str, value: Option<impl AsRef<str>>) -> B2Result<()> {
    if let Some(value) = value {
        insert_header(headers, name, value.as_ref())?;
    }
    Ok(())
}

fn insert_optional_header_i64(headers: &mut HeaderMap, name: &str, value: Option<i64>) -> B2Result<()> {
    if let Some(value) = value {
        insert_header(headers, name, &value.to_string())?;
    }
    Ok(())
}

fn insert_optional_encoded_header(headers: &mut HeaderMap, name: &str, value: Option<String>) -> B2Result<()> {
    if let Some(value) = value {
        insert_header(headers, name, &percent_encode(&value, false))?;
    }
    Ok(())
}

fn insert_file_info_headers(headers: &mut HeaderMap, file_info: Option<&HashMap<String, String>>) -> B2Result<()> {
    if let Some(file_info) = file_info {
        for (key, value) in file_info {
            let header = format!("X-Bz-Info-{key}");
            insert_header(headers, &header, &percent_encode(value, false))?;
        }
    }
    Ok(())
}

fn download_params(options: &DownloadOptions) -> Vec<(&'static str, String)> {
    let mut params = Vec::new();
    push_param(&mut params, "b2ContentDisposition", options.b2_content_disposition.as_deref());
    push_param(&mut params, "b2ContentLanguage", options.b2_content_language.as_deref());
    push_param(&mut params, "b2Expires", options.b2_expires.as_deref());
    push_param(&mut params, "b2CacheControl", options.b2_cache_control.as_deref());
    push_param(&mut params, "b2ContentEncoding", options.b2_content_encoding.as_deref());
    push_param(&mut params, "b2ContentType", options.b2_content_type.as_deref());
    params
}

fn push_param(params: &mut Vec<(&'static str, String)>, key: &'static str, value: Option<&str>) {
    if let Some(value) = value {
        params.push((key, value.to_string()));
    }
}

fn split_headers(headers: &HeaderMap) -> (HashMap<String, String>, HashMap<String, String>) {
    let mut all_headers = HashMap::new();
    let mut file_info = HashMap::new();

    for (name, value) in headers.iter() {
        let value = value.to_str().unwrap_or_default().to_string();
        let name = name.as_str().to_string();
        if let Some(info_name) = name.strip_prefix("x-bz-info-") {
            file_info.insert(info_name.to_string(), url_escape::decode_www_form_urlencoded(&value).into_owned());
        }
        all_headers.insert(name, value);
    }
    (all_headers, file_info)
}

struct ParsedFileHeaders {
    file_id: String,
    file_name: String,
    content_length: i64,
    content_type: String,
    content_sha1: Option<String>,
    file_info: HashMap<String, String>,
    headers: HashMap<String, String>,
}

fn parse_file_headers(headers: &HeaderMap, body_len: i64) -> ParsedFileHeaders {
    let (all_headers, file_info) = split_headers(headers);
    ParsedFileHeaders {
        file_id: header_to_string(headers, "X-Bz-File-Id").unwrap_or_default(),
        file_name: header_to_string(headers, "X-Bz-File-Name").map(|v| url_escape::decode_www_form_urlencoded(&v).into_owned()).unwrap_or_default(),
        content_length: header_to_string(headers, "Content-Length").and_then(|v| v.parse::<i64>().ok()).unwrap_or(body_len),
        content_type: header_to_string(headers, "Content-Type").unwrap_or_else(|| "application/octet-stream".to_string()),
        content_sha1: header_to_string(headers, "X-Bz-Content-Sha1"),
        file_info,
        headers: all_headers,
    }
}

fn file_headers_from_response(resp: &Response) -> FileHeaders {
    let p = parse_file_headers(resp.headers(), 0);
    FileHeaders { file_id: p.file_id, file_name: p.file_name, content_length: p.content_length, content_type: p.content_type, content_sha1: p.content_sha1, file_info: p.file_info, headers: p.headers }
}

async fn downloaded_file_from_response(resp: Response) -> B2Result<DownloadedFile> {
    let headers = resp.headers().clone();
    let content = resp.bytes().await?.to_vec();
    let p = parse_file_headers(&headers, content.len() as i64);
    Ok(DownloadedFile {
        content,
        file_id: p.file_id,
        file_name: p.file_name,
        content_length: p.content_length,
        content_type: p.content_type,
        content_sha1: p.content_sha1,
        file_info: p.file_info,
        headers: p.headers,
    })
}

fn header_to_string(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_owned)
}

async fn stream_response_to_file(mut resp: Response, destination: &Path) -> B2Result<StreamedFile> {
    let headers = resp.headers().clone();

    if let Some(parent) = destination.parent().filter(|p| !p.as_os_str().is_empty()) {
        tokio::fs::create_dir_all(parent).await?;
    }
    let mut file = tokio::fs::File::create(destination).await?;
    let mut written: i64 = 0;
    while let Some(chunk) = resp.chunk().await? {
        file.write_all(&chunk).await?;
        written += chunk.len() as i64;
    }
    file.flush().await?;

    let p = parse_file_headers(&headers, written);
    Ok(StreamedFile {
        path: destination.to_path_buf(),
        file_id: p.file_id,
        file_name: p.file_name,
        content_length: p.content_length,
        content_type: p.content_type,
        content_sha1: p.content_sha1,
        file_info: p.file_info,
        headers: p.headers,
    })
}

pub(crate) fn sha1_hex(data: &[u8]) -> String {
    let mut hasher = Sha1::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

fn guess_mimetype(file_name: &str) -> String {
    let ct = mime_guess::from_path(file_name).first_or_octet_stream().essence_str().to_owned();
    if ct.starts_with("text/") || ct == "application/json" { format!("{ct}; charset=utf-8") } else { ct }
}

fn percent_encode(value: &str, keep_slash: bool) -> String {
    let encoded = url_escape::encode_component(value).to_string();
    if keep_slash { encoded.replace("%2F", "/") } else { encoded }
}

#[cfg(test)]
mod file_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn download_headers_distinguish_spaces_from_plus_signs() {
        let mut headers = HeaderMap::new();
        insert_header(&mut headers, "x-bz-file-name", "dir/caf%C3%A9+%2B%20tea.txt").unwrap();
        insert_header(&mut headers, "x-bz-info-note", "a+b%2Bc%2520").unwrap();
        let file = parse_file_headers(&headers, 0);
        assert_eq!(file.file_name, "dir/café + tea.txt");
        assert_eq!(file.file_info["note"], "a b+c%20");
        assert_eq!(file.headers["x-bz-info-note"], "a+b%2Bc%2520");
    }

    #[test]
    fn copy_result_preserves_file_name_and_reads_quoted_numbers() {
        let record = json!({
            "accountId": "a", "bucketId": "b", "action": "copy", "fileName": "a+b",
            "contentLength": "99212871", "uploadTimestamp": "1536964279000",
            "fileRetention": {"isClientAuthorizedToRead": true, "value": {"mode": "governance", "retainUntilTimestamp": "1628942493000"}}
        });
        for body in [record.clone(), json!([record])] {
            let result: SingleResponse<FileVersion> = serde_json::from_value(body).unwrap();
            let file = result.into_inner();
            assert_eq!(file.file_name, "a+b");
            assert_eq!(file.content_length, 99_212_871);
            assert_eq!(file.upload_timestamp, 1_536_964_279_000);
            assert_eq!(file.file_retention.unwrap().value.unwrap().retain_until_timestamp, Some(1_628_942_493_000));
        }
        for invalid in [json!([]), json!([record, record])] {
            assert!(serde_json::from_value::<SingleResponse<FileVersion>>(invalid).is_err());
        }
    }

    #[test]
    fn notifications_accept_only_one_bucket_per_response() {
        let bucket = json!({"bucketId": "b", "eventNotificationRules": []});
        for body in [bucket.clone(), json!([bucket])] {
            let response: SingleResponse<BucketNotificationRulesResponse> = serde_json::from_value(body).unwrap();
            assert_eq!(response.into_inner().bucket_id.as_deref(), Some("b"));
        }
        for body in [json!([]), json!([bucket, bucket])] {
            assert!(serde_json::from_value::<SingleResponse<BucketNotificationRulesResponse>>(body).is_err());
        }
    }

    #[test]
    fn file_list_allows_null_length_for_unfinished_files() {
        let mut record = json!({
            "accountId": "a", "bucketId": "b", "action": "start", "fileName": "file",
            "contentLength": null, "fileInfo": null, "uploadTimestamp": 1
        });
        let page: FileListResponse = serde_json::from_value(json!({"files": [record], "nextFileId": "next"})).unwrap();
        assert_eq!(page.files[0].content_length, 0);
        assert!(page.files[0].file_info.is_empty());
        assert_eq!(page.next_file_id.as_deref(), Some("next"));
        record["contentLength"] = json!("bad");
        assert!(serde_json::from_value::<FileVersion>(record).is_err());
    }

    #[test]
    fn clearing_file_retention_only_sends_null_mode() {
        let clear = FileRetentionValue { mode: None, retain_until_timestamp: None };
        assert_eq!(serde_json::to_value(clear).unwrap(), json!({"mode": null}));
    }
}

#[cfg(test)]
mod upload_tests {
    use super::*;

    #[tokio::test]
    async fn uploads_preserve_object_names_and_inherit_bucket_encryption() {
        let name = r"folder/資料\a +%.txt";
        let url = UploadUrl { bucket_id: "b".into(), upload_url: "https://upload.example.com".into(), authorization_token: "token".into() };
        let (headers, _) = B2Client::prepare_upload(&url, name, UploadFileOptions::new_from_data("abc")).await.unwrap();
        assert_eq!(headers["X-Bz-File-Name"], "folder/%E8%B3%87%E6%96%99%5Ca%20%2B%25.txt");
        assert!(!headers.contains_key("X-Bz-Server-Side-Encryption"));

        let start = B2Client::start_large_file_request("b", name, StartLargeFileOptions::new());
        let body = serde_json::to_value(start).unwrap();
        assert_eq!(body["fileName"], name);
        assert!(body.get("serverSideEncryption").is_none());
    }
}
