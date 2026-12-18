use crate::constants::{DEFAULT_API_VERSION, USER_AGENT};
use crate::enums::Capability;
use crate::error::{B2Error, B2Result, raise_if_error};
use crate::models::{AllowedBucket, AuthorizeAccountResponse};
use base64::{Engine, prelude::BASE64_STANDARD};
use reqwest::Client;
use std::sync::Arc;
use tokio::sync::Mutex;

pub fn authorize_url(api_version: &str) -> String {
    format!("https://api.backblazeb2.com/b2api/{api_version}/b2_authorize_account")
}

struct B2AuthState {
    auth: Mutex<Option<AuthorizeAccountResponse>>,
    authorize_lock: Mutex<()>,
}

#[derive(Clone)]
pub struct B2Auth {
    key_id: String,
    application_key: String,
    api_version: String,
    state: Arc<B2AuthState>,
}

impl std::fmt::Debug for B2Auth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("B2Auth").field("key_id", &self.key_id).field("application_key", &"<redacted>").field("api_version", &self.api_version).field("auth", &"<redacted>").finish()
    }
}

impl B2Auth {
    pub fn new(key_id: String, application_key: String, api_version: Option<String>) -> Self {
        Self {
            key_id,
            application_key,
            api_version: api_version.unwrap_or_else(|| DEFAULT_API_VERSION.to_string()),
            state: Arc::new(B2AuthState { auth: Mutex::new(None), authorize_lock: Mutex::new(()) }),
        }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn application_key(&self) -> &str {
        &self.application_key
    }

    pub fn api_version(&self) -> &str {
        &self.api_version
    }

    pub async fn is_authorized(&self) -> bool {
        self.state.auth.lock().await.is_some()
    }

    pub async fn auth(&self) -> B2Result<AuthorizeAccountResponse> {
        self.state.auth.lock().await.clone().ok_or(B2Error::NotYetAuthorized)
    }

    pub async fn token(&self) -> B2Result<String> {
        Ok(self.auth().await?.authorization_token)
    }

    pub async fn account_id(&self) -> B2Result<String> {
        Ok(self.auth().await?.account_id)
    }

    pub async fn api_url(&self) -> B2Result<String> {
        Ok(self.auth().await?.api_info.storage_api.api_url)
    }

    pub async fn download_url(&self) -> B2Result<String> {
        Ok(self.auth().await?.api_info.storage_api.download_url)
    }

    pub async fn s3_url(&self) -> B2Result<String> {
        Ok(self.auth().await?.api_info.storage_api.s3_api_url)
    }

    pub async fn recommended_part_size(&self) -> B2Result<i64> {
        Ok(self.auth().await?.api_info.storage_api.recommended_part_size)
    }

    pub async fn minimum_part_size(&self) -> B2Result<i64> {
        Ok(self.auth().await?.api_info.storage_api.absolute_minimum_part_size)
    }

    pub async fn capabilities(&self) -> B2Result<Vec<Capability>> {
        Ok(self.auth().await?.api_info.storage_api.allowed_restrictions.capabilities)
    }

    pub async fn allowed_buckets(&self) -> B2Result<Vec<AllowedBucket>> {
        Ok(self.auth().await?.api_info.storage_api.allowed_restrictions.buckets)
    }

    pub async fn authorize(&self, client: Option<&Client>) -> B2Result<AuthorizeAccountResponse> {
        let _authorize_guard = self.state.authorize_lock.lock().await;
        let auth = self.do_authorize(client).await?;
        {
            let mut guard = self.state.auth.lock().await;
            *guard = Some(auth.clone());
        }
        Ok(auth)
    }

    pub async fn ensure(&self, client: Option<&Client>) -> B2Result<AuthorizeAccountResponse> {
        if let Some(auth) = self.state.auth.lock().await.clone() {
            return Ok(auth);
        }
        let _authorize_guard = self.state.authorize_lock.lock().await;
        if let Some(auth) = self.state.auth.lock().await.clone() {
            return Ok(auth);
        }
        let auth = self.do_authorize(client).await?;
        {
            let mut guard = self.state.auth.lock().await;
            *guard = Some(auth.clone());
        }
        Ok(auth)
    }

    async fn do_authorize(&self, client: Option<&Client>) -> B2Result<AuthorizeAccountResponse> {
        let owned;
        let client = match client {
            Some(c) => c,
            None => {
                owned = Client::builder().timeout(std::time::Duration::from_secs(300)).user_agent(USER_AGENT).build()?;
                &owned
            }
        };
        let credentials = format!("{}:{}", self.key_id, self.application_key);
        let header = format!("Basic {}", BASE64_STANDARD.encode(credentials.as_bytes()));
        let resp = client.get(authorize_url(&self.api_version)).header("Authorization", header).send().await?;
        let resp = raise_if_error(resp).await?;
        Ok(resp.json::<AuthorizeAccountResponse>().await?)
    }

    pub async fn clear_auth(&self) {
        let mut guard = self.state.auth.lock().await;
        *guard = None;
    }

    //Drop cached auth only if token is still the cached one. If several in-flight requests
    // are rejected with an expired token, only the first to come back re-authorizes.
    pub async fn clear_auth_if_token(&self, token: &str) -> bool {
        let mut guard = self.state.auth.lock().await;
        if guard.as_ref().is_some_and(|auth| auth.authorization_token == token) {
            *guard = None;
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{B2Client, BucketOptions, DownloadOptions, UpdateBucketOptions};
    use futures_util::FutureExt;
    use serde_json::json;

    #[tokio::test]
    async fn account_operations_wait_for_initial_authorization() {
        let client = B2Client::new(B2Auth::new("id".into(), "key".into(), None)).unwrap();
        // Simulate an in-flight authorization. Each operation should wait for it
        // instead of immediately failing with NotYetAuthorized.
        let _guard = client.auth.state.authorize_lock.lock().await;
        assert!(client.list_keys(None, None).now_or_never().is_none());
        assert!(client.create_key("reader", vec![Capability::ReadFiles], None, None, None).now_or_never().is_none());
        assert!(client.create_bucket("bucket", false, BucketOptions::new()).now_or_never().is_none());
        assert!(client.update_bucket("id", UpdateBucketOptions::new()).now_or_never().is_none());
        assert!(client.delete_bucket("id").now_or_never().is_none());
    }

    fn v4_auth() -> AuthorizeAccountResponse {
        serde_json::from_value(json!({
            "accountId": "account",
            "authorizationToken": "token",
            "apiInfo": {"storageApi": {
                "absoluteMinimumPartSize": 5000000,
                "recommendedPartSize": 100000000,
                "apiUrl": "https://api.example.com",
                "downloadUrl": "https://download.example.com",
                "s3ApiUrl": "https://s3.example.com",
                "allowed": {
                    "buckets": [{"id": "first", "name": "photos"}, {"id": "second", "name": null}],
                    "capabilities": ["readFiles", "readBucketLogging"],
                    "namePrefix": "public/"
                }
            }}
        }))
        .unwrap()
    }

    #[test]
    fn v4_multi_bucket_restrictions() {
        let allowed = v4_auth().api_info.storage_api.allowed_restrictions;
        assert_eq!(allowed.buckets[0].name.as_deref(), Some("photos"));
        assert_eq!(allowed.buckets[1].id, "second");
        assert_eq!(allowed.buckets[1].name, None);
        assert_eq!(allowed.capabilities, [Capability::ReadFiles, Capability::ReadBucketLogging]);
        assert_eq!(allowed.name_prefix.as_deref(), Some("public/"));
    }

    #[tokio::test]
    async fn head_replays_with_refreshed_account_token_but_keeps_scoped_token() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let auth = B2Auth::new("id".into(), "key".into(), None);
        let mut cached = v4_auth();
        cached.api_info.storage_api.download_url = format!("http://{}", listener.local_addr().unwrap());
        *auth.state.auth.lock().await = Some(cached);
        let mut client = B2Client::new_with_timeout(auth.clone(), std::time::Duration::from_secs(3)).unwrap();
        client.max_retries = 0;
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for status in ["401 Unauthorized", "200 OK", "401 Unauthorized"] {
                let (stream, _) = listener.accept().await.unwrap();
                let mut stream = BufReader::new(stream);
                let mut request = String::new();
                while !request.ends_with("\r\n\r\n") {
                    assert!(stream.read_line(&mut request).await.unwrap() > 0);
                }
                requests.push(request);
                // A concurrent request has already refreshed the account token and download URL.
                if requests.len() == 1 {
                    let mut guard = auth.state.auth.lock().await;
                    let refreshed = guard.as_mut().unwrap();
                    refreshed.authorization_token = "fresh".into();
                    refreshed.api_info.storage_api.download_url.push_str("/new");
                }
                stream.write_all(format!("HTTP/1.1 {status}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
            }
            requests
        });
        let mut options = DownloadOptions { b2_content_language: Some("en".into()), ..Default::default() };
        client.head_file_by_id("id", options.clone()).await.unwrap();
        options.download_auth_token = Some("scoped".into());
        let err = client.head_file_by_name("bucket", "file + name", options).await.unwrap_err();
        assert_eq!(err.api().unwrap().status, 401);
        let requests = server.await.unwrap();
        assert!(requests[0].starts_with("HEAD /b2api/v4/b2_download_file_by_id?b2ContentLanguage=en&fileId=id "));
        assert!(requests[0].contains("authorization: token\r\n"));
        assert!(requests[1].starts_with("HEAD /new/b2api/v4/b2_download_file_by_id?"));
        assert!(requests[1].contains("authorization: fresh\r\n"));
        assert!(requests[2].starts_with("HEAD /new/file/bucket/file%20%2B%20name?b2ContentLanguage=en "));
        assert!(requests[2].contains("authorization: scoped\r\n"));
    }
}
