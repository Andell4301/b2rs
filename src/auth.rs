use crate::constants::DEFAULT_API_VERSION;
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
                owned = Client::builder().timeout(std::time::Duration::from_secs(300)).build()?;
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
