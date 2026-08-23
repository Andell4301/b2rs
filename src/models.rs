use crate::enums::Capability;
use crate::enums::{BucketType, BucketTypeFilter, CORSRuleOperation, FileAction, FileReplicationStatus, FileRetentionMode, LegalHoldStatus};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::path::PathBuf;

fn null_as_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    let opt = Option::<T>::deserialize(deserializer)?;
    Ok(opt.unwrap_or_default())
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowedBucket {
    pub id: String,
    pub name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AllowedRestrictions {
    #[serde(default, deserialize_with = "null_as_default")]
    pub buckets: Vec<AllowedBucket>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub capabilities: Vec<Capability>,
    pub name_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageApiInfo {
    pub absolute_minimum_part_size: i64,
    #[serde(rename = "allowed")]
    pub allowed_restrictions: AllowedRestrictions,
    pub api_url: String,
    pub download_url: String,
    pub recommended_part_size: i64,
    pub s3_api_url: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApiInfo {
    pub storage_api: StorageApiInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuthorizeAccountResponse {
    pub account_id: String,
    pub authorization_token: String,
    pub api_info: ApiInfo,
    pub application_key_expiration_timestamp: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListBucketsRequest {
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_types: Option<Vec<BucketTypeFilter>>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListBucketsResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub buckets: Vec<Bucket>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Bucket {
    pub account_id: String,
    pub bucket_id: String,
    pub bucket_name: String,
    pub bucket_type: BucketType,
    #[serde(default, deserialize_with = "null_as_default")]
    pub bucket_info: HashMap<String, Value>,
    pub revision: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub cors_rules: Vec<CORSRule>,
    pub file_lock_configuration: Option<FileLockConfiguration>,
    pub default_server_side_encryption: Option<DefaultServerSideEncryptionConfiguration>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub lifecycle_rules: Vec<LifecycleRule>,
    pub replication_configuration: Option<ReplicationConfiguration>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub options: Vec<String>,
}

// https://www.backblaze.com/docs/cloud-storage-cross-origin-resource-sharing-rules
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CORSRule {
    #[serde(rename = "corsRuleName")]
    pub rule_name: String,
    pub allowed_origins: Vec<String>,
    pub allowed_operations: Vec<CORSRuleOperation>,
    pub max_age_seconds: i64,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_default")]
    pub allowed_headers: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty", deserialize_with = "null_as_default")]
    pub expose_headers: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRetentionPeriod {
    pub duration: i64,
    pub unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefaultFileRetentionConfiguration {
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub period: Option<FileRetentionPeriod>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileLockValue {
    pub default_retention: Option<DefaultFileRetentionConfiguration>,
    pub is_file_lock_enabled: bool,
}

// https://www.backblaze.com/docs/en/cloud-storage-object-lock
// readBucketRetentions capability required to read value
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileLockConfiguration {
    pub is_client_authorized_to_read: bool,
    pub value: Option<FileLockValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ServerSideEncryptionValue {
    pub algorithm: Option<String>,
    pub mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub customer_key_md5: Option<String>,
}

// https://www.backblaze.com/docs/en/cloud-storage-server-side-encryption
// readBucketEncryption capability required to read value
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DefaultServerSideEncryptionConfiguration {
    pub is_client_authorized_to_read: bool,
    pub value: Option<ServerSideEncryptionValue>,
}

// https://www.backblaze.com/docs/cloud-storage-lifecycle-rules
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LifecycleRule {
    pub file_name_prefix: String,
    pub days_from_uploading_to_hiding: Option<i64>,
    pub days_from_hiding_to_deleting: Option<i64>,
    pub days_from_starting_to_canceling_unfinished_large_files: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicationRule {
    pub destination_bucket_id: String,
    pub file_name_prefix: String,
    pub include_existing_files: bool,
    pub is_enabled: bool,
    pub priority: i64,
    pub replication_rule_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsReplicationSource {
    #[serde(default, deserialize_with = "null_as_default")]
    pub replication_rules: Vec<ReplicationRule>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_application_key_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AsReplicationDestination {
    pub source_to_destination_key_mapping: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicationConfigurationValue {
    pub as_replication_source: Option<AsReplicationSource>,
    pub as_replication_destination: Option<AsReplicationDestination>,
}

// https://www.backblaze.com/docs/cloud-storage-create-a-cloud-replication-rule-with-the-native-api#file-name-prefixes
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ReplicationConfiguration {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_client_authorized_to_read: Option<bool>,
    // Some responses wrap the real replication config in value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<ReplicationConfigurationValue>,
    // Some responses expose these fields directly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_replication_source: Option<AsReplicationSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_replication_destination: Option<AsReplicationDestination>,
}

impl ReplicationConfiguration {
    pub fn to_request_value(&self) -> Option<ReplicationConfigurationValue> {
        if let Some(value) = &self.value {
            return Some(value.clone());
        }
        if self.as_replication_source.is_none() && self.as_replication_destination.is_none() {
            return None;
        }
        Some(ReplicationConfigurationValue {
            as_replication_source: self.as_replication_source.clone(),
            as_replication_destination: self.as_replication_destination.clone(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileListRequest {
    pub bucket_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_file_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_file_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_file_count: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delimiter: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListKeysRequest {
    pub account_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_key_count: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_application_key_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FileIdRequest {
    pub file_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteBucketRequest {
    pub account_id: String,
    pub bucket_id: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateBucketRequest {
    pub account_id: String,
    pub bucket_name: String,
    pub bucket_type: BucketType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_info: Option<HashMap<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cors_rules: Option<Vec<CORSRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle_rules: Option<Vec<LifecycleRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_lock_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_server_side_encryption: Option<ServerSideEncryptionValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replication_configuration: Option<ReplicationConfigurationValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateBucketRequest {
    pub account_id: String,
    pub bucket_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_type: Option<BucketType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_info: Option<HashMap<String, Value>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cors_rules: Option<Vec<CORSRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lifecycle_rules: Option<Vec<LifecycleRule>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_server_side_encryption: Option<ServerSideEncryptionValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_retention: Option<DefaultFileRetentionConfiguration>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replication_configuration: Option<ReplicationConfigurationValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub if_revision_is: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_lock_enabled: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRetentionValue {
    pub mode: Option<FileRetentionMode>,
    pub retain_until_timestamp: Option<i64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileRetention {
    pub is_client_authorized_to_read: bool,
    pub value: Option<FileRetentionValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileLegalHold {
    pub is_client_authorized_to_read: bool,
    pub value: Option<LegalHoldStatus>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileVersion {
    pub account_id: String,
    pub action: FileAction,
    pub bucket_id: String,
    pub content_length: i64,
    #[serde(default, deserialize_with = "null_as_default")]
    pub file_info: HashMap<String, Value>,
    pub file_name: String,
    pub upload_timestamp: i64,
    pub content_sha1: Option<String>,
    pub content_md5: Option<String>,
    pub content_type: Option<String>,
    pub file_id: Option<String>,
    pub file_retention: Option<FileRetention>,
    pub legal_hold: Option<FileLegalHold>,
    pub replication_status: Option<FileReplicationStatus>,
    pub server_side_encryption: Option<ServerSideEncryptionValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FileListResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub files: Vec<FileVersion>,
    pub next_file_name: Option<String>, // both list_file_names and list_file_versions
    pub next_file_id: Option<String>,   // only for list_file_versions endpoint
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationKey {
    pub account_id: String,
    pub application_key_id: String,
    #[serde(default, deserialize_with = "null_as_default")]
    pub bucket_ids: Vec<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub capabilities: Vec<Capability>,
    pub key_name: String,
    pub expiration_timestamp: Option<i64>,
    pub name_prefix: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub options: Vec<String>,
    pub application_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ApplicationKeyListResponse {
    #[serde(default, deserialize_with = "null_as_default")]
    pub keys: Vec<ApplicationKey>,
    pub next_application_key_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CreateKeyRequest {
    pub account_id: String,
    pub key_name: String,
    pub capabilities: Vec<Capability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_duration_in_seconds: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bucket_ids: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_prefix: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteKeyRequest {
    pub application_key_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketEventNotificationCustomHeader {
    pub name: String,
    pub value: String,
}

// https://www.backblaze.com/apidocs/b2-get-bucket-notification-rules
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketEventNotificationTargetConfiguration {
    pub target_type: String,
    pub url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_headers: Option<Vec<BucketEventNotificationCustomHeader>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hmac_sha256_signing_secret: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketEventNotificationRule {
    pub name: String,
    pub event_types: Vec<String>,
    pub object_name_prefix: String,
    pub is_enabled: bool,
    pub target_configuration: BucketEventNotificationTargetConfiguration,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_suspended: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub suspension_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_events_per_batch: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketNotificationRulesRequest {
    pub bucket_id: String,
    pub event_notification_rules: Vec<BucketEventNotificationRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BucketNotificationRulesResponse {
    #[serde(default)]
    pub bucket_id: Option<String>,
    #[serde(default, deserialize_with = "null_as_default")]
    pub event_notification_rules: Vec<BucketEventNotificationRule>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadUrl {
    pub bucket_id: String,
    pub upload_url: String,
    pub authorization_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UploadPartUrl {
    pub file_id: String,
    pub upload_url: String,
    pub authorization_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeletedFileResponse {
    pub file_id: String,
    pub file_name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadAuthorization {
    pub bucket_id: String,
    pub file_name_prefix: String,
    pub authorization_token: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DownloadedFile {
    pub content: Vec<u8>,
    pub file_id: String,
    pub file_name: String,
    pub content_length: i64,
    pub content_type: String,
    pub content_sha1: Option<String>,
    pub file_info: HashMap<String, String>,
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileHeaders {
    pub file_id: String,
    pub file_name: String,
    pub content_length: i64,
    pub content_type: String,
    pub content_sha1: Option<String>,
    pub file_info: HashMap<String, String>,
    pub headers: HashMap<String, String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamedFile {
    pub path: PathBuf,
    pub file_id: String,
    pub file_name: String,
    pub content_length: i64,
    pub content_type: String,
    pub content_sha1: Option<String>,
    pub file_info: HashMap<String, String>,
    pub headers: HashMap<String, String>,
}

impl StreamedFile {
    pub fn is_whole_file(&self) -> bool {
        !self.headers.contains_key("content-range")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DownloadAuthorizationRequest {
    pub bucket_id: String,
    pub file_name_prefix: String,
    pub valid_duration_in_seconds: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b2_content_disposition: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b2_content_language: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b2_expires: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b2_cache_control: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b2_content_encoding: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub b2_content_type: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Part {
    pub file_id: String,
    pub part_number: i32,
    pub content_length: i64,
    pub content_sha1: String,
    pub content_md5: Option<String>,
    pub upload_timestamp: Option<i64>,
    pub server_side_encryption: Option<ServerSideEncryptionValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartsListPage {
    #[serde(default, deserialize_with = "null_as_default")]
    pub parts: Vec<Part>,
    pub next_part_number: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StartLargeFileRequest {
    pub bucket_id: String,
    pub file_name: String,
    pub content_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_info: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_upload_timestamp: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legal_hold: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_retention: Option<FileRetentionValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_side_encryption: Option<ServerSideEncryptionValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PartListRequest {
    pub file_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_part_number: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_part_count: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FinishLargeFileRequest {
    pub file_id: String,
    pub part_sha1_array: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelLargeFileRequest {
    pub file_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CancelLargeFileResponse {
    pub file_id: String,
    pub account_id: Option<String>,
    pub bucket_id: Option<String>,
    pub file_name: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ListUnfinishedLargeFilesRequest {
    pub bucket_id: String,
    pub max_file_count: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_prefix: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub start_file_id: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeleteFileVersionRequest {
    pub file_name: String,
    pub file_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bypass_governance: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HideFileRequest {
    pub bucket_id: String,
    pub file_name: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopyPartRequest {
    pub source_file_id: String,
    pub large_file_id: String,
    pub part_number: i32,
    #[serde(rename = "range", skip_serializing_if = "Option::is_none")]
    pub byte_range: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_server_side_encryption: Option<ServerSideEncryptionValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_server_side_encryption: Option<ServerSideEncryptionValue>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CopyFileRequest {
    pub source_file_id: String,
    pub file_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_bucket_id: Option<String>,
    #[serde(rename = "range", skip_serializing_if = "Option::is_none")]
    pub byte_range: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_directive: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_info: Option<HashMap<String, String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_retention: Option<FileRetentionValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub legal_hold: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_server_side_encryption: Option<ServerSideEncryptionValue>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_server_side_encryption: Option<ServerSideEncryptionValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateFileLegalHoldRequest {
    pub file_name: String,
    pub file_id: String,
    pub legal_hold: LegalHoldStatus,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateFileRetentionRequest {
    pub file_name: String,
    pub file_id: String,
    pub file_retention: FileRetentionValue,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bypass_governance: Option<bool>,
}
