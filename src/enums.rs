use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Capability {
    BypassGovernance,
    DeleteBuckets,
    DeleteFiles,
    DeleteKeys,
    ListAllBucketNames,
    ListBuckets,
    ListFiles,
    ListKeys,
    ReadBucketEncryption,
    ReadBucketLifecycleRules,
    ReadBucketLogging,
    ReadBucketNotifications,
    ReadBucketReplications,
    ReadBucketRetentions,
    ReadBuckets,
    ReadFileLegalHolds,
    ReadFileRetentions,
    ReadFiles,
    ShareFiles,
    WriteBucketEncryption,
    WriteBucketLifecycleRules,
    WriteBucketLogging,
    WriteBucketNotifications,
    WriteBucketReplications,
    WriteBucketRetentions,
    WriteBuckets,
    WriteFileLegalHolds,
    WriteFileRetentions,
    WriteFiles,
    WriteKeys,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BucketType {
    AllPublic,
    AllPrivate,
    Restricted,
    Snapshot,
    Shared,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum BucketTypeFilter {
    All,
    AllPublic,
    AllPrivate,
    Restricted,
    Snapshot,
    Shared,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum CORSRuleOperation {
    #[serde(rename = "b2_download_file_by_name")]
    DownloadFileByName,
    #[serde(rename = "b2_download_file_by_id")]
    DownloadFileById,
    #[serde(rename = "b2_upload_file")]
    UploadFile,
    #[serde(rename = "b2_upload_part")]
    UploadPart,
    #[serde(rename = "s3_delete")]
    S3Delete,
    #[serde(rename = "s3_get")]
    S3Get,
    #[serde(rename = "s3_head")]
    S3Head,
    #[serde(rename = "s3_put")]
    S3Put,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FileAction {
    Start,
    Upload,
    Copy,
    Hide,
    Folder,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FileReplicationStatus {
    #[serde(alias = "PENDING")]
    Pending,
    #[serde(alias = "COMPLETED")]
    Completed,
    #[serde(alias = "FAILED")]
    Failed,
    #[serde(alias = "REPLICA")]
    Replica,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum FileRetentionMode {
    Governance,
    Compliance,
    #[serde(untagged)]
    Unknown(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum LegalHoldStatus {
    On,
    Off,
    #[serde(untagged)]
    Unknown(String),
}
