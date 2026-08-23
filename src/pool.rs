use crate::client::{B2Client, UploadFileOptions, sha1_hex};
use crate::error::{B2Error, B2Result};
use crate::models::{FileVersion, UploadUrl};
use bytes::Bytes;
use std::fmt;
use std::sync::{Mutex, MutexGuard, PoisonError};
use tokio::sync::Semaphore;

/// Upload URLs for one bucket, shared between concurrent uploads.
///
/// B2 hands out upload URLs that only one upload may use at a time, so a
/// concurrent uploader needs one per in-flight upload. The pool grows on
/// demand up to `max_in_flight`: an upload checks a URL out (fetching a fresh
/// one when none is idle), returns it on success, and applies the B2 upload
/// rules on failure -- the URL is discarded when its token expired, the
/// request timed out, the server answered 5xx or the connection broke, and
/// kept through a 429. Once `max_in_flight` uploads are running, further
/// calls wait for one to finish, so the pool never holds more URLs than that.
///
/// The pool holds a clone of the client it was built from, and a cloned
/// client shares its account authorization, so the pool and the client keep
/// one session between them.
pub struct UploadUrlPool {
    client: B2Client,
    bucket_id: String,
    max_in_flight: usize,
    in_flight: Semaphore,
    idle: Mutex<Vec<UploadUrl>>,
}

impl fmt::Debug for UploadUrlPool {
    /// Idle URLs carry upload tokens, so only their count is shown.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UploadUrlPool").field("bucket_id", &self.bucket_id).field("max_in_flight", &self.max_in_flight).field("idle", &self.idle_len()).finish()
    }
}

impl B2Client {
    /// A pool of upload URLs for `bucket_id` that runs at most `max_in_flight`
    /// uploads at once; see [`UploadUrlPool`].
    pub fn upload_url_pool(&self, bucket_id: impl Into<String>, max_in_flight: usize) -> UploadUrlPool {
        let max_in_flight = max_in_flight.max(1);
        UploadUrlPool { client: self.clone(), bucket_id: bucket_id.into(), max_in_flight, in_flight: Semaphore::new(max_in_flight), idle: Mutex::new(Vec::new()) }
    }
}

impl UploadUrlPool {
    pub fn client(&self) -> &B2Client {
        &self.client
    }

    pub fn bucket_id(&self) -> &str {
        &self.bucket_id
    }

    /// The most uploads this pool runs at once, and so the most URLs it holds.
    pub fn max_in_flight(&self) -> usize {
        self.max_in_flight
    }

    /// How many upload URLs are idle right now.
    pub fn idle_len(&self) -> usize {
        self.idle().len()
    }


    fn idle(&self) -> MutexGuard<'_, Vec<UploadUrl>> {
        self.idle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Fetch upload URLs until at least `count` are idle (at most
    /// `max_in_flight`, more could never be in use), so that the first
    /// `count` concurrent uploads start without a round trip each and a
    /// bucket or credential problem surfaces here rather than once per file.
    pub async fn reserve(&self, count: usize) -> B2Result<()> {
        let missing = count.min(self.max_in_flight).saturating_sub(self.idle_len());
        let fetched = futures_util::future::try_join_all((0..missing).map(|_| self.client.get_upload_url(&self.bucket_id))).await?;
        self.idle().extend(fetched);
        Ok(())
    }

    fn checkout(&self) -> Option<UploadUrl> {
        self.idle().pop()
    }

    fn checkin(&self, upload_url: UploadUrl) {
        self.idle().push(upload_url);
    }

    /// Upload a file with the B2 retry rules applied, using a pooled upload
    /// URL; waits while `max_in_flight` uploads are already running. The
    /// bytes are read and hashed once and shared across attempts. After
    /// `max_attempts` failed uploads the last error is returned; a failure
    /// that is not retryable is returned at once. An idle URL whose token has
    /// expired since it was pooled (they last 24 hours) is simply dropped and
    /// does not count as an attempt.
    pub async fn upload_file(&self, file_name: &str, options: UploadFileOptions, max_attempts: u32) -> B2Result<FileVersion> {
        let _slot = self.in_flight.acquire().await.map_err(|_| B2Error::InvalidInput("upload URL pool is closed".to_string()))?;
        let data = match &options.data {
            Some(data) => data.clone(),
            None => match &options.file_path {
                Some(path) => Bytes::from(tokio::fs::read(path).await?),
                None => return Err(B2Error::InvalidInput("upload_file requires either data or file_path".to_string())),
            },
        };
        let content_sha1 = options.content_sha1.clone().unwrap_or_else(|| sha1_hex(&data));

        let max_attempts = max_attempts.max(1);
        let mut attempt = 0;
        // A URL this upload failed on but may still use (a 429); it is held
        // here rather than returned to the pool so the backoff applies to it.
        let mut held: Option<UploadUrl> = None;

        while attempt < max_attempts {
            let (url, from_pool) = match held.take() {
                Some(url) => (url, false),
                None => match self.checkout() {
                    Some(url) => (url, true),
                    None => (self.client.get_upload_url(&self.bucket_id).await?, false),
                },
            };
            let mut attempt_options = options.clone();
            attempt_options.data = Some(data.clone());
            attempt_options.file_path = None;
            attempt_options.content_sha1 = Some(content_sha1.clone());

            match self.client.upload_file(&url, file_name, attempt_options).await {
                Ok(file) => {
                    self.checkin(url);
                    return Ok(file);
                }
                Err(err) => {
                    if from_pool && err.is_auth_expired() {
                        continue;
                    }
                    attempt += 1;
                    if attempt == max_attempts || !err.is_upload_retryable() {
                        return Err(err);
                    }
                    if !err.requires_new_upload_url() {
                        held = Some(url);
                    }
                    // An expired upload token is not a sign of server stress,
                    // so a fresh URL is fetched right away.
                    if !err.is_auth_expired() {
                        tokio::time::sleep(self.client.backoff_delay(attempt - 1, err.retry_after())).await;
                    }
                }
            }
        }

        Err(B2Error::InvalidInput("unreachable: upload retry loop exited without returning".to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::B2Auth;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// Answers every upload with a stored-file response after a short delay,
    /// recording the most requests it ever had open at once.
    fn serve(listener: TcpListener, open: Arc<AtomicUsize>, peak: Arc<AtomicUsize>) {
        for stream in listener.incoming() {
            let (open, peak) = (open.clone(), peak.clone());
            std::thread::spawn(move || {
                let mut stream = stream.unwrap();
                let now = open.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                let mut buf = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    let n = stream.read(&mut tmp).unwrap();
                    buf.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        let len = head.lines().find_map(|l| l.strip_prefix("content-length:")).map(|v| v.trim().parse::<usize>().unwrap()).unwrap_or(0);
                        while buf.len() < pos + 4 + len {
                            let n = stream.read(&mut tmp).unwrap();
                            buf.extend_from_slice(&tmp[..n]);
                        }
                        break;
                    }
                }
                std::thread::sleep(Duration::from_millis(50));
                let body = r#"{"accountId":"a","action":"upload","bucketId":"b","contentLength":1,"fileInfo":{},"fileName":"f","uploadTimestamp":1}"#;
                stream.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    }

    #[tokio::test]
    async fn in_flight_cap_bounds_concurrency_and_pool_size() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (open, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        std::thread::spawn({
            let (open, peak) = (open.clone(), peak.clone());
            move || serve(listener, open, peak)
        });

        let client = B2Client::new(B2Auth::new("k".into(), "s".into(), None)).unwrap();
        let pool = Arc::new(client.upload_url_pool("bucket", 2));
        // Seeded directly: fetching real ones needs an account authorization.
        for i in 0..2 {
            pool.checkin(UploadUrl { bucket_id: "bucket".into(), upload_url: format!("http://{addr}/u{i}"), authorization_token: "t".into() });
        }

        let uploads = (0..7)
            .map(|i| {
                let pool = pool.clone();
                tokio::spawn(async move { pool.upload_file(&format!("f{i}"), UploadFileOptions::new_from_data(vec![i as u8]), 1).await })
            })
            .collect::<Vec<_>>();
        for upload in uploads {
            upload.await.unwrap().unwrap();
        }

        assert_eq!(peak.load(Ordering::SeqCst), 2, "the server saw more uploads at once than the cap");
        assert_eq!(pool.idle_len(), 2, "every URL came back to the pool");
        assert_eq!(pool.max_in_flight(), 2);
    }
}
