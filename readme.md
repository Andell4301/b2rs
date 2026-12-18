# b2rs

An experimental asynchronous Rust client for the [Backblaze B2 Native API](https://www.backblaze.com/apidocs/introduction-to-the-b2-native-api). It defaults to v4.

## Compatibility notes

- Pass the B2 file name directly to `upload_file` and `start_large_file`. Both now preserve literal backslashes. Use `/` explicitly for folder separators.
- When matching `CORSRuleOperation`, account for `S3Delete`, `S3Get`, `S3Head`, and `S3Put` as well as unknown values.
- Continue setting `BucketEventNotificationRule.max_events_per_batch` on the rule. The client writes it to [`targetConfiguration.maxEventsPerBatch`](https://www.backblaze.com/apidocs/b2-set-bucket-notification-rules).
- When using a [download token](https://www.backblaze.com/apidocs/b2-get-download-authorization) with response header overrides, pass the same overrides in `DownloadOptions` for both `head_file_by_name` and `download_file_by_name`.

Run `cargo test --locked` to test locally. The tests use loopback HTTP servers and require no B2 credentials.
