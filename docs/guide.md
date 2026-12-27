# Integration and operations

## Configuration

| Variable | Meaning |
| --- | --- |
| `S3_ENDPOINT` | Storage HTTP(S) endpoint, e.g. `https://s3.example.com` (path-style). |
| `S3_BUCKET` | Existing bucket. |
| `S3_ACCESS_KEY` | S3 access key ID. |
| `S3_SECRET_KEY` | S3 secret key (supply securely through the environment). |
| `S3_REGION` | Signing region; defaults to `us-east-1`. |
| `S3_STORE_NAME` | Optional registered name for a separate, named-only `BlobStore`. |
| `S3_PUBLIC_URL` | Optional browser-accessible origin used for presigned GET URLs. |

Use an endpoint with the correct scheme, host and optional port, not a bucket path or credentials in the URL. Keep the bucket private and use least-privilege storage credentials. Configure all four required fields together. Without `S3_ENDPOINT` the default port is not declared. If the endpoint is set but other required values are missing, the default port cannot be supplied, and startup validation can report a missing promised port. Named registration with missing fields fails explicitly.

### Default versus named backend

Without `S3_STORE_NAME`, the provider registers both the default `BlobStore` and the named backend `s3`. Only one implementation may supply the default port to consumers. If another provider is registered for the default port (for example a local filesystem), resolve that conflict in product configuration, or assign this S3 provider a name. With an explicit name such as `archive`, retrieve it deliberately via `state.get_named::<dyn BlobStore>("archive")`.

## Store and read

Example using an already configured default provider:

```rust
use svod_kernel::{blobs::BlobStore, error::ApiResult};

async fn write_report(store: &dyn BlobStore) -> ApiResult<Option<Vec<u8>>> {
    store.put_bytes(
        "reports/sample.txt",
        "text/plain",
        Some("sample.txt"),
        b"example report".to_vec(),
    ).await?;
    store.get_bytes("reports/sample.txt").await
}
```

`put_bytes` and `get_bytes` allocate an entire object in memory; use them only for bounded small objects. The returned `BlobMeta` contains key, byte count and content type. The upload accepts a filename for returned metadata but does not write an `x-amz-meta-filename` header; do not rely on filename round-tripping. `get_stream` reads chunks and extracts metadata from the same HTTP response, reporting body-read failures as I/O errors rather than silently ending the stream. `head` requires a valid content length. GET/HEAD return `None` on HTTP 404. Delete first checks presence with HEAD and reports whether an object was present; this is not an atomic compare-and-delete.

Use relative keys up to 1,024 bytes with nonempty path segments, no dot or dot-dot segments, controls or backslashes. Valid key characters such as spaces and UTF-8 bytes are percent-encoded for signing. Prefix listing permits the empty prefix and a trailing slash. Avoid interpreting a key as an operating-system path.

## Listing

`BlobStore::list(prefix)` collects every matching entry. For large buckets, an application that holds a concrete `S3BlobStore` can use `entries_page(prefix, cursor, limit)` (1–1,000 per page) or `visit_entries(prefix, callback)` to bound memory and optionally stop early. Treat continuation tokens as opaque. An oversized, malformed or non-advancing page is reported as an error. Missing or invalid modification times may be represented as `None`; do not assume unknown timestamps are ancient or safe to remove.

## Signed links

- `presign_put` signs a PUT against the configured storage endpoint. It may be unreachable from a browser if the origin is private. The implementation signs the host and uses `UNSIGNED-PAYLOAD`; it does not bind the requested content type or constrain file size. Validate access and acceptable sizes before issuance, and use short supported lifetimes.
- `presign_get` returns `None` if `S3_PUBLIC_URL` is not configured. In that case the caller can serve the bytes itself using a permission-checked product route. If configured, the implementation replaces the endpoint origin after signing. The receiving S3 gateway must verify the original signed host (e.g. by preserving/reconstructing it behind a reverse proxy); merely substituting a public domain does not make arbitrary host changes valid for SigV4.
- Signed links are bearer capabilities. Do not log or publish them. Set an appropriate expiry, and check authorization before signing rather than trusting caller-supplied object paths.

## Direct construction

For server-side clients using explicitly validated configuration, the concrete API is `S3Config::new(endpoint, bucket, access_key, secret_key, region, public_url)`, then `S3BlobStore::new(config, timeout)`. This path validates HTTP(S) origins and credentials, disables automatic redirects and proxies, and applies the supplied timeout. The environment-driven `FilesS3Plugin` currently constructs its HTTP client independently; do not assume those constructor-specific controls apply to it. `check_bucket` performs a server-side ListObjectsV2 check when called explicitly, not an automatic startup health check.

The store uses static access credentials and path-style SigV4, not the AWS SDK credential chain or session-token authentication. Test compatibility with your chosen gateway before deployment. Ensure your clock and region match the provider. Network failures and other unsuccessful HTTP responses are mapped to `BadGateway`; HTTP 429 maps to `UpstreamRateLimited` with the parsed Retry-After (or one-second fallback). Implement appropriate retry decisions at the application layer.

## Tests

Use `cargo test --all` to run the local signing, timestamp, listing, key encoding and public-URL unit tests. No running bucket is needed for these unit tests. For end-to-end testing, use a disposable private bucket with a test-only scoped key; validate put, stream, metadata, pagination, delete and signed links against the actual gateway.

Source: [S3 implementation and tests](../src/lib.rs); kernel [BlobStore contract](https://github.com/svod-platform/svod-kernel/blob/main/src/blobs.rs).
