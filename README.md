# svod-plugin-files-s3

SVOD platform plugin: S3-compatible file storage.

Implements the `BlobStore` port over S3-compatible storage: MinIO, RustFS,
AWS. Interchangeable with `svod-plugin-files` (local filesystem): the application
includes both implementations, but only one is active.

The configuration, not the code, determines which one:

- `S3_ENDPOINT` is set — S3 is enabled;
- otherwise, `FILES_ROOT` is set — the filesystem is enabled;
- both are set — the application does not start. The plugin manifest declares the port conditionally,
  and startup validation catches the ambiguity immediately, not on the first file.

The application uses a single `BlobStore` port to access objects regardless of the S3 provider.

## How it works

Request signing is implemented manually with AWS SigV4 on `reqwest`, without a heavyweight S3 package.
The reason is simple: only four S3 operations are needed (put, read,
object metadata, delete), while the SDK brings a substantial set of dependencies
and additional build time.

Streaming reads: the content is sent to the client in chunks, while object metadata
comes from the headers of the same response, so no second request is needed. A network
error is converted to an I/O error—the calling code should not need to handle
transport differences.

## Configuration

| Variable | Meaning |
|---|---|
| `S3_ENDPOINT` | storage address, for example `https://s3.example.ru` |
| `S3_BUCKET` | bucket |
| `S3_ACCESS_KEY`, `S3_SECRET_KEY` | credentials |
| `S3_REGION` | region, defaults to `us-east-1` |

## Core dependency

Place `svod-kernel` version 0.4 alongside this repository. The host and all `BlobStore` providers must use the same copy of the core.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

Applications built on SVOD may optionally include the attribution **Powered by SVOD**.
