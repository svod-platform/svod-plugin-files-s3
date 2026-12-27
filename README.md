# svod-plugin-files-s3

S3-compatible object storage for SVOD. Implements the kernel's `BlobStore` interface using HTTP and AWS Signature Version 4, with path-style addressing for AWS S3 and compatible services such as MinIO and RustFS.

## Features

- Put, get, stream, inspect, delete and list objects.
- Paginated listing for large buckets and cleanup tasks.
- Temporary signed URLs for direct uploads and configured external downloads.
- Default or explicitly named storage backend, selected through the kernel registry.
- Lightweight HTTP client rather than the full AWS SDK.

## Getting started

Create a bucket in your storage service. Set the endpoint, bucket, access key, secret key and region before starting your SVOD product. The crate does not provision buckets.

Add the plugin to the product's static plugin list:

```rust
use svod_kernel::plugin::Plugin;
use svod_plugin_files_s3::FilesS3Plugin;

fn plugins() -> Vec<Box<dyn Plugin>> {
    vec![Box::new(FilesS3Plugin)]
}
```

Application code uses the kernel `BlobStore` port instead of the S3 transport. The plugin does not add HTTP routes: your product must authorize access and expose any file API it needs.

See the [integration and operations guide](docs/guide.md) for configuration, named storage, signing and streaming examples.

## Build from source

SVOD crates currently use sibling-directory Cargo path dependencies. Check out compatible source revisions together rather than assuming these modules are distributed as registry packages. This crate uses kernel 0.4.x and Rust edition 2024. The kernel uses svod-tracing 0.1.x.

Install a current stable Rust toolchain (including rustfmt and Clippy), and the native PostgreSQL development library if required by the kernel dependencies. For Debian or Ubuntu: `sudo apt-get install libpq-dev`.

From a new development directory:

```sh
git clone https://github.com/svod-platform/svod-tracing.git
git clone https://github.com/svod-platform/svod-kernel.git
git clone https://github.com/svod-platform/svod-plugin-files-s3.git
cd svod-plugin-files-s3
cargo test --all
```

For a product checked out as a sibling directory, add these entries to its `Cargo.toml`:

```toml
[dependencies]
svod-kernel = { version = "0.4", path = "../svod-kernel" }
svod-plugin-files-s3 = { version = "0.4", path = "../svod-plugin-files-s3" }
```

For development, also run `cargo fmt --all -- --check` and `cargo clippy --all-targets --all-features -- -D warnings`.

See the [SVOD platform overview](https://github.com/svod-platform) for the architecture and complete module list.

See the [SVOD workspace setup and dependency map](https://github.com/svod-platform/.github/blob/main/docs/workspace.md) for the full source checkout.

## License

Licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE) for attribution.

Applications built on SVOD may optionally include the attribution **Powered by SVOD**.
