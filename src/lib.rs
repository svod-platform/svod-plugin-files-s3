//! Реализация порта `BlobStore` поверх S3-совместимого хранилища (MinIO / rustfs /
//! AWS S3). Взаимозаменяема с `svod-plugin-files` (локальная ФС): продукт включает
//! обе, активна ОДНА — по конфигу (`S3_ENDPOINT` → S3; иначе `FILES_ROOT` → ФС).
//!
//! HTTP — на `reqwest`, подпись запросов — **ручной AWS Signature V4** (без тяжёлого
//! S3-SDK; примитивы `hmac`/`sha2` уже в дереве зависимостей). Адресация —
//! path-style (`endpoint/bucket/key`), как у MinIO/rustfs. Крупные файлы для прода
//! лучше гонять через `presign_*` (прямая заливка/скачивание) — задел на будущее;
//! пока байтовые методы (attachments ≤ 25 МБ идут через сервис).
use async_trait::async_trait;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use svod_kernel::blobs::{BlobMeta, BlobStore, BlobStream};
use svod_kernel::error::{ApiResult, AppError};

type HmacSha256 = Hmac<Sha256>;

/// Переменные окружения S3-хранилища.
const S3_ENDPOINT: &str = "S3_ENDPOINT";

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}
fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}
fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = HmacSha256::new_from_slice(key).expect("HMAC принимает ключ любой длины");
    m.update(data);
    m.finalize().into_bytes().to_vec()
}
/// RFC3986 percent-encoding для SigV4. `encode_slash=false` — сохранить `/` (путь).
fn uri_encode(s: &str, encode_slash: bool) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            b'/' if !encode_slash => out.push('/'),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Конфигурация S3 из окружения.
struct S3Config {
    endpoint: String, // без завершающего '/'
    bucket: String,
    access_key: String,
    secret_key: String,
    region: String,
    host: String, // host[:port] из endpoint — для заголовка Host и подписи
    /// Адрес хранилища, доступный из браузера. Пусто — хранилище внутреннее.
    public_url: Option<String>,
}

impl S3Config {
    fn from_env() -> Option<S3Config> {
        let endpoint = svod_kernel::config::str_var(S3_ENDPOINT)?;
        let bucket = svod_kernel::config::str_var("S3_BUCKET")?;
        let access_key = svod_kernel::config::str_var("S3_ACCESS_KEY")?;
        let secret_key = svod_kernel::config::secret_var("S3_SECRET_KEY")?;
        let region =
            svod_kernel::config::str_var("S3_REGION").unwrap_or_else(|| "us-east-1".to_string());
        let endpoint = endpoint.trim_end_matches('/').to_string();
        let rest = endpoint
            .split_once("://")
            .map(|(_, r)| r)
            .unwrap_or(&endpoint);
        let host = rest.split('/').next().unwrap_or(rest).to_string();
        Some(S3Config {
            public_url: svod_kernel::config::str_var("S3_PUBLIC_URL")
                .map(|u| u.trim_end_matches('/').to_string()),
            endpoint,
            bucket,
            access_key,
            secret_key,
            region,
            host,
        })
    }
}

/// Подписанная ссылка наружу. `None` — хранилище внутреннее, отдавать нечего.
///
/// Зачем это правило. Подпись делается для endpoint'а, которым ходит сервер, а
/// он бывает внутренним (`mytask-rustfs:9000`). Отдать такую ссылку браузеру —
/// значит сломать показ картинок и аватаров: 302 уводит на адрес, которого
/// снаружи нет. Поэтому ссылку отдаём, только когда явно сказано, каким адресом
/// хранилище видно из мира.
fn to_public(cfg: &S3Config, url: String) -> Option<String> {
    cfg.public_url
        .as_ref()
        .map(|p| url.replacen(&cfg.endpoint, p, 1))
}

/// S3-реализация файлового хранилища.
pub struct S3BlobStore {
    cfg: S3Config,
    client: reqwest::Client,
}

impl S3BlobStore {
    fn new(cfg: S3Config) -> Self {
        S3BlobStore {
            cfg,
            client: reqwest::Client::new(),
        }
    }

    /// Подписать запрос (AWS SigV4). Возвращает (url, заголовки). Заголовок `Host`
    /// НЕ добавляем — reqwest выставит его сам из URL, и он совпадёт с подписанным.
    fn sign(&self, method: &str, key: &str, payload_hash: &str) -> (String, Vec<(String, String)>) {
        let c = &self.cfg;
        let now = chrono::Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();

        // path-style: /bucket/key. Наши ключи — безопасный ASCII (uuid/сегменты),
        // поэтому URI-кодирование сегментов не требуется.
        let canonical_uri = format!("/{}/{}", c.bucket, key);
        let canonical_headers = format!(
            "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            c.host, payload_hash, amz_date
        );
        let signed_headers = "host;x-amz-content-sha256;x-amz-date";
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );

        let scope = format!("{date_stamp}/{}/s3/aws4_request", c.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );

        let k_date = hmac_sha256(
            format!("AWS4{}", c.secret_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, c.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            c.access_key
        );
        let url = format!("{}{canonical_uri}", c.endpoint);
        let headers = vec![
            ("authorization".to_string(), authorization),
            ("x-amz-date".to_string(), amz_date),
            ("x-amz-content-sha256".to_string(), payload_hash.to_string()),
        ];
        (url, headers)
    }

    /// Подписанная ссылка (SigV4 query-подпись) на прямую заливку/скачивание в
    /// хранилище на `ttl` секунд. Подписываем только `host`, payload —
    /// `UNSIGNED-PAYLOAD`, поэтому клиент шлёт файл любого content-type напрямую.
    fn presign(&self, method: &str, key: &str, ttl: u64) -> String {
        let c = &self.cfg;
        let now = chrono::Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let scope = format!("{date_stamp}/{}/s3/aws4_request", c.region);
        let credential = format!("{}/{scope}", c.access_key);
        // Параметры подписи: отсортированы по ключу, значения uri-encoded.
        let mut params: Vec<(&str, String)> = vec![
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256".to_string()),
            ("X-Amz-Credential", credential),
            ("X-Amz-Date", amz_date.clone()),
            ("X-Amz-Expires", ttl.to_string()),
            ("X-Amz-SignedHeaders", "host".to_string()),
        ];
        params.sort_by(|a, b| a.0.cmp(b.0));
        let canonical_querystring = params
            .iter()
            .map(|(k, v)| format!("{}={}", uri_encode(k, true), uri_encode(v, true)))
            .collect::<Vec<_>>()
            .join("&");
        let canonical_uri = format!("/{}/{key}", c.bucket);
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_querystring}\nhost:{}\n\nhost\nUNSIGNED-PAYLOAD",
            c.host
        );
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );
        let k_date = hmac_sha256(
            format!("AWS4{}", c.secret_key).as_bytes(),
            date_stamp.as_bytes(),
        );
        let k_region = hmac_sha256(&k_date, c.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"s3");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
        format!(
            "{}{canonical_uri}?{canonical_querystring}&X-Amz-Signature={signature}",
            c.endpoint
        )
    }
}

#[async_trait]
impl BlobStore for S3BlobStore {
    async fn put_bytes(
        &self,
        key: &str,
        content_type: &str,
        filename: Option<&str>,
        bytes: Vec<u8>,
    ) -> ApiResult<BlobMeta> {
        let payload_hash = sha256_hex(&bytes);
        let size = bytes.len() as u64;
        let (url, headers) = self.sign("PUT", key, &payload_hash);
        let mut rb = self
            .client
            .put(&url)
            .header("content-type", content_type)
            .body(bytes);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("S3 put: {e}")))?;
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!("S3 put {st}: {body}")));
        }
        Ok(BlobMeta {
            key: key.to_string(),
            size,
            content_type: content_type.to_string(),
            filename: filename.map(str::to_string),
        })
    }

    async fn get_bytes(&self, key: &str) -> ApiResult<Option<Vec<u8>>> {
        let (url, headers) = self.sign("GET", key, &sha256_hex(b""));
        let mut rb = self.client.get(&url);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("S3 get: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!("S3 get {st}: {body}")));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| AppError::Internal(format!("S3 get body: {e}")))?;
        Ok(Some(bytes.to_vec()))
    }

    /// Потоковое чтение объекта.
    ///
    /// Ради этого метод и переопределён: реализация по умолчанию собирает весь
    /// объект в память, а наборы данных бывают в сотни мегабайт. Сведения об
    /// объекте берём из заголовков того же ответа — лишний HEAD к хранилищу за
    /// тем, что уже пришло, платить незачем.
    async fn get_stream(&self, key: &str) -> ApiResult<Option<(BlobMeta, BlobStream)>> {
        let (url, headers) = self.sign("GET", key, &sha256_hex(b""));
        let mut rb = self.client.get(&url);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("S3 get: {e}")))?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !resp.status().is_success() {
            let st = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(AppError::Internal(format!("S3 get {st}: {body}")));
        }

        let header = |name: &str| -> Option<String> {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let meta = BlobMeta {
            key: key.to_string(),
            size: header("content-length")
                .and_then(|v| v.parse().ok())
                .unwrap_or(0),
            content_type: header("content-type")
                .unwrap_or_else(|| "application/octet-stream".into()),
            filename: header("x-amz-meta-filename"),
        };

        // Ошибку сети переводим в ошибку ввода-вывода: поток обязан говорить о
        // разрыве, а не обрываться молча — иначе клиент получит обрезанный файл
        // как успешный.
        let stream = futures_util::StreamExt::map(resp.bytes_stream(), |chunk| {
            chunk.map_err(std::io::Error::other)
        });
        Ok(Some((meta, Box::pin(stream))))
    }

    async fn head(&self, key: &str) -> ApiResult<Option<BlobMeta>> {
        let (url, headers) = self.sign("HEAD", key, &sha256_hex(b""));
        let mut rb = self.client.head(&url);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("S3 head: {e}")))?;
        if !resp.status().is_success() {
            return Ok(None);
        }
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/octet-stream")
            .to_string();
        let size = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        Ok(Some(BlobMeta {
            key: key.to_string(),
            size,
            content_type,
            filename: None,
        }))
    }

    async fn delete(&self, key: &str) -> ApiResult<bool> {
        let (url, headers) = self.sign("DELETE", key, &sha256_hex(b""));
        let mut rb = self.client.delete(&url);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = rb
            .send()
            .await
            .map_err(|e| AppError::Internal(format!("S3 delete: {e}")))?;
        Ok(resp.status().is_success())
    }

    async fn presign_put(
        &self,
        key: &str,
        _content_type: &str,
        ttl_secs: u64,
    ) -> ApiResult<Option<String>> {
        Ok(Some(self.presign("PUT", key, ttl_secs)))
    }

    async fn presign_get(&self, key: &str, ttl_secs: u64) -> ApiResult<Option<String>> {
        // None → вызывающий отдаст байты сам (`serve`), same-origin. Хранилище
        // при этом остаётся приватным, и публичный прокси не нужен.
        Ok(to_public(&self.cfg, self.presign("GET", key, ttl_secs)))
    }
}

/// Плагин S3-хранилища. Порт `BlobStore` предоставляется, ТОЛЬКО если задан
/// `S3_ENDPOINT` (иначе активна локальная ФС из `svod-plugin-files`). Обе — один
/// порт, поэтому одновременно задавать `S3_ENDPOINT` и `FILES_ROOT` нельзя.
pub struct FilesS3Plugin;

#[async_trait::async_trait]
impl svod_kernel::plugin::Plugin for FilesS3Plugin {
    fn manifest(&self) -> svod_kernel::plugin::PluginManifest {
        svod_kernel::plugin::PluginManifest {
            id: "files-s3",
            version: env!("CARGO_PKG_VERSION"),
            kernel: ">=0.1, <0.2",
            name: "Файловое хранилище (S3)",
            deps: &[],
            default_enabled: true,
            requires: &[],
            provides: if svod_kernel::config::str_var(S3_ENDPOINT).is_some() {
                &[<dyn BlobStore as svod_kernel::platform::Port>::NAME]
            } else {
                &[]
            },
            features: &["files"],
        }
    }

    fn routes(&self) -> axum::Router<svod_kernel::AppState> {
        axum::Router::new()
    }

    async fn provide_ports(
        &self,
        _storage: &svod_kernel::storage::Storage,
        platform: &mut svod_kernel::platform::Platform,
    ) -> anyhow::Result<()> {
        let Some(cfg) = S3Config::from_env() else {
            return Ok(());
        };
        tracing::info!(
            "file storage enabled at {} bucket {} (S3-совместимое)",
            cfg.endpoint,
            cfg.bucket
        );
        platform.provide::<dyn BlobStore>(std::sync::Arc::new(S3BlobStore::new(cfg)));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Подпись SigV4 держится на этих двух функциях, а они на внешних
    /// библиотеках, которые меняют трейты от версии к версии. Известные
    /// значения из спецификаций ловят подмену алгоритма: без них поломка
    /// вылезет отказом хранилища в бою, а не здесь.
    #[test]
    fn хеш_и_подпись_считаются_по_спецификации() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        // RFC 4231, случай 2: ключ «Jefe», данные «what do ya want for nothing?».
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    fn cfg(public: Option<&str>) -> S3Config {
        S3Config {
            endpoint: "http://mytask-rustfs:9000".into(),
            bucket: "b".into(),
            access_key: "k".into(),
            secret_key: "s".into(),
            region: "us-east-1".into(),
            host: "mytask-rustfs:9000".into(),
            public_url: public.map(str::to_string),
        }
    }

    /// Внутреннее хранилище ссылку не отдаёт: 302 на внутренний адрес из
    /// браузера не открывается, и картинки перестают показываться.
    #[test]
    fn без_публичного_адреса_ссылки_нет() {
        assert!(to_public(&cfg(None), "http://mytask-rustfs:9000/b/f.png?sig=1".into()).is_none());
    }

    /// Публичное — отдаёт, и внутренний адрес наружу не просачивается.
    #[test]
    fn внутренний_адрес_заменяется_на_внешний() {
        let url = to_public(
            &cfg(Some("https://s3.example.ru")),
            "http://mytask-rustfs:9000/b/f.png?X-Amz-Signature=abc".into(),
        )
        .expect("ссылка должна быть");
        assert_eq!(url, "https://s3.example.ru/b/f.png?X-Amz-Signature=abc");
        assert!(!url.contains("mytask-rustfs"), "внутренний адрес утёк: {url}");
    }
}
