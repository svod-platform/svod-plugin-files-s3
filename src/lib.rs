//! Реализация порта `BlobStore` поверх S3-совместимого хранилища (MinIO / rustfs /
//! AWS S3). Взаимозаменяема с `svod-plugin-files` (локальная ФС): продукт включает
//! обе. Параметр `S3_STORE_NAME` позволяет использовать S3 как отдельное хранилище.
//!
//! HTTP — на `reqwest`, подпись запросов — **ручной AWS Signature V4** (без тяжёлого
//! S3-SDK; примитивы `hmac`/`sha2` уже в дереве зависимостей). Адресация —
//! path-style (`endpoint/bucket/key`), как у MinIO/rustfs. Крупные файлы для прода
//! лучше гонять через `presign_*` (прямая заливка/скачивание) — задел на будущее;
//! пока байтовые методы (attachments ≤ 25 МБ идут через сервис).
use async_trait::async_trait;
use hmac::{Hmac, Mac};
use jiff::Timestamp;
use sha2::{Digest, Sha256};

use svod_kernel::blobs::{BlobMeta, BlobStore, BlobStream};
use svod_kernel::error::{ApiResult, AppError};

type HmacSha256 = Hmac<Sha256>;

/// Переменные окружения S3-хранилища.
const S3_ENDPOINT: &str = "S3_ENDPOINT";
const S3_STORE_NAME: &str = "S3_STORE_NAME";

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

fn amz_date(now: Timestamp) -> String {
    now.strftime("%Y%m%dT%H%M%SZ").to_string()
}

/// SigV4 поверх одной конфигурации. Свободной функцией, а не методом: подпись
/// не зависит от HTTP-клиента, и проверять её надо без него — построить клиент
/// в тесте нельзя, провайдер шифрования ставит хост.
fn sign_uri_with(
    c: &S3Config,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    payload_hash: &str,
    now: Timestamp,
) -> (String, Vec<(String, String)>) {
    let amz_date = amz_date(now);
    let date_stamp = &amz_date[..8];

    let canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        c.host, payload_hash, amz_date
    );
    let signed_headers = "host;x-amz-content-sha256;x-amz-date";
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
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
        let uri = format!("/{}/{}", self.cfg.bucket, key);
        self.sign_uri(method, &uri, "", payload_hash)
    }

    /// То же самое, но по произвольному пути и со строкой запроса: перечень
    /// объектов запрашивается у бакета (`/bucket?list-type=2&...`), а не у
    /// ключа. Второй копии SigV4 заводить нельзя — расходятся молча.
    fn sign_uri(
        &self,
        method: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload_hash: &str,
    ) -> (String, Vec<(String, String)>) {
        sign_uri_with(
            &self.cfg,
            method,
            canonical_uri,
            canonical_query,
            payload_hash,
            Timestamp::now(),
        )
    }
    /// Подписанная ссылка (SigV4 query-подпись) на прямую заливку/скачивание в
    /// хранилище на `ttl` секунд. Подписываем только `host`, payload —
    /// `UNSIGNED-PAYLOAD`, поэтому клиент шлёт файл любого content-type напрямую.
    fn presign(&self, method: &str, key: &str, ttl: u64) -> String {
        let c = &self.cfg;
        let amz_date = amz_date(Timestamp::now());
        let date_stamp = &amz_date[..8];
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

/// Развернуть пять обязательных XML-сущностей. Ключ приходит от S3 уже
/// экранированным, и файл с `&` в имени иначе получил бы ключ `a&amp;b` —
/// уборщик не нашёл бы на него ссылку и счёл сиротой.
fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

/// Достать содержимое первого `<tag>…</tag>` внутри куска.
fn xml_tag<'a>(кусок: &'a str, tag: &str) -> Option<&'a str> {
    let открыть = format!("<{tag}>");
    let закрыть = format!("</{tag}>");
    let i = кусок.find(&открыть)? + открыть.len();
    let j = кусок[i..].find(&закрыть)? + i;
    Some(&кусок[i..j])
}

fn parse_last_modified(value: &str) -> Option<Timestamp> {
    let value = value.trim();
    // Jiff принимает и сокращённые даты. S3 присылает RFC 3339 с секундами.
    let (datetime, suffix) = value.split_at_checked(19)?;
    let dt = datetime.as_bytes();
    if dt[4] != b'-'
        || dt[7] != b'-'
        || !matches!(dt[10], b'T' | b't' | b' ')
        || dt[13] != b':'
        || dt[16] != b':'
    {
        return None;
    }
    let (fraction, offset) = suffix.split_at(suffix.find(['Z', 'z', '+', '-'])?);
    match offset.as_bytes() {
        [b'Z' | b'z']
        | [b'+' | b'-', b'0'..=b'1', b'0'..=b'9', b':', _, _]
        | [b'+' | b'-', b'2', b'0'..=b'3', b':', _, _] => {}
        _ => return None,
    }
    if !fraction.is_empty() {
        let digits = fraction.strip_prefix('.')?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // Как и раньше, отбрасываем доли меньше наносекунды.
        if digits.len() > 9 {
            return format!("{datetime}.{}{offset}", &digits[..9]).parse().ok();
        }
    }
    value.parse().ok()
}

/// Разобрать ответ ListObjectsV2: объекты и метку продолжения.
///
/// Полноценный XML-разбор здесь не нужен: ответ известной формы, без
/// пространств имён и вложенных `Contents`. Зависимость ради него была бы
/// дороже двадцати строк.
fn parse_list_v2(xml: &str) -> (Vec<svod_kernel::blobs::BlobEntry>, Option<String>) {
    let mut out = Vec::new();
    for кусок in xml.split("<Contents>").skip(1) {
        let кусок = кусок.split("</Contents>").next().unwrap_or(кусок);
        let Some(key) = xml_tag(кусок, "Key") else {
            continue;
        };
        let size = xml_tag(кусок, "Size")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .unwrap_or(0);
        let modified = xml_tag(кусок, "LastModified").and_then(parse_last_modified);
        out.push(svod_kernel::blobs::BlobEntry {
            key: xml_unescape(key),
            size,
            modified,
        });
    }
    // Метку продолжения берём ТОЛЬКО при IsTruncated=true: некоторые хранилища
    // отдают её и в последнем ответе, и обход зациклился бы.
    let truncated = xml_tag(xml, "IsTruncated").map(|v| v.trim() == "true") == Some(true);
    let token = if truncated {
        xml_tag(xml, "NextContinuationToken").map(|v| xml_unescape(v.trim()))
    } else {
        None
    };
    (out, token)
}

#[async_trait]
impl BlobStore for S3BlobStore {
    async fn list(&self, prefix: &str) -> ApiResult<Vec<svod_kernel::blobs::BlobEntry>> {
        let mut out = Vec::new();
        let mut token: Option<String> = None;
        // Ответ ограничен тысячей объектов — идём страницами, пока есть метка.
        loop {
            let mut params: Vec<(&str, String)> = vec![("list-type", "2".to_string())];
            if !prefix.is_empty() {
                params.push(("prefix", prefix.to_string()));
            }
            if let Some(t) = &token {
                params.push(("continuation-token", t.clone()));
            }
            params.sort_by(|a, b| a.0.cmp(b.0));
            let query = params
                .iter()
                .map(|(k, v)| format!("{}={}", uri_encode(k, true), uri_encode(v, true)))
                .collect::<Vec<_>>()
                .join("&");

            let uri = format!("/{}", self.cfg.bucket);
            let (url, headers) = self.sign_uri("GET", &uri, &query, &sha256_hex(b""));
            let mut rb = self.client.get(format!("{url}?{query}"));
            for (k, v) in headers {
                rb = rb.header(k, v);
            }
            let resp = rb
                .send()
                .await
                .map_err(|e| AppError::Internal(format!("S3 list: {e}")))?;
            if !resp.status().is_success() {
                return Err(AppError::Internal(format!("S3 list: {}", resp.status())));
            }
            let xml = resp
                .text()
                .await
                .map_err(|e| AppError::Internal(format!("S3 list: чтение ответа: {e}")))?;
            let (страница, дальше) = parse_list_v2(&xml);
            out.extend(страница);
            match дальше {
                Some(t) => token = Some(t),
                None => break,
            }
        }
        Ok(out)
    }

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

/// Плагин S3-хранилища. При заданном `S3_STORE_NAME` потребитель выбирает его по имени.
pub struct FilesS3Plugin;

#[async_trait::async_trait]
impl svod_kernel::plugin::Plugin for FilesS3Plugin {
    fn manifest(&self) -> svod_kernel::plugin::PluginManifest {
        svod_kernel::plugin::PluginManifest {
            id: "files-s3",
            version: env!("CARGO_PKG_VERSION"),
            kernel: "0.4",
            name: "Файловое хранилище (S3)",
            deps: &[],
            default_enabled: true,
            requires: &[],
            provides: if svod_kernel::config::str_var(S3_ENDPOINT).is_some()
                && svod_kernel::config::str_var(S3_STORE_NAME).is_none()
            {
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
        platform: &mut svod_kernel::platform::Platform,
    ) -> anyhow::Result<()> {
        let name = svod_kernel::config::str_var(S3_STORE_NAME);
        let Some(cfg) = S3Config::from_env() else {
            anyhow::ensure!(
                name.is_none(),
                "S3_STORE_NAME требует S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY и S3_SECRET_KEY"
            );
            return Ok(());
        };
        tracing::info!(
            "file storage enabled at {} bucket {} (S3-совместимое)",
            cfg.endpoint,
            cfg.bucket
        );
        svod_kernel::blobs::provide_backend(
            platform,
            name,
            "s3",
            std::sync::Arc::new(S3BlobStore::new(cfg)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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

    /// Обобщение подписи не должно менять уже работавшие запросы: с пустой
    /// строкой запроса `sign` обязан давать ровно то же, что и раньше. Сверяем
    /// с `sign_uri`, чтобы расхождение не всплыло на живом хранилище.
    #[test]
    fn подпись_без_запроса_не_изменилась() {
        let c = cfg(None);
        let пусто = sha256_hex(b"");
        let now = "2026-01-01T00:15:30.123+01:00".parse().unwrap();
        let (url, h) = sign_uri_with(&c, "GET", "/b/a/b.txt", "", &пусто, now);
        assert_eq!(url, "http://mytask-rustfs:9000/b/a/b.txt");
        let date = &h.iter().find(|(k, _)| k == "x-amz-date").unwrap().1;
        assert_eq!(date, "20251231T231530Z");
        let auth = &h.iter().find(|(k, _)| k == "authorization").unwrap().1;
        assert!(auth.contains("Credential=k/20251231/us-east-1/s3/aws4_request"));
        assert!(
            auth.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date"),
            "состав подписанных заголовков менять нельзя: {auth}"
        );
    }

    /// Перечень подписывается по бакету со строкой запроса. Если строка не
    /// попадёт в подпись, хранилище ответит SignatureDoesNotMatch — и уборщик
    /// решит, что перечислять нечего.
    #[test]
    fn строка_запроса_влияет_на_подпись() {
        let c = cfg(None);
        let пусто = sha256_hex(b"");
        let now = Timestamp::UNIX_EPOCH;
        let (_, без) = sign_uri_with(&c, "GET", "/b", "", &пусто, now);
        let (_, с_запросом) = sign_uri_with(&c, "GET", "/b", "list-type=2", &пусто, now);
        let взять = |h: &Vec<(String, String)>| {
            h.iter()
                .find(|(k, _)| k == "authorization")
                .unwrap()
                .1
                .clone()
        };
        assert_ne!(
            взять(&без),
            взять(&с_запросом),
            "строка запроса не вошла в подпись"
        );
    }

    /// Ответ перечня разбирается вручную — значит на нём и надо проверяться.
    #[test]
    fn перечень_разбирается_с_экранированием() {
        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>false</IsTruncated>
  <Contents>
    <Key>2f1a/отчёт &amp; смета.pdf</Key>
    <LastModified> 2026-08-30T09:15:00.1234567890+02:30 </LastModified>
    <Size>1024</Size>
  </Contents>
  <Contents>
    <Key>9c04/схема.png</Key>
    <LastModified>2026-09-01T12:00Z</LastModified>
    <Size>77</Size>
  </Contents>
</ListBucketResult>"#;
        let (записи, дальше) = parse_list_v2(xml);
        assert_eq!(записи.len(), 2);
        assert_eq!(
            записи[0].key, "2f1a/отчёт & смета.pdf",
            "ключ остался экранированным — уборщик не нашёл бы ссылку и счёл файл сиротой"
        );
        assert_eq!(записи[0].size, 1024);
        assert_eq!(
            записи[0].modified,
            Some("2026-08-30T06:45:00.123456789Z".parse().unwrap())
        );
        assert_eq!(записи[1].modified, None);
        assert!(дальше.is_none(), "обход не должен продолжаться");
    }

    /// Страницы по тысяче: без метки продолжения перечень оборвётся молча, а
    /// уборщик решит, что остальных файлов не существует.
    #[test]
    fn обход_продолжается_пока_ответ_обрезан() {
        let обрезан = r#"<ListBucketResult>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>1ueGc/Xb+0==</NextContinuationToken>
  <Contents><Key>a</Key><Size>1</Size><LastModified>2026-09-01T12:00:00.000Z</LastModified></Contents>
</ListBucketResult>"#;
        assert_eq!(parse_list_v2(обрезан).1.as_deref(), Some("1ueGc/Xb+0=="));

        // Некоторые хранилища отдают метку и в последнем ответе — брать её
        // нельзя, обход зациклится.
        let последний = r#"<ListBucketResult>
  <IsTruncated>false</IsTruncated>
  <NextContinuationToken>хвост</NextContinuationToken>
  <Contents><Key>a</Key><Size>1</Size><LastModified>2026-09-01T12:00:00.000Z</LastModified></Contents>
</ListBucketResult>"#;
        assert_eq!(parse_list_v2(последний).1, None, "обход зациклится");
    }

    /// Пустой бакет — пустой перечень, а не паника на отсутствующих тегах.
    #[test]
    fn пустой_ответ_не_ломает_разбор() {
        let xml = "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
        let (записи, дальше) = parse_list_v2(xml);
        assert!(записи.is_empty());
        assert!(дальше.is_none());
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
        assert!(
            !url.contains("mytask-rustfs"),
            "внутренний адрес утёк: {url}"
        );
    }
}
