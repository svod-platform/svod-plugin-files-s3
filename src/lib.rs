//! Реализация порта `BlobStore` поверх S3-совместимого хранилища (MinIO / rustfs /
//! AWS S3).
//!
//! HTTP — на `reqwest`, подпись запросов — **ручной AWS Signature V4** (без тяжёлого
//! S3-SDK; примитивы `hmac`/`sha2` уже в дереве зависимостей). Адресация —
//! path-style (`endpoint/bucket/key`), как у MinIO/rustfs. Крупные файлы для прода
//! лучше гонять через `presign_*` (прямая заливка/скачивание) — задел на будущее;
//! пока байтовые методы (attachments ≤ 25 МБ идут через сервис).
use std::{ops::ControlFlow, time::Duration};

use async_trait::async_trait;
use hmac::{Hmac, Mac};
use jiff::Timestamp;
use reqwest::{StatusCode, Url, header::HeaderValue, redirect::Policy};
use sha2::{Digest, Sha256};

use svod_kernel::blobs::{BlobEntry, BlobMeta, BlobStore, BlobStream};
use svod_kernel::error::{ApiResult, AppError};

type HmacSha256 = Hmac<Sha256>;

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
fn hmac_sha256(key: &[u8], data: &[u8]) -> ApiResult<[u8; 32]> {
    let mut m = HmacSha256::new_from_slice(key)
        .map_err(|_| AppError::Internal("could not initialize S3 signing key".into()))?;
    m.update(data);
    Ok(m.finalize().into_bytes().into())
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

pub struct S3Config {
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

    pub fn new(
        endpoint: &str,
        bucket: String,
        access_key: String,
        secret_key: String,
        region: String,
        public_url: Option<&str>,
    ) -> ApiResult<Self> {
        fn origin(value: &str) -> ApiResult<Url> {
            let invalid = || AppError::BadRequest("S3 endpoint must be an HTTP(S) origin".into());
            let url = Url::parse(value).map_err(|_| invalid())?;
            if !matches!(url.scheme(), "http" | "https")
                || url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.query().is_some()
                || url.fragment().is_some()
                || value
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || c == '\\')
                || !value.split_once("://").is_some_and(|(_, authority)| {
                    authority.trim_end_matches('/').find(['/', '@']).is_none()
                })
            {
                return Err(invalid());
            }
            Ok(url)
        }

        let url = origin(endpoint)?;
        let is_bucket_char = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !(3..=63).contains(&bucket.len())
            || !bucket
                .bytes()
                .all(|b| is_bucket_char(b) || matches!(b, b'-' | b'.'))
            || !bucket.bytes().next().is_some_and(is_bucket_char)
            || !bucket.bytes().last().is_some_and(is_bucket_char)
            || bucket.contains("..")
            || bucket.parse::<std::net::Ipv4Addr>().is_ok()
        {
            return Err(AppError::BadRequest("invalid S3 bucket name".into()));
        }
        if region.is_empty()
            || region.len() > 64
            || !region
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(AppError::BadRequest("invalid S3 region".into()));
        }
        if access_key.is_empty()
            || access_key.len() > 256
            || !access_key
                .bytes()
                .all(|b| b.is_ascii_graphic() && !matches!(b, b',' | b'/'))
            || secret_key.is_empty()
            || secret_key.len() > 4096
            || !secret_key.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(AppError::BadRequest("invalid S3 credentials".into()));
        }
        let host = url[url::Position::BeforeHost..url::Position::AfterPort].to_owned();
        Ok(Self {
            endpoint: url.origin().ascii_serialization(),
            bucket,
            access_key,
            secret_key,
            region,
            host,
            public_url: public_url
                .map(|value| origin(value).map(|url| url.origin().ascii_serialization()))
                .transpose()?,
        })
    }
}

/// Reject paths that URL parsing could normalize before signing or sending.
pub fn validate_path(path: &str, prefix: bool) -> ApiResult<()> {
    let segments = if prefix {
        path.strip_suffix('/').unwrap_or(path)
    } else {
        path
    };
    if (path.is_empty() && prefix)
        || (path.len() <= 1024
            && !path.chars().any(|c| c.is_control() || c == '\\')
            && segments
                .split('/')
                .all(|segment| !matches!(segment, "" | "." | "..")))
    {
        Ok(())
    } else {
        Err(AppError::BadRequest(
            "invalid S3 object key or prefix".into(),
        ))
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
/// не зависит от HTTP-клиента.
fn sign_uri_with(
    c: &S3Config,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    payload_hash: &str,
    now: Timestamp,
) -> ApiResult<SignedRequest> {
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

    let signature = signature(c, date_stamp, &string_to_sign)?;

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
    Ok((url, headers))
}

type SignedRequest = (String, Vec<(String, String)>);

fn signature(cfg: &S3Config, date_stamp: &str, string_to_sign: &str) -> ApiResult<String> {
    let key = hmac_sha256(
        format!("AWS4{}", cfg.secret_key).as_bytes(),
        date_stamp.as_bytes(),
    )?;
    let key = hmac_sha256(&key, cfg.region.as_bytes())?;
    let key = hmac_sha256(&key, b"s3")?;
    let key = hmac_sha256(&key, b"aws4_request")?;
    Ok(hex(&hmac_sha256(&key, string_to_sign.as_bytes())?))
}

impl S3BlobStore {
    pub fn new(cfg: S3Config, timeout: Duration) -> ApiResult<Self> {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .timeout(timeout)
            .build()
            .map_err(|_| AppError::Internal("could not initialize S3 HTTP client".into()))?;
        Ok(Self { cfg, client })
    }

    /// Подписать запрос (AWS SigV4). Возвращает (url, заголовки). Заголовок `Host`
    /// НЕ добавляем — reqwest выставит его сам из URL, и он совпадёт с подписанным.
    fn sign(&self, method: &str, key: &str, payload_hash: &str) -> ApiResult<SignedRequest> {
        validate_path(key, false)?;
        let uri = format!("/{}/{}", self.cfg.bucket, uri_encode(key, false));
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
    ) -> ApiResult<SignedRequest> {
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
    fn presign(&self, method: &str, key: &str, ttl: u64) -> ApiResult<String> {
        validate_path(key, false)?;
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
        let canonical_uri = format!("/{}/{}", c.bucket, uri_encode(key, false));
        let canonical_request = format!(
            "{method}\n{canonical_uri}\n{canonical_querystring}\nhost:{}\n\nhost\nUNSIGNED-PAYLOAD",
            c.host
        );
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );
        let signature = signature(c, date_stamp, &string_to_sign)?;
        Ok(format!(
            "{}{canonical_uri}?{canonical_querystring}&X-Amz-Signature={signature}",
            c.endpoint
        ))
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

impl S3BlobStore {
    pub async fn check_bucket(&self) -> ApiResult<()> {
        self.list_page("list-type=2&max-keys=1").await.map(|_| ())
    }

    async fn list_page(&self, query: &str) -> ApiResult<(Vec<BlobEntry>, Option<String>)> {
        let uri = format!("/{}", self.cfg.bucket);
        let (url, headers) = self.sign_uri("GET", &uri, query, &sha256_hex(b""))?;
        let mut request = self.client.get(format!("{url}?{query}"));
        for (key, value) in headers {
            request = request.header(key, value);
        }
        let mut response = send(request, "list").await?;
        check_status(response.status(), "list")?;
        // A page has up to 1000 keys of 1024 bytes each, with XML escaping.
        const MAX_PAGE_BYTES: usize = 8 * 1024 * 1024;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| transport(error, "list"))?
        {
            if chunk.len() > MAX_PAGE_BYTES - body.len() {
                return Err(AppError::BadGateway("S3 list page is too large".into()));
            }
            body.extend_from_slice(&chunk);
        }
        let invalid = || AppError::BadGateway("invalid S3 list response".into());
        let body = std::str::from_utf8(&body).map_err(|_| invalid())?;
        if !body.contains("<ListBucketResult") || !body.contains("</ListBucketResult>") {
            return Err(invalid());
        }
        let (entries, token) = parse_list_v2(body);
        if xml_tag(body, "IsTruncated").is_some_and(|value| value.trim() == "true")
            && token.as_deref().is_none_or(str::is_empty)
        {
            return Err(invalid());
        }
        Ok((entries, token))
    }

    pub async fn visit_entries(
        &self,
        prefix: &str,
        mut visit: impl FnMut(BlobEntry) -> ControlFlow<()> + Send,
    ) -> ApiResult<()> {
        validate_path(prefix, true)?;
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

            let (page, next) = self.list_page(&query).await?;
            for entry in page {
                if visit(entry).is_break() {
                    return Ok(());
                }
            }
            match next {
                Some(next) if token.as_ref() != Some(&next) => token = Some(next),
                Some(_) => return Err(AppError::BadGateway("S3 repeated a listing token".into())),
                None => return Ok(()),
            }
        }
    }
}

fn transport(error: reqwest::Error, operation: &str) -> AppError {
    let reason = if error.is_timeout() {
        "timed out"
    } else {
        "transport error"
    };
    AppError::BadGateway(format!("S3 {operation}: {reason}"))
}

async fn send(request: reqwest::RequestBuilder, operation: &str) -> ApiResult<reqwest::Response> {
    request
        .send()
        .await
        .map_err(|error| transport(error, operation))
}

fn check_status(status: StatusCode, operation: &str) -> ApiResult<()> {
    if status.is_success() {
        Ok(())
    } else {
        Err(AppError::BadGateway(format!(
            "S3 {operation}: HTTP {}",
            status.as_u16()
        )))
    }
}

#[async_trait]
impl BlobStore for S3BlobStore {
    async fn list(&self, prefix: &str) -> ApiResult<Vec<BlobEntry>> {
        let mut entries = Vec::new();
        self.visit_entries(prefix, |entry| {
            entries.push(entry);
            ControlFlow::Continue(())
        })
        .await?;
        Ok(entries)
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
        let (url, headers) = self.sign("PUT", key, &payload_hash)?;
        let content_type_header = HeaderValue::from_str(content_type)
            .map_err(|_| AppError::BadRequest("invalid object content type".into()))?;
        let mut rb = self
            .client
            .put(&url)
            .header("content-type", content_type_header)
            .body(bytes);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = send(rb, "put").await?;
        check_status(resp.status(), "put")?;
        Ok(BlobMeta {
            key: key.to_string(),
            size,
            content_type: content_type.to_string(),
            filename: filename.map(str::to_string),
        })
    }

    async fn get_bytes(&self, key: &str) -> ApiResult<Option<Vec<u8>>> {
        use futures_util::StreamExt;

        let Some((_, mut stream)) = self.get_stream(key).await? else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|_| AppError::BadGateway("S3 get body failed".into()))?;
            bytes.extend_from_slice(&chunk);
        }
        Ok(Some(bytes))
    }

    /// Потоковое чтение объекта.
    ///
    /// Ради этого метод и переопределён: реализация по умолчанию собирает весь
    /// объект в память, а наборы данных бывают в сотни мегабайт. Сведения об
    /// объекте берём из заголовков того же ответа — лишний HEAD к хранилищу за
    /// тем, что уже пришло, платить незачем.
    async fn get_stream(&self, key: &str) -> ApiResult<Option<(BlobMeta, BlobStream)>> {
        let (url, headers) = self.sign("GET", key, &sha256_hex(b""))?;
        let mut rb = self.client.get(&url);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = send(rb, "get").await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        check_status(resp.status(), "get")?;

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
            chunk.map_err(|error| {
                let kind = if error.is_timeout() {
                    std::io::ErrorKind::TimedOut
                } else {
                    std::io::ErrorKind::Other
                };
                std::io::Error::new(kind, "S3 get body failed")
            })
        });
        Ok(Some((meta, Box::pin(stream))))
    }

    async fn head(&self, key: &str) -> ApiResult<Option<BlobMeta>> {
        let (url, headers) = self.sign("HEAD", key, &sha256_hex(b""))?;
        let mut rb = self.client.head(&url);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = send(rb, "head").await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        check_status(resp.status(), "head")?;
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
            .ok_or_else(|| AppError::BadGateway("S3 HEAD did not report a valid size".into()))?;
        Ok(Some(BlobMeta {
            key: key.to_string(),
            size,
            content_type,
            filename: None,
        }))
    }

    async fn delete(&self, key: &str) -> ApiResult<bool> {
        // S3 DELETE also succeeds for an absent object. The port reports presence.
        if self.head(key).await?.is_none() {
            return Ok(false);
        }
        let (url, headers) = self.sign("DELETE", key, &sha256_hex(b""))?;
        let mut rb = self.client.delete(&url);
        for (k, v) in headers {
            rb = rb.header(k, v);
        }
        let resp = send(rb, "delete").await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(false);
        }
        check_status(resp.status(), "delete")?;
        Ok(true)
    }

    async fn presign_put(
        &self,
        key: &str,
        _content_type: &str,
        ttl_secs: u64,
    ) -> ApiResult<Option<String>> {
        self.presign("PUT", key, ttl_secs).map(Some)
    }

    async fn presign_get(&self, key: &str, ttl_secs: u64) -> ApiResult<Option<String>> {
        // None → вызывающий отдаст байты сам (`serve`), same-origin. Хранилище
        // при этом остаётся приватным, и публичный прокси не нужен.
        Ok(to_public(&self.cfg, self.presign("GET", key, ttl_secs)?))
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
        let client = reqwest::Client::builder().build()?;
        svod_kernel::blobs::provide_backend(
            platform,
            name,
            "s3",
            std::sync::Arc::new(S3BlobStore { cfg, client }),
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
    fn signature_without_query_string_is_unchanged() -> ApiResult<()> {
        let c = cfg(None);
        let пусто = sha256_hex(b"");
        let now = "2026-01-01T00:15:30.123+01:00"
            .parse()
            .map_err(|_| AppError::Internal("invalid test timestamp".into()))?;
        let (url, h) = sign_uri_with(&c, "GET", "/b/a/b.txt", "", &пусто, now)?;
        assert_eq!(url, "http://mytask-rustfs:9000/b/a/b.txt");
        assert!(h.iter().any(|(k, v)| k == "authorization"
            && v.contains("Credential=k/20251231/us-east-1/s3/aws4_request")
            && v.contains("SignedHeaders=host;x-amz-content-sha256;x-amz-date")));
        Ok(())
    }

    /// Перечень подписывается по бакету со строкой запроса. Если строка не
    /// попадёт в подпись, хранилище ответит SignatureDoesNotMatch — и уборщик
    /// решит, что перечислять нечего.
    #[test]
    fn query_string_affects_signature() -> ApiResult<()> {
        let c = cfg(None);
        let пусто = sha256_hex(b"");
        let now = Timestamp::UNIX_EPOCH;
        let (_, без) = sign_uri_with(&c, "GET", "/b", "", &пусто, now)?;
        let (_, с_запросом) = sign_uri_with(&c, "GET", "/b", "list-type=2", &пусто, now)?;
        assert_ne!(
            без.iter().find(|(k, _)| k == "authorization"),
            с_запросом.iter().find(|(k, _)| k == "authorization"),
            "строка запроса не вошла в подпись"
        );
        Ok(())
    }

    /// Ответ перечня разбирается вручную — значит на нём и надо проверяться.
    #[test]
    fn listing_decodes_escaped_values() {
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
            записи[0].modified.map(|time| time.to_string()).as_deref(),
            Some("2026-08-30T06:45:00.123456789Z")
        );
        assert_eq!(записи[1].modified, None);
        assert!(дальше.is_none(), "обход не должен продолжаться");
    }

    /// Страницы по тысяче: без метки продолжения перечень оборвётся молча, а
    /// уборщик решит, что остальных файлов не существует.
    #[test]
    fn listing_continues_while_response_is_truncated() {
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
    fn parser_handles_empty_response() {
        let xml = "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>";
        let (записи, дальше) = parse_list_v2(xml);
        assert!(записи.is_empty());
        assert!(дальше.is_none());
    }

    #[test]
    fn checks_relative_keys_and_preserves_wire_encoding() {
        for invalid in [
            "", "/", "/key", "../key", "a/../key", "a/./key", "a//key", "a\\key", "a\nb",
        ] {
            assert!(validate_path(invalid, false).is_err(), "{invalid:?}");
        }
        let key = "a b/отчёт?#%.txt";
        assert!(validate_path(key, false).is_ok());
        let encoded = uri_encode(key, false);
        assert_eq!(encoded, "a%20b/%D0%BE%D1%82%D1%87%D1%91%D1%82%3F%23%25.txt");
        assert!(validate_path("a/", true).is_ok());
        assert!(validate_path("a/", false).is_err());
    }

    /// Внутреннее хранилище ссылку не отдаёт: 302 на внутренний адрес из
    /// браузера не открывается, и картинки перестают показываться.
    #[test]
    fn no_link_without_public_endpoint() {
        assert!(to_public(&cfg(None), "http://mytask-rustfs:9000/b/f.png?sig=1".into()).is_none());
    }

    /// Публичное — отдаёт, и внутренний адрес наружу не просачивается.
    #[test]
    fn public_endpoint_replaces_internal_endpoint() {
        let url = to_public(
            &cfg(Some("https://s3.example.ru")),
            "http://mytask-rustfs:9000/b/f.png?X-Amz-Signature=abc".into(),
        );
        assert_eq!(
            url.as_deref(),
            Some("https://s3.example.ru/b/f.png?X-Amz-Signature=abc")
        );
    }
}
