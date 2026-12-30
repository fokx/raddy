use crate::placeholder::PlaceholderProvider;
use bytes::Bytes;
use futures_core::Stream;
use http::{HeaderMap, HeaderValue, Method, StatusCode, Uri};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

pub type BoxBodyStream =
    Pin<Box<dyn Stream<Item = std::io::Result<Bytes>> + Send + Sync + 'static>>;

/// Error returned when reading a request body lazily from `Context`.
#[derive(Debug)]
pub enum RequestBodyError {
    TooLarge(usize),
    Io(std::io::Error),
}

impl std::fmt::Display for RequestBodyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RequestBodyError::TooLarge(max) => {
                write!(f, "request body exceeds limit of {} bytes", max)
            }
            RequestBodyError::Io(e) => write!(f, "{}", e),
        }
    }
}

impl std::error::Error for RequestBodyError {}

/// Request/Response Context flowing through the middleware and handler chain.
pub struct Context {
    // Request metadata
    pub method: Method,
    pub orig_method: Method,
    pub uri: Uri,
    pub orig_uri: Uri,
    pub headers: HeaderMap,
    pub remote_addr: Option<SocketAddr>,
    pub tls_server_name: Option<String>,
    pub body: Bytes,
    pub request_body_stream: Option<BoxBodyStream>,
    pub max_request_body_size: Option<usize>,
    pub extensions: Arc<Mutex<http::Extensions>>,

    // Variables set by middleware/directives (e.g. `vars`, `root`, etc.)
    pub vars: HashMap<String, String>,

    // Response state
    pub status: Option<StatusCode>,
    pub response_headers: HeaderMap,
    pub response_body: Option<Bytes>,
    pub response_stream: Option<BoxBodyStream>,
    pub response_written: bool,
    pub is_error: bool,
    pub in_error_pipeline: bool,

    // Logging control state
    pub log_skip: bool,
    pub log_name: Option<String>,
    pub log_appends: HashMap<String, serde_json::Value>,
}

impl Context {
    pub fn new(method: Method, uri: Uri, mut headers: HeaderMap, body: Bytes) -> Self {
        // Synthesize Host header if missing (e.g. from HTTP/2 or HTTP/3 where :authority is in uri)
        if !headers.contains_key(http::header::HOST) {
            if let Some(auth) = uri.authority() {
                if let Ok(val) = HeaderValue::try_from(auth.as_str()) {
                    headers.insert(http::header::HOST, val);
                }
            } else if let Some(h) = uri.host() {
                if let Ok(val) = HeaderValue::try_from(h) {
                    headers.insert(http::header::HOST, val);
                }
            }
        }
        let orig_method = method.clone();
        let orig_uri = uri.clone();
        let mut response_headers = HeaderMap::new();
        response_headers.insert(http::header::SERVER, HeaderValue::from_static("Raddy"));
        Self {
            method,
            orig_method,
            uri,
            orig_uri,
            headers,
            remote_addr: None,
            tls_server_name: None,
            body,
            request_body_stream: None,
            max_request_body_size: None,
            extensions: Arc::new(Mutex::new(http::Extensions::new())),
            vars: HashMap::new(),
            status: None,
            response_headers,
            response_body: None,
            response_stream: None,
            response_written: false,
            is_error: false,
            in_error_pipeline: false,
            log_skip: false,
            log_name: None,
            log_appends: HashMap::new(),
        }
    }

    pub fn set_request_body_stream<S>(&mut self, stream: S)
    where
        S: Stream<Item = std::io::Result<Bytes>> + Send + Sync + 'static,
    {
        self.request_body_stream = Some(Box::pin(stream));
    }

    /// Reads the request body into `self.body` while enforcing the effective size limit.
    /// The effective limit is the minimum of `self.max_request_body_size` and `limit`.
    pub async fn read_body_with_limit(
        &mut self,
        limit: Option<usize>,
    ) -> std::result::Result<Bytes, RequestBodyError> {
        let effective_limit = match (self.max_request_body_size, limit) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (Some(a), None) => Some(a),
            (None, Some(b)) => Some(b),
            (None, None) => None,
        };

        if let Some(max) = effective_limit {
            if let Some(cl) = self
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
            {
                if cl > max {
                    self.request_body_stream = None;
                    return Err(RequestBodyError::TooLarge(max));
                }
            }
        }

        if let Some(mut stream) = self.request_body_stream.take() {
            let mut buf = Vec::new();
            loop {
                let next_item =
                    std::future::poll_fn(|cx| stream.as_mut().poll_next(cx)).await;
                match next_item {
                    Some(Ok(chunk)) => {
                        if let Some(max) = effective_limit {
                            if buf.len().saturating_add(chunk.len()) > max {
                                drop(stream);
                                return Err(RequestBodyError::TooLarge(max));
                            }
                        }
                        buf.extend_from_slice(&chunk);
                    }
                    Some(Err(e)) => {
                        return Err(RequestBodyError::Io(e));
                    }
                    None => break,
                }
            }
            self.body = Bytes::from(buf);
            return Ok(self.body.clone());
        }

        if let Some(max) = effective_limit {
            if self.body.len() > max {
                return Err(RequestBodyError::TooLarge(max));
            }
        }

        Ok(self.body.clone())
    }

    pub fn get_extension<T: Clone + Send + Sync + 'static>(&self) -> Option<T> {
        self.extensions.lock().ok()?.get::<T>().cloned()
    }

    pub fn remove_extension<T: Send + Sync + 'static>(&self) -> Option<T> {
        self.extensions.lock().ok()?.remove::<T>()
    }

    pub fn insert_extension<T: Clone + Send + Sync + 'static>(&self, val: T) {
        if let Ok(mut ext) = self.extensions.lock() {
            ext.insert(val);
        }
    }

    pub fn set_var(&mut self, key: impl Into<String>, val: impl Into<String>) {
        self.vars.insert(key.into(), val.into());
    }

    pub fn get_var(&self, key: &str) -> Option<&str> {
        self.vars.get(key).map(|s| s.as_str())
    }

    pub fn set_response(&mut self, status: StatusCode, body: impl Into<Bytes>) {
        self.status = Some(status);
        self.response_body = Some(body.into());
        self.response_stream = None;
        self.response_written = true;
        self.is_error = false;
    }

    pub fn set_response_stream<S>(&mut self, status: StatusCode, stream: S)
    where
        S: Stream<Item = std::io::Result<Bytes>> + Send + Sync + 'static,
    {
        self.status = Some(status);
        self.response_body = None;
        self.response_stream = Some(Box::pin(stream));
        self.response_written = true;
        self.is_error = false;
    }

    pub fn set_error(&mut self, status: StatusCode, message: impl Into<String>) {
        let msg = message.into();
        self.status = Some(status);
        self.set_var("err.status_code", status.as_u16().to_string());
        self.set_var(
            "err.status_text",
            status.canonical_reason().unwrap_or("").to_string(),
        );
        self.set_var("http.error.status_code", status.as_u16().to_string());
        self.set_var(
            "http.error.status_text",
            status.canonical_reason().unwrap_or("").to_string(),
        );
        let err_msg = if msg.is_empty() {
            format!("HTTP error {}", status.as_u16())
        } else {
            msg
        };
        self.set_var("err.message", &err_msg);
        self.set_var("http.error.message", &err_msg);
        let body_str = if err_msg.ends_with('\n') {
            err_msg
        } else {
            format!("{}\n", err_msg)
        };
        if !self.response_headers.contains_key(http::header::CONTENT_TYPE) {
            self.response_headers.insert(
                http::header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            );
        }
        self.response_body = Some(Bytes::from(body_str));
        self.response_stream = None;
        self.response_written = true;
        self.is_error = true;
    }
}

impl Clone for Context {
    fn clone(&self) -> Self {
        Self {
            method: self.method.clone(),
            orig_method: self.orig_method.clone(),
            uri: self.uri.clone(),
            orig_uri: self.orig_uri.clone(),
            headers: self.headers.clone(),
            remote_addr: self.remote_addr,
            tls_server_name: self.tls_server_name.clone(),
            body: self.body.clone(),
            request_body_stream: None,
            max_request_body_size: self.max_request_body_size,
            extensions: self.extensions.clone(),
            vars: self.vars.clone(),
            status: self.status,
            response_headers: self.response_headers.clone(),
            response_body: self.response_body.clone(),
            response_stream: None,
            response_written: self.response_written,
            is_error: self.is_error,
            in_error_pipeline: self.in_error_pipeline,
            log_skip: self.log_skip,
            log_name: self.log_name.clone(),
            log_appends: self.log_appends.clone(),
        }
    }
}

impl std::fmt::Debug for Context {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Context")
            .field("method", &self.method)
            .field("orig_method", &self.orig_method)
            .field("uri", &self.uri)
            .field("orig_uri", &self.orig_uri)
            .field("headers", &self.headers)
            .field("remote_addr", &self.remote_addr)
            .field("tls_server_name", &self.tls_server_name)
            .field("body_len", &self.body.len())
            .field("has_request_body_stream", &self.request_body_stream.is_some())
            .field("max_request_body_size", &self.max_request_body_size)
            .field("vars", &self.vars)
            .field("status", &self.status)
            .field("response_headers", &self.response_headers)
            .field(
                "response_body_len",
                &self.response_body.as_ref().map(|b| b.len()),
            )
            .field("has_response_stream", &self.response_stream.is_some())
            .field("response_written", &self.response_written)
            .field("is_error", &self.is_error)
            .field("in_error_pipeline", &self.in_error_pipeline)
            .field("log_skip", &self.log_skip)
            .field("log_name", &self.log_name)
            .field("log_appends", &self.log_appends)
            .finish()
    }
}

impl PlaceholderProvider for Context {
    fn get_placeholder(&self, key: &str) -> Option<String> {
        match key {
            "host" | "http.request.host" => self
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.split(':').next().unwrap_or(s).to_string())
                .or_else(|| self.uri.host().map(|h| h.to_string())),

            "hostport" | "http.request.hostport" => self
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|s| s.to_string())
                .or_else(|| self.uri.authority().map(|a| a.as_str().to_string())),

            "port" | "http.request.port" => self
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.split(':').nth(1).map(|p| p.to_string()))
                .or_else(|| self.uri.port_u16().map(|p| p.to_string())),

            "uri" | "http.request.uri" => {
                let s = self
                    .uri
                    .path_and_query()
                    .map(|pq| {
                        let str_val = pq.as_str();
                        if str_val.starts_with('/') {
                            str_val.to_string()
                        } else {
                            format!("/{}", str_val)
                        }
                    })
                    .unwrap_or_else(|| {
                        let p = self.uri.path();
                        let p = if p.is_empty() { "/" } else { p };
                        if let Some(q) = self.uri.query() {
                            format!("{}?{}", p, q)
                        } else {
                            p.to_string()
                        }
                    });
                Some(s)
            }

            "path" | "http.request.uri.path" => {
                let p = self.uri.path();
                if p.is_empty() {
                    Some("/".to_string())
                } else {
                    Some(p.to_string())
                }
            }

            "orig_uri" | "http.request.orig_uri" => {
                let s = self
                    .orig_uri
                    .path_and_query()
                    .map(|pq| pq.as_str().to_string())
                    .unwrap_or_else(|| self.orig_uri.path().to_string());
                Some(s)
            }

            "orig_uri.path" | "http.request.orig_uri.path" => {
                let p = self.orig_uri.path();
                if p.is_empty() {
                    Some("/".to_string())
                } else {
                    Some(p.to_string())
                }
            }

            "method" | "http.request.method" => Some(self.method.as_str().to_string()),

            "query" | "http.request.uri.query" => self.uri.query().map(|q| q.to_string()),

            "scheme" | "http.request.scheme" => {
                self.uri.scheme_str().map(|s| s.to_string()).or_else(|| {
                    if self.tls_server_name.is_some() {
                        Some("https".to_string())
                    } else {
                        Some("http".to_string())
                    }
                })
            }

            "remote_host" | "http.request.remote.host" | "client_ip" => {
                self.remote_addr.map(|a| a.ip().to_string())
            }
            "remote_port" | "http.request.remote.port" => {
                self.remote_addr.map(|a| a.port().to_string())
            }

            k if k.starts_with("query.") || k.starts_with("http.request.uri.query.") => {
                let param = if let Some(stripped) = k.strip_prefix("query.") {
                    stripped
                } else {
                    k.strip_prefix("http.request.uri.query.").unwrap_or(k)
                };
                let val = self
                    .uri
                    .query()
                    .and_then(|q| {
                        for pair in q.split('&') {
                            let mut parts = pair.splitn(2, '=');
                            if let Some(k) = parts.next() {
                                if k == param {
                                    return Some(parts.next().unwrap_or("").to_string());
                                }
                            }
                        }
                        None
                    })
                    .unwrap_or_default();
                Some(val)
            }

            k if k.starts_with("header.") || k.starts_with("http.request.header.") => {
                let header_name = if let Some(stripped) = k.strip_prefix("header.") {
                    stripped
                } else {
                    k.strip_prefix("http.request.header.").unwrap_or(k)
                };
                let val = self
                    .headers
                    .get(header_name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                Some(val)
            }

            k if k.starts_with("resp.header.") || k.starts_with("http.response.header.") => {
                let header_name = if let Some(stripped) = k.strip_prefix("resp.header.") {
                    stripped
                } else {
                    k.strip_prefix("http.response.header.").unwrap_or(k)
                };
                let val = self
                    .response_headers
                    .get(header_name)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                Some(val)
            }

            "dir" | "http.request.uri.path.dir" => {
                let p = self.uri.path();
                let dir = std::path::Path::new(p)
                    .parent()
                    .and_then(|parent| parent.to_str())
                    .unwrap_or("/");
                Some(dir.to_string())
            }

            "file" | "http.request.uri.path.file" => {
                let p = self.uri.path();
                let file = std::path::Path::new(p)
                    .file_name()
                    .and_then(|f| f.to_str())
                    .unwrap_or("");
                Some(file.to_string())
            }

            "file.base" | "http.request.uri.path.file.base" => {
                let p = self.uri.path();
                let stem = std::path::Path::new(p)
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or("");
                Some(stem.to_string())
            }

            "file.ext" | "http.request.uri.path.file.ext" => {
                let p = self.uri.path();
                let ext = std::path::Path::new(p).extension().and_then(|e| e.to_str());
                ext.map(|e| format!(".{}", e))
            }

            "orig_method" | "http.request.orig_method" => {
                Some(self.orig_method.as_str().to_string())
            }

            k if k.starts_with("cookie.") || k.starts_with("http.request.cookie.") => {
                let cookie_name = if let Some(stripped) = k.strip_prefix("cookie.") {
                    stripped
                } else {
                    k.strip_prefix("http.request.cookie.").unwrap_or(k)
                };
                let cookie_hdr = self
                    .headers
                    .get(http::header::COOKIE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                for pair in cookie_hdr.split(';') {
                    let mut parts = pair.trim().splitn(2, '=');
                    if let (Some(name), Some(val)) = (parts.next(), parts.next()) {
                        if name == cookie_name {
                            return Some(val.to_string());
                        }
                    }
                }
                None
            }

            k if k.starts_with("labels.") || k.starts_with("http.request.host.labels.") => {
                let idx_str = if let Some(stripped) = k.strip_prefix("labels.") {
                    stripped
                } else {
                    k.strip_prefix("http.request.host.labels.").unwrap_or(k)
                };
                if let Ok(idx) = idx_str.parse::<usize>() {
                    let host = self.get_placeholder("host").unwrap_or_default();
                    let parts: Vec<&str> = host.split('.').collect();
                    if let Some(label) = parts.iter().rev().nth(idx) {
                        return Some(label.to_string());
                    }
                }
                None
            }

            "err.status_code" | "http.error.status_code" => self
                .vars
                .get("http.error.status_code")
                .or_else(|| self.vars.get("err.status_code"))
                .cloned()
                .or_else(|| self.status.map(|s| s.as_u16().to_string())),
            "err.status_text" | "http.error.status_text" => self
                .vars
                .get("http.error.status_text")
                .or_else(|| self.vars.get("err.status_text"))
                .cloned()
                .or_else(|| {
                    self.status
                        .and_then(|s| s.canonical_reason().map(|r| r.to_string()))
                }),
            "err.message" | "http.error.message" => self
                .vars
                .get("http.error.message")
                .or_else(|| self.vars.get("err.message"))
                .cloned(),

            "file_match.relative" | "http.matchers.file.relative" => {
                self.vars.get("file_match.relative").cloned()
            }

            "upstream_hostport" | "http.reverse_proxy.upstream.hostport" => self
                .vars
                .get("http.reverse_proxy.upstream.hostport")
                .or_else(|| self.vars.get("upstream_hostport"))
                .cloned(),
            "upstream_host" | "http.reverse_proxy.upstream.host" => self
                .vars
                .get("http.reverse_proxy.upstream.host")
                .or_else(|| self.vars.get("upstream_host"))
                .cloned(),
            "upstream_port" | "http.reverse_proxy.upstream.port" => self
                .vars
                .get("http.reverse_proxy.upstream.port")
                .or_else(|| self.vars.get("upstream_port"))
                .cloned(),

            k if k.starts_with("vars.") => {
                let var_name = k.strip_prefix("vars.")?;
                self.vars.get(var_name).cloned()
            }

            _ => self.vars.get(key).cloned(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::placeholder::eval_placeholders;

    #[test]
    fn test_context_redirect_uri_placeholder() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::HOST, "hkg.eeeu.de".parse().unwrap());
        let uri = Uri::from_static("/");
        let ctx = Context::new(Method::GET, uri, headers, Bytes::new());

        let evaluated = eval_placeholders("https://{host}{uri}", &ctx);
        assert_eq!(evaluated, "https://hkg.eeeu.de/");
    }

    #[test]
    fn test_context_redirect_uri_with_path_and_query() {
        let mut headers = HeaderMap::new();
        headers.insert(http::header::HOST, "hkg.eeeu.de:80".parse().unwrap());
        let uri = Uri::from_static("/search?q=rust&category=network");
        let ctx = Context::new(Method::GET, uri, headers, Bytes::new());

        let evaluated = eval_placeholders("https://{host}{uri}", &ctx);
        assert_eq!(
            evaluated,
            "https://hkg.eeeu.de/search?q=rust&category=network"
        );
        assert_eq!(ctx.get_placeholder("host"), Some("hkg.eeeu.de".to_string()));
        assert_eq!(ctx.get_placeholder("port"), Some("80".to_string()));
        assert_eq!(ctx.get_placeholder("query.q"), Some("rust".to_string()));
        assert_eq!(
            ctx.get_placeholder("query.category"),
            Some("network".to_string())
        );
        assert_eq!(ctx.get_placeholder("path"), Some("/search".to_string()));
    }
}
