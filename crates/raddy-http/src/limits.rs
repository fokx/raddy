use async_trait::async_trait;
use http::StatusCode;
use raddy_core::context::{Context, RequestBodyError};
use raddy_core::error::Result;
use raddy_core::handler::Handler;

/// Enforces maximum request body size limits.
pub struct RequestBodyLimitHandler {
    pub max_size: usize,
}

impl RequestBodyLimitHandler {
    pub fn new(max_size: usize) -> Self {
        Self { max_size }
    }

    /// Parses human-readable sizes like "10mb", "500kb", "1gb" into bytes.
    pub fn parse_size(s: &str) -> usize {
        let s = s.trim().to_lowercase();
        if let Some(stripped) = s.strip_suffix("gb") {
            stripped.trim().parse::<usize>().unwrap_or(0) * 1024 * 1024 * 1024
        } else if let Some(stripped) = s.strip_suffix("mb") {
            stripped.trim().parse::<usize>().unwrap_or(0) * 1024 * 1024
        } else if let Some(stripped) = s.strip_suffix("kb") {
            stripped.trim().parse::<usize>().unwrap_or(0) * 1024
        } else if let Some(stripped) = s.strip_suffix('b') {
            stripped.trim().parse::<usize>().unwrap_or(0)
        } else {
            s.parse::<usize>().unwrap_or(0)
        }
    }
}

#[async_trait]
impl Handler for RequestBodyLimitHandler {
    async fn handle(&self, ctx: &mut Context) -> Result<()> {
        ctx.max_request_body_size = Some(
            ctx.max_request_body_size
                .map(|existing| existing.min(self.max_size))
                .unwrap_or(self.max_size),
        );

        if let Err(err) = ctx.read_body_with_limit(Some(self.max_size)).await {
            match err {
                RequestBodyError::TooLarge(max) => {
                    ctx.set_error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        format!(
                            "413 Payload Too Large (max allowed: {} bytes)\n",
                            max
                        ),
                    );
                }
                RequestBodyError::Io(e) => {
                    ctx.set_error(
                        StatusCode::BAD_REQUEST,
                        format!("400 Bad Request: failed to read body: {}\n", e),
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http::{HeaderMap, HeaderValue, Method, Uri};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn test_request_body_limit_stops_streaming_early() {
        // 2 MiB payload in 512-byte chunks
        let chunk_size = 512;
        let total_chunks = (2 * 1024 * 1024) / chunk_size;
        let pulled = Arc::new(AtomicUsize::new(0));
        let pulled_clone = pulled.clone();

        let stream = futures_util::stream::unfold(0usize, move |i| {
            let pulled = pulled_clone.clone();
            async move {
                if i >= total_chunks {
                    None
                } else {
                    pulled.fetch_add(1, Ordering::SeqCst);
                    Some((Ok(Bytes::from(vec![b'a'; chunk_size])), i + 1))
                }
            }
        });

        let mut ctx = Context::new(Method::POST, Uri::from_static("/upload"), HeaderMap::new(), Bytes::new());
        ctx.set_request_body_stream(stream);

        let handler = RequestBodyLimitHandler::new(1024);
        handler.handle(&mut ctx).await.unwrap();

        assert_eq!(ctx.status, Some(StatusCode::PAYLOAD_TOO_LARGE));
        assert!(ctx.response_written);
        // Should stop on chunk 3 (1536 bytes > 1024 bytes), far below 4096 chunks
        let chunks_read = pulled.load(Ordering::SeqCst);
        assert!(
            chunks_read <= 4,
            "Expected early abort after ~3 chunks, but pulled {} chunks",
            chunks_read
        );
    }

    #[tokio::test]
    async fn test_request_body_limit_rejects_content_length_before_reading() {
        let pulled = Arc::new(AtomicUsize::new(0));
        let pulled_clone = pulled.clone();

        let stream = futures_util::stream::unfold(0usize, move |i| {
            let pulled = pulled_clone.clone();
            async move {
                if i >= 10 {
                    None
                } else {
                    pulled.fetch_add(1, Ordering::SeqCst);
                    Some((Ok(Bytes::from(vec![b'x'; 512])), i + 1))
                }
            }
        });

        let mut headers = HeaderMap::new();
        headers.insert(http::header::CONTENT_LENGTH, HeaderValue::from_static("2097152"));
        let mut ctx = Context::new(Method::POST, Uri::from_static("/upload"), headers, Bytes::new());
        ctx.set_request_body_stream(stream);

        let handler = RequestBodyLimitHandler::new(1024);
        handler.handle(&mut ctx).await.unwrap();

        assert_eq!(ctx.status, Some(StatusCode::PAYLOAD_TOO_LARGE));
        assert_eq!(pulled.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_request_body_limit_allows_small_body() {
        let stream = futures_util::stream::iter(vec![
            Ok(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"world")),
        ]);
        let mut ctx = Context::new(Method::POST, Uri::from_static("/upload"), HeaderMap::new(), Bytes::new());
        ctx.set_request_body_stream(stream);

        let handler = RequestBodyLimitHandler::new(1024);
        handler.handle(&mut ctx).await.unwrap();

        assert!(!ctx.response_written);
        assert_eq!(ctx.body, Bytes::from_static(b"hello world"));
    }
}
