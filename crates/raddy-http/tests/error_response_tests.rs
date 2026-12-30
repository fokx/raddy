use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode, Uri};
use raddy_caddyfile::adapt_caddyfile;
use raddy_core::context::Context;
use raddy_core::handler::Handler;
use raddy_core::module::ModuleRegistry;
use raddy_http::auth::ForwardAuthHandler;
use raddy_http::limits::RequestBodyLimitHandler;
use raddy_http::router::compile_virtual_host_router;
use raddy_http::server::HttpServerInstance;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[tokio::test]
async fn test_500_response_hides_internal_error_details() {
    let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();

    let target_task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = target_listener.accept().await {
            let mut buf = [0u8; 1024];
            let _ = socket.read(&mut buf).await;
            let _ = socket.write_all(b"THIS IS NOT HTTP\r\n\r\n").await;
            let _ = socket.flush().await;
        }
    });

    let caddyfile = r#"
        {
            order forward_proxy first
        }
        :0 {
            forward_proxy {
                acl {
                    allow all
                }
            }
        }
    "#;

    let config = adapt_caddyfile(caddyfile, ".").expect("Failed to adapt Caddyfile");
    let http_app = config.http_app().expect("Missing HTTP app");
    let server_cfg = http_app.servers.values().next().expect("Missing server");
    let registry = ModuleRegistry::new();
    let vhost_router =
        compile_virtual_host_router(server_cfg, &registry).expect("Failed to compile router");

    let mut instance = HttpServerInstance::new("err_leak_test", "127.0.0.1:0", vhost_router);
    instance.bind().await.expect("Failed to bind server");
    let bound_addr = instance.local_addr().expect("Missing bound addr");

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let server_task = tokio::spawn(async move { instance.run(shutdown_rx).await });

    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut stream = TcpStream::connect(bound_addr).await.unwrap();
    let req = format!(
        "GET http://127.0.0.1:{}/ HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        target_addr.port(),
        target_addr.port()
    );
    stream.write_all(req.as_bytes()).await.unwrap();

    let mut resp_bytes = Vec::new();
    stream.read_to_end(&mut resp_bytes).await.unwrap();
    let resp = String::from_utf8_lossy(&resp_bytes);

    let (head, body) = resp
        .split_once("\r\n\r\n")
        .expect("Expected HTTP header/body separator");
    assert!(
        head.starts_with("HTTP/1.1 500 Internal Server Error"),
        "unexpected status line: {head}"
    );
    assert_eq!(body, "500 Internal Server Error\n");

    let _ = shutdown_tx.send(true);
    let _ = server_task.await;
    target_task.abort();
}

#[tokio::test]
async fn test_forward_auth_502_hides_internal_error_details() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead_port = listener.local_addr().unwrap().port();
    drop(listener);

    let handler = ForwardAuthHandler::new(
        format!("http://127.0.0.1:{dead_port}"),
        Some("/verify".to_string()),
        vec![],
    );

    let mut ctx = Context::new(
        Method::GET,
        Uri::from_static("/protected"),
        HeaderMap::new(),
        Bytes::new(),
    );

    handler.handle(&mut ctx).await.unwrap();

    assert_eq!(ctx.status, Some(StatusCode::BAD_GATEWAY));
    let body = ctx.response_body.expect("Expected 502 response body");
    assert_eq!(body.as_ref(), b"502 Bad Gateway\n");
}

#[tokio::test]
async fn test_400_body_read_error_hides_io_details() {
    let mut ctx = Context::new(
        Method::POST,
        Uri::from_static("/upload"),
        HeaderMap::new(),
        Bytes::new(),
    );
    ctx.set_request_body_stream(futures_util::stream::once(async {
        Err(std::io::Error::new(
            std::io::ErrorKind::BrokenPipe,
            "secret internal io detail",
        ))
    }));

    let handler = RequestBodyLimitHandler::new(1024);
    handler.handle(&mut ctx).await.unwrap();

    assert_eq!(ctx.status, Some(StatusCode::BAD_REQUEST));
    let err_msg = ctx
        .get_var("http.error.message")
        .expect("Expected http.error.message");
    assert_eq!(err_msg, "400 Bad Request\n");
    assert!(!err_msg.contains("secret internal io detail"));
}
