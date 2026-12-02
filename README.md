# e4ppx

`E4PPX::e4ppx` provides C++20 headers for the e4pp extensions.
Use the bundled WebSocket target with sibling checkouts of libevent, e4pp, e4ppx and wslay and an OpenSSL SDK.

```cmake
include(ext/e4ppx/cmake/BundledWebSocket.cmake)
e4ppx_add_bundled_websocket("${CMAKE_CURRENT_SOURCE_DIR}/ext")
target_link_libraries(my_target PRIVATE e4ppx_websocket)
```

The header-only `e4ppx::http::ws::client` handles DNS, TCP, optional TLS, the WebSocket upgrade and framing. Bind an event-loop receiver directly.

```cpp
namespace ws = e4ppx::http::ws;

struct feed {
    void opened();
    void text(std::string_view message);
    void closed(std::string_view reason);
};

feed receiver;
ws::client<feed&> stream(base, dns, receiver);
```

The receiver lives through its last callback. The client calls its three methods directly. To supply independent functors, pass a value such as `ws::callbacks{on_open, on_text, on_close}` as the third constructor argument. Each connection owns a copy of that bundle. Omitted or null handlers in the bundle are allowed. Access the client on the owning event loop. Callback string views are valid until the callback returns. Callbacks may reset, reopen or destroy the client. `close()` initiates the WebSocket close handshake. `reset()` cancels immediately and suppresses further callbacks. Allow the event loop to dispatch pending DNS cancellations before releasing it.

For WSS, the client verifies the peer identity against the URL and checks the certificate chain. `openssl::client_options` accepts a private CA bundle (`ca_file`) or uses the default trust paths, including the Windows ROOT store with OpenSSL 3.2 and later. Supply a client PEM chain (`cert_file`) and matching PEM key (`key_file`) for mTLS.

To resume TLS across orderly WebSocket reconnects, keep an `e4ppx::openssl::session_cache` per feeder and pass its address as the fourth `ws::client` constructor argument. A later client on the same host and port can use the cache after its predecessor has stopped. The client reloads trust and identity on each attempt. In `opened()`, `tls_session_reused()` reports whether the server accepted the session.

`e4ppx::http::ws::evwslay` accepts message and close functors and installs the callbacks on an already upgraded bufferevent. The caller owns the bufferevent and keeps it alive until the adapter has detached.

For optional RFC 7692 support, place a zlib-ng checkout next to wslay and pass `DEFLATE ON` to `e4ppx_add_bundled_websocket`. The library links the native zlib-ng implementation statically. To offer the extension on one connection, call `open(url, subprotocol, tls, true)`. The client accepts plain messages on every connection and inflates negotiated messages before invoking the text callback. `send_text` keeps the supplied message plain. `send_compressed_text` uses DEFLATE when the peer has agreed to it.
