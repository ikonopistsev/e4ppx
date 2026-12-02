# e4ppx

`E4PPX::e4ppx` provides C++20 headers for the e4pp extensions.
Use the bundled WebSocket target with sibling checkouts of libevent, e4pp, e4ppx and wslay and an OpenSSL SDK.

```cmake
include(ext/e4ppx/cmake/BundledWebSocket.cmake)
e4ppx_add_bundled_websocket("${CMAKE_CURRENT_SOURCE_DIR}/ext")
target_link_libraries(my_target PRIVATE e4ppx_websocket)
```

`e4ppx::http::ws::client` handles DNS, TCP, optional TLS, the WebSocket upgrade and framing. Supply an event base, its DNS base and the `opened`, `text` and `closed` callbacks. Access the client on the owning event loop. Callback string views are valid until the callback returns. `close()` initiates the WebSocket close handshake. `reset()` cancels the connection immediately and suppresses further callbacks. Allow the event loop to dispatch pending DNS cancellations before releasing it.

For WSS, the client verifies the peer identity against the URL and checks the certificate chain. `openssl::client_options` accepts a private CA bundle (`ca_file`) or uses the default trust paths, including the Windows ROOT store with OpenSSL 3.2 and later. Supply a client PEM chain (`cert_file`) and matching PEM key (`key_file`) for mTLS.

`e4ppx::http::ws::evwslay` accepts message and close functors and installs the callbacks on an already upgraded bufferevent. The caller owns the bufferevent and keeps it alive until the adapter has detached.

For optional RFC 7692 support, place a zlib-ng checkout next to wslay and pass `DEFLATE ON` to `e4ppx_add_bundled_websocket`. The library links the native zlib-ng implementation statically. To offer the extension on one connection, call `open(url, subprotocol, tls, true)`. The client accepts plain messages on every connection and inflates negotiated messages before invoking the text callback. `send_text` keeps the supplied message plain. `send_compressed_text` uses DEFLATE when the peer has agreed to it.
