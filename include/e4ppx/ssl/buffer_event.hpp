#pragma once

#include "e4pp/buffer_event.hpp"
#include "e4ppx/ssl/transport.hpp"

namespace e4ppx {
namespace openssl {

// SSL + std::function callbacks
using buffer_event = e4pp::basic_buffer_event<e4pp::bev_fun, ssl_transport>;

// SSL + member function pointer callbacks
template<class T>
using buffer_event_fn = e4pp::basic_buffer_event<e4pp::event_fn<T>, ssl_transport>;

} // namespace openssl
} // namespace e4ppx
