#pragma once

#include <string>

#include "e4pp/query.hpp"
#include "e4pp/http/request.hpp"
#include "e4ppx/ssl/base64.hpp"
#include "e4ppx/ssl/rand.hpp"
#include "e4ppx/ssl/sha.hpp"
#include <event2/http.h>

namespace e4ppx {
namespace http {
namespace ws {

template<class T>
struct protocol 
{
    using protocol_fn = bool (T::*)(std::string_view);
    using self_type = T;

    // строка со списком протоколов
    std::string proto_{};
    protocol_fn proto_fn_{};
    T& self_;

    // каллбек на выбранный проткол
    // вызывается после успешного рукопожатия
    // сервер предоставляет вариант выбранного протокола
    bool on_protocol(std::string_view proto) noexcept
    {
        return (self_.*proto_fn_)(proto);
    }
};

} // namespace ws
} // namespace http
} // namespace e4pp


