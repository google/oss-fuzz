// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
////////////////////////////////////////////////////////////////////////////////

#ifndef SHIM_CONNECTION_HPP
#define SHIM_CONNECTION_HPP

#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/system/error_code.hpp>
#include <sdbusplus/bus.hpp>
#include <sdbusplus/message.hpp>

#include <functional>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>

namespace sdbusplus {
namespace asio {

namespace detail {

template <typename T>
struct CallbackTraits
    : CallbackTraits<decltype(&std::decay_t<T>::operator())> {};

template <typename C, typename R, typename Arg1, typename Arg2>
struct CallbackTraits<R (C::*)(Arg1, Arg2) const> {
  using PayloadType = std::decay_t<Arg2>;
};

template <typename C, typename R, typename Arg1, typename Arg2>
struct CallbackTraits<R (C::*)(Arg1, Arg2)> {
  using PayloadType = std::decay_t<Arg2>;
};

}  // namespace detail

class connection : public bus_t {
 public:
  using MethodCallHook = std::function<void(
      const std::string& service, const std::string& objpath,
      const std::string& interf, const std::string& method,
      boost::system::error_code& ec, void* payload)>;

  connection()
      : owned_io_(std::make_unique<boost::asio::io_context>()),
        io_(*owned_io_) {}

  explicit connection(boost::asio::io_context& io) : io_(io) {}

  boost::asio::io_context& get_io_context() { return io_; }

  void request_name(const char*) {}

  MethodCallHook method_call_hook;

  template <typename Callback, typename... Args>
  void async_method_call(Callback&& cb, const std::string& service,
                         const std::string& objpath, const std::string& interf,
                         const std::string& method, Args&&...) {
    using Payload = typename detail::CallbackTraits<Callback>::PayloadType;
    boost::system::error_code ec{};
    Payload payload{};
    if (method_call_hook) {
      method_call_hook(service, objpath, interf, method, ec, &payload);
    }
    boost::asio::post(
        io_, [fn = std::forward<Callback>(cb), ec,
              data = std::move(payload)]() mutable { fn(ec, data); });
  }

 private:
  std::unique_ptr<boost::asio::io_context> owned_io_;
  boost::asio::io_context& io_;
};

}  // namespace asio
}  // namespace sdbusplus

#endif  // SHIM_CONNECTION_HPP
