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

#ifndef SHIM_SDBUSPLUS_ASIO_OBJECT_SERVER_HPP
#define SHIM_SDBUSPLUS_ASIO_OBJECT_SERVER_HPP

#include <sdbusplus/asio/connection.hpp>

#include <any>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <type_traits>
#include <utility>

namespace sdbusplus {

namespace vtable {
namespace property_ {
inline constexpr uint64_t emits_change = 1;
}  // namespace property_
}  // namespace vtable

namespace asio {

enum class PropertyPermission {
  readOnly,
  readWrite,
};

namespace detail {

template <typename T>
struct MethodFn : MethodFn<decltype(&std::decay_t<T>::operator())> {};

template <typename C, typename R, typename... Args>
struct MethodFn<R (C::*)(Args...) const> {
  using type = std::function<R(Args...)>;
};

template <typename C, typename R, typename... Args>
struct MethodFn<R (C::*)(Args...)> {
  using type = std::function<R(Args...)>;
};

}  // namespace detail

class dbus_interface {
 public:
  dbus_interface(std::string path, std::string name)
      : path_(std::move(path)), name_(std::move(name)) {}

  template <typename Callback>
  bool register_method(const std::string& name, Callback&& cb) {
    using FnType = typename detail::MethodFn<Callback>::type;
    methods_[name] = std::any(FnType(std::forward<Callback>(cb)));
    return true;
  }

  template <typename T>
  bool register_property(const std::string&, const T&,
                         PropertyPermission = PropertyPermission::readOnly) {
    return true;
  }

  template <typename T, typename Getter>
  bool register_property_r(const std::string& name, T& prop, uint64_t,
                           Getter&& getter) {
    property_readers_[name] = [&prop, g = std::forward<Getter>(getter)]() {
      (void)g(prop);
    };
    return true;
  }

  bool initialize(bool = false) { return true; }

  template <typename R, typename... Args>
  bool call_method(const std::string& name, Args... args) {
    auto it = methods_.find(name);
    if (it == methods_.end()) {
      return false;
    }
    auto* fn = std::any_cast<std::function<R(Args...)>>(&it->second);
    if (!fn) {
      return false;
    }
    (*fn)(std::forward<Args>(args)...);
    return true;
  }

  bool read_property(const std::string& name) {
    auto it = property_readers_.find(name);
    if (it == property_readers_.end()) {
      return false;
    }
    it->second();
    return true;
  }

  const std::string& get_object_path() const { return path_; }
  const std::string& get_interface_name() const { return name_; }

 private:
  std::string path_;
  std::string name_;
  std::map<std::string, std::any> methods_;
  std::map<std::string, std::function<void()>> property_readers_;
};

class object_server {
 public:
  object_server() = default;
  explicit object_server(std::shared_ptr<connection>) {}

  std::shared_ptr<dbus_interface> add_interface(const std::string& path,
                                                const std::string& name) {
    auto iface = std::make_shared<dbus_interface>(path, name);
    interfaces_[name] = iface;
    return iface;
  }

  bool remove_interface(std::shared_ptr<dbus_interface>& iface) {
    if (iface) {
      interfaces_.erase(iface->get_interface_name());
      iface.reset();
    }
    return true;
  }

  std::shared_ptr<dbus_interface> find_interface(
      const std::string& name) const {
    auto it = interfaces_.find(name);
    return it != interfaces_.end() ? it->second : nullptr;
  }

 private:
  std::map<std::string, std::shared_ptr<dbus_interface>> interfaces_;
};

}  // namespace asio
}  // namespace sdbusplus

#endif  // SHIM_SDBUSPLUS_ASIO_OBJECT_SERVER_HPP
