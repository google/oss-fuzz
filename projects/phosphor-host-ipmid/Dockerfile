# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################

FROM gcr.io/oss-fuzz-base/base-builder:ubuntu-24-04

RUN apt-get update && apt-get install -y \
    libboost-dev \
    libssl-dev \
    libsystemd-dev \
    nlohmann-json3-dev

# Install third-party headers into /usr/local/include (outside /src) so they
# do not require heavy Meson subproject builds or dilute /src coverage reports.
RUN git clone --depth 1 --branch 11.1.4 https://github.com/fmtlib/fmt /tmp/fmt \
    && cp -r /tmp/fmt/include/fmt /usr/local/include/fmt \
    && rm -rf /tmp/fmt

RUN git clone --depth 1 https://github.com/openbmc/sdbusplus /tmp/sdbusplus \
    && cp -r /tmp/sdbusplus/include/sdbusplus /usr/local/include/sdbusplus \
    && rm -rf /tmp/sdbusplus

RUN git clone --depth 1 https://github.com/openbmc/phosphor-logging /tmp/phosphor-logging \
    && cp -r /tmp/phosphor-logging/lib/include/phosphor-logging /usr/local/include/phosphor-logging \
    && rm -rf /tmp/phosphor-logging

RUN git clone --depth 1 https://github.com/openbmc/stdplus /tmp/stdplus \
    && cp -r /tmp/stdplus/include/stdplus /usr/local/include/stdplus \
    && cp -r /tmp/stdplus/include-fd/stdplus/* /usr/local/include/stdplus/ \
    && mkdir -p /usr/local/src/stdplus \
    && cp -r /tmp/stdplus/src/* /usr/local/src/stdplus/ \
    && rm -rf /tmp/stdplus

# Minimal generated-interface header stubs required by sdbusplus/phosphor-logging
# headers (kept in /usr/local/include so they do not pollute /src coverage).
RUN mkdir -p /usr/local/include/xyz/openbmc_project/sdbusplus/Error \
             /usr/local/include/xyz/openbmc_project/Logging/Entry \
    && printf '#pragma once\n#include <sdbusplus/exception.hpp>\n#include <string>\nnamespace sdbusplus::error::xyz::openbmc_project::sdbusplus::Error {\nstruct InvalidEnumString final : public ::sdbusplus::exception::generated_exception {\n    const char* name() const noexcept override { return "InvalidEnumString"; }\n    const char* description() const noexcept override { return "InvalidEnumString"; }\n    const char* what() const noexcept override { return "InvalidEnumString"; }\n    int get_errno() const noexcept override { return EINVAL; }\n};\nstruct UnpackPropertyError final : public ::sdbusplus::exception::generated_exception {\n    std::string reason;\n    std::string propertyName;\n    UnpackPropertyError() = default;\n    UnpackPropertyError(std::string p, std::string r) : reason(std::move(r)), propertyName(std::move(p)) {}\n    const char* name() const noexcept override { return "UnpackPropertyError"; }\n    const char* description() const noexcept override { return "UnpackPropertyError"; }\n    const char* what() const noexcept override { return "UnpackPropertyError"; }\n    int get_errno() const noexcept override { return EINVAL; }\n};\n}\n' \
       > /usr/local/include/xyz/openbmc_project/sdbusplus/Error/event.hpp \
    && printf '#pragma once\nnamespace sdbusplus::server::xyz::openbmc_project::logging {\nstruct Entry {\n    enum class Level {\n        Emergency, Alert, Critical, Error, Warning, Notice, Informational, Debug\n    };\n};\n}\n' \
       > /usr/local/include/xyz/openbmc_project/Logging/Entry/server.hpp

# libc++ compatibility fixes on installed third-party headers.
RUN if [ -f /usr/local/include/sdbusplus/asio/connection.hpp ]; then \
      sed -i 's/std::move_only_function/std::function/g' /usr/local/include/sdbusplus/asio/connection.hpp; \
    fi \
    && if [ -f /usr/local/include/sdbusplus/event.hpp ]; then \
      grep -q '#include <unistd.h>' /usr/local/include/sdbusplus/event.hpp || \
        sed -i '1i#include <unistd.h>' /usr/local/include/sdbusplus/event.hpp; \
    fi \
    && python3 -c '\
import pathlib; \
p = pathlib.Path("/usr/local/include/stdplus/hash.hpp"); \
p.write_text("#include <functional>\n" + p.read_text().replace("namespace std\n{\ntemplate <class Key>\nstruct hash;\n}", "")); \
[pathlib.Path(f"/usr/local/include/stdplus/{r}").write_text("#include <format>\n" + pathlib.Path(f"/usr/local/include/stdplus/{r}").read_text().replace("template <typename T, typename CharT>\nstruct formatter;\n", "")) for r in ("net/addr/subnet.hpp", "net/addr/ip.hpp", "net/addr/ether.hpp")]' \
    && find /usr/include/boost -name hash.hpp -path '*/container_hash/*' -exec \
      sed -i 's/struct hash_base : std::unary_function<T, std::size_t>/struct hash_base/' {} + 2>/dev/null || true

RUN git clone --depth 1 https://github.com/openbmc/phosphor-host-ipmid $SRC/phosphor-host-ipmid

COPY *.cpp *.sh *.py *.dict $SRC/
WORKDIR $SRC/phosphor-host-ipmid
