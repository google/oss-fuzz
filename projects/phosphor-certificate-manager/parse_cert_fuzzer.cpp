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

#include "x509_utils.hpp"

#include <openssl/err.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <string_view>

namespace
{

struct ScratchPemFile
{
    std::string path;

    ScratchPemFile()
    {
        std::error_code ec;
        std::filesystem::path root = "/tmp";
        if (std::filesystem::is_directory("/dev/shm", ec) &&
            ::access("/dev/shm", W_OK | X_OK) == 0)
        {
            root = "/dev/shm";
        }
        path = (root / ("pcm_parse_cert_" + std::to_string(::getpid()) + ".pem"))
                   .string();
    }

    ~ScratchPemFile()
    {
        std::error_code ec;
        std::filesystem::remove(path, ec);
    }

    bool write(const uint8_t* data, size_t size) const
    {
        std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
        if (!ofs)
        {
            return false;
        }
        if (size > 0)
        {
            ofs.write(reinterpret_cast<const char*>(data),
                      static_cast<std::streamsize>(size));
        }
        return ofs.good();
    }
};

void exerciseCert(X509& cert, X509_STORE* populatedStore)
{
    (void)phosphor::certs::generateCertId(cert);

    try
    {
        phosphor::certs::validateCertificateStartDate(cert);
    }
    catch (const std::exception&)
    {}

    try
    {
        phosphor::certs::validateCertificateInSSLContext(cert);
    }
    catch (const std::exception&)
    {}

    std::unique_ptr<X509_STORE, decltype(&::X509_STORE_free)> emptyStore(
        X509_STORE_new(), &::X509_STORE_free);
    if (emptyStore)
    {
        try
        {
            phosphor::certs::validateCertificateAgainstStore(*emptyStore, cert);
        }
        catch (const std::exception&)
        {}
    }

    if (populatedStore != nullptr)
    {
        try
        {
            phosphor::certs::validateCertificateAgainstStore(*populatedStore,
                                                             cert);
        }
        catch (const std::exception&)
        {}
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    static const ScratchPemFile scratch;

    std::string pem(reinterpret_cast<const char*>(data), size);
    const bool wroteFile = scratch.write(data, size);

    // Try loading a trust store from the input file (supports single certs
    // and multi-cert CA+leaf bundles).
    std::unique_ptr<X509_STORE, decltype(&::X509_STORE_free)> fileStore(
        nullptr, &::X509_STORE_free);
    if (wroteFile)
    {
        try
        {
            fileStore = phosphor::certs::getX509Store(scratch.path);
        }
        catch (const std::exception&)
        {}
    }

    // 1. In-memory parseCert() + all X.509 validation helpers.
    try
    {
        auto cert = phosphor::certs::parseCert(pem);
        if (cert)
        {
            exerciseCert(*cert, fileStore.get());
        }
    }
    catch (const std::exception&)
    {}

    // 2. If the input contains a second PEM certificate block (e.g., CA + leaf
    //    chain), parse and validate it against the loaded store as well.
    constexpr std::string_view kBeginMarker = "-----BEGIN CERTIFICATE-----";
    if (size_t first = pem.find(kBeginMarker); first != std::string::npos)
    {
        if (size_t second = pem.find(kBeginMarker, first + kBeginMarker.size());
            second != std::string::npos)
        {
            try
            {
                auto secondCert =
                    phosphor::certs::parseCert(pem.substr(second));
                if (secondCert)
                {
                    exerciseCert(*secondCert, fileStore.get());
                }
            }
            catch (const std::exception&)
            {}
        }
    }

    // 3. File-based loadCert() + generateCertId().
    if (wroteFile)
    {
        try
        {
            auto fileCert = phosphor::certs::loadCert(scratch.path);
            if (fileCert)
            {
                (void)phosphor::certs::generateCertId(*fileCert);
            }
        }
        catch (const std::exception&)
        {}
    }

    ERR_clear_error();
    return 0;
}
