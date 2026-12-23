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

#include "config.h"

#include "certificate.hpp"
#include "certs_manager.hpp"

#include <openssl/err.h>
#include <sdbusplus/bus.hpp>
#include <sdeventplus/event.hpp>
#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

namespace
{

namespace fs = std::filesystem;
using phosphor::certs::Certificate;
using phosphor::certs::CertificateType;
using phosphor::certs::Manager;

class MgrFuzzManager : public Manager
{
  public:
    MgrFuzzManager(sdbusplus::bus_t& bus, sdeventplus::Event& event,
                   const char* path, CertificateType type,
                   const std::string& unit, const std::string& installPath,
                   fs::path stagingDir) :
        Manager(bus, event, path, type, unit, installPath),
        customStagingRoot(std::move(stagingDir))
    {}

    fs::path stagingRoot() const override
    {
        return customStagingRoot;
    }

  private:
    fs::path customStagingRoot;
};

void mgrWriteFile(const fs::path& path, const std::string& content)
{
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (ofs && !content.empty())
    {
        ofs.write(content.data(), static_cast<std::streamsize>(content.size()));
    }
}

struct MgrFuzzEnv
{
    fs::path baseDir;
    fs::path workDir;
    fs::path stagingDir;
    fs::path uploadDir;
    std::string cachedRsaKeyPem;

    MgrFuzzEnv()
    {
        std::error_code ec;
        fs::path root = "/tmp";
        if (fs::is_directory("/dev/shm", ec) &&
            ::access("/dev/shm", W_OK | X_OK) == 0)
        {
            root = "/dev/shm";
        }
        baseDir = root / ("pcm_mgr_fuzz_" + std::to_string(::getpid()));
        workDir = baseDir / "work";
        stagingDir = baseDir / "staging";
        uploadDir = baseDir / "uploads";

        fs::remove_all(baseDir, ec);
        fs::create_directories(workDir, ec);
        fs::create_directories(stagingDir, ec);
        fs::create_directories(uploadDir, ec);

        // Run Manager(server) once without .rsaprivkey.pem to cover
        // createRSAPrivateKeyFile() + generateRSAKeyPair() once at startup,
        // then cache the 2048-bit RSA key in memory for fast iterations.
        {
            sdbusplus::bus_t bus = sdbusplus::bus::new_default();
            sdeventplus::Event event = sdeventplus::Event::get_default();
            fs::path initCertPath = workDir / "init_cert.pem";
            MgrFuzzManager initMgr(bus, event,
                                   "/xyz/openbmc_project/certs/server",
                                   CertificateType::server, "",
                                   initCertPath.string(), stagingDir);
            fs::path rsaPath = workDir / defaultRSAPrivateKeyFileName;
            std::ifstream ifs(rsaPath, std::ios::binary);
            if (ifs)
            {
                cachedRsaKeyPem.assign(std::istreambuf_iterator<char>(ifs),
                                       std::istreambuf_iterator<char>());
            }
        }
        cleanIterationDirs();
    }

    ~MgrFuzzEnv()
    {
        std::error_code ec;
        fs::remove_all(baseDir, ec);
    }

    void cleanIterationDirs() const
    {
        std::error_code ec;
        fs::remove_all(workDir, ec);
        fs::remove_all(stagingDir, ec);
        fs::remove_all(uploadDir, ec);
        fs::create_directories(workDir, ec);
        fs::create_directories(stagingDir, ec);
        fs::create_directories(uploadDir, ec);
    }
};

// Declared BEFORE any MgrFuzzManager so ~MgrFuzzManager (and ~Certificate)
// always runs BEFORE directories are removed.
struct MgrIterGuard
{
    const MgrFuzzEnv& env;
    explicit MgrIterGuard(const MgrFuzzEnv& e) : env(e)
    {
        env.cleanIterationDirs();
    }
    ~MgrIterGuard()
    {
        env.cleanIterationDirs();
    }
};

std::vector<std::string> splitBlobs(const uint8_t* data, size_t size)
{
    std::vector<std::string> blobs;
    size_t start = 0;
    for (size_t i = 0; i < size; ++i)
    {
        if (data[i] == 0)
        {
            blobs.emplace_back(reinterpret_cast<const char*>(data + start),
                               i - start);
            start = i + 1;
            if (blobs.size() >= 12)
            {
                break;
            }
        }
    }
    if (start < size && blobs.size() < 12)
    {
        blobs.emplace_back(reinterpret_cast<const char*>(data + start),
                           size - start);
    }
    if (blobs.empty())
    {
        blobs.emplace_back();
    }
    return blobs;
}

void inspectCerts(Manager& mgr, const std::string& probePath)
{
    for (const auto& cert : mgr.getCertificates())
    {
        (void)cert->getCertId();
        (void)cert->getObjectPath();
        (void)cert->getCertFilePath();
        (void)cert->certificateString();
        (void)cert->subject();
        (void)cert->issuer();
        (void)cert->keyUsage();
        (void)cert->validNotBefore();
        (void)cert->validNotAfter();
        try
        {
            (void)cert->isSame(probePath);
        }
        catch (const std::exception&)
        {}
    }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 4)
    {
        return 0;
    }

    static const MgrFuzzEnv env;
    MgrIterGuard guard(env);

    const uint8_t mode = data[0] % 4;
    const uint8_t flags = data[1];
    const uint8_t numOps = static_cast<uint8_t>((data[2] % 6) + 1);

    size_t offset = 3;
    std::vector<uint8_t> ops;
    ops.reserve(numOps);
    for (uint8_t i = 0; i < numOps && offset < size; ++i)
    {
        ops.push_back(data[offset++]);
    }

    const auto blobs = splitBlobs(data + offset, size - offset);
    size_t blobIdx = 0;
    auto nextBlob = [&]() -> const std::string& {
        const auto& b = blobs[blobIdx % blobs.size()];
        ++blobIdx;
        return b;
    };

    size_t uploadCounter = 0;
    auto writeUpload = [&](const std::string& content) -> std::string {
        fs::path p =
            env.uploadDir / ("up_" + std::to_string(uploadCounter++) + ".pem");
        mgrWriteFile(p, content);
        return p.string();
    };

    const std::string unit = (flags & 0x80) ? "bmcweb.service" : "";

    sdbusplus::bus_t bus = sdbusplus::bus::new_default();
    sdeventplus::Event event = sdeventplus::Event::get_default();

    if (mode == 0)
    {
        // Authority certificate lifecycle (single install, bulk installAll,
        // atomic replaceAll, deleteAll, replace, delete_, boot-time restore).
        const uint8_t preMode = flags & 0x03;
        fs::path installTarget = env.workDir / "authorities";
        if (preMode == 1)
        {
            // Persisted trust_bundle + stale entries -> exercises
            // restoreAuthoritiesList().
            mgrWriteFile(installTarget / defaultAuthoritiesListFileName,
                         nextBlob());
            mgrWriteFile(installTarget / "stale_cert.pem", "stale");
            std::error_code ec;
            fs::create_symlink(installTarget / "stale_cert.pem",
                               installTarget / "deadbeef.0", ec);
        }
        else if (preMode == 2)
        {
            // Individual persisted cert + interrupted temp file.
            mgrWriteFile(installTarget / "existing.pem", nextBlob());
            mgrWriteFile(installTarget /
                             (std::string(".") +
                              defaultAuthoritiesListFileName + ".tmp"),
                         "interrupted");
        }
        else if (preMode == 3)
        {
            // Regular file at installPath -> tests !fs::is_directory check.
            mgrWriteFile(installTarget, "not_a_dir");
        }

        MgrFuzzManager mgr(bus, event,
                           "/xyz/openbmc_project/certs/authority/ldap",
                           CertificateType::authority, unit,
                           installTarget.string(), env.stagingDir);

        for (uint8_t op : ops)
        {
            try
            {
                switch (op % 8)
                {
                    case 0:
                        (void)mgr.installAll(writeUpload(nextBlob()));
                        break;
                    case 1:
                        (void)mgr.replaceAll(writeUpload(nextBlob()));
                        break;
                    case 2:
                        (void)mgr.install(writeUpload(nextBlob()));
                        break;
                    case 3:
                        mgr.deleteAll();
                        break;
                    case 4:
                    {
                        auto& certs = mgr.getCertificates();
                        if (!certs.empty())
                        {
                            certs[op % certs.size()]->replace(
                                writeUpload(nextBlob()));
                        }
                        break;
                    }
                    case 5:
                    {
                        auto& certs = mgr.getCertificates();
                        if (!certs.empty())
                        {
                            certs[op % certs.size()]->delete_();
                        }
                        break;
                    }
                    case 6:
                        inspectCerts(mgr, writeUpload(nextBlob()));
                        break;
                    case 7:
                        // Missing file & empty file error paths.
                        if (op & 0x08)
                        {
                            (void)mgr.installAll(
                                (env.uploadDir / "missing.pem").string());
                        }
                        else
                        {
                            (void)mgr.install(writeUpload(""));
                        }
                        break;
                }
            }
            catch (const std::exception&)
            {}
        }
    }
    else if (mode == 1 || mode == 2)
    {
        // Server or Client certificate lifecycle (with Watch, private key
        // check/append, key comparison, replace, populateProperties, delete).
        const CertificateType certType =
            (mode == 1) ? CertificateType::server : CertificateType::client;
        const char* objPath = (mode == 1)
                                  ? "/xyz/openbmc_project/certs/server/https"
                                  : "/xyz/openbmc_project/certs/client/ldap";

        fs::path certDir = env.workDir / "svc";
        fs::path certPath = certDir / "cert.pem";
        if (!env.cachedRsaKeyPem.empty())
        {
            mgrWriteFile(certDir / defaultRSAPrivateKeyFileName,
                         env.cachedRsaKeyPem);
        }
        if (flags & 0x01)
        {
            // Provide privkey.pem to exercise checkAndAppendPrivateKey().
            mgrWriteFile(certDir / defaultPrivateKeyFileName, nextBlob());
        }
        if (flags & 0x02)
        {
            // Pre-populate cert.pem to exercise restore in createCertificates().
            mgrWriteFile(certPath, nextBlob());
        }

        MgrFuzzManager mgr(bus, event, objPath, certType, unit,
                           certPath.string(), env.stagingDir);

        for (uint8_t op : ops)
        {
            try
            {
                switch (op % 9)
                {
                    case 0:
                        (void)mgr.install(writeUpload(nextBlob()));
                        break;
                    case 1:
                    {
                        auto& certs = mgr.getCertificates();
                        if (!certs.empty())
                        {
                            certs[0]->replace(writeUpload(nextBlob()));
                        }
                        break;
                    }
                    case 2:
                    {
                        auto& certs = mgr.getCertificates();
                        if (!certs.empty())
                        {
                            certs[0]->populateProperties();
                            inspectCerts(mgr, writeUpload(nextBlob()));
                        }
                        break;
                    }
                    case 3:
                    {
                        auto& certs = mgr.getCertificates();
                        if (!certs.empty())
                        {
                            certs[0]->delete_();
                        }
                        break;
                    }
                    case 4:
                        mgr.deleteAll();
                        break;
                    case 5:
                        // Verify NotAllowed on non-authority managers.
                        (void)mgr.installAll(writeUpload(nextBlob()));
                        break;
                    case 6:
                        (void)mgr.replaceAll(writeUpload(nextBlob()));
                        break;
                    case 7:
                        // Write certPath directly to fire real IN_CLOSE_WRITE
                        // inotify event and dispatch Watch::IO callback.
                        mgrWriteFile(certPath, nextBlob());
                        event.dispatchIO();
                        break;
                    case 8:
                        // Dispatch IO with no queued event (covers EAGAIN path).
                        event.dispatchIO();
                        break;
                }
            }
            catch (const std::exception&)
            {}
        }
    }
    else
    {
        // Round-trip authority installAll -> restart/restoreAuthoritiesList,
        // plus Certificate static helper coverage.
        fs::path installDir = env.workDir / "roundtrip";
        {
            MgrFuzzManager mgr1(bus, event,
                                "/xyz/openbmc_project/certs/authority/ldap",
                                CertificateType::authority, unit,
                                installDir.string(), env.stagingDir);
            try
            {
                (void)mgr1.installAll(writeUpload(nextBlob()));
                if (!blobs.empty())
                {
                    (void)mgr1.replaceAll(writeUpload(nextBlob()));
                }
                inspectCerts(mgr1, writeUpload(nextBlob()));
            }
            catch (const std::exception&)
            {}
        }
        // Second Manager on the same installDir triggers
        // restoreAuthoritiesList() on the persisted trust_bundle.
        {
            MgrFuzzManager mgr2(bus, event,
                                "/xyz/openbmc_project/certs/authority/ldap",
                                CertificateType::authority, unit,
                                installDir.string(), env.stagingDir);
            inspectCerts(mgr2, writeUpload(nextBlob()));
            if (!mgr2.getCertificates().empty())
            {
                auto& c = mgr2.getCertificates()[0];
                std::string origFile = c->getCertFilePath();
                c->setCertFilePath(origFile);
                c->setCertInstallPath(installDir.string());
            }
        }
        try
        {
            std::string tmpDir =
                Certificate::generateUniqueDirectoryPath(env.uploadDir.string());
            std::error_code ec;
            fs::remove_all(tmpDir, ec);
        }
        catch (const std::exception&)
        {}
    }

    ERR_clear_error();
    return 0;
}
