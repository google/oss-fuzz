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

#include "argument.hpp"
#include "bmc-vmi-ca/ca_certs_manager.hpp"
#include "certificate.hpp"
#include "certs_manager.hpp"
#include "csr.hpp"

#include <openssl/err.h>
#include <sdbusplus/bus.hpp>
#include <sdeventplus/event.hpp>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <exception>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <streambuf>
#include <string>
#include <vector>

namespace phosphor::certs
{

struct CsrFuzzAccessor
{
    static void callGenerateCSRHelper(
        Manager& mgr, std::vector<std::string> alternativeNames,
        std::string challengePassword, std::string city, std::string commonName,
        std::string contactPerson, std::string country, std::string email,
        std::string givenName, std::string initials, int64_t keyBitLength,
        std::string keyCurveId, std::string keyPairAlgorithm,
        std::vector<std::string> keyUsage, std::string organization,
        std::string organizationalUnit, std::string state, std::string surname,
        std::string unstructuredName)
    {
        mgr.generateCSRHelper(
            std::move(alternativeNames), std::move(challengePassword),
            std::move(city), std::move(commonName), std::move(contactPerson),
            std::move(country), std::move(email), std::move(givenName),
            std::move(initials), keyBitLength, std::move(keyCurveId),
            std::move(keyPairAlgorithm), std::move(keyUsage),
            std::move(organization), std::move(organizationalUnit),
            std::move(state), std::move(surname), std::move(unstructuredName));
    }

    static std::string readCreatedCSR(Manager& mgr, Status status)
    {
        mgr.createCSRObject(status);
        if (mgr.csrPtr)
        {
            return mgr.csrPtr->csr();
        }
        return {};
    }
};

} // namespace phosphor::certs

namespace
{

namespace fs = std::filesystem;
using phosphor::certs::Arguments;
using phosphor::certs::CertificateType;
using phosphor::certs::CsrFuzzAccessor;
using phosphor::certs::CSR;
using phosphor::certs::Manager;
using phosphor::certs::Status;

class NullBuffer : public std::streambuf
{
  protected:
    int overflow(int c) override
    {
        return c;
    }
};

struct QuietStreams
{
    NullBuffer nullBuf;
    std::streambuf* oldCout;
    std::streambuf* oldCerr;

    QuietStreams() : oldCout(std::cout.rdbuf(&nullBuf)),
                     oldCerr(std::cerr.rdbuf(&nullBuf))
    {}

    ~QuietStreams()
    {
        std::cout.rdbuf(oldCout);
        std::cerr.rdbuf(oldCerr);
    }
};

class CsrFuzzManager : public Manager
{
  public:
    CsrFuzzManager(sdbusplus::bus_t& bus, sdeventplus::Event& event,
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

void csrWriteFile(const fs::path& path, const char* data, size_t size)
{
    std::error_code ec;
    fs::create_directories(path.parent_path(), ec);
    std::ofstream ofs(path, std::ios::binary | std::ios::trunc);
    if (ofs && size > 0)
    {
        ofs.write(data, static_cast<std::streamsize>(size));
    }
}

struct CsrFuzzEnv
{
    fs::path baseDir;
    fs::path workDir;
    fs::path stagingDir;
    std::string cachedRsaKeyPem;

    CsrFuzzEnv()
    {
        std::error_code ec;
        fs::path root = "/tmp";
        if (fs::is_directory("/dev/shm", ec) &&
            ::access("/dev/shm", W_OK | X_OK) == 0)
        {
            root = "/dev/shm";
        }
        baseDir = root / ("pcm_csr_fuzz_" + std::to_string(::getpid()));
        workDir = baseDir / "work";
        stagingDir = baseDir / "staging";

        fs::remove_all(baseDir, ec);
        fs::create_directories(workDir, ec);
        fs::create_directories(stagingDir, ec);

        // Generate the 2048-bit RSA key once at startup for fast RSA CSR runs.
        {
            sdbusplus::bus_t bus = sdbusplus::bus::new_default();
            sdeventplus::Event event = sdeventplus::Event::get_default();
            fs::path initCert = workDir / "init_cert.pem";
            CsrFuzzManager initMgr(bus, event,
                                   "/xyz/openbmc_project/certs/server",
                                   CertificateType::server, "",
                                   initCert.string(), stagingDir);
            fs::path rsaPath = workDir / defaultRSAPrivateKeyFileName;
            std::ifstream ifs(rsaPath, std::ios::binary);
            if (ifs)
            {
                cachedRsaKeyPem.assign(std::istreambuf_iterator<char>(ifs),
                                       std::istreambuf_iterator<char>());
            }
        }
        clean();
    }

    ~CsrFuzzEnv()
    {
        std::error_code ec;
        fs::remove_all(baseDir, ec);
    }

    void clean() const
    {
        std::error_code ec;
        fs::remove_all(workDir, ec);
        fs::remove_all(stagingDir, ec);
        fs::create_directories(workDir, ec);
        fs::create_directories(stagingDir, ec);
    }
};

struct CsrIterGuard
{
    const CsrFuzzEnv& env;
    explicit CsrIterGuard(const CsrFuzzEnv& e) : env(e)
    {
        env.clean();
    }
    ~CsrIterGuard()
    {
        env.clean();
    }
};

std::vector<std::string> splitStrings(const uint8_t* data, size_t size,
                                      size_t maxItems, size_t maxItemLen)
{
    std::vector<std::string> out;
    size_t start = 0;
    for (size_t i = 0; i < size && out.size() < maxItems; ++i)
    {
        if (data[i] == 0)
        {
            size_t len = std::min(i - start, maxItemLen);
            out.emplace_back(reinterpret_cast<const char*>(data + start), len);
            start = i + 1;
        }
    }
    if (start < size && out.size() < maxItems)
    {
        size_t len = std::min(size - start, maxItemLen);
        out.emplace_back(reinterpret_cast<const char*>(data + start), len);
    }
    return out;
}

constexpr std::array<const char*, 14> kAllKeyUsages = {
    "ServerAuthentication", "ClientAuthentication", "OCSPSigning",
    "Timestamping",         "CodeSigning",          "EmailProtection",
    "DigitalSignature",     "NonRepudiation",       "KeyEncipherment",
    "DataEncipherment",     "KeyAgreement",         "KeyCertSign",
    "CRLSigning",           "EncipherOnly",
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
    {
        return 0;
    }

    static const CsrFuzzEnv env;
    CsrIterGuard guard(env);

    const uint8_t mode = data[0] % 4;
    sdbusplus::bus_t bus = sdbusplus::bus::new_default();
    sdeventplus::Event event = sdeventplus::Event::get_default();

    if (mode == 0)
    {
        // Mode 0: Manager::generateCSRHelper() + CSR::csr() readback.
        if (size < 8)
        {
            return 0;
        }
        const uint8_t algoSel = data[1] % 4;
        const uint8_t countrySel = data[2] % 3;
        const uint8_t keyBitSel = data[3] % 4;
        const uint8_t curveSel = data[4] % 6;
        const uint16_t kuMask =
            static_cast<uint16_t>(data[5]) |
            (static_cast<uint16_t>(data[6]) << 8);
        const uint8_t flags = data[7];

        auto parts = splitStrings(data + 8, size - 8, 20, 256);
        auto getPart = [&](size_t idx) -> std::string {
            return (idx < parts.size()) ? parts[idx] : std::string();
        };

        std::string algo;
        switch (algoSel)
        {
            case 0:
                algo = "EC";
                break;
            case 1:
                algo = "";
                break;
            case 2:
                algo = "RSA";
                break;
            default:
                algo = getPart(14);
                break;
        }

        std::string country;
        if (countrySel == 1)
        {
            std::string raw = getPart(5);
            if (raw.size() >= 2 && std::isalpha(static_cast<unsigned char>(raw[0])) &&
                std::isalpha(static_cast<unsigned char>(raw[1])))
            {
                country = raw.substr(0, 2);
            }
            else
            {
                country = "US";
            }
        }
        else if (countrySel == 2)
        {
            country = getPart(5);
        }

        int64_t keyBitLength = 2048;
        switch (keyBitSel)
        {
            case 0:
                keyBitLength = 2048;
                break;
            case 1:
                keyBitLength = 0;
                break;
            case 2:
                keyBitLength = 4096;
                break;
            default:
                keyBitLength = -1;
                break;
        }

        std::string curveId;
        switch (curveSel)
        {
            case 0:
                curveId = "";
                break;
            case 1:
                curveId = "prime256v1";
                break;
            case 2:
                curveId = "secp384r1";
                break;
            case 3:
                curveId = "secp521r1";
                break;
            case 4:
                curveId = "secp224r1";
                break;
            default:
                curveId = getPart(15);
                break;
        }

        std::vector<std::string> keyUsage;
        for (size_t i = 0; i < kAllKeyUsages.size(); ++i)
        {
            if (kuMask & (1u << i))
            {
                keyUsage.emplace_back(kAllKeyUsages[i]);
            }
        }
        if ((kuMask & (1u << 14)) && !getPart(16).empty())
        {
            keyUsage.push_back(getPart(16));
        }

        std::vector<std::string> altNames;
        if (!getPart(0).empty())
        {
            altNames.push_back(getPart(0));
        }
        if (!getPart(17).empty())
        {
            altNames.push_back(getPart(17));
        }

        fs::path certPath = env.workDir / "cert.pem";
        fs::path rsaKeyPath = env.workDir / defaultRSAPrivateKeyFileName;
        if (!env.cachedRsaKeyPem.empty())
        {
            csrWriteFile(rsaKeyPath, env.cachedRsaKeyPem.data(),
                         env.cachedRsaKeyPem.size());
        }
        if (flags & 0x02)
        {
            // Pre-create domain.csr to exercise overwrite branch in writeCSR().
            csrWriteFile(env.workDir / defaultCSRFileName, "old", 3);
        }

        CsrFuzzManager mgr(bus, event,
                           "/xyz/openbmc_project/certs/server/https",
                           CertificateType::server, "", certPath.string(),
                           env.stagingDir);

        // Exercise getRSAKeyPair() missing-file and corrupt-PEM error paths
        // without triggering slow 2048-bit RSA keygen in Manager's ctor.
        if (flags & 0x01)
        {
            std::error_code ec;
            fs::remove(rsaKeyPath, ec);
        }
        else if (flags & 0x08)
        {
            csrWriteFile(rsaKeyPath, "not-a-valid-pem", 15);
        }

        try
        {
            CsrFuzzAccessor::callGenerateCSRHelper(
                mgr, std::move(altNames), getPart(1), getPart(2), getPart(3),
                getPart(4), std::move(country), getPart(6), getPart(7),
                getPart(8), keyBitLength, std::move(curveId), std::move(algo),
                std::move(keyUsage), getPart(9), getPart(10), getPart(11),
                getPart(12), getPart(13));

            (void)CsrFuzzAccessor::readCreatedCSR(mgr, Status::success);
        }
        catch (const std::exception&)
        {}

        if (flags & 0x04)
        {
            try
            {
                (void)CsrFuzzAccessor::readCreatedCSR(mgr, Status::failure);
            }
            catch (const std::exception&)
            {}
        }
    }
    else if (mode == 1)
    {
        // Mode 1: Direct CSR::csr() parsing of arbitrary bytes on disk.
        const uint8_t flags = data[1];
        fs::path certPath = env.workDir / "cert.pem";
        if (!(flags & 0x01))
        {
            csrWriteFile(env.workDir / defaultCSRFileName,
                         reinterpret_cast<const char*>(data + 2), size - 2);
        }
        Status st = (flags & 0x02) ? Status::failure : Status::success;
        CSR csrObj(bus, "/xyz/openbmc_project/certs/server/https/csr",
                   certPath.string(), st);
        try
        {
            (void)csrObj.csr();
        }
        catch (const std::exception&)
        {}
    }
    else if (mode == 2)
    {
        // Mode 2: bmc-vmi-ca CACertMgr & Entry lifecycle.
        const uint8_t numOps = static_cast<uint8_t>((data[1] % 8) + 1);
        size_t offset = 2;
        std::vector<uint8_t> ops;
        for (uint8_t i = 0; i < numOps && offset < size; ++i)
        {
            ops.push_back(data[offset++]);
        }
        auto blobs = splitStrings(data + offset, size - offset, 8, 8192);
        if (blobs.empty())
        {
            blobs.emplace_back();
        }

        ca::cert::CACertMgr caMgr(bus, "/xyz/openbmc_project/certs/ca");
        size_t bIdx = 0;
        for (uint8_t op : ops)
        {
            try
            {
                switch (op % 5)
                {
                    case 0:
                        (void)caMgr.signCSR(blobs[bIdx++ % blobs.size()]);
                        break;
                    case 1:
                        (void)caMgr.signCSR("");
                        break;
                    case 2:
                        (void)caMgr.signCSR(std::string(4100, 'A'));
                        break;
                    case 3:
                        caMgr.erase(static_cast<uint32_t>((op >> 3) % 8));
                        break;
                    case 4:
                        caMgr.deleteAll();
                        break;
                }
            }
            catch (const std::exception&)
            {}
        }
    }
    else
    {
        // Mode 3: CLI argument parsing (argument.cpp) + type conversions.
        auto rawArgs = splitStrings(data + 1, size - 1, 16, 128);
        std::vector<std::string> storage;
        storage.reserve(rawArgs.size() + 1);
        storage.emplace_back("phosphor-certificate-manager");
        for (auto& a : rawArgs)
        {
            storage.push_back(std::move(a));
        }

        std::vector<const char*> argv;
        argv.reserve(storage.size());
        for (const auto& s : storage)
        {
            argv.push_back(s.c_str());
        }

        Arguments parsedArgs;
        {
            QuietStreams quiet;
            (void)phosphor::certs::processArguments(
                static_cast<int>(argv.size()), argv.data(), parsedArgs);
        }
        auto certType =
            phosphor::certs::stringToCertificateType(parsedArgs.typeStr);
        (void)phosphor::certs::certificateTypeToString(certType);
    }

    ERR_clear_error();
    return 0;
}
