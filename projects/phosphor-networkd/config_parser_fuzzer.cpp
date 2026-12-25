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

#include "config_parser.hpp"
#include "dns_updater.hpp"
#include "util.hpp"

#include <unistd.h>

#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <string_view>

namespace
{

namespace fs = std::filesystem;

struct ConfigScratchDir
{
    fs::path dir;
    fs::path inFile;
    fs::path outFile;
    fs::path dnsOutFile;

    ConfigScratchDir()
    {
        std::error_code ec;
        fs::path root = "/tmp";
        if (fs::is_directory("/dev/shm", ec) &&
            ::access("/dev/shm", W_OK | X_OK) == 0)
        {
            root = "/dev/shm";
        }
        dir = root / ("pnd_cfg_fuzz_" + std::to_string(::getpid()));
        fs::remove_all(dir, ec);
        fs::create_directories(dir, ec);
        inFile = dir / "in.network";
        outFile = dir / "out.network";
        dnsOutFile = dir / "resolv.conf";
    }

    ~ConfigScratchDir()
    {
        std::error_code ec;
        fs::remove_all(dir, ec);
    }
};

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size == 0)
    {
        return 0;
    }

    static const ConfigScratchDir scratch;

    {
        std::ofstream ofs(scratch.inFile, std::ios::binary | std::ios::trunc);
        if (!ofs)
        {
            return 0;
        }
        ofs.write(reinterpret_cast<const char*>(data),
                  static_cast<std::streamsize>(size));
    }

    try
    {
        phosphor::network::config::Parser parser(scratch.inFile);

        (void)parser.getFileExists();
        (void)parser.getFilename();
        (void)parser.getWarnings();

        // Exercise map queries
        (void)parser.map.getLastValueString("Match", "Name");
        (void)parser.map.getLastValueString("Network", "DHCP");
        (void)parser.map.getLastValueString("DHCP", "ClientIdentifier");
        (void)parser.map.getLastValueString("Address", "Address");
        (void)parser.map.getLastValueString("Route", "Gateway");
        (void)parser.map.getValueStrings("Match", "Name");
        (void)parser.map.getValueStrings("Network", "DHCP");
        (void)parser.map.getValueStrings("DHCP", "ClientIdentifier");
        (void)parser.map.getValueStrings("Network", "DNS");
        (void)parser.map.getValueStrings("Network", "NTP");
        (void)parser.map.getValueStrings("Network", "Domains");

        // Exercise network util config queries
        (void)phosphor::network::getIPv6AcceptRA(parser);
        (void)phosphor::network::getDHCPValue(parser);
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v4, "UseDNS");
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v6, "UseDNS");
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v4, "UseNTP");
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v6, "UseNTP");
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v4, "UseHostname");
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v6, "UseHostname");
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v4, "SendHostname");
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v6, "SendHostname");
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v4, "UseDomains");
        (void)phosphor::network::getDHCPProp(
            parser, phosphor::network::DHCPType::v6, "UseDomains");

        // Round-trip write (both overloads) and re-parse test
        try
        {
            parser.writeFile(scratch.outFile);
            parser.writeFile();
            phosphor::network::config::Parser re_parser(scratch.outFile);
            (void)re_parser.getWarnings();
        }
        catch (...)
        {}
    }
    catch (...)
    {}

    // Exercise dns_updater.cpp on the same systemd-networkd config input.
    try
    {
        phosphor::network::dns::updater::updateDNSEntries(scratch.inFile,
                                                          scratch.dnsOutFile);
    }
    catch (...)
    {}

    // Also test missing-file path cleanly on short inputs.
    if (size <= 4)
    {
        phosphor::network::config::Parser missing(scratch.dir / "missing.conf");
        (void)missing.getFileExists();
        (void)phosphor::network::getDHCPValue(missing);
        try
        {
            phosphor::network::dns::updater::updateDNSEntries(
                scratch.dir / "missing.conf", scratch.dnsOutFile);
        }
        catch (...)
        {}
    }

    // Direct string helper fuzzing
    std::string_view sv(reinterpret_cast<const char*>(data), size);
    (void)phosphor::network::config::parseBool(sv);
    (void)phosphor::network::config::icaseeq(sv, "true");
    (void)phosphor::network::config::icaseeq(sv, "yes");
    (void)phosphor::network::config::icaseeq(sv, "false");
    (void)phosphor::network::config::icaseeq(sv, "no");

    try
    {
        phosphor::network::config::KeyCheck{}(sv);
    }
    catch (...)
    {}

    try
    {
        phosphor::network::config::SectionCheck{}(sv);
    }
    catch (...)
    {}

    try
    {
        phosphor::network::config::ValueCheck{}(sv);
    }
    catch (...)
    {}

    try
    {
        (void)phosphor::network::config::pathForIntfConf("/etc/systemd/network",
                                                         sv);
        (void)phosphor::network::config::pathForIntfDev("/etc/systemd/network",
                                                        sv);
    }
    catch (...)
    {}

    return 0;
}
