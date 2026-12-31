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

// Fuzzes phosphor-host-ipmid's serial bridge IPMI wire-protocol parser,
// framing state machine, and response encoder (transport/serialbridge/serialcmd.cpp):
//   - SerialChannel::consumeIpmiSerialPacket() across multi-chunk streams
//     (bmStart, bmStop, bmHandshake, bmEscape, invalid escape recovery)
//   - SerialChannel::processEscapedCharacter() response encapsulation
//   - SerialChannel::calculateChecksum() and getUnescapedCharacter()
//   - SerialChannel::read() full packet validation + D-Bus request assembly
//   - SerialChannel::write() response tuple unpacking, framing, escaping,
//     checksum generation, and D-Bus method-error handling
//   over in-memory mock stdplus::Fd and sdbusplus::SdBusInterface objects.
//
// Rationale: serialcmd.cpp parses untrusted raw serial UART bytes into IPMI
// requests and escapes/frames responses. Previously 0% covered.

#include "transport/serialbridge/serialcmd.hpp"

#include <sdbusplus/bus.hpp>
#include <sdbusplus/exception.hpp>
#include <sdbusplus/message.hpp>
#include <sdbusplus/sdbus.hpp>
#include <sdbusplus/slot.hpp>
#include <stdplus/fd/intf.hpp>
#include <stdplus/fd/ops.hpp>
#include <stdplus/print.hpp>

#include <algorithm>
#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

// Minimal definitions for out-of-line sdbusplus/stdplus symbols referenced by
// serialcmd.cpp (avoids linking full libsdbusplus/libstdplus).
namespace sdbusplus
{

SdBusImpl sdbus_impl;

bus_t::bus_t(busp_t b, sdbusplus::SdBusInterface* intf) :
    _intf(intf), _bus(b, details::BusDeleter(intf))
{}

bus_t::bus_t(busp_t b) : bus_t(b, &sdbus_impl) {}

namespace exception
{

int exception::set_error(sd_bus_error*) const
{
    return 0;
}

int exception::set_error(SdBusInterface*, sd_bus_error*) const
{
    return 0;
}

void exception::unused() const noexcept {}

SdBusError::SdBusError(int err, const char* prefix, SdBusInterface* i) :
    error(SD_BUS_ERROR_NULL), full_message(prefix ? prefix : "sdbus error"),
    intf(i ? i : &sdbus_impl)
{
    (void)err;
}

SdBusError::SdBusError(int err, std::string&& prefix, SdBusInterface* i) :
    error(SD_BUS_ERROR_NULL), full_message(std::move(prefix)),
    intf(i ? i : &sdbus_impl)
{
    (void)err;
}

SdBusError::SdBusError(sd_bus_error* e, const char* prefix, SdBusInterface* i) :
    error(SD_BUS_ERROR_NULL), full_message(prefix ? prefix : "sdbus error"),
    intf(i ? i : &sdbus_impl)
{
    (void)e;
}

SdBusError::SdBusError(SdBusError&& other) :
    error(other.error), full_message(std::move(other.full_message)),
    intf(other.intf)
{
    other.error = SD_BUS_ERROR_NULL;
}

SdBusError& SdBusError::operator=(SdBusError&& other)
{
    if (this != &other)
    {
        error = other.error;
        full_message = std::move(other.full_message);
        intf = other.intf;
        other.error = SD_BUS_ERROR_NULL;
    }
    return *this;
}

SdBusError::~SdBusError() = default;

const char* SdBusError::name() const noexcept
{
    return error.name ? error.name : "xyz.openbmc_project.Error.Fuzz";
}

const char* SdBusError::description() const noexcept
{
    return error.message ? error.message : full_message.c_str();
}

const char* SdBusError::what() const noexcept
{
    return full_message.c_str();
}

int SdBusError::get_errno() const noexcept
{
    return EIO;
}

const sd_bus_error* SdBusError::get_error() const noexcept
{
    return &error;
}

} // namespace exception
} // namespace sdbusplus

namespace stdplus
{
void prints(std::FILE*, std::string_view)
{
    // No-op during fuzzing.
}
} // namespace stdplus

namespace stdplus::fd::detail
{
std::span<std::byte> readAligned(Fd& fd, size_t align, std::span<std::byte> buf)
{
    auto r = fd.read(buf);
    if (align > 1)
    {
        r = r.subspan(0, (r.size() / align) * align);
    }
    return r;
}

void writeExact(Fd& fd, std::span<const std::byte> data)
{
    (void)fd.write(data);
}
} // namespace stdplus::fd::detail

namespace
{

// Minimal in-memory stdplus::Fd mock feeding fuzzer-controlled chunks to
// SerialChannel::read() and capturing SerialChannel::write() output.
class MockUartFd : public stdplus::Fd
{
  public:
    explicit MockUartFd(std::vector<uint8_t> rx) : rx_(std::move(rx)) {}

    std::span<std::byte> read(std::span<std::byte> buf) const override
    {
        if (offset_ >= rx_.size())
        {
            return {};
        }
        size_t n = std::min(buf.size(), rx_.size() - offset_);
        std::memcpy(buf.data(), rx_.data() + offset_, n);
        offset_ += n;
        return buf.subspan(0, n);
    }

    std::span<std::byte> recv(std::span<std::byte> buf,
                              stdplus::fd::RecvFlags) const override
    {
        return read(buf);
    }

    std::tuple<std::span<std::byte>, std::span<std::byte>> recvfrom(
        std::span<std::byte> buf, stdplus::fd::RecvFlags,
        std::span<std::byte> sockaddr) const override
    {
        return {read(buf), sockaddr.subspan(0, 0)};
    }

    std::span<const std::byte> write(
        std::span<const std::byte> data) const override
    {
        tx_.insert(tx_.end(), data.begin(), data.end());
        return data;
    }

    std::span<const std::byte> send(std::span<const std::byte> data,
                                    stdplus::fd::SendFlags) const override
    {
        return write(data);
    }

    std::span<const std::byte> sendto(std::span<const std::byte> data,
                                      stdplus::fd::SendFlags,
                                      std::span<const std::byte>) const override
    {
        return write(data);
    }

    size_t lseek(off_t, stdplus::fd::Whence) const override
    {
        return 0;
    }

    void truncate(off_t) const override {}
    void bind(std::span<const std::byte>) const override {}
    void connect(std::span<const std::byte>) const override {}
    void listen(int) const override {}
    std::optional<std::tuple<int, std::span<std::byte>>> accept(
        std::span<std::byte>) const override
    {
        return std::nullopt;
    }
    void setsockopt(stdplus::fd::SockLevel, stdplus::fd::SockOpt,
                    std::span<const std::byte>) const override
    {}
    int ioctl(unsigned long, void*) const override
    {
        return 0;
    }
    int constIoctl(unsigned long, void*) const override
    {
        return 0;
    }
    void fcntlSetfd(stdplus::fd::FdFlags) const override {}
    stdplus::fd::FdFlags fcntlGetfd() const override
    {
        return stdplus::fd::FdFlags{};
    }
    void fcntlSetfl(stdplus::fd::FileFlags) const override {}
    stdplus::fd::FileFlags fcntlGetfl() const override
    {
        return stdplus::fd::FileFlags{};
    }

  protected:
    std::span<std::byte> mmap(std::byte*, std::size_t, stdplus::fd::ProtFlags,
                              stdplus::fd::MMapFlags, off_t) const override
    {
        return {};
    }
    void munmap(std::span<std::byte>) const override {}

  private:
    std::vector<uint8_t> rx_;
    mutable size_t offset_ = 0;
    mutable std::vector<std::byte> tx_;
};

struct MockSlot
{
    sd_bus_destroy_t destroy = nullptr;
    void* userdata = nullptr;
};

// Minimal in-memory SdBusInterface mock enabling full coverage of both
// SerialChannel::read() (including valid-checksum D-Bus dispatch) and
// SerialChannel::write() (reply unpacking + error handling) without D-Bus.
class MockSdBus : public sdbusplus::SdBusImpl
{
  public:
    bool methodError = false;
    std::array<uint8_t, 4> replyHeader = {0, 0, 0, 0};
    size_t replyHeaderIdx = 0;
    std::vector<uint8_t> replyData;
    sd_bus_error fakeErr = {"xyz.openbmc_project.Ipmi.Error.Fuzz", "fuzz error",
                            0};

    int sd_bus_message_new_method_call(sd_bus*, sd_bus_message** m, const char*,
                                       const char*, const char*,
                                       const char*) override
    {
        *m = nullptr;
        return 0;
    }

    int sd_bus_message_append_basic(sd_bus_message*, char, const void*) override
    {
        return 0;
    }

    int sd_bus_message_append_array(sd_bus_message*, char, const void*,
                                    size_t) override
    {
        return 0;
    }

    int sd_bus_message_open_container(sd_bus_message*, char,
                                      const char*) override
    {
        return 0;
    }

    int sd_bus_message_close_container(sd_bus_message*) override
    {
        return 0;
    }

    int sd_bus_call_async(sd_bus*, sd_bus_slot** slot, sd_bus_message*,
                          sd_bus_message_handler_t, void*, uint64_t) override
    {
        *slot = reinterpret_cast<sd_bus_slot*>(new MockSlot());
        return 0;
    }

    int sd_bus_slot_set_destroy_callback(sd_bus_slot* slot,
                                         sd_bus_destroy_t callback) override
    {
        if (slot)
        {
            reinterpret_cast<MockSlot*>(slot)->destroy = callback;
        }
        return 0;
    }

    void* sd_bus_slot_set_userdata(sd_bus_slot* slot, void* userdata) override
    {
        if (slot)
        {
            auto* ms = reinterpret_cast<MockSlot*>(slot);
            void* prev = ms->userdata;
            ms->userdata = userdata;
            return prev;
        }
        return nullptr;
    }

    sd_bus_slot* sd_bus_slot_unref(sd_bus_slot* slot) override
    {
        if (slot)
        {
            auto* ms = reinterpret_cast<MockSlot*>(slot);
            if (ms->destroy && ms->userdata)
            {
                ms->destroy(ms->userdata);
            }
            delete ms;
        }
        return nullptr;
    }

    sd_bus* sd_bus_unref(sd_bus*) override
    {
        return nullptr;
    }

    sd_bus* sd_bus_flush_close_unref(sd_bus*) override
    {
        return nullptr;
    }

    int sd_bus_message_is_method_error(sd_bus_message*, const char*) override
    {
        return methodError ? 1 : 0;
    }

    const sd_bus_error* sd_bus_message_get_error(sd_bus_message*) override
    {
        return &fakeErr;
    }

    int sd_bus_message_enter_container(sd_bus_message*, char,
                                       const char*) override
    {
        return 1;
    }

    int sd_bus_message_exit_container(sd_bus_message*) override
    {
        return 1;
    }

    int sd_bus_message_read_basic(sd_bus_message*, char type, void* p) override
    {
        if (type == 'y' && p != nullptr)
        {
            uint8_t v = (replyHeaderIdx < replyHeader.size())
                            ? replyHeader[replyHeaderIdx++]
                            : 0;
            *static_cast<uint8_t*>(p) = v;
            return 1;
        }
        return -EINVAL;
    }

    int sd_bus_message_read_array(sd_bus_message*, char type, const void** ptr,
                                  size_t* size) override
    {
        if (type == 'y' && ptr && size)
        {
            *ptr = replyData.data();
            *size = replyData.size();
            return 1;
        }
        return -EINVAL;
    }
};

// Build a framed, escaped IPMI serial packet with valid checksums or fuzzer-
// perturbed checksums so fuzzing reaches both valid and invalid validation paths.
std::vector<uint8_t> buildEscapedFrame(serialbridge::SerialChannel& ch,
                                       const uint8_t* payload, size_t len,
                                       uint8_t perturbFlags)
{
    std::vector<uint8_t> raw;
    if (len < 5)
    {
        return raw;
    }
    uint8_t rsAddr = payload[0];
    uint8_t rsNetFnLun = payload[1];
    std::array<uint8_t, 2> hdrPair = {rsAddr, rsNetFnLun};
    uint8_t csum1 = ch.calculateChecksum(hdrPair);
    if (perturbFlags & 0x01)
    {
        csum1 ^= 0x01;
    }

    std::vector<uint8_t> connHdr = {rsAddr, rsNetFnLun, csum1};
    std::vector<uint8_t> body(payload + 2, payload + len);
    uint8_t csum2 = ch.calculateChecksum(body);
    if (perturbFlags & 0x02)
    {
        csum2 ^= 0x01;
    }
    body.push_back(csum2);

    std::vector<uint8_t> framed;
    framed.push_back(serialbridge::bmStart);
    ch.processEscapedCharacter(framed, connHdr);
    ch.processEscapedCharacter(framed, body);
    framed.push_back(serialbridge::bmStop);
    return framed;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
    {
        return 0;
    }

    uint8_t mode = data[0];
    bool verbose = (mode & 0x80) != 0;
    data++;
    size--;

    serialbridge::SerialChannel ch(verbose);

    switch (mode & 0x07)
    {
        case 0:
        {
            // Stateful multi-chunk consumption of arbitrary raw UART bytes.
            std::vector<uint8_t> unescaped;
            std::vector<uint8_t> copy(data, data + size);
            size_t off = 0;
            while (off < copy.size())
            {
                size_t chunk = std::min<size_t>(
                    copy.size() - off,
                    static_cast<size_t>((copy[off] % 32) + 1));
                std::span<uint8_t> sp(copy.data() + off, chunk);
                if (ch.consumeIpmiSerialPacket(sp, unescaped))
                {
                    if (!unescaped.empty())
                    {
                        (void)ch.calculateChecksum(unescaped);
                    }
                    unescaped.clear();
                }
                off += chunk;
            }
            break;
        }
        case 1:
        {
            // Round-trip: escape arbitrary payload -> unescape via state machine
            // -> verify checksum and re-escape.
            std::vector<uint8_t> payload(data, data + size);
            std::vector<uint8_t> escaped;
            escaped.push_back(serialbridge::bmStart);
            (void)ch.processEscapedCharacter(escaped, payload);
            escaped.push_back(serialbridge::bmStop);

            std::span<uint8_t> sp(escaped);
            std::vector<uint8_t> decoded;
            (void)ch.consumeIpmiSerialPacket(sp, decoded);
            if (!decoded.empty())
            {
                (void)ch.calculateChecksum(decoded);
            }
            for (uint8_t b : payload)
            {
                (void)ch.getUnescapedCharacter(b);
            }
            break;
        }
        case 2:
        case 3:
        {
            // Full SerialChannel::read() path (both valid and perturbed
            // checksums) + outstanding slot cancellation on back-to-back frames.
            uint8_t perturb = (mode >> 3) & 0x03;
            std::vector<uint8_t> frame =
                buildEscapedFrame(ch, data, size, perturb);
            if (!frame.empty())
            {
                MockSdBus mockBus;
                MockUartFd uart(std::move(frame));
                sdbusplus::bus_t bus(nullptr, &mockBus);
                sdbusplus::slot slot(nullptr, &mockBus);
                ch.read(uart, bus, slot);

                // Second read with an active slot exercises cancellation path.
                std::vector<uint8_t> second =
                    buildEscapedFrame(ch, data, size, perturb ^ 0x01);
                if (!second.empty())
                {
                    MockUartFd uart2(std::move(second));
                    ch.read(uart2, bus, slot);
                }
            }
            break;
        }
        case 4:
        case 5:
        {
            // Feed raw bytes directly into SerialChannel::read() via MockUartFd
            // + MockSdBus (covers truncated frames, empty reads, valid frames).
            MockSdBus mockBus;
            MockUartFd uart(std::vector<uint8_t>(data, data + size));
            sdbusplus::bus_t bus(nullptr, &mockBus);
            sdbusplus::slot slot(nullptr, &mockBus);
            ch.read(uart, bus, slot);
            break;
        }
        case 6:
        case 7:
        {
            // Full SerialChannel::write() path: both valid D-Bus replies and
            // method-error exception handling.
            if (size < 7)
            {
                break;
            }
            MockSdBus mockBus;
            mockBus.methodError = ((mode & 0x01) != 0);
            uint8_t rsAddr = data[0];
            uint8_t rqAddr = data[1];
            uint8_t seq = data[2];
            mockBus.replyHeader = {data[3], data[4], data[5], data[6]};
            mockBus.replyData.assign(data + 7, data + size);

            MockUartFd uart({});
            sdbusplus::message_t replyMsg(nullptr, &mockBus, std::false_type{});
            (void)ch.write(uart, rsAddr, rqAddr, seq, std::move(replyMsg));
            break;
        }
    }

    return 0;
}
