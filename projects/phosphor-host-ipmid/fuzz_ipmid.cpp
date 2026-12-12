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

#ifndef FUZZING
#define FUZZING
#endif

#include <ipmid/api-types.hpp>
#include <ipmid/message.hpp>
#include <ipmid/types.hpp>
#include <sdbusplus/asio/connection.hpp>
#include <sdbusplus/sdbus.hpp>
#include <systemd/sd-bus.h>

#include <boost/asio/bind_cancellation_slot.hpp>
#include <boost/asio/cancellation_signal.hpp>
#include <boost/asio/detached.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>
#include <boost/asio/thread_pool.hpp>

#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include <chrono>
#include <cstdint>
#include <cstring>
#include <functional>
#include <future>
#include <memory>
#include <utility>

// ipmid-new.cpp defines both the static IPMI handler dispatch tables
// (handlerMap, groupHandlerMap, oemHandlerMap, filterList) and the daemon
// main() function. Renaming main via a macro allows this fuzz target to
// include ipmid-new.cpp and link against $LIB_FUZZING_ENGINE without
// modifying upstream source files.
#define main ipmid_unused_main
#include "ipmid-new.cpp"
#undef main

// Upstream OpenBMC loads IPMI provider shared libraries at runtime via dlopen()
// in main(), after ipmi::handlerMap is already constructed. When linking
// handler translation units statically into a fuzz target, their
// __attribute__((constructor)) functions can execute before ipmi::handlerMap is
// constructed, causing static-initialization-order crashes.
//
// This target compiles handler sources with -Dconstructor=used and explicitly
// invokes the registration functions in LLVMFuzzerInitialize after all global
// maps and the hermetic sd_bus connection are initialized.
void registerNetFnAppFunctions();
void registerNetFnChassisFunctions();
void registerNetFnDcmiFunctions();
void registerNetFnGlobalFunctions();
void registerNetFnGroupExtFunctions();
void registerNetfnRedfishHostInterfaceFunctions();
void registerNetfnSBMRFunctions();
void registerNetFnSenFunctions();
void registerNetFnStorageFunctions();
void registerNetFnTransportFunctions();
void registerArmNetFnAppFunctions();
void registerBiosConfigCommands();
void registerBootstrapCredentialsOemCommands();
void registerSbmrOemCommands();
namespace ipmi
{
void registerChannelFunctions();
void registerUserIpmiFunctions();
} // namespace ipmi

// Stub out phosphor-logging D-Bus commit calls so handlers can log errors
// without linking against libphosphor_logging.a / libphosphor_dbus.a.
namespace phosphor::logging::details
{
uint32_t commit(const char* /*name*/)
{
    return 0;
}
} // namespace phosphor::logging::details

#if defined(BOOST_USE_UCONTEXT)
// ASan builds compile this target with BOOST_USE_ASAN and BOOST_USE_UCONTEXT
// so Boost.Context notifies the ASan fiber-switching runtime on coroutine stack
// switches. System libboost_context.a is built with the default fcontext
// backend and omits these out-of-line thread-local definitions from fiber.cpp.
namespace boost::context::detail
{
thread_local fiber_activation_record* fib_current_rec;
thread_local static std::size_t fib_counter;

fiber_activation_record_initializer::
    fiber_activation_record_initializer() noexcept
{
    if (0 == fib_counter++)
    {
        fib_current_rec = new fiber_activation_record();
    }
}

fiber_activation_record_initializer::~fiber_activation_record_initializer()
{
    if (0 == --fib_counter)
    {
        delete fib_current_rec;
    }
}

fiber_activation_record*& fiber_activation_record::current() noexcept
{
    thread_local static fiber_activation_record_initializer initializer;
    return fib_current_rec;
}
} // namespace boost::context::detail
#endif // defined(BOOST_USE_UCONTEXT)

namespace
{

sd_bus* bus_connection = nullptr;
std::shared_ptr<boost::asio::io_context> io
    __attribute__((init_priority(101))) = nullptr;
std::shared_ptr<sdbusplus::asio::connection> sdbusp
    __attribute__((init_priority(101))) = nullptr;
int fallback_sv[2] = {-1, -1};

// Intercept sd_bus_get_unique_name via sdbusplus::sdbus_impl's C++ vtable so
// sdbusplus::bus::bus initialization succeeds over a hermetic socketpair
// without a live dbus-daemon or duplicate C symbol collisions.
class FuzzSdBusImpl final : public sdbusplus::SdBusImpl
{
  public:
    int sd_bus_get_unique_name(sd_bus* /*bus*/, const char** unique) override
    {
        if (unique != nullptr)
        {
            *unique = ":1.0";
        }
        return 0;
    }

    int sd_bus_call(sd_bus* bus, sd_bus_message* m, uint64_t /*usec*/,
                    sd_bus_error* ret_error, sd_bus_message** reply) override
    {
        return ::sd_bus_call(bus, m, 1, ret_error, reply);
    }

    int sd_bus_call_async(sd_bus* bus, sd_bus_slot** slot, sd_bus_message* m,
                          sd_bus_message_handler_t callback, void* userdata,
                          uint64_t /*usec*/) override
    {
        return ::sd_bus_call_async(bus, slot, m, callback, userdata, 1);
    }
};
static_assert(sizeof(FuzzSdBusImpl) == sizeof(sdbusplus::SdBusImpl));

void drainBusSocket()
{
    if (fallback_sv[1] >= 0)
    {
        char drain_buf[4096];
        while (recv(fallback_sv[1], drain_buf, sizeof(drain_buf),
                    MSG_DONTWAIT) > 0)
        {}
    }
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int* argc, char*** argv)
{
    (void)argc;
    (void)argv;
    if (sdbusp != nullptr)
    {
        return 0;
    }

    // Best-effort runtime directories used by channel/user management caches.
    (void)mkdir("/var/lib/ipmi", 0755);
    (void)mkdir("/run/ipmi", 0755);

    new (&sdbusplus::sdbus_impl) FuzzSdBusImpl();

    // Back sd_bus with a non-blocking AF_UNIX socketpair and complete a
    // synthetic SASL handshake so outbound D-Bus calls serialize hermetically
    // and time out in 1 microsecond without a running dbus-daemon.
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0,
                   fallback_sv) == 0)
    {
        sd_bus_new(&bus_connection);
        sd_bus_set_fd(bus_connection, fallback_sv[0], fallback_sv[0]);
        sd_bus_set_method_call_timeout(bus_connection, 1);
        sd_bus_start(bus_connection);
        static constexpr char kSaslReply[] =
            "DATA\r\nOK 0123456789abcdef0123456789abcdef\r\nAGREE_UNIX_FD\r\n";
        (void)send(fallback_sv[1], kSaslReply, sizeof(kSaslReply) - 1,
                   MSG_DONTWAIT);
        sd_bus_process(bus_connection, nullptr);
        drainBusSocket();
    }

    bus = bus_connection;
    io = std::make_shared<boost::asio::io_context>();
    setIoContext(io);
    sdbusp = std::make_shared<sdbusplus::asio::connection>(*io, bus_connection);
    setSdBus(sdbusp);

    auto safeRegister = [](auto fn) {
        try
        {
            fn();
        }
        catch (...)
        {}
    };

    safeRegister(registerNetFnAppFunctions);
    safeRegister(registerNetFnChassisFunctions);
    safeRegister(registerNetFnDcmiFunctions);
    safeRegister(registerNetFnGlobalFunctions);
    safeRegister(registerNetFnGroupExtFunctions);
    safeRegister(registerNetfnRedfishHostInterfaceFunctions);
    safeRegister(registerNetfnSBMRFunctions);
    safeRegister(registerNetFnSenFunctions);
    safeRegister(registerNetFnStorageFunctions);
    safeRegister(registerNetFnTransportFunctions);
    safeRegister(registerArmNetFnAppFunctions);
    safeRegister(registerBiosConfigCommands);
    safeRegister(registerBootstrapCredentialsOemCommands);
    safeRegister(registerSbmrOemCommands);
    safeRegister(ipmi::registerChannelFunctions);
    safeRegister(ipmi::registerUserIpmiFunctions);

    drainBusSocket();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 24)
    {
        return 0;
    }

    static const int initialized = []() {
        int argc = 0;
        char** argv = nullptr;
        return LLVMFuzzerInitialize(&argc, &argv);
    }();
    (void)initialized;

    // Re-apply vtable override in case sdbusplus::sdbus_impl's static
    // constructor ran after an early initialization call.
    new (&sdbusplus::sdbus_impl) FuzzSdBusImpl();

    auto result_promise = std::make_shared<std::promise<int>>();
    std::future<int> result_future = result_promise->get_future();

    boost::asio::cancellation_signal cancel;

    boost::asio::spawn(
        *io,
        [=](boost::asio::yield_context yield) {
            try
            {
                unsigned char seq = data[0];
                unsigned char netFn = data[1];
                unsigned char lun = data[2];
                unsigned char cmd = data[3];
                int channel = 0;
                int userId = 0;
                uint32_t sessionId = 0;
                int rqSa = 0;
                int hostIdx = 0;
                std::memcpy(&channel, &data[4], sizeof(channel));
                std::memcpy(&userId, &data[8], sizeof(userId));
                std::memcpy(&sessionId, &data[12], sizeof(sessionId));
                std::memcpy(&rqSa, &data[16], sizeof(rqSa));
                std::memcpy(&hostIdx, &data[20], sizeof(hostIdx));

                // Map seq == 0 (default corpus header) to Oem privilege so all
                // handlers are reachable, while non-zero values also exercise
                // privilege-dependent branches.
                ipmi::Privilege priv =
                    (seq == 0) ? ipmi::Privilege::Oem
                               : static_cast<ipmi::Privilege>(seq % 6);

                const uint8_t* payload_data = data + 24;
                size_t payload_size = size - 24;

                ipmi::SecureBuffer secure_data(payload_data,
                                               payload_data + payload_size);
                auto ctx = std::make_shared<ipmi::Context>(
                    sdbusp, netFn, lun, cmd, channel, userId, sessionId, priv,
                    rqSa, hostIdx, yield);

                auto request = std::make_shared<ipmi::message::Request>(
                    ctx, std::move(secure_data));

                ipmi::message::Response::ptr response =
                    ipmi::executeIpmiCommand(request);
                (void)response;
            }
            catch (...)
            {}
            result_promise->set_value(0);
        },
        boost::asio::bind_cancellation_slot(cancel.slot(),
                                            boost::asio::detached));

    if (io->stopped())
    {
        io->restart();
    }
    try
    {
        io->poll();
    }
    catch (...)
    {}
    drainBusSocket();

    if (result_future.wait_for(std::chrono::milliseconds(0)) !=
        std::future_status::ready)
    {
        // Unwind any coroutine suspended on an async sd_bus call (configured
        // with a 1us timeout) so no coroutine outlives this fuzz iteration.
        cancel.emit(boost::asio::cancellation_type::all);
        for (int i = 0;
             i < 16 && result_future.wait_for(std::chrono::milliseconds(0)) !=
                           std::future_status::ready;
             ++i)
        {
            usleep(2);
            if (bus_connection != nullptr)
            {
                sd_bus_process(bus_connection, nullptr);
            }
            if (io->stopped())
            {
                io->restart();
            }
            try
            {
                io->poll();
            }
            catch (...)
            {}
            drainBusSocket();
        }
    }

    return 0;
}
