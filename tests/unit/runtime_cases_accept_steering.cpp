#include "../support/runtime_fixture.hpp"

#include <pthread.h>
#include <sched.h>

namespace {

std::vector<int> process_cpus() {
    cpu_set_t set;
    CPU_ZERO(&set);
    std::vector<int> cpus;
    if (::sched_getaffinity(0, sizeof(set), &set) != 0) return cpus;
    for (int cpu = 0; cpu < CPU_SETSIZE; ++cpu) {
        if (CPU_ISSET(cpu, &set)) cpus.push_back(cpu);
    }
    return cpus;
}

// Connects from `cpu`: loopback handles the SYN on the sender's CPU, as a NIC
// queue interrupting that CPU would.
bool connect_from_cpu(int cpu, std::uint16_t port, int count) {
    bool ok = false;
    std::thread([&] {
        cpu_set_t set;
        CPU_ZERO(&set);
        CPU_SET(static_cast<std::size_t>(cpu), &set);
        if (::pthread_setaffinity_np(::pthread_self(), sizeof(set), &set) != 0) return;
        for (int i = 0; i < count; ++i) {
            const mtdd::io::UniqueFd fd(connect_loopback(port));
            if (!fd.valid()) return;
        }
        ok = true;
    }).join();
    return ok;
}

}  // namespace

TEST(AcceptSteering, ConnectionsGoToTheReactorPinnedToTheirCpu) {
    const auto cpus = process_cpus();
    if (cpus.size() < 4) GTEST_SKIP() << "needs four CPUs";
    // Descending order: a reactor's index differs from the order of its CPU.
    const std::vector<int> pinned{cpus[3], cpus[2], cpus[1], cpus[0]};
    Daemon daemon(1, false, [&](mtdd::Config& config) {
        config.workers = 4;
        config.accept_steering = mtdd::AcceptSteering::cpu;
        for (const int cpu : pinned) {
            config.worker_cpus += (config.worker_cpus.empty() ? "" : ",") + std::to_string(cpu);
        }
    });
    // run() attaches the program after the port is already open.
    ASSERT_TRUE(wait_for([&] {
        const auto before = daemon.accepted_per_worker()[2];
        if (!connect_from_cpu(pinned[2], daemon.port(), 8)) return false;
        std::this_thread::sleep_for(50ms);
        return daemon.accepted_per_worker()[2] == before + 8;
    }, 5s));
    for (std::size_t index = 0; index < pinned.size(); ++index) {
        const auto before = daemon.accepted_per_worker();
        ASSERT_TRUE(connect_from_cpu(pinned[index], daemon.port(), 20));
        ASSERT_TRUE(wait_for([&] { return daemon.accepted_per_worker()[index] >= before[index] + 20; }, 3s))
            << "reactor " << index;
        for (std::size_t other = 0; other < pinned.size(); ++other) {
            if (other == index) continue;
            EXPECT_EQ(daemon.accepted_per_worker()[other], before[other]) << other;
        }
    }
}

TEST(AcceptSteering, UnpinnedReactorsKeepServingByHash) {
    const auto cpus = process_cpus();
    Daemon daemon(1, false, [&](mtdd::Config& config) {
        config.workers = static_cast<std::uint32_t>(cpus.size() + 1);  // too many to pin
        config.global_buffer_bytes = std::size_t{1} << 30;
        config.accept_steering = mtdd::AcceptSteering::cpu;
    });
    ASSERT_TRUE(daemon.services.add_user("alice", std::string(kSecretHex)));
    TestClient client(daemon.port(), secret_bytes());
    EXPECT_TRUE(client.send_hello());
}
