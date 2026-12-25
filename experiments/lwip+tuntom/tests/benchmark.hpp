#pragma once

#include <algorithm>
#include <chrono>
#include <iostream>
#include <string>
#include <sys/resource.h>
#include <cstdlib>
#include <stdexcept>
#include <vector>

namespace demo {

// Measure a warm, persistent connection. Every sample includes validation
// of the returned bytes. Sorting and reporting happen after the loop.
template<class RoundTrip>
void benchmark(const char* route, RoundTrip round_trip) {

    using Clock = std::chrono::steady_clock;
    constexpr unsigned samples = 10000;
    std::vector<double> us;
    us.reserve(samples);

    for(unsigned i = 0; i < 500; ++i) round_trip();

    for(unsigned i = 0; i < samples; ++i) {
        const auto start = Clock::now();
        round_trip();
        const std::chrono::duration<double, std::micro> elapsed = Clock::now() - start;
        us.push_back(elapsed.count());
    }

    std::sort(us.begin(), us.end());
    std::cout << "route=" << route << " payload=4+4 samples=" << samples
              << " us p50=" << us[4999] << " p95=" << us[9499]
              << " p99=" << us[9899] << " max=" << us.back() << '\n';
}

// Account for both peers and the proxy, excluding setup and warmup.
inline rusage usage() {

    rusage result{};
    if(getrusage(RUSAGE_SELF, &result)) throw std::runtime_error("getrusage");
    return result;
}

inline double seconds(timeval value) {
    return value.tv_sec + value.tv_usec * 1e-6;
}

// One-way transfer, no application reply. Check each block at the sink.
template<class Link>
void throughput(const char* route, Link& link) {

    using Clock = std::chrono::steady_clock;
    constexpr unsigned blocks = 16384;
    std::string bytes(1400, 'x');
    for(unsigned i = 0; i < 512; ++i) link.stream(bytes);

    const auto before = usage();
    const auto start = Clock::now();

    for(unsigned i = 0; i < blocks; ++i) {
        bytes[0] = static_cast<char>(i);
        bytes[1] = static_cast<char>(i >> 8);
        link.stream(bytes);
    }

    const std::chrono::duration<double> elapsed = Clock::now() - start;
    const auto after = usage();
    const auto user = seconds(after.ru_utime) - seconds(before.ru_utime);
    const auto kernel = seconds(after.ru_stime) - seconds(before.ru_stime);
    const auto size = blocks * bytes.size();
    std::cout << "route=" << route << " bytes=" << size << " seconds=" << elapsed.count()
              << " user=" << user << " kernel=" << kernel
              << " mode=" << (std::getenv("VTCP_RAW_CONTROL") ? "raw" : "V5")
              << " Mbit/s=" << size * 8e-6 / elapsed.count() << '\n';
}

}
