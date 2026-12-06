#include <gtest/gtest.h>

#include <utils/fd_io.hpp>

#include <algorithm>
#include <cerrno>
#include <string>
#include <string_view>
#include <vector>

namespace {

std::string captured_bytes;
std::vector<ssize_t> scripted_results;
std::size_t scripted_result_index = 0;

ssize_t scripted_write(const int, const void* data, const std::size_t size) {
    if(scripted_result_index >= scripted_results.size()) {
        captured_bytes.append(static_cast<const char*>(data), size);
        return static_cast<ssize_t>(size);
    }

    const auto result = scripted_results[scripted_result_index++];
    if(result < 0) {
        errno = static_cast<int>(-result);
        return -1;
    }
    const auto count = std::min(size, static_cast<std::size_t>(result));
    captured_bytes.append(static_cast<const char*>(data), count);
    return static_cast<ssize_t>(count);
}

class FdIoTest : public ::testing::Test {
protected:
    void SetUp() override {
        captured_bytes.clear();
        scripted_results.clear();
        scripted_result_index = 0;
    }
};

TEST_F(FdIoTest, ContinuesAfterShortWrites) {
    scripted_results = {2, 1};

    EXPECT_TRUE(sx::io::write_all(7, "abcdef", scripted_write));
    EXPECT_EQ(captured_bytes, "abcdef");
}

TEST_F(FdIoTest, RetriesInterruptedWrites) {
    scripted_results = {-EINTR};

    EXPECT_TRUE(sx::io::write_all(7, "message", scripted_write));
    EXPECT_EQ(captured_bytes, "message");
}

TEST_F(FdIoTest, RejectsWriteWithoutProgress) {
    scripted_results = {0};

    EXPECT_FALSE(sx::io::write_all(7, "message", scripted_write));
    EXPECT_TRUE(captured_bytes.empty());
}

TEST_F(FdIoTest, ReportsHardWriteErrors) {
    scripted_results = {-EIO};

    EXPECT_FALSE(sx::io::write_all(7, "message", scripted_write));
    EXPECT_TRUE(captured_bytes.empty());
}

} // namespace
