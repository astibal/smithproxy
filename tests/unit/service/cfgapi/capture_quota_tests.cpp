#include <gtest/gtest.h>

#include <service/cfgapi/capture_quota.hpp>

TEST(CaptureQuota, ConvertsSupportedValuesToBytes) {
    EXPECT_EQ(cfgapi_detail::capture_quota_bytes(0), 0);
    EXPECT_EQ(cfgapi_detail::capture_quota_bytes(512), 512LL * 1024LL * 1024LL);
    EXPECT_TRUE(cfgapi_detail::capture_quota_bytes(
                    cfgapi_detail::maximum_capture_quota_mib)
                    .has_value());
}

TEST(CaptureQuota, RejectsValuesThatCannotFitTheRuntimeCounter) {
    EXPECT_FALSE(cfgapi_detail::capture_quota_bytes(-1).has_value());
    EXPECT_FALSE(cfgapi_detail::capture_quota_bytes(
                     cfgapi_detail::maximum_capture_quota_mib + 1)
                     .has_value());
}

TEST(CaptureQuota, ConvertsRuntimeBytesBackToMiB) {
    EXPECT_EQ(cfgapi_detail::capture_quota_mib(512LL * 1024LL * 1024LL), 512);
}
