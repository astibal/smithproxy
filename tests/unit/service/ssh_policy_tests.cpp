#include <service/cli/ssh_policy.hpp>
#include <gtest/gtest.h>

using namespace sx::comm::cli;
using namespace std::chrono_literals;

TEST(SshAdmission, FifthFailureBansAndExpiryResetsWithoutExtension) {
    SshAdmission guard;
    const auto now = SshClock::time_point{} + 1h;
    ASSERT_TRUE(guard.admit("127.0.0.1", now));
    for(int i=0; i<4; ++i) guard.fail("127.0.0.1", now + i*1s);
    EXPECT_FALSE(guard.blocked("127.0.0.1", now+4s));
    guard.fail("127.0.0.1", now+4s);
    EXPECT_TRUE(guard.blocked("127.0.0.1", now+183s));
    EXPECT_FALSE(guard.admit("127.0.0.1", now+183s));
    guard.fail("127.0.0.1", now+183s);
    guard.ban("127.0.0.1", now+183s);
    EXPECT_FALSE(guard.blocked("127.0.0.1", now+184s));
    guard.fail("127.0.0.1", now+184s);
    EXPECT_FALSE(guard.blocked("127.0.0.1", now+184s));
}

TEST(SshAdmission, SlidingWindowAndListenerIsolation) {
    SshAdmission first, second;
    const auto now = SshClock::time_point{} + 1h;
    ASSERT_TRUE(first.admit("peer", now));
    for(int i=0; i<4; ++i) first.fail("peer", now+i*1s);
    first.fail("peer", now+180s);
    EXPECT_FALSE(first.blocked("peer", now+180s));
    first.ban("peer", now+180s);
    EXPECT_TRUE(first.blocked("peer", now+180s));
    EXPECT_TRUE(second.admit("peer", now+180s));
}

TEST(SshAdmission, CapacityNeverEvictsActiveBans) {
    SshAdmission guard;
    const auto now = SshClock::time_point{} + 1h;
    for(std::size_t i=0; i<SshAdmission::capacity; ++i) {
        auto ip=std::to_string(i);
        ASSERT_TRUE(guard.admit(ip, now)); guard.ban(ip, now); guard.release(ip);
    }
    EXPECT_FALSE(guard.admit("new", now+1s));
    EXPECT_TRUE(guard.blocked("0", now+1s));
    EXPECT_TRUE(guard.admit("new", now+180s));
}

TEST(SshAdmission, SnapshotReportsBansCountersAndObserverReason) {
    std::string observed_address;
    std::string observed_reason;
    SshAdmission guard([&](std::string_view address, std::string_view reason) {
        observed_address = address;
        observed_reason = reason;
    });
    const auto now = SshClock::time_point{} + 1h;
    ASSERT_TRUE(guard.admit("192.0.2.1", now));
    guard.terminal_violation("192.0.2.1", now + 1s);
    EXPECT_FALSE(guard.admit("192.0.2.1", now + 2s));

    const auto state = guard.snapshot(now + 2s);
    ASSERT_EQ(state.bans.size(), 1u);
    EXPECT_EQ(state.bans.front().address, "192.0.2.1");
    EXPECT_EQ(state.bans.front().remaining, 179s);
    EXPECT_EQ(state.active_sessions, 1u);
    EXPECT_EQ(state.bans_started, 1u);
    EXPECT_EQ(state.banned_rejections, 1u);
    EXPECT_EQ(state.terminal_violations, 1u);
    EXPECT_EQ(observed_address, "192.0.2.1");
    EXPECT_EQ(observed_reason, "invalid terminal input");
}

TEST(SshInput, FragmentedEscapeIsHeldUntilValidated) {
    SshInputFilter filter;
    std::string out;
    const auto now=SshClock::time_point{}+1h;
    ASSERT_TRUE(filter.append("help\033",out,now)); EXPECT_EQ(out,"help");
    ASSERT_TRUE(filter.append("[",out,now+1ms)); EXPECT_EQ(out,"help");
    ASSERT_TRUE(filter.append("A",out,now+2ms)); EXPECT_EQ(out,"help\033[A");
    EXPECT_FALSE(filter.pending());
}

TEST(SshInput, AcceptsStandardModifiedArrowSequences) {
    for(char modifier = '2'; modifier <= '8'; ++modifier) {
        for(char arrow = 'A'; arrow <= 'D'; ++arrow) {
            SshInputFilter filter;
            std::string output;
            const std::string sequence = std::string("\033[1;") + modifier + arrow;
            EXPECT_TRUE(filter.append(sequence, output, SshClock::now())) << sequence;
            EXPECT_EQ(output, sequence);
            EXPECT_FALSE(filter.pending());
        }
    }
}

TEST(SshInput, ExhaustiveByteAllowlist) {
    for(unsigned i=0; i<256; ++i) {
        SshInputFilter filter; std::string out; char byte=static_cast<char>(i);
        const bool allowed=(i>=32&&i<=126)||i==1||i==3||i==4||i==5||i==8||i==9||i==10||i==13||i==21||i==27||i==127;
        EXPECT_EQ(filter.append(std::string_view(&byte,1),out,SshClock::now()),allowed) << i;
    }
}

TEST(SshInput, RejectsInvalidAndExpiredEscape) {
    SshInputFilter invalid, expired;
    std::string out;
    const auto now=SshClock::time_point{}+1h;
    EXPECT_FALSE(invalid.append("\033]52;clipboard",out,now));
    EXPECT_TRUE(out.empty());
    SshInputFilter unknown;
    EXPECT_FALSE(unknown.append("\033[1;9D",out,now));
    ASSERT_TRUE(expired.append("\033[",out,now));
    EXPECT_TRUE(expired.expired(now+2s));
    EXPECT_FALSE(expired.append("A",out,now+2s));
}

TEST(SshInput, LoginValidationUsesExplicitLength) {
    EXPECT_TRUE(printable_login("",128));
    EXPECT_TRUE(printable_login("user name",128));
    EXPECT_FALSE(printable_login(std::string_view("a\0b",3),128));
    EXPECT_FALSE(printable_login("\x7f",128));
    EXPECT_FALSE(printable_login(std::string(129,'x'),128));
}
