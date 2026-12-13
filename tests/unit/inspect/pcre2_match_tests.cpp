#include <gtest/gtest.h>

#include <inspect/pcre2_match.hpp>
#include <signature.hpp>

#include <random>
#include <string>
#include <vector>

namespace {

TEST(Pcre2Match, ReturnsWholeLeftmostMatch) {
    std::string expression = "[a-z]+=[0-9]+";
    sx::inspect::Pcre2Match matcher(expression);
    std::string subject = "-- name=42; next=7";

    EXPECT_EQ(range(3, 7), matcher.search_function(expression, subject));
}

TEST(Pcre2Match, MatchesBinarySubject) {
    std::string expression = "A\\x00B";
    sx::inspect::Pcre2Match matcher(expression);
    std::string subject("xA\0By", 5);

    EXPECT_EQ(range(1, 3), matcher.search_function(expression, subject));
}

TEST(Pcre2Match, UsesAnyCrLfNewlineSemantics) {
    std::string expression = "a.b";
    sx::inspect::Pcre2Match matcher(expression);
    std::string carriage_return = "a\rb";
    std::string line_feed = "a\nb";
    std::string ordinary = "a b";

    EXPECT_EQ(NULLRANGE,
              matcher.search_function(expression, carriage_return));
    EXPECT_EQ(NULLRANGE, matcher.search_function(expression, line_feed));
    EXPECT_EQ(range(0, 3), matcher.search_function(expression, ordinary));
}

TEST(Pcre2Match, RejectsInvalidExpressionWithOffset) {
    std::string expression = "prefix([";

    try {
        sx::inspect::Pcre2Match matcher(expression);
        FAIL() << "invalid expression was accepted";
    } catch(sx::inspect::Pcre2CompileError const& error) {
        EXPECT_GT(error.error_code(), 0);
        EXPECT_GE(error.error_offset(), 6U);
        EXPECT_NE(std::string::npos,
                  std::string(error.what()).find("offset"));
    }
}

TEST(Pcre2Match, StopsPathologicalBacktracking) {
    std::string expression = "^(a+)+$";
    sx::inspect::Pcre2Match matcher(expression);
    std::string subject(8192, 'a');
    subject.push_back('!');

    EXPECT_THROW(matcher.search_function(expression, subject), sx::inspect::Pcre2RuntimeError);
    EXPECT_EQ(1U, matcher.match_errors());
    EXPECT_EQ(1U, matcher.error_stats().limit_hits);
}

TEST(Pcre2Match, AppliesConfiguredMatchLimit) {
    std::string expression = "^(a+)+$";
    sx::inspect::Pcre2Limits limits;
    limits.match_limit = 10;
    sx::inspect::Pcre2Match matcher(expression, limits);
    std::string subject(128, 'a');
    subject.push_back('!');

    EXPECT_THROW(matcher.search_function(expression, subject), sx::inspect::Pcre2RuntimeError);
    EXPECT_EQ(1U, matcher.match_errors());
    EXPECT_EQ(1U, matcher.error_stats().limit_hits);
}

TEST(Pcre2Match, PreservesConfiguredSignatureSyntax) {
    struct MatchCase {
        const char* expression;
        const char* subject;
    };
    MatchCase const cases[] = {
        {"^STARTTLS", "STARTTLS\r\n"},
        {". STARTTLS\\r\\n", "a STARTTLS\r\n"},
        {"^2[0-5]0 [^\\r\\n]*\\r\\n", "220 Ready\r\n"},
        {"(=[^&]*%[89A-Fa-f][0-9A-Fa-f])", "x=%8F"},
        {"^[^ ]+ [^ ]+ HTTP/1.[01]\\r\\n", "GET / HTTP/1.1\r\n"},
        {"(login|user(name)?)[^&]{0,32}=", "username="},
    };

    for(auto const& test : cases) {
        std::string expression = test.expression;
        sx::inspect::Pcre2Match matcher(expression);
        std::string subject = test.subject;

        EXPECT_NE(NULLRANGE, matcher.search_function(expression, subject))
            << expression;
    }
}

TEST(Pcre2Match, CompilesSupportedConfigurationExpressions) {
    char const* expressions[] = {
        "^STARTTLS",
        "^2[0-5]0 ",
        ". STARTTLS\\r\\n",
        ". OK",
        "^STLS\\r\\n",
        "^[+]OK",
        "^AUTH TLS\\r\\n",
        "^[2][0-9][0-9] AUTH",
        "^<starttls [^>/]+xmpp-tls[^>/]/>",
        "^<proceed [^>/]+xmpp-tls[^>/]/>",
        "^CONNECT [^ ]+:443[^\\r]*\\r\\n",
        "^HTTP/1.[01] 2[0-9][0-9][^r]*\\r\\n",
        "^(GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS|TRACE) +([^ \\r\\n]+)",
        "PRI +\\* +HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n",
        "^POST +([^ \\r\\n]+)",
        "HTTP/1.[01] +([1-5][0-9][0-9]) ",
        "Set-Cookie: ?([^\\r\\n]+)",
        "Cookie: ?([^\\r\\n]+)",
        "^(GET|POST) +/dns-query\\?",
        "Transfer-Encoding: +[Cc]hunked\\r\\n\\r\\n *0000000000000000..",
        "(?:&?username=[^&]*[^\\r\\n]*&credential=[^&]*)|"
        "(?:&?credential=[^&]*[^\\r\\n]*&username=[^&]*)",
        "(=[^&]*%[89A-Fa-f][0-9A-Fa-f])",
        u8"(=[^&]*[¡-￿])",
        "Accept-Encoding:[^\\r]+\\r\\n",
        "Public-Key-Pins:[^\\r]+\\r\\n",
        "Strict-Transport-Security:[^\\r]+\\r\\n",
    };

    for(auto const* configured_expression : expressions) {
        std::string expression = configured_expression;

        EXPECT_NO_THROW(sx::inspect::Pcre2Match matcher(expression))
            << expression;
    }
}

TEST(Pcre2Match, MatchesLikeLegacyEngineOnBoundedInputs) {
    char const* expressions[] = {
        "^STARTTLS", "^2[0-5]0 ", ". STARTTLS\\r\\n", ". OK",
        "^STLS\\r\\n", "^[+]OK", "^AUTH TLS\\r\\n",
        "^[2][0-9][0-9] AUTH",
        "^<starttls [^>/]+xmpp-tls[^>/]/>",
        "^<proceed [^>/]+xmpp-tls[^>/]/>",
        "^CONNECT [^ ]+:443[^\\r]*\\r\\n",
        "^HTTP/1.[01] 2[0-9][0-9][^r]*\\r\\n",
        "^(GET|POST|PUT|HEAD|DELETE|PATCH|OPTIONS|TRACE) +([^ \\r\\n]+)",
        "PRI +\\* +HTTP/2.0\\r\\n\\r\\nSM\\r\\n\\r\\n",
        "^POST +([^ \\r\\n]+)",
        "HTTP/1.[01] +([1-5][0-9][0-9]) ",
        "Set-Cookie: ?([^\\r\\n]+)", "Cookie: ?([^\\r\\n]+)",
        "^(GET|POST) +/dns-query\\?",
        "Accept-Encoding:[^\\r]+\\r\\n",
        "Public-Key-Pins:[^\\r]+\\r\\n",
        "Strict-Transport-Security:[^\\r]+\\r\\n",
    };
    std::mt19937 generator(0x534d4954U);
    std::uniform_int_distribution<int> length_distribution(0, 256);
    std::uniform_int_distribution<int> byte_distribution(0, 255);

    for(auto const* configured_expression : expressions) {
        std::string expression = configured_expression;
        regexMatch legacy(expression);
        sx::inspect::Pcre2Match pcre2(expression);

        for(unsigned sample = 0; sample < 2000; ++sample) {
            std::string subject(static_cast<std::size_t>(length_distribution(generator)), '\0');
            for(char& byte : subject) {
                byte = static_cast<char>(byte_distribution(generator));
            }

            EXPECT_EQ(legacy.search_function(expression, subject),
                      pcre2.search_function(expression, subject))
                << "expression=" << expression << " sample=" << sample;
        }
    }
}

} // namespace
