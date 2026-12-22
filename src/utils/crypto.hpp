#pragma once

#include <openssl/crypto.h>

#include <cstddef>
#include <iterator>
#include <memory>
#include <type_traits>
#include <utility>
#include <optional>
#include <string>
#include <string_view>

namespace sx::crypto {

namespace detail {

template<typename T, typename = void>
struct CleanseBuffer : std::false_type {};

template<typename T>
struct CleanseBuffer<T, std::void_t<
    decltype(std::data(std::declval<T&>())),
    decltype(std::size(std::declval<T&>()))>> : std::true_type {};

} // namespace detail

// Scope guard over borrowed storage: the target must outlive the guard.
// Buffers must be contiguous; size() counts elements, not bytes. Only live
// elements are wiped, not spare capacity or earlier copies/reallocations.
// Do not resize or replace the target while it contains the guarded secret.
template<typename T>
class Cleanse {
public:
    explicit Cleanse(T& value) noexcept : value_(value) {
        static_assert(!std::is_const_v<T> && !std::is_volatile_v<T>,
                      "Cleanse requires mutable storage");
        if constexpr(detail::CleanseBuffer<T>::value) {
            using Pointer = decltype(std::data(value));
            using Element = std::remove_pointer_t<Pointer>;
            static_assert(std::is_pointer_v<Pointer> &&
                          !std::is_const_v<Element> && !std::is_volatile_v<Element> &&
                          std::is_trivially_copyable_v<Element>,
                          "Cleanse requires mutable, trivially copyable buffer elements");
            static_assert(noexcept(std::data(value)) && noexcept(std::size(value)),
                          "Cleanse buffer access must not throw");
        } else {
            static_assert(std::is_trivially_copyable_v<T> && !std::is_pointer_v<T>,
                          "Cleanse requires a trivial object or a contiguous buffer");
        }
    }

    Cleanse(const Cleanse&) = delete;
    Cleanse& operator=(const Cleanse&) = delete;

    ~Cleanse() noexcept {
        if constexpr(detail::CleanseBuffer<T>::value) {
            const auto count = std::size(value_);
            if(count != 0) {
                OPENSSL_cleanse(std::data(value_), count * sizeof(*std::data(value_)));
            }
        } else {
            OPENSSL_cleanse(std::addressof(value_), sizeof(value_));
        }
    }

private:
    T& value_;
};

// OWASP's PBKDF2-HMAC-SHA256 work factor. The value is encoded into each
// verifier so a later schema can migrate it explicitly.
inline constexpr unsigned password_pbkdf2_iterations = 600000;

// Encode binary data as lowercase hexadecimal text.
std::string hex(unsigned char const* data, std::size_t size);

// Return a lowercase SHA-256 digest. Failure means OpenSSL could not complete
// the digest operation; an empty input is valid and still produces a digest.
std::optional<std::string> sha256(std::string_view input);

// Generate the requested number of random bytes and return them as lowercase
// hexadecimal text.
std::optional<std::string> random_hex(std::size_t bytes);

// Create a self-describing PBKDF2-SHA256 verifier for a management password.
// Plaintext passwords are never retained by this API.
std::optional<std::string> password_verifier(std::string_view password);

// Compare a password with a verifier in constant time. Unsupported or
// malformed verifier formats fail closed.
bool password_matches(std::string_view password, std::string_view verifier);

// Report whether text is a structurally valid verifier supported by this
// build, without attempting authentication.
bool password_verifier_supported(std::string_view verifier);

}  // namespace sx::crypto
