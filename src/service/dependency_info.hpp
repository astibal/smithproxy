#pragma once

#include <dependency_build_info.hpp>
#include <openssl/crypto.h>
#include <openssl/ssl.h>
#include <dlfcn.h>
#ifndef PCRE2_CODE_UNIT_WIDTH
#define PCRE2_CODE_UNIT_WIDTH 8
#endif
#include <pcre2.h>
#include <lsqpack.h>
#include <nlohmann/json.hpp>
#include <string>
#include <vector>
#ifdef SMITHPROXY_ENABLE_NGTCP2
#include <ngtcp2/ngtcp2.h>
#endif

namespace sx::dependencies {

// A build prefix cannot prove package ownership. Report external OpenSSL and
// the actual loader paths instead of labelling custom libraries as distro ones.
inline std::string loaded_library(const char* symbol, const std::string& linkage) {
    if(linkage != "dynamic") return {};
    Dl_info info {};
    if(dladdr(dlsym(RTLD_DEFAULT, symbol), &info) != 0 && info.dli_fname) return info.dli_fname;
    return {};
}

// Both CLI and HTTP status consume this snapshot; runtime versions are queried
// from the linked implementation, not inferred from filenames or SONAMEs.
inline nlohmann::json status() {
    nlohmann::json result;
    // Query the loaded 8-bit implementation, including its release date.
    const int version_size = pcre2_config_8(PCRE2_CONFIG_VERSION, nullptr);
    std::string version = "unavailable";

    if(version_size > 0) {
        std::vector<PCRE2_UCHAR8> buffer(static_cast<std::size_t>(version_size));
        const int version_result = pcre2_config_8(PCRE2_CONFIG_VERSION, buffer.data());

        if(version_result > 0) {
            version = reinterpret_cast<const char*>(buffer.data());
        }
    }

    result["pcre2"] = {{"version", version}, {"code_unit_width", 8}};
    result["lsqpack"] = {
        {"version", std::to_string(LSQPACK_MAJOR_VERSION) + "." +
                    std::to_string(LSQPACK_MINOR_VERSION) + "." +
                    std::to_string(LSQPACK_PATCH_VERSION)},
        {"linkage", "static"},
        {"source", "vendored"}
    };
    result["openssl"] = {
        {"version", OpenSSL_version(OPENSSL_VERSION)},
        {"build_version", build::openssl_version},
        {"linkage", build::ssl_linkage},
        {"source", "external"},
        {"build_library", build::ssl_library},
        {"loaded_library", loaded_library("SSL_new", build::ssl_linkage)},
        {"crypto_linkage", build::crypto_linkage},
        {"crypto_build_library", build::crypto_library},
        {"crypto_loaded_library", loaded_library("OpenSSL_version", build::crypto_linkage)}
    };
#ifdef SMITHPROXY_ENABLE_NGTCP2
    result["ngtcp2"] = {
        {"enabled", true},
        {"version", ngtcp2_version(0)->version_str},
        {"linkage", "static"},
        {"source", "submodule"},
        {"commit", build::ngtcp2_commit},
        {"crypto_adapter", "ossl"}
    };
#else
    result["ngtcp2"] = {{"enabled", false}, {"linkage", "disabled"}};
#endif
    return result;
}

} // namespace sx::dependencies
