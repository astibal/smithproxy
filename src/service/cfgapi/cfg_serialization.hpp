#pragma once

#include <libconfig.h++>

#include <cstdio>
#include <cstdlib>
#include <optional>
#include <string>
#include <stdexcept>

namespace cfgapi_detail {

// Copy libconfig values recursively; no opaque field is discarded by an edit.
inline void copy_value(const libconfig::Setting& source, libconfig::Setting& target, int index = -1) {
    using S = libconfig::Setting;
    switch(source.getType()) {
    case S::TypeInt:
        target = static_cast<int>(source);
        break;
    case S::TypeInt64:
        target = static_cast<long long>(source);
        break;
    case S::TypeFloat:
        target = static_cast<double>(source);
        break;
    case S::TypeBoolean:
        target = static_cast<bool>(source);
        break;
    case S::TypeString:
        target = static_cast<const char*>(source);
        break;
    case S::TypeGroup:
    case S::TypeArray:
    case S::TypeList:
        for(int i = 0; i < source.getLength(); ++i) {
            if(index >= 0 && i != index) continue;

            const auto& child = source[i];
            auto& added = source.isGroup() ? target.add(child.getName(), child.getType())
                                           : target.add(child.getType());
            copy_value(child, added);
        }
        break;
    default:
        throw std::invalid_argument("unsupported network value");
    }
}

// Copy a boolean setting while rejecting accidental type changes.
inline bool copy_bool(const libconfig::Setting& source,
                      libconfig::Setting& destination,
                      const char* name) {
    if(!source.exists(name)) return false;

    const auto& value = source[name];
    if(value.getType() != libconfig::Setting::TypeBoolean) return false;

    destination.add(name, libconfig::Setting::TypeBoolean) =
        static_cast<bool>(value);
    return true;
}

// Serialize through libconfig's public writer. The returned bytes are the
// canonical in-memory representation used by revision hashing and history.
inline std::optional<std::string> serialize_config(libconfig::Config& config) {
    char* serialized = nullptr;
    std::size_t serialized_size = 0;
    FILE* memory = open_memstream(&serialized, &serialized_size);
    if(not memory) return std::nullopt;

    try {
        config.write(memory);
    } catch(...) {
        fclose(memory);
        free(serialized);
        throw;
    }
    if(fclose(memory) != 0) {
        free(serialized);
        return std::nullopt;
    }

    std::string result(serialized, serialized_size);
    free(serialized);
    return result;
}

inline int write_config_crlf(libconfig::Config& config, FILE* destination) {
    if(not destination) return -1;

    auto serialized = serialize_config(config);
    if(not serialized) return -1;

    bool ok = true;
    for(unsigned char const character : *serialized) {
        if(not ok) break;
        if(character == '\n') ok = fputc('\r', destination) != EOF;
        if(ok) ok = fputc(character, destination) != EOF;
    }
    return ok ? 0 : -1;
}

} // namespace cfgapi_detail
