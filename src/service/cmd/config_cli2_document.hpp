#pragma once

#include "config_cli2.hpp"

#include <functional>
#include <string>

// Creates a CLI mount for one independently persisted root *.cfg document.
// The adapter preserves unknown settings, edits existing scalar values and
// asks the Core configuration writer to publish the complete validated file.
ConfigCli2Document make_config_document(
    std::string name,
    std::string description,
    std::string archive_path,
    std::string default_content,
    std::function<void(std::string_view)> validate,
    bool authenticated_administrator);
