#include "config_cli2_gui.hpp"

#include "config_cli2_document.hpp"

#include <service/auth/runtime_credentials.hpp>

namespace {

constexpr std::string_view default_gui_config = R"(gui = {
  schema_version = 6;
  smithproxy = {
    credential_enabled = true;
    api_token_file = "/run/smithproxy/gui-api.key";
    previous_api_token_file = "/run/smithproxy/gui-api.previous.key";
    credential_bootstrap_freshness_seconds = 300L;
    credential_rotation_seconds = 86400L;
    credential_overlap_seconds = 3600L;
  };
  gateway = {
    credential_enabled = false;
    secret_file = "/run/smithproxy/gui-gateway.key";
    previous_secret_file = "/run/smithproxy/gui-gateway.previous.key";
    credential_bootstrap_freshness_seconds = 300L;
    credential_rotation_seconds = 86400L;
    credential_overlap_seconds = 3600L;
  };
};
)";

} // namespace

ConfigCli2Document make_gui_config_document() {
    return make_config_document(
        "gui",
        "GUI and runtime credential configuration (gui.cfg)",
        "gui.cfg",
        std::string(default_gui_config),
        [](const std::string_view content) {
            // Core validates the credential policy it consumes. GUI-specific
            // sections remain syntactically parsed and are preserved intact.
            (void)sx::auth::parse_gui_runtime_credentials(content);
        });
}

std::string render_gui_config_document() {
    auto document = make_gui_config_document();
    if(document.access.enter) document.access.enter();
    if(!document.access.render) return "GUI configuration is unavailable";
    return document.access.render({});
}
