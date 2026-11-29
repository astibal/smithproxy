#pragma once

#include "config_cli2.hpp"

ConfigCli2Access make_smithproxy_config_access(
    std::string subscriber_id,
    bool authenticated_administrator = false);
