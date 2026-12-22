#pragma once

#include "cmdserver.hpp"

// Read, validate and acknowledge one authenticated broker-to-Core handoff.
// The ticket is consumed exactly once and all transport bindings are checked
// before metadata receives the Core-authenticated administrator identity.
bool accept_cli_handoff(int client, CliSessionMetadata& metadata);
