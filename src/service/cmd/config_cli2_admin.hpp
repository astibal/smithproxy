#pragma once

#include "config_cli2.hpp"

// Exposes admin.cfg as one mounted CLI configuration document. The adapter
// deliberately omits password verifiers and routes every change through the
// typed administrator API. ConfigCli2 therefore remains a generic navigator;
// it never learns admin.cfg schema or writes the resource directly. Cmdserver
// mounts this document only after its authenticated-admin identity gate.
ConfigCli2Document make_admin_config_document();

// Render the current safe admin.cfg projection used by both the mounted
// editor and `show config admin`. Password material is never included.
std::string render_admin_config_document();
