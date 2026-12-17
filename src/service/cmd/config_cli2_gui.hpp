#pragma once

#include "config_cli2.hpp"

ConfigCli2Document make_gui_config_document();

// Render the complete gui.cfg document currently stored in the native archive.
std::string render_gui_config_document();
