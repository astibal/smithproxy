#pragma once
#include <string>
#include <libconfig.h++>

namespace sx::networkd {

// Mount a document section into the logical configuration tree. Storage keeps
// the original document separate; snapshots and CLI share the mounted section.
void mount_network(libconfig::Config& tree, const std::string& document);
std::string network_document(const libconfig::Config& tree, const std::string& original);
bool network_editable(const std::string& key);

} // namespace sx::networkd
