# The small control client has no dependency on nftables or the daemon build option.
add_library(sxnetworkd_client STATIC src/service/networkd/client.cpp src/service/networkd/events.cpp src/service/networkd/collector.cpp)
add_library(Smithproxy::NetworkClient ALIAS sxnetworkd_client)
target_compile_features(sxnetworkd_client PUBLIC cxx_std_17)
target_include_directories(sxnetworkd_client PUBLIC ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(sxnetworkd_client PRIVATE pthread)

# Keep libnftables out of CONNECT-only installations and the main proxy binary.
option(SMITHPROXY_NETWORKD "Build the optional Linux networking daemon" OFF)
if(SMITHPROXY_NETWORKD)
    if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(FATAL_ERROR "smithproxy-networkd requires Linux")
    endif()
    find_path(NFTABLES_INCLUDE_DIR nftables/libnftables.h)
    find_library(NFTABLES_LIBRARY nftables)
    if(NOT NFTABLES_INCLUDE_DIR OR NOT NFTABLES_LIBRARY)
        message(FATAL_ERROR "smithproxy-networkd requires libnftables development files")
    endif()
    add_executable(smithproxy-network-config src/service/networkd/config_tool.cpp
            src/service/networkd/migration.cpp)
    target_link_libraries(smithproxy-network-config PRIVATE sxnetworkd_config sxcftar::sxcftar)
    add_executable(smithproxy-networkd
            src/service/networkd/main.cpp
            src/service/networkd/nft_backend.cpp
            src/service/networkd/routing.cpp
            src/service/networkd/control.cpp
            src/service/networkd/config.cpp

            src/service/networkd/interfaces.cpp
            src/service/networkd/rules.cpp)
    target_compile_features(smithproxy-networkd PRIVATE cxx_std_17)
    target_include_directories(smithproxy-networkd PRIVATE
            ${PROJECT_SOURCE_DIR}/src ${NFTABLES_INCLUDE_DIR} ${LIBCONFIGPP_INCLUDE_DIRS})
    target_link_libraries(smithproxy-networkd PRIVATE
            Smithproxy::NetworkClient nlohmann_json::nlohmann_json ${LIBCONFIGPP_LIBRARIES} ${NFTABLES_LIBRARY})
endif()

# The editor and typed validator are shared with the proxy; no nftables linkage.
add_library(sxnetworkd_config STATIC src/service/networkd/config.cpp
     src/service/networkd/editor.cpp)
target_compile_features(sxnetworkd_config PUBLIC cxx_std_17)
target_include_directories(sxnetworkd_config PUBLIC ${PROJECT_SOURCE_DIR}/src ${LIBCONFIGPP_INCLUDE_DIRS})
target_link_libraries(sxnetworkd_config PUBLIC ${LIBCONFIGPP_LIBRARIES})
