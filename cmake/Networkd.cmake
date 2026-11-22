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
    add_executable(smithproxy-networkd
            src/service/networkd/main.cpp
            src/service/networkd/backend.cpp
            src/service/networkd/control.cpp
            src/service/networkd/config.cpp
            src/service/networkd/interfaces.cpp
            src/service/networkd/rules.cpp)
    target_compile_features(smithproxy-networkd PRIVATE cxx_std_17)
    target_include_directories(smithproxy-networkd PRIVATE
            ${PROJECT_SOURCE_DIR}/src ${NFTABLES_INCLUDE_DIR} ${LIBCONFIGPP_INCLUDE_DIRS})
    target_link_libraries(smithproxy-networkd PRIVATE
            Smithproxy::CfTar nlohmann_json::nlohmann_json ${LIBCONFIGPP_LIBRARIES} ${NFTABLES_LIBRARY})
endif()
