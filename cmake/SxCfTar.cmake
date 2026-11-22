# Shared CFtar implementation. Keep proxy runtime and presentation code in
# their consumers; public headers retain their existing paths and API.
add_library(sxcftar STATIC
        ${PROJECT_SOURCE_DIR}/src/service/cfgapi/cfg_tar.cpp
        ${PROJECT_SOURCE_DIR}/src/service/cfgapi/cfg_archive.cpp
        ${PROJECT_SOURCE_DIR}/src/service/cfgapi/cfg_archive_session.cpp
        ${PROJECT_SOURCE_DIR}/src/service/cfgapi/cfg_io.cpp
        ${PROJECT_SOURCE_DIR}/src/service/cfgapi/cfg_exposure.cpp
        ${PROJECT_SOURCE_DIR}/src/service/cfgapi/cfg_file_lock.cpp
        ${PROJECT_SOURCE_DIR}/src/service/cfgapi/cfg_runtime_tree.cpp
        ${PROJECT_SOURCE_DIR}/src/service/cfgapi/cfg_pack.cpp
        ${PROJECT_SOURCE_DIR}/src/utils/crypto.cpp
)
add_library(Smithproxy::CfTar ALIAS sxcftar)
target_compile_features(sxcftar PUBLIC cxx_std_17)
target_include_directories(sxcftar
        PUBLIC ${PROJECT_SOURCE_DIR}/src
        PRIVATE ${PROJECT_SOURCE_DIR}/socle ${LIBCONFIGPP_INCLUDE_DIRS})
target_link_libraries(sxcftar PRIVATE
        LibArchive::LibArchive nlohmann_json::nlohmann_json
        ${LIBCONFIGPP_LIBRARIES} crypto pthread)
