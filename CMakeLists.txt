cmake_minimum_required(VERSION 3.19)

## To be set in the (near!) future
# set(CMAKE_CXX_STANDARD 20)

# Avoid warning about DOWNLOAD_EXTRACT_TIMESTAMP in CMake 3.24:
if (CMAKE_VERSION VERSION_GREATER_EQUAL "3.24.0")
    cmake_policy(SET CMP0135 OLD)
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/helpers.cmake)

include(ProcessorCount)
ProcessorCount(CPUs)



SET(SOCLE_DIR "socle")
SET(SOCLE_COMMON_DIR "socle/common")

project(smithproxy C CXX)

include(CTest)
include(${PROJECT_SOURCE_DIR}/cmake/QuicBackend.cmake)
list(APPEND CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}")

find_package(PkgConfig REQUIRED)
pkg_check_modules(PCRE2 REQUIRED IMPORTED_TARGET libpcre2-8)

option(SMITHPROXY_COVERAGE "Instrument Smithproxy tests for GCC line coverage" OFF)
if(SMITHPROXY_COVERAGE)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        message(FATAL_ERROR "SMITHPROXY_COVERAGE currently requires GCC/gcov")
    endif()
    add_compile_options(-O0 -g --coverage)
    add_link_options(--coverage)
endif()

SET(CMAKE_SOURCE_DIR "src/")
SET(CMAKE_MODULE_PATH "${PROJECT_SOURCE_DIR}")

set(USE_PYTHON "N")
set(USE_LMHPP "Y")
set(USE_UNWIND "Y")
set(USE_PAM "Y")
set(USE_LIBSSH "Y" CACHE STRING "Build SSH MITM and SSH CLI support (Y/N)")

if("${USE_LIBSSH}" STREQUAL "Y")
    find_package(LibSSH QUIET)
    if(LibSSH_FOUND)
        message(STATUS "SSH MITM enabled: libssh ${LIBSSH_VERSION} (${LIBSSH_LIBRARY})")
    else()
        message(FATAL_ERROR
            "SSH MITM is enabled, but libssh development files were not found. "
            "Install libssh-dev (Debian/Ubuntu) or set USE_LIBSSH to N.")
    endif()
endif()

set(OPT_MEMPOOL_NOEXCEPT "Y")
set(OPT_MEMPOOL_DISABLE "N")
set(OPT_DEBUG_ASAN_LEAKS "N")
set(OPT_DEBUG_ASAN_THREADS "N")
set(OPT_DEBUG_ASAN_UB "N")

set(OPT_GCC_UNROLL "Y")

set(USE_EXPERIMENT "N")
set(USE_EXTRA_DEBUG "N")


#### experimental, tempo variables

set(USE_HTTP2_ENGINE "Y")
###

if("${USE_EXPERIMENT}" STREQUAL "Y")
    message(" >> !!! EXPERIMENTS ENABLED !!!" )
    add_definitions(-DUSE_EXPERIMENT)
endif()


if("${USE_EXTRA_DEBUG}" STREQUAL "Y")
    message(" >> !!! EXTRA_DEBUG ENABLED !!!" )
    add_definitions(-DEXTRA_DEBUG)
endif()

if("${OPT_MEMPOOL_NOEXCEPT}" STREQUAL "Y")
    message(" >> mempool cannot throw" )
    add_definitions(-DMEMPOOL_NOEXCEPT)
endif()


if("${OPT_MEMPOOL_DISABLE}" STREQUAL "Y")
    message(" >> mempool not used" )
    add_definitions(-DMEMPOOL_DISABLE)
endif()

if("${USE_HTTP2_ENGINE}" STREQUAL "Y")
    message(" >> http2 enabled" )
    add_definitions(-DUSE_HTTP2)
    add_definitions(-DUSE_HPACK)
endif()

if("${USE_PAM}" STREQUAL "Y")
    message(" >> Using PAM authentication" )
    add_definitions(-DUSE_PAM)
endif()


create_git_hooks()

include_directories ("${SOCLE_DIR}")
include_directories ("${SOCLE_COMMON_DIR}")
include_directories ("${PROJECT_SOURCE_DIR}")
include_directories ("${PROJECT_SOURCE_DIR}/src/")
include_directories ("${PROJECT_SOURCE_DIR}/src/ext")

add_subdirectory(${SOCLE_DIR} socle_lib)
add_subdirectory(${SOCLE_COMMON_DIR} socle_common_lib)
add_subdirectory(src/ext/ls-qpack)

add_library(nlohmann_json::nlohmann_json INTERFACE IMPORTED GLOBAL)
set_target_properties(nlohmann_json::nlohmann_json PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${PROJECT_SOURCE_DIR}/third_party/nlohmann/include")

find_package (LibConfig REQUIRED)
find_package (LibArchive REQUIRED)
if (LIBCONFIGPP_FOUND)
    include_directories(${LIBCONFIGPP_INCLUDE_DIRS})
endif (LIBCONFIGPP_FOUND)


if("${USE_LMHPP}" STREQUAL "Y")
    find_package (LibMicroHttpd)
    if (LIBMICROHTTPD_FOUND)
        include_directories(${LIBMICROHTTPD_INCLUDE_DIR})
        message(">> microhttpd includes: " ${LIBMICROHTTPD_INCLUDE_DIR})
        add_subdirectory(src/ext/lmhpp EXCLUDE_FROM_ALL)
        add_definitions(-DUSE_LMHPP)
    else()
        set(USE_LMHPP "N")
        message(">> microhttpd not found")
    endif (LIBMICROHTTPD_FOUND)
else()
    message(">> libmicrohttpd DISABLED")
endif()


if("${USE_PYTHON}" STREQUAL "Y")
    find_package(PythonLibs 3 REQUIRED)

    if(PYTHONLIBS_FOUND)
        include_directories(${PYTHON_INCLUDE_DIRS})
        message(">> python includes: " ${PYTHON_INCLUDE_DIRS})
        add_definitions(-DUSE_PYTHON)
    else()
        message(">> python not found")
        set(USE_PYTHON "N")
    endif(PYTHONLIBS_FOUND)
else()
    message(">> python DISABLED")
endif()

if("${USE_UNWIND}" STREQUAL "Y")
    IF (CMAKE_BUILD_TYPE STREQUAL "Debug")
        SET(UNWIND_LIB "unwind")
        add_definitions(-DUSE_UNWIND)
    ENDIF()
else()
    message(">> unwind DISABLED")
endif()

if(UNIX)
    IF(NOT CMAKE_BUILD_TYPE)
        SET(CMAKE_BUILD_TYPE Debug)
    ENDIF(NOT CMAKE_BUILD_TYPE)

    # Pedantic complains about designated initializers (C++20)
    # SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Wconversion -Wpedantic -Wno-unused-parameter -Wno-psabi -std=c++17")
    # SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Werror -Wno-unused-parameter -Werror -Wno-unused-function -Wconversion -Wno-psabi -std=c++17")
    SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wall -Wextra -Werror -Wno-unused-variable -Wno-unused-parameter -Wno-unused-function -Wno-psabi -std=c++17")
    SET(CMAKE_CXX_FLAGS_DEBUG "${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_DEBUG} -g3 -fno-stack-protector")

    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wno-stringop-truncation ")
        if("${OPT_GCC_UNROLL}" STREQUAL "Y")
            set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wno-stringop-truncation -funroll-loops --param  max-unrolled-insns=4")
        endif()
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wno-string-concatenation -Wno-overloaded-virtual -Wno-unused-command-line-argument")
    endif()

    IF (CMAKE_BUILD_TYPE STREQUAL "Coverity")
        SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_DEBUG}")
    ENDIF()

    IF (CMAKE_BUILD_TYPE STREQUAL "Debug")
        SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_DEBUG}")

        if("${OPT_DEBUG_ASAN_THREADS}" STREQUAL "Y")
            set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=thread -fPIE -pie")
        endif()
        if("${OPT_DEBUG_ASAN_LEAKS}" STREQUAL "Y")
            add_definitions(-DASAN_LEAKS)
            set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=address -fsanitize=leak -fPIE -pie")
        endif()
        if("${OPT_DEBUG_ASAN_UB}" STREQUAL "Y")
            add_definitions(-DASAN_UB)
            set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -fsanitize=undefined  -fPIE -pie")
        endif()


    ENDIF()

    IF (CMAKE_BUILD_TYPE STREQUAL "Release")
        message(">>> release: enabling optimizations (smithproxy)")
        SET(CMAKE_CXX_FLAGS_RELEASE "${CMAKE_CXX_FLAGS_RELEASE} -fstack-protector-strong -O3 -flto=${CPUs} -s -DBUILD_RELEASE")
        SET(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} -flto=${CPUs}")
    ENDIF()

    SET(CMAKE_AR  "gcc-ar")
    SET(CMAKE_CXX_ARCHIVE_CREATE "<CMAKE_AR> qcs <TARGET> <LINK_FLAGS> <OBJECTS>")
    SET(CMAKE_CXX_ARCHIVE_FINISH   true)

    # detect Alpine - and disable backtrace_* function use
    if(EXISTS "/etc/alpine-release")
        SET(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -DLIBC_MUSL")
    endif()
endif()


include(${PROJECT_SOURCE_DIR}/cmake/DependencyInfo.cmake)

message(STATUS "compiler flags: ${CMAKE_CXX_FLAGS}")
message(STATUS "compiler debug flags: ${CMAKE_CXX_FLAGS_DEBUG}")

# Shared configuration and CLI engines are pinned source dependencies.
# Their install rules and standalone targets do not belong to Smithproxy packages.
foreach(dependency IN ITEMS libsxcftar libsxcli2)
    if(NOT EXISTS "${PROJECT_SOURCE_DIR}/src/ext/${dependency}/CMakeLists.txt")
        message(FATAL_ERROR "Missing ${dependency}; run git submodule update --init --recursive")
    endif()
endforeach()
add_subdirectory(src/ext/libsxcftar EXCLUDE_FROM_ALL)
include(${PROJECT_SOURCE_DIR}/cmake/Networkd.cmake)
add_subdirectory(src/ext/libsxcli2 EXCLUDE_FROM_ALL)

add_executable(smithproxy-cftar
        src/resources/default_templates.cpp
        src/utils/crypto.cpp
        src/service/cfgapi/cftar_main.cpp
        src/service/cfgapi/cftar_cli.cpp
)
target_include_directories(smithproxy-cftar PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(smithproxy-cftar PRIVATE
        sxcftar::sxcftar sxcli2::sxcli2 pthread crypto LibArchive::LibArchive
        nlohmann_json::nlohmann_json ${LIBCONFIGPP_LIBRARIES})

# Ship a native configuration from the first installation. The historical
# files remain package inputs for upgrades and emergency fallback, but a new
# instance starts from the same validated archive format used at runtime.
set(SMITHPROXY_DEFAULT_CFTAR
        ${CMAKE_CURRENT_BINARY_DIR}/defaults/smithproxy.cftar)
add_custom_command(
        OUTPUT ${SMITHPROXY_DEFAULT_CFTAR}
        COMMAND ${CMAKE_COMMAND} -E make_directory
                ${CMAKE_CURRENT_BINARY_DIR}/defaults
        COMMAND ${CMAKE_COMMAND} -E rm -f
                ${SMITHPROXY_DEFAULT_CFTAR}.new
        COMMAND $<TARGET_FILE:smithproxy-cftar> create --default-templates
                --config ${PROJECT_SOURCE_DIR}/etc/smithproxy.cfg
                --startup ${PROJECT_SOURCE_DIR}/etc/smithproxy.startup.cfg
                --output ${SMITHPROXY_DEFAULT_CFTAR}.new
                --file pki/ca/default/ca-cert.pem=${PROJECT_SOURCE_DIR}/etc/certs/default/ca-cert.pem
                --file pki/ca/default/ca-key.pem=${PROJECT_SOURCE_DIR}/etc/certs/default/ca-key.pem
                --file pki/ca/default/srv-cert.pem=${PROJECT_SOURCE_DIR}/etc/certs/default/srv-cert.pem
                --file pki/ca/default/srv-key.pem=${PROJECT_SOURCE_DIR}/etc/certs/default/srv-key.pem
                --file pki/ca/default/cl-cert.pem=${PROJECT_SOURCE_DIR}/etc/certs/default/cl-cert.pem
                --file pki/ca/default/cl-key.pem=${PROJECT_SOURCE_DIR}/etc/certs/default/cl-key.pem
                --file pki/ca/default/portal-cert.pem=${PROJECT_SOURCE_DIR}/etc/certs/default/portal-cert.pem
                --file pki/ca/default/portal-key.pem=${PROJECT_SOURCE_DIR}/etc/certs/default/portal-key.pem
                --file pki/ca/default/portal-gen.info=${PROJECT_SOURCE_DIR}/etc/certs/default/portal-gen.info
                --file pki/ca/default/sslca.json=${PROJECT_SOURCE_DIR}/etc/certs/default/sslca.json
        COMMAND ${CMAKE_COMMAND} -E rename
                ${SMITHPROXY_DEFAULT_CFTAR}.new
                ${SMITHPROXY_DEFAULT_CFTAR}
        DEPENDS smithproxy-cftar
                ${PROJECT_SOURCE_DIR}/etc/smithproxy.cfg
                ${PROJECT_SOURCE_DIR}/etc/smithproxy.startup.cfg
                ${PROJECT_SOURCE_DIR}/etc/certs/default/ca-cert.pem
                ${PROJECT_SOURCE_DIR}/etc/certs/default/ca-key.pem
                ${PROJECT_SOURCE_DIR}/etc/certs/default/srv-cert.pem
                ${PROJECT_SOURCE_DIR}/etc/certs/default/srv-key.pem
                ${PROJECT_SOURCE_DIR}/etc/certs/default/cl-cert.pem
                ${PROJECT_SOURCE_DIR}/etc/certs/default/cl-key.pem
                ${PROJECT_SOURCE_DIR}/etc/certs/default/portal-cert.pem
                ${PROJECT_SOURCE_DIR}/etc/certs/default/portal-key.pem
                ${PROJECT_SOURCE_DIR}/etc/certs/default/portal-gen.info
                ${PROJECT_SOURCE_DIR}/etc/certs/default/sslca.json
        COMMENT "Building default Smithproxy CfgTar"
        VERBATIM)
add_custom_target(smithproxy-default-cftar ALL
        DEPENDS ${SMITHPROXY_DEFAULT_CFTAR})

add_executable(smithproxy

        src/main.cpp
        src/smithlog.cpp
        src/utils/crypto.cpp
        src/utils/input_filter.cpp
        src/resources/default_templates.cpp
        src/service/cfgapi/cfgapi.cpp
        src/service/cfgapi/cfg_network.cpp
        src/service/cfgapi/cfg_lease.cpp
        src/service/cfgapi/cfg_write_gate.cpp
        src/service/cfgapi/cfg_tx.cpp
        src/service/cfgapi/cfg_tx_validate.cpp
        src/service/cfgapi/cfg_tx_basket.cpp
        src/service/cfgapi/cfg_save.cpp
        src/service/cfgapi/cfg_archive_restore.cpp
        src/service/cfgapi/cfg_archive_monitor.cpp
        src/service/cfgapi/cfg_template_files.cpp
        src/service/cfgapi/cfg_template_maintenance.cpp
        src/service/cfgapi/cfg_resource_write.cpp
        src/service/admin/admin_config.cpp
        src/service/admin/admin_config_store.cpp
        src/service/admin/admin_recovery.cpp
        src/service/admin/admin_recovery_archive.cpp
        src/service/admin/admin_recovery_command.cpp
        src/service/admin/password_policy.cpp
        src/service/admin/access_revocation.cpp
        src/service/admin/cli_session_registry.cpp
        src/service/auth/external_authentication.cpp
        src/service/auth/runtime_credentials.cpp
        src/service/httpd/administrator_api.cpp
        src/service/httpd/administrator_request.cpp
        src/service/httpd/login_request.cpp
        src/service/httpd/cfg/save.cpp
        src/service/httpd/cfg/archive.cpp
        src/service/httpd/cfg/transaction.cpp
        src/service/httpd/cfg/state.cpp
        src/service/cfgapi/cfg_update.cpp
        src/service/cfgapi/cfg_revision.cpp
        src/staticcontent.cpp
        src/proxy/tls_replacement.cpp

        src/proxy/mitmhost.cpp
        src/proxy/flowctx.cpp
        src/inspect/protocol_fork.cpp
        src/inspect/protocol_adapter.cpp
        src/inspect/engine/http2_adapter.cpp
        src/inspect/engine/http3_adapter.cpp
        src/inspect/http_diagnostics.cpp
        src/inspect/protocol_views.cpp
        src/inspect/pcre2_match.cpp
        src/proxy/mitmproxy.cpp
        src/proxy/capture_enrichment.cpp
        src/proxy/capture_protocol_tracer.cpp
        src/proxy/proxy_hooks.cpp
        src/proxy/tls_observer.cpp
        src/proxy/mitmcom.hpp
        src/proxy/mitmcom.cpp
        src/proxy/ssh/sshprotocol.cpp
        src/proxy/proxymaker.hpp
        src/proxy/proxymaker.cpp
        src/proxy/quic_observer.cpp
        src/proxy/multiflow/mfflowcom.cpp
        src/proxy/multiflow/mfproxy.cpp
        src/proxy/multiflow/mfmitmproxy.cpp
        src/proxy/quic/wire.cpp
        src/inspect/engine/http3_response.cpp
        src/proxy/quic/h3_replacement.cpp
        src/proxy/quic/h3capture.cpp
        src/proxy/quic/spq1.cpp
        src/proxy/quic/openssl.cpp
        src/proxy/quic/transport.cpp
        src/proxy/quic/hooks.cpp
        src/service/quic/quicservice.cpp
        src/service/quic/worker_dispatcher.cpp
        src/proxy/startstoptls.hpp
        src/proxy/startstoptls.cpp

        src/proxy/filters/filterproxy.cpp
        src/proxy/filters/sinkhole.cpp
        src/proxy/filters/testfilter.cpp

        src/proxy/socks5/sockshostcx.cpp
        src/proxy/socks5/socksproxy.cpp
        src/proxy/httpconnect/httpconnect.cpp
        src/proxy/httpconnect/httpconnectrequest.cpp

        src/policy/policy.cpp
        src/policy/inspectors.cpp
        src/policy/addrobj.cpp
        src/policy/loadb.cpp
        src/policy/profiles.hpp
        src/policy/profiles.cpp
        src/policy/profile_routing_state.cpp
        src/policy/cfgelement.hpp

        src/inspect/sxsignature.hpp
        src/inspect/pyinspector.hpp
        src/inspect/sigfactory.hpp
        src/inspect/engine.hpp
        src/inspect/dnsinspector.hpp
        src/inspect/dnsinspector.cpp
        src/inspect/dns.cpp
        src/inspect/kb/kb.hpp
        src/inspect/fp/ja4.cpp

        src/inspect/engine/http.hpp
        src/inspect/engine/http.cpp

        src/async/asyncsocket.hpp
        src/async/asyncdns.hpp

        src/service/daemon.cpp
        src/service/comm.cpp
        src/service/priv_broker.cpp
        src/service/gre_broker.cpp
        src/service/cli/cli_broker.cpp
        src/service/api/api_broker.cpp
        src/service/stream/tcp_relay.cpp
        src/service/webhook/webhook_broker.cpp
        src/service/netservice.cpp
        src/service/network_context.cpp
        src/service/dnsupd/smithdnsupd.cpp
        src/service/core/smithproxy.hpp
        src/service/core/smithproxy.cpp
        src/service/ctlog.cpp
        src/service/file_download.cpp
        src/service/core/smithproxy_objapi.hpp
        src/service/core/smithproxy_objapi.cpp
        src/service/core/sessionlist.hpp
        src/service/core/sessionlist.cpp
        src/service/core/sessionlist_state.cpp
        src/service/reload/file_reload_service.hpp
        src/service/reload/file_reload_service.cpp
        src/service/reload/reloadable_resource.hpp
        src/service/reload/README.md
        src/service/cmd/cli_handoff.cpp
        src/service/cmd/cmdserver.cpp
        src/service/cfgapi/cfgvalue.hpp
        src/service/cfgapi/cfgvalue.cpp
        src/service/cmd/cli_debug_state.hpp
        src/service/cmd/diag/diag_cmds.hpp
        src/service/cmd/diag/diag_cmds.cpp
        src/service/core/service.cpp
        src/service/core/service.hpp
        src/service/httpd/httpd.cpp
        src/service/httpd/handlers/service_authorization.cpp
        src/service/httpd/handlers/handlers.cpp
        src/service/httpd/handlers/dispatchers.cpp
        src/service/http/jsonize.cpp
        src/service/http/jsonize_x509.cpp
        src/service/http/jsonize_config.cpp
        src/service/http/request.hpp
        src/service/http/request.cpp
        src/service/http/async_request.cpp
        src/service/http/async_request.hpp
        src/service/http/webhooks.hpp
        src/service/http/webhooks.cpp

        src/utils/fs.hpp
        src/utils/fs.cpp
        src/utils/str.hpp
        src/utils/str.cpp
        src/utils/mem.hpp
        src/utils/mem.cpp

        socle/common/mempool/malloc_allocator.hpp

        src/ext/libcidr/cidr.cpp
        src/ext/nltemplate/nltemplate.cpp
        src/service/cmd/config_cli2.cpp
        src/service/cmd/config_cli2_admin.cpp
        src/service/cmd/config_cli2_document.cpp
        src/service/cmd/config_cli2_gui.cpp
        src/service/cmd/config_cli2_schema.cpp
        src/service/cmd/config_cli2_smithproxy.cpp
        src/service/cmd/libcli2_socket.cpp
        src/service/cmd/smith_cli2_commands.cpp
        src/service/cmd/smith_cli2_debug.cpp
        src/service/cmd/smith_cli2_test.cpp
        src/ext/lmhpp/include/lmhttpd.hpp
        src/ext/hpack/hpack.hpp
        src/service/core/authpam.cpp
        src/proxy/nbrhood.hpp

        src/utils/lru.hpp
        src/utils/lazy_ptr.hpp
        src/utils/singleton.hpp
        src/service/tpool.hpp
        src/proxy/filters/statsfilter.hpp
        src/proxy/filters/statsfilter.cpp
        src/proxy/filters/statistics/entropy.hpp
        src/proxy/filters/statistics/entropy.cpp
        src/proxy/filters/statistics/flowanalysis.hpp
        src/proxy/filters/statistics/flowanalysis.cpp
        src/proxy/filters/access_filter.hpp
        src/proxy/filters/access_filter.cpp
)

# Also generate during configuration for consumers other than the main target.
set(SOURCE_DIR "${PROJECT_SOURCE_DIR}")
set(OUTPUT_FILE "${PROJECT_BINARY_DIR}/generated/status_build_info.hpp")
include("${PROJECT_SOURCE_DIR}/cmake/StatusVersion.cmake")

add_custom_target(smithproxy-status-version
        COMMAND ${CMAKE_COMMAND}
            "-DSOURCE_DIR=${PROJECT_SOURCE_DIR}"
            "-DOUTPUT_FILE=${PROJECT_BINARY_DIR}/generated/status_build_info.hpp"
            -P "${PROJECT_SOURCE_DIR}/cmake/StatusVersion.cmake"
        BYPRODUCTS "${PROJECT_BINARY_DIR}/generated/status_build_info.hpp"
        VERBATIM)
add_dependencies(smithproxy smithproxy-status-version)

add_executable(smithproxy-gre-broker
        src/service/gre_broker_main.cpp
        src/service/gre_broker.cpp
        src/service/comm.cpp
)
target_include_directories(smithproxy-gre-broker PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(smithproxy-gre-broker socle_lib pthread ssl crypto)

add_executable(smithproxy-cli-broker
        src/service/cli/cli_broker_main.cpp
        src/service/cli/cli_broker.cpp
)
target_include_directories(smithproxy-cli-broker PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(smithproxy-cli-broker pthread crypto sxcftar::sxcftar)
if("${USE_LIBSSH}" STREQUAL "Y")
    target_compile_definitions(smithproxy-cli-broker PRIVATE USE_LIBSSH)
    target_sources(smithproxy-cli-broker PRIVATE
            src/service/cli/auth_socket_client.cpp
            src/service/cli/ssh_cli.cpp)
    target_link_libraries(smithproxy-cli-broker
            LibSSH::LibSSH
            nlohmann_json::nlohmann_json)
endif()

add_executable(smithproxy-cli
        src/service/cli/local_cli_main.cpp
        src/service/cli/local_console.cpp
        src/service/cli/auth_socket_client.cpp)
target_include_directories(smithproxy-cli PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(smithproxy-cli PRIVATE
        nlohmann_json::nlohmann_json pthread crypto)

add_executable(smithproxy-api-broker
        src/service/api/api_broker_main.cpp
        src/service/cli/cli_broker.cpp
)
target_include_directories(smithproxy-api-broker PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(smithproxy-api-broker pthread crypto)

add_executable(smithproxy-webhook-broker
        src/service/webhook/webhook_broker_main.cpp
        src/service/webhook/webhook_broker.cpp
        src/service/stream/tcp_relay.cpp
        src/service/cli/cli_broker.cpp
)
target_include_directories(smithproxy-webhook-broker PRIVATE ${PROJECT_SOURCE_DIR}/src)
target_link_libraries(smithproxy-webhook-broker pthread crypto)


# Keep release packages unchanged, but allow an explicitly requested optimized
# native test build for benchmarks. Measuring parser cost in Debug is misleading.
option(SMITHPROXY_OPTIMIZED_TESTS "Build native tests outside Debug" OFF)
if(BUILD_TESTING)
        find_program(PATCH_RUNNER_PYTHON NAMES python3 REQUIRED)
        add_test(NAME integration.local_console
                COMMAND ${PATCH_RUNNER_PYTHON}
                ${PROJECT_SOURCE_DIR}/tests/cli/local_console_process.py
                $<TARGET_FILE:smithproxy-cli>)
        set_tests_properties(integration.local_console PROPERTIES
                LABELS "native;integration;cli;security" TIMEOUT 30)
        add_test(NAME unit.cftar_help COMMAND smithproxy-cftar --help)
        set_tests_properties(unit.cftar_help
                PROPERTIES LABELS "native;unit;config" TIMEOUT 10)
        add_test(NAME integration.cftar_install
                COMMAND ${PATCH_RUNNER_PYTHON}
                ${PROJECT_SOURCE_DIR}/tests/install/cftar_install.py
                --build ${CMAKE_CURRENT_BINARY_DIR}
                --cftar $<TARGET_FILE:smithproxy-cftar>)
        set_tests_properties(integration.cftar_install
                PROPERTIES LABELS "native;integration;config;security" TIMEOUT 60)
        add_test(NAME integration.cftar_process
                COMMAND ${PATCH_RUNNER_PYTHON}
                ${PROJECT_SOURCE_DIR}/tests/process/cftar_process_e2e.py
                $<TARGET_FILE:smithproxy-cftar> --source ${PROJECT_SOURCE_DIR})
        set_tests_properties(integration.cftar_process
                PROPERTIES LABELS "native;integration;config;security" TIMEOUT 60)
        add_test(NAME unit.sx_network_check
                COMMAND ${PATCH_RUNNER_PYTHON}
                ${PROJECT_SOURCE_DIR}/tests/network/sx_network_check_test.py)
        set_tests_properties(unit.sx_network_check
                PROPERTIES
                LABELS "native;unit;network"
                TIMEOUT 15
                ENVIRONMENT "SMITHPROXY_CFTAR_CMD=$<TARGET_FILE:smithproxy-cftar>")
        add_subdirectory(tests/patch-runner/cpu-monitor)
        add_test(NAME unit.patch_runner_profile_plan
                COMMAND ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-profile-plan.sh)
        set_tests_properties(unit.patch_runner_profile_plan
                PROPERTIES LABELS "native;unit" TIMEOUT 15)
        add_test(NAME unit.patch_runner_test_inventory
                COMMAND ${PATCH_RUNNER_PYTHON}
                ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-test-inventory.py)
        set_tests_properties(unit.patch_runner_test_inventory
                PROPERTIES LABELS "native;unit" TIMEOUT 15)
        add_test(NAME unit.patch_runner_publish_report
                COMMAND ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-publish-report.sh)
        set_tests_properties(unit.patch_runner_publish_report
                PROPERTIES LABELS "native;unit" TIMEOUT 15)
        add_test(NAME unit.patch_runner_port_leases
                COMMAND ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-port-leases.sh)
        set_tests_properties(unit.patch_runner_port_leases
                PROPERTIES LABELS "native;unit" TIMEOUT 15)
        add_test(NAME unit.patch_runner_privilege_preflight
                COMMAND ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-privilege-preflight.sh)
        set_tests_properties(unit.patch_runner_privilege_preflight
                PROPERTIES LABELS "native;unit" TIMEOUT 15)
        add_test(NAME unit.patch_runner_proxy_nightmare_acquisition
                COMMAND ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-prepare-proxy-nightmare.sh)
        set_tests_properties(unit.patch_runner_proxy_nightmare_acquisition
                PROPERTIES LABELS "native;unit" TIMEOUT 60)
        add_test(NAME unit.patch_runner_proxy_nightmare_xfail
                COMMAND ${PATCH_RUNNER_PYTHON}
                ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-proxy-nightmare-expected-failures.py)
        set_tests_properties(unit.patch_runner_proxy_nightmare_xfail
                PROPERTIES LABELS "native;unit" TIMEOUT 15)
        add_test(NAME unit.patch_runner_remote_artifacts
                COMMAND ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-remote-scheduler-artifacts.sh)
        set_tests_properties(unit.patch_runner_remote_artifacts
                PROPERTIES LABELS "native;unit" TIMEOUT 15)
endif()
IF (CMAKE_BUILD_TYPE STREQUAL "Debug" OR SMITHPROXY_OPTIMIZED_TESTS)
    find_package(GTest)
    if(GTEST_FOUND)
        add_executable(sx_gtests
                src/resources/default_templates.cpp
                src/inspect/dns.cpp
                src/inspect/protocol_fork.cpp
                src/inspect/protocol_adapter.cpp
                src/inspect/protocol_views.cpp
                src/inspect/pcre2_match.cpp
                src/inspect/engine/http2_adapter.cpp
                src/inspect/engine/http3_adapter.cpp
                src/inspect/http_diagnostics.cpp
                src/utils/str.cpp
                src/utils/fs.cpp
                src/utils/mem.cpp
                src/staticcontent.cpp
                src/proxy/tls_replacement.cpp
                src/ext/nltemplate/nltemplate.cpp
                src/smithlog.cpp
                src/service/daemon.cpp
                src/service/comm.cpp
                src/service/priv_broker.cpp
                src/service/gre_broker.cpp
                src/service/cli/cli_broker.cpp
                src/service/netservice.cpp
                src/service/network_context.cpp
                src/service/core/authpam.cpp
                src/service/ctlog.cpp

                tests/unit/utils/str_test.cpp
                tests/unit/utils/fs_test.cpp
                tests/unit/utils/atomic_json_tests.cpp
                src/utils/crypto.cpp
                tests/unit/utils/crypto_tests.cpp
                tests/unit/base/staticcontent_tests.cpp
                tests/unit/ext/nltemplate/nltemplate_tests.cpp
                tests/unit/inspect/dns_tests.cpp
                tests/unit/inspect/node_tests.cpp
                tests/unit/inspect/ja4_tests.cpp
                tests/unit/inspect/pcre2_match_tests.cpp
                src/ext/libcidr/cidr.cpp

                src/policy/policy.cpp
                src/policy/profile_routing_state.cpp
                tests/unit/policy/addrobj_test.cpp
                tests/unit/policy/policy_test.cpp
                tests/unit/policy/profile_routing_test.cpp
                tests/unit/policy/profile_types_test.cpp

                tests/unit/base/test_misc.cpp

                tests/unit/proxy/multiflow/fake_tests.cpp
                src/proxy/multiflow/mfflowcom.cpp
                tests/unit/proxy/multiflow/mfflowcom_tests.cpp
                src/proxy/multiflow/mfproxy.cpp
                tests/unit/proxy/multiflow/mfproxy_tests.cpp
                socle/common/tests/meter_tests.cpp
                src/proxy/quic/wire.cpp
                tests/unit/proxy/quic/wire_tests.cpp
                src/inspect/engine/http3_response.cpp
                src/proxy/quic/h3_replacement.cpp
                src/proxy/quic/h3capture.cpp
                src/proxy/quic/spq1.cpp
                tests/unit/proxy/quic/h3capture_tests.cpp
                tests/unit/proxy/quic/spq1_tests.cpp
                tests/unit/proxy/quic/qpack_vendor_tests.cpp
                src/proxy/quic/openssl.cpp
                src/proxy/quic/transport.cpp
                src/proxy/quic/hooks.cpp
                tests/unit/proxy/quic/openssl_tests.cpp
                src/proxy/ssh/sshprotocol.cpp
                tests/unit/proxy/ssh/sshprotocol_test.cpp
                tests/unit/proxy/streamhandler_test.cpp
                tests/unit/proxy/mitmproxy_identity_tests.cpp
                tests/unit/proxy/socks5/socks5_protocol_tests.cpp
                tests/unit/proxy/explicitproxy_dns_state_tests.cpp
                tests/unit/proxy/proxymaker_utils_tests.cpp
                tests/unit/proxy/proxystats_tests.cpp
                tests/unit/proxy/capture_enrichment_tests.cpp
                tests/unit/proxy/capture_protocol_tracer_tests.cpp
                src/proxy/capture_enrichment.cpp
                src/proxy/capture_protocol_tracer.cpp
                src/proxy/filters/statistics/entropy.cpp
                src/proxy/filters/statistics/flowanalysis.cpp
                tests/unit/proxy/filters/statistics/statistics_tests.cpp
                tests/unit/proxy/filters/access_filter_tests.cpp
                tests/unit/proxy/connection_start_test.cpp
                src/proxy/filters/sinkhole.cpp
                tests/unit/proxy/filters/sinkhole_tests.cpp
                src/proxy/filters/statsfilter.cpp
                tests/unit/proxy/filters/statsfilter_tests.cpp
                src/service/quic/quicservice.cpp
                src/service/quic/worker_dispatcher.cpp
                tests/unit/service/quic/quicservice_tests.cpp

                src/ext/hpack/hpack.hpp
                tests/unit/ext/hpack/hpack_tests.cpp

                src/ext/libsxcli2/tests/unit/service/libcli/cli_tests.cpp
                src/ext/libsxcli2/tests/unit/service/libcli/fd_transport_tests.cpp
                src/service/cmd/config_cli2.cpp
                tests/unit/service/cmd/config_cli2_tests.cpp
                src/service/cmd/libcli2_socket.cpp
                tests/unit/service/cmd/cli_socket_transport_tests.cpp
                src/service/cmd/config_cli2_schema.cpp
                tests/unit/service/cmd/config_cli2_schema_tests.cpp
                tests/unit/service/http/jsonize_tests.cpp
                src/service/http/jsonize_x509.cpp
                src/service/http/jsonize_config.cpp
                src/service/core/sessionlist_state.cpp
                tests/unit/service/core/sessionlist_tests.cpp
                tests/unit/service/core/smithproxy_objapi_tests.cpp
                tests/unit/service/core/live_listener_lifecycle_tests.cpp
                src/service/cfgapi/cfgvalue.cpp
                tests/unit/service/cfgapi/cfgvalue_tests.cpp
                tests/unit/service/cfgapi/capture_quota_tests.cpp
                tests/unit/service/ctlog_tests.cpp
                tests/unit/service/cfgapi/cfg_serialization_tests.cpp
                tests/unit/service/cfgapi/tls_ca_config_tests.cpp
                src/service/cfgapi/cfg_lease.cpp
                tests/unit/service/cfgapi/cfg_lease_tests.cpp
                src/service/cfgapi/cfg_write_gate.cpp
                tests/unit/service/cfgapi/cfg_write_gate_tests.cpp
                src/service/cfgapi/cfg_tx.cpp
                tests/unit/service/cfgapi/cfg_tx_tests.cpp
                src/service/cfgapi/cfg_tx_validate.cpp
                tests/unit/service/cfgapi/cfg_tx_validate_tests.cpp
                src/service/cfgapi/cfg_tx_basket.cpp
                tests/unit/service/cfgapi/cfg_tx_basket_tests.cpp
                src/service/cfgapi/cfg_save.cpp
                tests/unit/service/cfgapi/cfg_save_tests.cpp
                src/service/cfgapi/cfg_archive_restore.cpp
                tests/unit/service/cfgapi/cfg_archive_restore_tests.cpp
                src/service/cfgapi/cfg_template_files.cpp
                src/service/cfgapi/cfg_template_maintenance.cpp
                src/service/cfgapi/cfg_resource_write.cpp
                tests/unit/service/cfgapi/cfg_resource_write_tests.cpp
                src/service/admin/admin_config.cpp
                tests/unit/service/admin/admin_config_tests.cpp
                src/service/admin/admin_config_store.cpp
                tests/unit/service/admin/admin_config_store_tests.cpp
                src/service/admin/admin_recovery.cpp
                tests/unit/service/admin/admin_recovery_tests.cpp
                src/service/admin/admin_recovery_archive.cpp
                tests/unit/service/admin/admin_recovery_archive_tests.cpp
                src/utils/input_filter.cpp
                tests/unit/utils/input_filter_tests.cpp
                tests/unit/utils/fd_io_tests.cpp
                src/service/admin/password_policy.cpp
                tests/unit/service/admin/password_policy_tests.cpp
                src/service/admin/access_revocation.cpp
                src/service/admin/cli_session_registry.cpp
                src/service/cmd/cli_handoff.cpp
                tests/unit/service/admin/cli_handoff_tests.cpp
                tests/unit/service/admin/cli_session_registry_tests.cpp
                src/service/auth/runtime_credentials.cpp
                tests/unit/service/auth/runtime_credentials_tests.cpp
                src/service/httpd/handlers/service_authorization.cpp
                src/service/httpd/administrator_request.cpp
                tests/unit/service/httpd/administrator_api_tests.cpp
                src/service/httpd/login_request.cpp
                tests/unit/service/httpd/login_request_tests.cpp
                src/service/httpd/cfg/save.cpp
                tests/unit/service/httpd/cfg_save_tests.cpp
                src/service/httpd/cfg/transaction.cpp
                tests/unit/service/httpd/cfg_transaction_tests.cpp
                src/service/cfgapi/cfg_update.cpp
                tests/unit/service/cfgapi/cfg_update_tests.cpp
                src/service/cfgapi/cfg_revision.cpp
                tests/unit/service/cfgapi/cfg_revision_tests.cpp
                tests/unit/base/smithlog_tests.cpp
                tests/unit/service/core/authpam_tests.cpp
                tests/unit/service/daemon_tests.cpp
                tests/unit/service/netservice_tests.cpp
                tests/unit/service/httpd/httpd_tests.cpp

                src/inspect/engine.hpp
                src/inspect/engine/http.cpp
                src/inspect/dns.cpp
                src/inspect/dnsengine.hpp
                src/policy/inspectors.cpp
                src/inspect/dnsinspector.cpp
                src/inspect/fp/ja4.cpp

                socle/common/display.cpp
                socle/traflog/tests/test_pcapapi.cpp
                socle/traflog/tests/test_pcapng.cpp
                socle/tests/test_tls.cpp
                socle/tests/tests_peering.cpp
                socle/tests/tests_mempool.cpp
                socle/tests/socketinfo_tests.cpp
                socle/tests/transport_lifecycle_tests.cpp
                socle/common/tests/cache_tests.cpp
                socle/common/tests/mempool_tests.cpp
                socle/common/tests/buffer_tests.cpp
                socle/common/tests/base64_tests.cpp
                socle/common/tests/string_tests.cpp
                socle/common/tests/inet_tests.cpp
                socle/common/tests/timeops_tests.cpp
                socle/common/tests/ltventry_tests.cpp
                socle/common/tests/biostring_tests.cpp
                socle/common/tests/cast_tests.cpp
                )
        # Both headers instantiate the HTTP worker under Release LTO. Keep
        # their tests with the real curl transport and isolated daemon runtime.
        add_executable(sx_gtests_webhook_lifetime
                tests/unit/proxy/nbrhood_tests.cpp
                tests/unit/service/http/webhooks_tests.cpp
                tests/unit/service/http/webhook_lifetime_tests.cpp
                src/service/http/async_request.cpp
                src/service/webhook/webhook_broker.cpp
                src/service/http/request.cpp)
        target_compile_options(sx_gtests_webhook_lifetime PRIVATE
                -include ${PROJECT_SOURCE_DIR}/tests/unit/service/http/webhook_runtime_stub.hpp)
        target_link_libraries(sx_gtests_webhook_lifetime PRIVATE
                sxcftar::sxcftar gtest gtest_main "$<LINK_GROUP:RESCAN,socle_lib,socle_common_lib>"
                nlohmann_json::nlohmann_json pthread curl crypto ssl)
        add_test(NAME unit.webhook_lifetime COMMAND sx_gtests_webhook_lifetime)

        add_executable(sx_gtests_file_download
                tests/unit/service/file_download_tests.cpp
                src/service/file_download.cpp
                src/service/http/request.cpp)
        target_compile_options(sx_gtests_file_download PRIVATE
                -include ${PROJECT_SOURCE_DIR}/tests/unit/service/http/webhook_runtime_stub.hpp)
        target_link_libraries(sx_gtests_file_download PRIVATE
                gtest gtest_main "$<LINK_GROUP:RESCAN,socle_lib,socle_common_lib>"
                pthread curl crypto ssl)
        add_test(NAME unit.file_download COMMAND sx_gtests_file_download)
        set_tests_properties(unit.file_download PROPERTIES LABELS "native;unit" TIMEOUT 15)

        add_executable(sx_gtests_http1
                tests/unit/proxy/connection_start_test.cpp
                tests/unit/inspect/http1_tests.cpp
                tests/unit/inspect/http1_framing_tests.cpp
                tests/unit/inspect/http2_content_framing_tests.cpp
                tests/unit/inspect/protocol_views_tests.cpp
                tests/unit/inspect/http3_engine_tests.cpp
                tests/unit/inspect/http_diagnostics_tests.cpp
                src/inspect/engine/http3_response.cpp
                src/proxy/quic/h3_replacement.cpp
                src/proxy/quic/h3capture.cpp
                tests/unit/inspect/protocol_fork_tests.cpp
                tests/unit/inspect/protocol_fork_benchmark.cpp
                src/inspect/protocol_fork.cpp
                src/inspect/protocol_adapter.cpp
                src/inspect/engine/http2_adapter.cpp
                src/inspect/engine/http3_adapter.cpp
                src/inspect/http_diagnostics.cpp
                src/inspect/protocol_views.cpp

                src/inspect/engine.hpp
                src/inspect/engine/http.cpp
                src/inspect/fp/ja4.cpp
                src/inspect/dns.cpp
                src/inspect/dnsengine.hpp
                src/policy/inspectors.cpp
                src/inspect/dnsinspector.cpp
                src/ext/libcidr/cidr.cpp
                src/policy/addrobj.cpp
        )
        add_executable(sx_gtests_startstoptls
                src/inspect/pcre2_match.cpp
                tests/unit/proxy/startstoptls_test.cpp
                tests/unit/proxy/flowmatch_test.cpp
        )
        add_executable(sx_gtests_httpconnect
                tests/unit/proxy/httpconnect/httpconnectrequest_test.cpp
                tests/unit/proxy/explicitproxyport_test.cpp
                src/proxy/httpconnect/httpconnectrequest.cpp
        )

        add_executable(sx_gtests_reloadable
                src/service/reload/file_reload_service.cpp
                tests/unit/service/reload/reloadable_resource_test.cpp
        )

        add_executable(sx_gtests_networkd_blackhole
                src/service/networkd/editor.cpp
                tests/unit/service/networkd/editor_tests.cpp
                src/service/networkd/events.cpp
                tests/unit/service/networkd/events_tests.cpp
                src/service/networkd/migration.cpp
                tests/unit/service/networkd/migration_tests.cpp
                src/service/networkd/config.cpp
                tests/unit/service/networkd/config_rules_tests.cpp
                src/service/networkd/control.cpp
                tests/unit/service/networkd/control_tests.cpp
                src/service/networkd/interfaces.cpp
                src/service/networkd/client.cpp
                src/service/networkd/rules.cpp
                tests/unit/service/networkd/blackhole_validation_tests.cpp)
        target_include_directories(sx_gtests_networkd_blackhole PRIVATE ${PROJECT_SOURCE_DIR}/src)
        target_link_libraries(sx_gtests_networkd_blackhole PRIVATE
                sxcftar::sxcftar ${LIBCONFIGPP_LIBRARIES}
                nlohmann_json::nlohmann_json gtest gtest_main pthread)
        add_test(NAME unit.networkd_blackhole COMMAND sx_gtests_networkd_blackhole)

        add_executable(sx_gtests_cfg_archive_monitor
                src/utils/crypto.cpp
                src/service/comm.cpp
                src/service/priv_broker.cpp
                src/service/reload/file_reload_service.cpp
                src/service/cfgapi/cfg_archive_monitor.cpp
                tests/unit/service/cfg_archive_monitor_tests.cpp
        )

        add_executable(sx_gtests_network_context
                src/service/network_context.cpp
                tests/unit/service/network_context_tests.cpp
        )

        add_executable(webhook_control_test tests/webhook_control_test.cpp)
        target_include_directories(webhook_control_test PRIVATE
                ${PROJECT_SOURCE_DIR}/src
                ${PROJECT_SOURCE_DIR}/third_party/nlohmann/include)
        target_compile_options(webhook_control_test PRIVATE -UNDEBUG)
        add_test(NAME unit.webhook_control COMMAND webhook_control_test)

        add_executable(sx_gtests_privsep
                socle/tests/privileged_socket_tests.cpp
        )

        add_executable(sx_gtests_priv_broker
                src/utils/crypto.cpp
                src/service/comm.cpp
                src/service/priv_broker.cpp
                tests/unit/service/comm_tests.cpp
                tests/unit/service/priv_broker_tests.cpp
        )

        add_executable(sx_gtests_gre_broker
                src/service/comm.cpp
                src/service/gre_broker.cpp
                tests/unit/service/gre_broker_tests.cpp
        )
        # Inject shutdown exactly between readiness and accept in GRE tests.
        target_link_options(sx_gtests_gre_broker PRIVATE "-Wl,--wrap=accept4")
        add_executable(sx_gtests_cli_broker
                src/service/cli/cli_broker.cpp
                tests/unit/service/cli_broker_tests.cpp
                tests/unit/service/ssh_policy_tests.cpp
        )
        target_link_options(sx_gtests_cli_broker PRIVATE "-Wl,--wrap=poll")
        add_executable(sx_gtests_api_broker
                src/service/cli/cli_broker.cpp
                src/service/api/api_broker.cpp
                tests/unit/service/api_broker_tests.cpp
        )
        add_executable(sx_gtests_webhook_broker
                src/service/cli/cli_broker.cpp
                src/service/stream/tcp_relay.cpp
                src/service/webhook/webhook_broker.cpp
                tests/unit/service/webhook_broker_tests.cpp
        )
        target_compile_definitions(sx_gtests_webhook_broker PRIVATE
                SMITHPROXY_SOURCE_DIR="${PROJECT_SOURCE_DIR}")

        # Keep syscall fault injection isolated from the application and other
        # tests. These wrappers exercise failures before and after publication.
        add_executable(sx_gtests_atomic_json
                tests/unit/utils/atomic_json_tests.cpp
                tests/unit/utils/atomic_json_fault_tests.cpp)
        target_link_libraries(sx_gtests_atomic_json PRIVATE
                gtest gtest_main nlohmann_json::nlohmann_json pthread)
        target_link_options(sx_gtests_atomic_json PRIVATE
                -Wl,--wrap=fsync -Wl,--wrap=fclose -Wl,--wrap=rename
                -Wl,--wrap=lstat -Wl,--wrap=fstat -Wl,--wrap=fchown)

        add_executable(custom_cert_fallback_tests tests/tls/custom_cert_fallback_tests.cpp)
        target_link_libraries(custom_cert_fallback_tests gtest gtest_main socle_lib pthread crypto ssl)
        add_test(NAME unit.custom_cert_fallback COMMAND custom_cert_fallback_tests)
        set_tests_properties(unit.custom_cert_fallback PROPERTIES
                WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}" LABELS "native;unit;tls")

        add_executable(tls_testbed
                tests/tls/tls_testbed.cpp)
        add_executable(transfer_testbed
                socle/tests/test_transfer.cpp)
        target_compile_definitions(tls_testbed PRIVATE
                SMITHPROXY_SOURCE_DIR="${PROJECT_SOURCE_DIR}")

        target_link_libraries(sx_gtests sxcftar::sxcftar gtest gtest_main sxcli2::sxcli2 smithproxy_qpack socle_lib PkgConfig::PCRE2 pthread crypto ssl crypt
                LibArchive::LibArchive nlohmann_json::nlohmann_json ${UNWIND_LIB})
        add_executable(sx_gtests_cfg_tar
                src/ext/nltemplate/nltemplate.cpp
                src/service/cfgapi/cfg_template_files.cpp
                src/service/cfgapi/cfg_template_maintenance.cpp
                src/service/cfgapi/cfg_update.cpp
                src/service/cfgapi/cfg_revision.cpp
                src/service/cfgapi/cfg_write_gate.cpp
                src/service/cfgapi/cfg_lease.cpp
                tests/unit/service/cfg_runtime_io_tests.cpp
                tests/unit/service/cfg_template_maintenance_tests.cpp
                src/resources/default_templates.cpp
                tests/unit/service/default_templates_tests.cpp
                src/utils/crypto.cpp
                src/ext/libsxcftar/tests/unit/service/cfg_tar_tests.cpp
                src/ext/libsxcftar/tests/unit/service/cfg_archive_tests.cpp
                src/ext/libsxcftar/tests/unit/service/cfg_archive_session_tests.cpp
                src/ext/libsxcftar/tests/unit/service/cfg_pack_tests.cpp
                src/ext/libsxcftar/tests/unit/service/cfg_runtime_tree_tests.cpp)
        target_link_libraries(sx_gtests_cfg_tar PRIVATE sxcftar::sxcftar socle_common_lib gtest gtest_main
                pthread crypto ssl LibArchive::LibArchive nlohmann_json::nlohmann_json
                ${LIBCONFIGPP_LIBRARIES})
        target_compile_definitions(sx_gtests_cfg_tar PRIVATE
                SMITHPROXY_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
        add_test(NAME unit.cfg_tar COMMAND sx_gtests_cfg_tar)

        add_executable(sx_gtests_cfg_io_faults
                src/utils/crypto.cpp
                src/ext/libsxcftar/tests/unit/service/cfg_io_fault_tests.cpp)
        target_link_libraries(sx_gtests_cfg_io_faults PRIVATE sxcftar::sxcftar gtest gtest_main
                pthread crypto LibArchive::LibArchive nlohmann_json::nlohmann_json)
        target_link_options(sx_gtests_cfg_io_faults PRIVATE
                -Wl,--wrap=open -Wl,--wrap=openat
                -Wl,--wrap=fstat -Wl,--wrap=fstatat -Wl,--wrap=lstat
                -Wl,--wrap=read -Wl,--wrap=write -Wl,--wrap=fsync
                -Wl,--wrap=dup -Wl,--wrap=fdopendir -Wl,--wrap=readdir
                -Wl,--wrap=mkdir -Wl,--wrap=mkdirat
                -Wl,--wrap=archive_read_new
                -Wl,--wrap=archive_read_support_format_tar
                -Wl,--wrap=archive_read_open_memory
                -Wl,--wrap=archive_read_next_header
                -Wl,--wrap=archive_errno -Wl,--wrap=archive_entry_pathname
                -Wl,--wrap=archive_read_data
                -Wl,--wrap=archive_write_new
                -Wl,--wrap=archive_write_set_format_pax_restricted
                -Wl,--wrap=archive_write_open -Wl,--wrap=archive_entry_new
                -Wl,--wrap=archive_write_header -Wl,--wrap=archive_write_data
                -Wl,--wrap=archive_write_close)
        add_test(NAME unit.cfg_io_faults COMMAND sx_gtests_cfg_io_faults)
        set_tests_properties(unit.cfg_tar PROPERTIES LABELS "native;unit")
        if("${USE_PAM}" STREQUAL "Y")
            target_link_libraries(sx_gtests pam)
        endif()
        if (LIBCONFIGPP_FOUND)
            target_link_libraries(sx_gtests ${LIBCONFIGPP_LIBRARIES})
        endif()
        target_link_libraries(sx_gtests_http1 gtest gtest_main socle_lib smithproxy_qpack
                nlohmann_json::nlohmann_json pthread crypto ssl)
        target_link_libraries(sx_gtests_startstoptls
                gtest gtest_main
                "$<LINK_GROUP:RESCAN,socle_lib,socle_common_lib>"
                PkgConfig::PCRE2 pthread crypto ssl)
        target_link_libraries(sx_gtests_httpconnect gtest gtest_main)
        target_link_libraries(sx_gtests_reloadable gtest gtest_main pthread)
        target_link_libraries(sx_gtests_network_context gtest gtest_main pthread socle_common_lib
                nlohmann_json::nlohmann_json ${LIBCONFIGPP_LIBRARIES})
        target_link_libraries(sx_gtests_privsep gtest gtest_main socle_lib pthread crypto ssl)
        target_link_libraries(sx_gtests_priv_broker gtest gtest_main socle_lib pthread crypto ssl)
        target_link_libraries(sx_gtests_cfg_archive_monitor PRIVATE
                sxcftar::sxcftar gtest gtest_main socle_lib pthread crypto ssl
                LibArchive::LibArchive nlohmann_json::nlohmann_json)
        target_link_libraries(sx_gtests_gre_broker gtest gtest_main socle_lib pthread crypto ssl)
        target_link_libraries(sx_gtests_cli_broker gtest gtest_main pthread crypto)
        target_link_libraries(sx_gtests_api_broker gtest gtest_main pthread crypto)
        target_link_libraries(sx_gtests_webhook_broker gtest gtest_main pthread curl crypto ssl)
        if("${USE_LMHPP}" STREQUAL "Y")
            target_link_libraries(sx_gtests_api_broker lmhpp::lmhpp)
        endif()
        target_link_libraries(tls_testbed gtest gtest_main socle_lib pthread crypto ssl)
        target_link_libraries(transfer_testbed gtest gtest_main socle_lib pthread crypto ssl)
        target_link_libraries (sx_gtests nlohmann_json::nlohmann_json)
        target_compile_definitions(sx_gtests PRIVATE SX_CFG_TRANSACTION_CODEC_ONLY)

        # Focused QUIC integration target. It intentionally avoids the legacy
        # unrelated application tests while keeping the complete MultiFlow,
        # wire-format, adapter, listener, and end-to-end stack in one runner.
        add_executable(quic_testbed
                tests/unit/proxy/multiflow/fake_tests.cpp
                src/proxy/multiflow/mfflowcom.cpp
                tests/unit/proxy/multiflow/mfflowcom_tests.cpp
                src/proxy/multiflow/mfproxy.cpp
                tests/unit/proxy/multiflow/mfproxy_tests.cpp
                socle/common/tests/meter_tests.cpp
                src/proxy/quic/wire.cpp
                tests/unit/proxy/quic/wire_tests.cpp
                src/inspect/engine/http3_response.cpp
                src/proxy/quic/h3_replacement.cpp
                src/proxy/quic/h3capture.cpp
                src/proxy/quic/spq1.cpp
                tests/unit/proxy/quic/h3capture_tests.cpp
                tests/unit/proxy/quic/spq1_tests.cpp
                tests/unit/proxy/quic/qpack_vendor_tests.cpp
                src/proxy/quic/openssl.cpp
                src/inspect/fp/ja4.cpp
                src/proxy/quic/transport.cpp
                src/proxy/quic/hooks.cpp
                tests/unit/proxy/quic/openssl_tests.cpp
                src/proxy/capture_protocol_tracer.cpp
                src/service/quic/quicservice.cpp
                src/service/quic/worker_dispatcher.cpp
                tests/unit/service/quic/quicservice_tests.cpp
                tests/quic/testbed/quic_testbed.cpp
        )
        # Lifecycle probes are absent from the production binary and class layout.
        target_compile_definitions(quic_testbed PRIVATE SMITHPROXY_QUIC_LIFECYCLE_PROBE)
        target_link_libraries(quic_testbed gtest smithproxy_qpack socle_lib
                nlohmann_json::nlohmann_json pthread crypto ssl)

        add_executable(quic_test_node
                src/proxy/multiflow/mfflowcom.cpp
                src/proxy/multiflow/mfproxy.cpp
                src/proxy/quic/wire.cpp
                src/inspect/engine/http3_response.cpp
                src/proxy/quic/h3_replacement.cpp
                src/proxy/quic/h3capture.cpp
                src/proxy/quic/spq1.cpp
                src/proxy/quic/openssl.cpp
                src/proxy/quic/transport.cpp
                src/proxy/quic/hooks.cpp
                src/proxy/capture_protocol_tracer.cpp
                src/service/quic/quicservice.cpp
                src/service/quic/worker_dispatcher.cpp
                tests/quic/testbed/quic_test_node.cpp
        )
        target_link_libraries(quic_test_node smithproxy_qpack nlohmann_json::nlohmann_json socle_lib pthread crypto ssl)

        if(BUILD_TESTING)
            add_test(NAME unit.core COMMAND sx_gtests
                    --gtest_filter=-InetTest.*:PcapExperiments.*:DNS_tests.*:ResolverSetTest.*:DnsCacheTrust.*:OpenSSLUtilities.*:Crypto/CertificateIdentity.*)
            # Keep certificate parsing and identity regressions visible in native/full.
            add_test(NAME unit.crypto COMMAND sx_gtests
                    --gtest_filter=OpenSSLUtilities.*:Crypto/CertificateIdentity.*)
            set_tests_properties(unit.crypto PROPERTIES
                    LABELS "native;unit;crypto"
                    WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}" TIMEOUT 120)
            # Separate processes give Full P8 independent scheduling slots;
            # these loopback-only cases bind ephemeral ports and share no fixtures.
            add_test(NAME unit.dns_resolvers COMMAND sx_gtests
                    --gtest_filter=ResolverSetTest.*)
            add_test(NAME integration.dns_cache COMMAND sx_gtests
                    --gtest_filter=DnsCacheTrust.*)
            set_tests_properties(unit.dns_resolvers PROPERTIES
                    LABELS "native;unit;dns;security" TIMEOUT 30)
            set_tests_properties(integration.dns_cache PROPERTIES
                    LABELS "native;integration;dns;security" TIMEOUT 60)
            add_test(NAME unit.listener_lifecycle COMMAND sx_gtests
                    --gtest_filter=Libcli2.*Confirmation*:ConfigCli2Test.*Confirmation*:CfgValue.CopyAssignment*:CfgValue.LiveListenerMetadata*:CfgValue.LiveWorkerMetadata*:LiveListenerLifecycle.*:ThreadedWorkerLifecycle.*:QuicListenerService.*Drain*)
            # Mandatory regression for CLI log-target churn. Keep this named
            # separately so every native patch run reports it explicitly.
            add_test(NAME unit.logging_concurrency COMMAND sx_gtests
                    --gtest_filter=LogMux.RemoteTargetLifecycleIsSafeDuringConcurrentLogging)
            add_test(NAME unit.http1 COMMAND sx_gtests_http1
                    --gtest_filter=-HTTP1.benchmark:ProtocolForkBenchmark.*)
            add_test(NAME unit.http_diagnostics COMMAND sx_gtests_http1 --gtest_filter=HttpDiagnostics.*)
            add_test(NAME unit.http3 COMMAND sx_gtests_http1 --gtest_filter=Http3Engine.*)
            add_test(NAME unit.http3_replacement COMMAND quic_testbed
                    --gtest_filter=H3Replacement.*:H3Capture.Replacement*)
            add_test(NAME unit.http3_capture COMMAND quic_testbed
                    --gtest_filter=H3Capture.*:QpackVendor.*)
            add_test(NAME unit.protocol_views COMMAND sx_gtests_http1
                    --gtest_filter=*ProtocolViews*
                    --gtest_output=xml:protocol-views-results.xml)
            add_test(NAME unit.startstoptls COMMAND sx_gtests_startstoptls)
            add_test(NAME unit.httpconnect COMMAND sx_gtests_httpconnect)
            add_test(NAME unit.reloadable COMMAND sx_gtests_reloadable)
            add_test(NAME unit.cfg_archive_monitor COMMAND sx_gtests_cfg_archive_monitor)
            add_test(NAME unit.network_context COMMAND sx_gtests_network_context)
            add_test(NAME unit.privsep COMMAND sx_gtests_privsep)
            add_test(NAME unit.priv_broker COMMAND sx_gtests_priv_broker)
            add_test(NAME unit.gre_broker COMMAND sx_gtests_gre_broker)
            add_test(NAME unit.cli_broker COMMAND sx_gtests_cli_broker)
            add_test(NAME unit.api_broker COMMAND sx_gtests_api_broker)
            add_test(NAME unit.webhook_broker COMMAND sx_gtests_webhook_broker)
            add_test(NAME integration.tls_testbed COMMAND tls_testbed)
            add_test(NAME integration.transfer_testbed COMMAND transfer_testbed)
            add_test(NAME integration.quic_testbed COMMAND quic_testbed)
            add_test(NAME integration.h3_replacement COMMAND quic_testbed
                    --gtest_filter=TlsParity/QuicCertificateReplacement.*:QuicTestbed.ReplacementOverride*)
            add_test(NAME benchmark.http1 COMMAND sx_gtests_http1 --gtest_filter=HTTP1.benchmark)
            add_test(NAME benchmark.protocol_fork COMMAND sx_gtests_http1
                    --gtest_filter=ProtocolForkBenchmark.*)
            set_tests_properties(benchmark.protocol_fork PROPERTIES
                    LABELS "benchmark" TIMEOUT 300 RUN_SERIAL TRUE)
            add_test(NAME external.inet COMMAND sx_gtests --gtest_filter=InetTest.*)
            add_test(NAME external.pcap_experiments COMMAND sx_gtests
                    --gtest_filter=PcapExperiments.*)
            add_test(NAME external.dns COMMAND sx_gtests
                    --gtest_filter=DNS_tests.*)
            add_test(NAME extended.quic_soak COMMAND ${CMAKE_COMMAND} -E env
                    QUIC_TESTBED_BUILD_DIR=${CMAKE_BINARY_DIR}
                    ${PROJECT_SOURCE_DIR}/tools/quic-soak-test.sh)
            add_test(NAME external.quic_interop COMMAND ${CMAKE_COMMAND} -E env
                    QUIC_TESTBED_BUILD_DIR=${CMAKE_BINARY_DIR}
                    ${PROJECT_SOURCE_DIR}/tools/quic-interop-test.sh)
            add_test(NAME privileged.quic_tproxy COMMAND ${CMAKE_COMMAND} -E env
                    QUIC_TESTBED_BUILD_DIR=${CMAKE_BINARY_DIR}
                    ${PROJECT_SOURCE_DIR}/tools/quic-tproxy-test.sh)
            add_test(NAME platform.linux_distros
                    COMMAND ${PROJECT_SOURCE_DIR}/tools/test-linux-distros.sh)
            set_tests_properties(
                    unit.core unit.listener_lifecycle unit.http1 unit.http3_replacement unit.startstoptls unit.httpconnect unit.reloadable
                    unit.cfg_archive_monitor unit.network_context
                    PROPERTIES LABELS "native;unit")
            set_tests_properties(unit.listener_lifecycle
                    PROPERTIES WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
            set_tests_properties(
                    unit.privsep unit.priv_broker unit.gre_broker unit.cli_broker unit.api_broker
                    unit.webhook_broker
                    PROPERTIES LABELS "native;unit;security;privsep")
            set_tests_properties(
                    integration.tls_testbed integration.transfer_testbed integration.quic_testbed integration.h3_replacement
                    PROPERTIES LABELS "native;integration")
            set_tests_properties(benchmark.http1 PROPERTIES LABELS "benchmark")
            set_tests_properties(external.inet external.pcap_experiments external.dns
                    PROPERTIES LABELS "external;privileged")
            set_tests_properties(external.quic_interop
                    PROPERTIES LABELS "external;quic" SKIP_RETURN_CODE 77
                    TIMEOUT 300 RUN_SERIAL TRUE)
            set_tests_properties(privileged.quic_tproxy
                    PROPERTIES LABELS "privileged;quic" SKIP_RETURN_CODE 77
                    TIMEOUT 300 RUN_SERIAL TRUE)
            set_tests_properties(extended.quic_soak
                    PROPERTIES LABELS "extended;quic;soak" TIMEOUT 1800 RUN_SERIAL TRUE)
            set_tests_properties(platform.linux_distros
                    PROPERTIES LABELS "platform" TIMEOUT 14400 RUN_SERIAL TRUE)
            # Core tests load repository fixtures (including QUIC certificates)
            # through source-relative paths.
            set_tests_properties(unit.core integration.quic_testbed
                    external.inet external.pcap_experiments external.dns PROPERTIES
                    WORKING_DIRECTORY ${PROJECT_SOURCE_DIR})
            # unit.core and both dedicated testbeds exercise the same QUIC/UDP
            # loopback corpus. Keep those three processes from racing over
            # transient kernel transport state while unrelated tests remain P8.
            set_tests_properties(unit.core integration.quic_testbed PROPERTIES
                    RESOURCE_LOCK quic_runtime)
            if(SMITHPROXY_COVERAGE)
                # The TLS/revocation corpus is intentionally broad and gcov
                # makes it several times slower than the normal unit run.
                set_tests_properties(unit.core PROPERTIES TIMEOUT 1800)
            else()
                set_tests_properties(unit.core PROPERTIES TIMEOUT 600)
            endif()
            set_tests_properties(integration.quic_testbed PROPERTIES TIMEOUT 180)
            set_tests_properties(external.inet external.pcap_experiments external.dns
                    PROPERTIES TIMEOUT 180)
            set_tests_properties(unit.reloadable PROPERTIES LABELS "native;unit;reload")
            set_tests_properties(unit.cfg_archive_monitor
                    PROPERTIES LABELS "native;unit;reload;config;security")
            set_tests_properties(unit.network_context PROPERTIES LABELS "native;unit;network")
            set_tests_properties(integration.tls_testbed PROPERTIES LABELS "native;integration;tls")
            set_tests_properties(integration.quic_testbed PROPERTIES LABELS "native;integration;quic")

            find_package(Python3 COMPONENTS Interpreter)
            if(Python3_Interpreter_FOUND)
                if(TARGET smithproxy-networkd)
                    add_test(NAME integration.networkd_service_validation
                            COMMAND ${Python3_EXECUTABLE}
                            ${PROJECT_SOURCE_DIR}/tests/integration/networkd/service_validation_test.py
                            $<TARGET_FILE_DIR:smithproxy-networkd>)
                    set_tests_properties(integration.networkd_service_validation PROPERTIES
                            LABELS "native;integration;networkd;config" TIMEOUT 60)
                    foreach(case IN ITEMS events migration_preview migration_write)
                        add_test(NAME integration.networkd_${case}
                                COMMAND ${Python3_EXECUTABLE}
                                ${PROJECT_SOURCE_DIR}/tests/integration/networkd/${case}_test.py
                                $<TARGET_FILE_DIR:smithproxy-networkd>)
                        set_tests_properties(integration.networkd_${case} PROPERTIES
                                LABELS "native;integration;networkd" TIMEOUT 60)
                    endforeach()
                    # Read-only document checks and migration preservation need no
                    # privileged networking; keep them in the normal regression suite.
                    add_test(NAME integration.networkd_config_documents
                            COMMAND ${Python3_EXECUTABLE}
                            ${PROJECT_SOURCE_DIR}/tests/integration/networkd/config_documents_test.py
                            $<TARGET_FILE_DIR:smithproxy-networkd>)
                    add_test(NAME integration.networkd_migration_inputs
                            COMMAND ${Python3_EXECUTABLE}
                            ${PROJECT_SOURCE_DIR}/tests/integration/networkd/migration_input_matrix_test.py
                            $<TARGET_FILE_DIR:smithproxy-networkd>
                            ${CMAKE_BINARY_DIR}/networkd-migration-input-results.json)
                    set_tests_properties(integration.networkd_config_documents
                            integration.networkd_migration_inputs PROPERTIES
                            LABELS "native;integration;networkd;config;migration" TIMEOUT 120)
                    find_program(SYSTEMD_ANALYZE_EXECUTABLE systemd-analyze)
                    if(SYSTEMD_ANALYZE_EXECUTABLE)
                        add_test(NAME install.networkd
                                COMMAND ${Python3_EXECUTABLE}
                                ${PROJECT_SOURCE_DIR}/tests/install/networkd_install.py
                                --build ${CMAKE_BINARY_DIR} --source ${PROJECT_SOURCE_DIR})
                        set_tests_properties(install.networkd PROPERTIES
                                LABELS "native;install;networkd;systemd" TIMEOUT 120)
                    endif()
                endif()
                add_test(NAME unit.core_api_registry
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpapi/core_api_registry_test.py
                        --source ${PROJECT_SOURCE_DIR})
                set_tests_properties(unit.core_api_registry PROPERTIES
                        LABELS "native;unit;api;security")
                add_test(NAME unit.quic_build_defaults
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/packaging/test_quic_build.py)
                set_tests_properties(unit.quic_build_defaults PROPERTIES
                        LABELS "native;unit;packaging" TIMEOUT 30)
                add_test(NAME unit.capture_output_gate
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/harness/test-capture-output.py)
                set_tests_properties(unit.capture_output_gate PROPERTIES
                        LABELS "native;capture" TIMEOUT 30)
                if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                    add_test(NAME integration.policy_revalidation
                            COMMAND ${Python3_EXECUTABLE}
                            ${PROJECT_SOURCE_DIR}/tests/integration/revalidation_gate.py
                            $<TARGET_FILE:smithproxy> ${CMAKE_BINARY_DIR}/revalidation-tests/standard)
                    foreach(quic_case policy role)
                        add_test(NAME integration.policy_revalidation_quic_${quic_case}
                                COMMAND ${Python3_EXECUTABLE}
                                ${PROJECT_SOURCE_DIR}/tests/integration/revalidation_gate.py
                                $<TARGET_FILE:smithproxy> ${CMAKE_BINARY_DIR}/revalidation-tests/quic-${quic_case}
                                --quic --trigger ${quic_case})
                        set_tests_properties(integration.policy_revalidation_quic_${quic_case}
                                PROPERTIES LABELS "native;integration;network;quic" TIMEOUT 120)
                    endforeach()
                    set_tests_properties(integration.policy_revalidation
                            PROPERTIES LABELS "native;integration;network" TIMEOUT 240)
                endif()
                add_test(NAME unit.capture_metadata_gate
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/harness/test-capture-metadata.py)
                set_tests_properties(unit.capture_metadata_gate PROPERTIES
                        LABELS "native;capture" TIMEOUT 30)
                if(USE_LIBSSH)
                    execute_process(
                            COMMAND ${Python3_EXECUTABLE} -c "import paramiko"
                            RESULT_VARIABLE PARAMIKO_IMPORT_RESULT
                            OUTPUT_QUIET ERROR_QUIET)
                    if(PARAMIKO_IMPORT_RESULT EQUAL 0)
                        add_test(NAME integration.ssh_mitm
                                COMMAND ${Python3_EXECUTABLE}
                                ${PROJECT_SOURCE_DIR}/tests/ssh/ssh_mitm_e2e.py
                                $<TARGET_FILE:smithproxy>
                                --source ${PROJECT_SOURCE_DIR})
                        set_tests_properties(integration.ssh_mitm PROPERTIES
                                LABELS "native;integration;ssh" TIMEOUT 180)
                    endif()
                endif()
                add_test(NAME integration.httpconnect
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpconnect/http_connect_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR})
                add_test(NAME stress.httpconnect
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpconnect/http_connect_stress.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR}
                        --connections 32 --concurrency 8 --failures 16)
                # Each path gets a private network namespace and its own ticket cache.
                if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                    foreach(path socks5 connect redirect tproxy identities mixed reload)
                        add_test(NAME integration.align_crypto_params.${path}
                                COMMAND ${Python3_EXECUTABLE}
                                ${PROJECT_SOURCE_DIR}/tests/tls/align_crypto_params.py
                                $<TARGET_FILE:smithproxy> --path ${path})
                        set_tests_properties(integration.align_crypto_params.${path}
                                PROPERTIES LABELS "native;integration;tls;align_crypto_params"
                                TIMEOUT 300)
                    endforeach()
                endif()

                add_test(NAME integration.starttls_socks
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/tls/starttls_socks_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR}
                        --protocol all --address ipv4-ip)
                add_test(NAME integration.socks5_udp
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/socks5/socks5_udp_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR})
                add_test(NAME integration.core-api
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpapi/http_api_integration.py
                        --build-type=$<CONFIG>
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR})
                add_test(NAME integration.http_api_no_gui
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpapi/no_gui_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR})
                add_test(NAME integration.http_api_no_api
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpapi/no_api_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR})
                add_test(NAME integration.webhook_need_more
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpapi/need_more_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR})
                add_test(NAME integration.webhook_control
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpapi/need_more_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR} --control-only)
                add_test(NAME integration.webhook_control_binary
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpapi/need_more_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR} --control-only --binary)
                set_tests_properties(integration.webhook_control integration.webhook_control_binary
                        PROPERTIES LABELS "native;integration" TIMEOUT 120)
                add_test(NAME integration.webhook_need_more_binary
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpapi/need_more_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR} --binary)
                set_tests_properties(integration.webhook_need_more integration.webhook_need_more_binary
                        PROPERTIES LABELS "native;integration" TIMEOUT 120)
                foreach(webhook_format json binary)
                    set(views_arguments --h2-views)
                    if(webhook_format STREQUAL "binary")
                        list(APPEND views_arguments --binary)
                    endif()
                    add_test(NAME integration.protocol_views_${webhook_format}
                            COMMAND ${Python3_EXECUTABLE}
                            ${PROJECT_SOURCE_DIR}/tests/httpapi/need_more_integration.py
                            --smithproxy $<TARGET_FILE:smithproxy>
                            --source ${PROJECT_SOURCE_DIR} ${views_arguments})
                    set_tests_properties(integration.protocol_views_${webhook_format}
                            PROPERTIES LABELS "native;integration;http2" TIMEOUT 180)
                    set(injection_arguments --h2-inject)
                    if(webhook_format STREQUAL "binary")
                        list(APPEND injection_arguments --binary)
                    endif()
                    add_test(NAME integration.protocol_injection_${webhook_format}
                            COMMAND ${Python3_EXECUTABLE}
                            ${PROJECT_SOURCE_DIR}/tests/httpapi/need_more_integration.py
                            --smithproxy $<TARGET_FILE:smithproxy>
                            --source ${PROJECT_SOURCE_DIR} ${injection_arguments})
                    set_tests_properties(integration.protocol_injection_${webhook_format}
                            PROPERTIES LABELS "native;integration;http2" TIMEOUT 180)
                endforeach()
                add_test(NAME integration.connection_start
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/httpapi/need_more_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR} --setup-only)
                set_tests_properties(integration.connection_start
                        PROPERTIES LABELS "native;integration;webhook" TIMEOUT 180)
                add_test(NAME integration.public_unix_cli
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/cli/public_unix_cli_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR})
                add_test(NAME integration.cli_run_as
                        COMMAND bash ${PROJECT_SOURCE_DIR}/tests/cli/run_as.sh
                        ${Python3_EXECUTABLE} ${PROJECT_SOURCE_DIR}/tests/cli/run_as.py
                        $<TARGET_FILE:smithproxy> ${SMITHPROXY_DEFAULT_CFTAR})
                set_tests_properties(integration.cli_run_as PROPERTIES
                        LABELS "native;integration;security;cli" TIMEOUT 90
                        SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                add_test(NAME integration.systemd_shutdown
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/cli/systemd_shutdown.py
                        $<TARGET_FILE:smithproxy> ${SMITHPROXY_DEFAULT_CFTAR})
                set_tests_properties(integration.systemd_shutdown PROPERTIES
                        LABELS "native;integration;systemd" TIMEOUT 90
                        SKIP_RETURN_CODE 77 RUN_SERIAL TRUE)
                add_test(NAME integration.admin_ssh_identity
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/cli/admin_ssh_identity_startup.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --native-archive ${SMITHPROXY_DEFAULT_CFTAR})
                add_test(NAME integration.main_process
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/process/main_process_e2e.py
                        $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR}
                        --native-archive ${SMITHPROXY_DEFAULT_CFTAR})
                add_test(NAME integration.cftar_schema_upgrade
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/process/cftar_schema_upgrade.py
                        $<TARGET_FILE:smithproxy>
                        --native-archive ${SMITHPROXY_DEFAULT_CFTAR})
                add_test(NAME integration.admin_schema_upgrade
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/process/admin_schema_upgrade.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --native-archive ${SMITHPROXY_DEFAULT_CFTAR})
                set_tests_properties(integration.admin_schema_upgrade
                        PROPERTIES LABELS "native;integration;config;admin" TIMEOUT 60 RUN_SERIAL TRUE)
                add_test(NAME integration.cftar_capture_schema_upgrade
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/process/cftar_schema_upgrade.py
                        $<TARGET_FILE:smithproxy>
                        --native-archive ${SMITHPROXY_DEFAULT_CFTAR} --from-schema 1051)
                set_tests_properties(integration.cftar_capture_schema_upgrade
                        PROPERTIES LABELS "native;integration;config;capture" TIMEOUT 120 RUN_SERIAL TRUE)
                add_test(NAME integration.cftar_tls_schema_upgrade
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/process/cftar_schema_upgrade.py
                        $<TARGET_FILE:smithproxy>
                        --native-archive ${SMITHPROXY_DEFAULT_CFTAR} --from-schema 1058)
                set_tests_properties(integration.cftar_tls_schema_upgrade
                        PROPERTIES LABELS "native;integration;config;tls" TIMEOUT 120 RUN_SERIAL TRUE)
                add_test(NAME integration.cftar_network_schema_upgrade
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/process/cftar_network_schema_upgrade.py
                        $<TARGET_FILE:smithproxy>
                        --native-archive ${SMITHPROXY_DEFAULT_CFTAR})
                set_tests_properties(integration.cftar_network_schema_upgrade
                        PROPERTIES LABELS "native;integration;config;networkd" TIMEOUT 120 RUN_SERIAL TRUE)
                set_tests_properties(integration.cftar_schema_upgrade
                        PROPERTIES LABELS "native;integration;config" TIMEOUT 120 RUN_SERIAL TRUE)
                add_test(NAME integration.redirect
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/transparent/redirect_integration.py
                        --smithproxy $<TARGET_FILE:smithproxy>
                        --source ${PROJECT_SOURCE_DIR})
                add_test(NAME unit.patch_runner_fuzz_areas
                        COMMAND ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-fuzz-areas.sh)
                add_test(NAME unit.patch_runner_fuzz_seeds
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-fuzz-seeds.py)
                add_test(NAME unit.patch_runner_coverage_report
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-coverage-report.py)
                add_test(NAME unit.patch_runner_pplay
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-pplay-fuzz.py)
                add_test(NAME unit.patch_runner_session_list_probe
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-session-list-probe.py)
                add_test(NAME unit.sslca_private_key_permissions
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/sslca/private_key_permissions.py
                        --source ${PROJECT_SOURCE_DIR})
                add_test(NAME integration.sslca_cftar
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/sslca/cftar_workspace.py
                        $<TARGET_FILE:smithproxy-cftar> ${SMITHPROXY_DEFAULT_CFTAR})
                set_tests_properties(integration.sslca_cftar PROPERTIES
                        LABELS "native;integration;config" TIMEOUT 30)
                add_test(NAME unit.patch_runner_cpu_faults
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-cpu-monitor-faults.py)
                set_tests_properties(unit.patch_runner_cpu_faults
                        PROPERTIES LABELS "native;unit" TIMEOUT 45 RUN_SERIAL TRUE)
                add_test(NAME unit.patch_runner_cpu_accounting
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-cpu-monitor-accounting.py)
                set_tests_properties(unit.patch_runner_cpu_accounting
                        PROPERTIES LABELS "native;unit" TIMEOUT 30)
                add_test(NAME extended.patch_runner_cpu_diagnostics
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-cpu-monitor-diagnostics.py)
                set_tests_properties(extended.patch_runner_cpu_diagnostics
                        PROPERTIES LABELS "native;extended" TIMEOUT 600 RUN_SERIAL TRUE)
                add_test(NAME unit.patch_runner_cpu_monitor
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-cpu-monitor.py)
                set_tests_properties(unit.patch_runner_cpu_monitor
                        PROPERTIES LABELS "native;unit" TIMEOUT 45 RUN_SERIAL TRUE)
                set_tests_properties(unit.patch_runner_cpu_monitor unit.patch_runner_cpu_faults
                        extended.patch_runner_cpu_diagnostics PROPERTIES
                        ENVIRONMENT "CPU_MONITOR_BINARY=$<TARGET_FILE:smithproxy-cpu-monitor>")
                add_test(NAME unit.patch_runner_native_parallel
                        COMMAND ${PROJECT_SOURCE_DIR}/tests/patch-runner/test-native-parallel.sh)
                add_test(NAME integration.wireshark_spq1
                        COMMAND ${Python3_EXECUTABLE}
                        ${PROJECT_SOURCE_DIR}/tools/wireshark/test_spquic.py)
                set_tests_properties(
                        integration.httpconnect integration.starttls_socks integration.socks5_udp integration.core-api integration.http_api_no_gui integration.http_api_no_api
                        integration.public_unix_cli integration.admin_ssh_identity integration.main_process integration.redirect integration.wireshark_spq1
                        PROPERTIES LABELS "native;integration")
                set_tests_properties(unit.logging_concurrency PROPERTIES LABELS "native;unit" TIMEOUT 30)
                # This test already creates its own concurrent load and starts
                # a full proxy instance. Keep unrelated process tests from
                # perturbing its startup and shutdown timing.
                set_tests_properties(stress.httpconnect PROPERTIES
                        LABELS "native;integration;stress" RUN_SERIAL TRUE)
                set_tests_properties(
                        integration.httpconnect stress.httpconnect integration.starttls_socks integration.socks5_udp integration.core-api integration.http_api_no_gui integration.http_api_no_api
                        integration.main_process integration.redirect PROPERTIES TIMEOUT 120)
                set_tests_properties(integration.public_unix_cli PROPERTIES
                        LABELS "native;integration;security;cli" TIMEOUT 45)
                set_tests_properties(integration.admin_ssh_identity PROPERTIES
                        LABELS "native;integration;security;cli;ssh" TIMEOUT 90
                        RUN_SERIAL TRUE)
                set_tests_properties(
                        unit.patch_runner_fuzz_areas unit.patch_runner_fuzz_seeds
                        unit.patch_runner_pplay unit.patch_runner_native_parallel
                        unit.sslca_private_key_permissions
                        PROPERTIES LABELS "native;unit")
            endif()
        endif()
    endif()
ENDIF()

option(SMITHPROXY_FUZZING "Build Clang libFuzzer targets" OFF)
if(SMITHPROXY_FUZZING)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SMITHPROXY_FUZZING requires Clang/libFuzzer")
    endif()

    function(smithproxy_fuzzer target)
        target_compile_options(${target} PRIVATE
                -fsanitize=fuzzer,address,undefined
                -fno-omit-frame-pointer)
        target_link_options(${target} PRIVATE
                -fsanitize=fuzzer,address,undefined
                -fno-omit-frame-pointer)
    endfunction()

    # socle is compiled as a support library for the state-machine harness.
    # Clang 21 diagnoses its legacy dependent-name spelling as an error under
    # the repository-wide -Werror policy, while older Clang and GCC accept it.
    foreach(support_target socle_common_lib socle_lib)
        if(TARGET ${support_target})
            target_compile_options(${support_target} PRIVATE
                    -Wno-error=missing-template-arg-list-after-template-kw)
        endif()
    endforeach()

    add_executable(quic_wire_fuzzer
            src/proxy/quic/wire.cpp
            tests/fuzz/proxy/quic/wire_fuzzer.cpp)
    smithproxy_fuzzer(quic_wire_fuzzer)

    add_executable(multiflow_fuzzer
            src/proxy/multiflow/mfflowcom.cpp
            src/proxy/multiflow/mfproxy.cpp
            tests/fuzz/proxy/multiflow/multiflow_fuzzer.cpp)
    target_link_libraries(multiflow_fuzzer socle_lib pthread)
    smithproxy_fuzzer(multiflow_fuzzer)

    add_executable(quic_lifecycle_fuzzer
            src/proxy/quic/openssl.cpp
            src/proxy/quic/transport.cpp
            src/proxy/quic/hooks.cpp
            src/proxy/quic/wire.cpp
            tests/fuzz/proxy/quic/lifecycle_fuzzer.cpp)
    target_link_libraries(quic_lifecycle_fuzzer socle_lib pthread crypto ssl)
    smithproxy_fuzzer(quic_lifecycle_fuzzer)

    add_executable(http1_framing_fuzzer
            tests/fuzz/inspect/http1_framing_fuzzer.cpp
            src/inspect/engine/http.cpp
            src/inspect/fp/ja4.cpp
            src/inspect/dns.cpp
            src/policy/inspectors.cpp
            src/inspect/dnsinspector.cpp
            src/ext/libcidr/cidr.cpp
            src/policy/addrobj.cpp)
    target_link_libraries(http1_framing_fuzzer socle_lib pthread crypto ssl)
    target_compile_options(http1_framing_fuzzer PRIVATE
            -Wno-error=missing-template-arg-list-after-template-kw)
    smithproxy_fuzzer(http1_framing_fuzzer)

    add_executable(http2_content_framing_fuzzer
            tests/fuzz/inspect/http2_content_framing_fuzzer.cpp
            src/inspect/engine/http.cpp
            src/inspect/fp/ja4.cpp
            src/inspect/dns.cpp
            src/policy/inspectors.cpp
            src/inspect/dnsinspector.cpp
            src/ext/libcidr/cidr.cpp
            src/policy/addrobj.cpp)
    target_link_libraries(http2_content_framing_fuzzer socle_lib pthread crypto ssl)
    target_compile_options(http2_content_framing_fuzzer PRIVATE
            -Wno-error=missing-template-arg-list-after-template-kw)
    smithproxy_fuzzer(http2_content_framing_fuzzer)

    # Compile the parser sources directly so libFuzzer instruments the library code.
    add_executable(cfg_tar_fuzzer
            tests/fuzz/service/cfg_tar_fuzzer.cpp
            src/ext/libsxcftar/src/service/cfgapi/cfg_schema.cpp
            src/ext/libsxcftar/src/service/cfgapi/cfg_tar.cpp
            src/ext/libsxcftar/src/service/cfgapi/cfg_archive.cpp)
    target_link_libraries(cfg_tar_fuzzer sxcftar::sxcftar LibArchive::LibArchive nlohmann_json::nlohmann_json)
    smithproxy_fuzzer(cfg_tar_fuzzer)
endif()

option(SMITHPROXY_TLS_FUZZING "Build Clang TLS libFuzzer targets" OFF)
if(SMITHPROXY_TLS_FUZZING)
    if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        message(FATAL_ERROR "SMITHPROXY_TLS_FUZZING requires Clang/libFuzzer")
    endif()

    foreach(support_target socle_common_lib socle_lib)
        if(TARGET ${support_target})
            target_compile_options(${support_target} PRIVATE
                    -Wno-error=missing-template-arg-list-after-template-kw
                    -fsanitize=address,undefined
                    -fno-omit-frame-pointer)
        endif()
    endforeach()

    add_executable(tls_clienthello_fuzzer
            tests/fuzz/proxy/tls/clienthello_fuzzer.cpp)
    add_executable(tls_revocation_fuzzer
            tests/fuzz/proxy/tls/revocation_fuzzer.cpp)
    target_compile_definitions(tls_revocation_fuzzer PRIVATE
            SMITHPROXY_SOURCE_DIR="${PROJECT_SOURCE_DIR}")
    foreach(fuzz_target tls_clienthello_fuzzer tls_revocation_fuzzer)
        target_compile_options(${fuzz_target} PRIVATE
                -fsanitize=fuzzer,address,undefined
                -fno-omit-frame-pointer)
        target_link_options(${fuzz_target} PRIVATE
                -fsanitize=fuzzer,address,undefined
                -fno-omit-frame-pointer)
        target_link_libraries(${fuzz_target} socle_lib pthread crypto ssl)
    endforeach()
endif()

option(SMITHPROXY_TLS_SANITIZERS "Instrument the TLS testbed with ASan and UBSan" OFF)
if(SMITHPROXY_TLS_SANITIZERS)
    if(NOT TARGET tls_testbed)
        message(FATAL_ERROR "SMITHPROXY_TLS_SANITIZERS requires a Debug build with GTest")
    endif()
    foreach(sanitized_target
            socle_common_lib socle_lib smithproxy tls_testbed transfer_testbed
            sx_gtests sx_gtests_http1 sx_gtests_startstoptls sx_gtests_httpconnect
            sx_gtests_reloadable)
        target_compile_options(${sanitized_target} PRIVATE
                -fsanitize=address,undefined
                -fno-omit-frame-pointer)
        target_link_options(${sanitized_target} PRIVATE
                -fsanitize=address,undefined
                -fno-omit-frame-pointer)
    endforeach()
    # These reduced unit targets deliberately link inspector helpers without the full
    # MitmHostCX implementation. UBSan's vptr instrumentation would add an
    # otherwise unused RTTI reference and make this reduced unit target fail
    # to link. ASan and all other UBSan checks stay enabled.
    foreach(reduced_inspector_target sx_gtests sx_gtests_http1)
        target_compile_options(${reduced_inspector_target} PRIVATE -fno-sanitize=vptr)
        target_link_options(${reduced_inspector_target} PRIVATE -fno-sanitize=vptr)
    endforeach()
    # LeakSanitizer cannot operate under ptrace-based CI/sandbox runners.
    # Keep ASan bounds/UAF checks and UBSan enabled there.
    get_property(sanitized_tests DIRECTORY PROPERTY TESTS)
    if(sanitized_tests)
        set_tests_properties(${sanitized_tests}
                PROPERTIES ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0")
    endif()
endif()

set(CMAKE_MODULE_PATH ${CMAKE_MODULE_PATH} "${CMAKE_SOURCE_DIR}")

if (LIBCONFIGPP_FOUND)
    target_link_libraries (smithproxy sxcftar::sxcftar ${LIBCONFIGPP_LIBRARIES})
endif (LIBCONFIGPP_FOUND)

target_link_libraries (smithproxy crypt)
target_link_libraries (smithproxy nlohmann_json::nlohmann_json)
add_subdirectory(src/service/auth)
target_link_libraries(smithproxy smithproxy_auth_client)
target_sources(smithproxy PRIVATE
        src/service/admin/administrator_authenticator.cpp
        src/service/admin/auth_socket.cpp)
if(TARGET sx_gtests)
    target_sources(sx_gtests PRIVATE
            src/service/admin/auth_socket.cpp
            src/service/cli/auth_socket_client.cpp
            tests/unit/service/cli/auth_socket_client_tests.cpp
            tests/unit/service/admin/auth_socket_tests.cpp)
endif()
target_link_libraries (smithproxy curl)

if((CMAKE_SYSTEM_PROCESSOR MATCHES "arm") OR (CMAKE_SYSTEM_PROCESSOR STREQUAL "aarch64"))
    target_link_libraries (smithproxy atomic)
endif()

if(TARGET smithproxy-networkd)
    add_dependencies(smithproxy smithproxy-networkd)
endif()
target_link_libraries(smithproxy sxnetworkd_client sxnetworkd_config sxcli2::sxcli2 smithproxy_qpack socle_lib PkgConfig::PCRE2 pthread ssl crypto rt
        LibArchive::LibArchive ${UNWIND_LIB})

if("${USE_LIBSSH}" STREQUAL "Y")
    target_compile_definitions(smithproxy PRIVATE USE_LIBSSH)
    target_sources(smithproxy PRIVATE
            src/service/cli/auth_socket_client.cpp
            src/service/cli/ssh_identity.cpp
            src/service/cli/ssh_cli.cpp
            src/proxy/ssh/sshmitm.cpp
            src/proxy/ssh/sshstream.cpp)
    target_link_libraries(smithproxy LibSSH::LibSSH)
    if(TARGET sx_gtests)
        target_compile_definitions(sx_gtests PRIVATE USE_LIBSSH)
        target_sources(sx_gtests PRIVATE
                src/service/cli/ssh_cli.cpp
                src/service/cli/ssh_identity.cpp
                src/proxy/ssh/sshmitm.cpp
                tests/unit/service/cli/ssh_identity_tests.cpp
                tests/unit/proxy/ssh/sshmitm_test.cpp)
        target_link_libraries(sx_gtests LibSSH::LibSSH)
    endif()
endif()

if("${USE_LMHPP}" STREQUAL "Y")
    target_link_libraries(smithproxy lmhpp::lmhpp)
    if(TARGET sx_gtests)
        target_link_libraries(sx_gtests lmhpp::lmhpp)
    endif()
else()
    message(">> libmicrohttpd not used")
endif()

if("${USE_PAM}" STREQUAL "Y")
    target_link_libraries(smithproxy pam)
else()
    message(">> PAM not used")
endif()

if("${USE_PYTHON}" STREQUAL "Y")
    target_link_libraries(smithproxy ${PYTHON_LIBRARIES})
else()
    message(">> python not used")
endif()

if("${USE_HTTP2_ENGINE}" STREQUAL "Y")
    # target_link_libraries(smithproxy z)
endif()

if("${OPT_DEBUG_ASAN_LEAKS}" STREQUAL "Y")
    target_link_options(smithproxy PRIVATE -fsanitize=address)
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/install.cmake)

if("${USE_EXPERIMENT}" STREQUAL "Y")
    message(" >> !!! EXPERIMENTS ENABLED !!!" )
    message(" >> - software you built and install contain code which is probably not for general use" )
endif()

if(SMITHPROXY_ENABLE_NGTCP2)
    get_property(quic_targets DIRECTORY PROPERTY BUILDSYSTEM_TARGETS)
    foreach(quic_target IN LISTS quic_targets)
        get_target_property(quic_sources ${quic_target} SOURCES)
        if("src/proxy/quic/transport.cpp" IN_LIST quic_sources)
            target_sources(${quic_target} PRIVATE src/proxy/quic/ngtcp2.cpp src/proxy/quic/ngtcp2_worker.cpp)
            target_compile_definitions(${quic_target} PRIVATE SMITHPROXY_ENABLE_NGTCP2=1)
            target_link_libraries(${quic_target} smithproxy_ngtcp2)
        endif()
    endforeach()
    if(TARGET quic_testbed)
        # Run the same service/certificate/lifecycle corpus through the default
        # transport; clients and origins remain OpenSSL interoperability peers.
        add_test(NAME integration.quic_ngtcp2_testbed COMMAND quic_testbed)
        set_tests_properties(integration.quic_ngtcp2_testbed PROPERTIES
            ENVIRONMENT "SMITHPROXY_QUIC_BACKEND=ngtcp2"
            WORKING_DIRECTORY ${PROJECT_SOURCE_DIR}
            LABELS "native;integration;quic;ngtcp2" TIMEOUT 300
            RESOURCE_LOCK quic_runtime)
    endif()
endif()

# Opt-in integration test links the production configuration loader and writer.
# Full service sources avoid replacing configuration behavior with test stubs.
option(SMITHPROXY_SIGNATURE_ROUNDTRIP_TESTS "Build production signature persistence tests" OFF)
if(SMITHPROXY_SIGNATURE_ROUNDTRIP_TESTS)
    find_package(GTest REQUIRED)
    get_target_property(signature_test_sources smithproxy SOURCES)
    list(REMOVE_ITEM signature_test_sources src/main.cpp)
    add_executable(sx_gtests_signature_roundtrip ${signature_test_sources}
            tests/unit/service/cfgapi/signature_roundtrip_tests.cpp
            tests/unit/inspect/pcre2_match_tests.cpp
            tests/unit/inspect/signature_error_policy_tests.cpp)
    add_dependencies(sx_gtests_signature_roundtrip smithproxy-status-version)
    target_compile_definitions(sx_gtests_signature_roundtrip PRIVATE
            $<TARGET_PROPERTY:smithproxy,COMPILE_DEFINITIONS>)
    target_include_directories(sx_gtests_signature_roundtrip PRIVATE
            $<TARGET_PROPERTY:smithproxy,INCLUDE_DIRECTORIES>)
    target_link_libraries(sx_gtests_signature_roundtrip PRIVATE
            $<TARGET_PROPERTY:smithproxy,LINK_LIBRARIES> GTest::gtest_main)
    # Fault injection is confined to this test executable; production calls PCRE2 directly.
    target_link_options(sx_gtests_signature_roundtrip PRIVATE
            "-Wl,--wrap=pcre2_match_8"
            "-Wl,--wrap=pcre2_match_data_create_from_pattern_8"
            "-Wl,--wrap=pcre2_match_context_create_8")
    add_test(NAME integration.signature_roundtrip COMMAND sx_gtests_signature_roundtrip)
    set_tests_properties(integration.signature_roundtrip PROPERTIES
            LABELS "native;integration;signatures" TIMEOUT 60)
endif()
