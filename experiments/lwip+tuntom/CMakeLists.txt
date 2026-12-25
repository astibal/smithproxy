# Configured only by experiment.cmake. Use two local source trees, without
# fetching or patching either dependency in place.
set(LWIP_SOURCE "" CACHE PATH "lwIP repository root")
set(TUNTOM_SOURCE "" CACHE PATH "Tuntom repository root")
option(EXPERIMENT_COVERAGE "Measure the experimental engine and factory with GCC" OFF)

if(NOT EXISTS "${LWIP_SOURCE}/src/core/ipv4/ip4.c" OR NOT EXISTS "${TUNTOM_SOURCE}/src/protocol.hpp")
    message(FATAL_ERROR "Set LWIP_SOURCE and TUNTOM_SOURCE to their respective repository roots")
endif()

set(lwip "${LWIP_SOURCE}/src")
file(GLOB core "${lwip}/core/*.c" "${lwip}/core/ipv4/*.c")
set(ip4 "${lwip}/core/ipv4/ip4.c")
list(REMOVE_ITEM core "${ip4}")
find_program(PATCH patch REQUIRED)
add_custom_command(OUTPUT ip4.c
    COMMAND ${PATCH} --batch --fuzz=0 -o ip4.c "${ip4}" "${CMAKE_CURRENT_SOURCE_DIR}/stack/ip4.patch"
    DEPENDS "${ip4}" stack/ip4.patch VERBATIM)

# Keep the IPv4 routing and TCP lookup changes independently removable.
# With zero buckets the original TCP files and include tree are used verbatim.
set(VTCP_PCB_BUCKETS "128" CACHE STRING "Active TCP buckets (power of two, 0 disables)")
if(NOT VTCP_PCB_BUCKETS MATCHES "^(0|[1-9][0-9]*)$")
    message(FATAL_ERROR "VTCP_PCB_BUCKETS must be a nonnegative decimal integer")
endif()
math(EXPR remainder "${VTCP_PCB_BUCKETS} & (${VTCP_PCB_BUCKETS} - 1)")
if(remainder)
    message(FATAL_ERROR "VTCP_PCB_BUCKETS must be zero or a power of two")
endif()

set(lwip_includes stack/port)
if(VTCP_PCB_BUCKETS)
    set(stage "${CMAKE_CURRENT_BINARY_DIR}/pcb-index")
    set(files core/tcp.c core/tcp_in.c include/lwip/priv/tcp_priv.h)
    set(originals ${files})
    set(patched ${files})
    list(TRANSFORM originals PREPEND "${lwip}/")
    list(TRANSFORM patched PREPEND "${stage}/src/")

    add_custom_command(OUTPUT ${patched}
        COMMAND ${CMAKE_COMMAND} -E make_directory "${stage}/src/core" "${stage}/src/include/lwip/priv"
        COMMAND ${CMAKE_COMMAND} -E copy "${lwip}/core/tcp.c" "${lwip}/core/tcp_in.c" "${stage}/src/core"
        COMMAND ${CMAKE_COMMAND} -E copy "${lwip}/include/lwip/priv/tcp_priv.h" "${stage}/src/include/lwip/priv"
        COMMAND ${PATCH} --batch --forward --fuzz=0 -p1 -d "${stage}"
                -i "${CMAKE_CURRENT_SOURCE_DIR}/stack/pcb-index.patch"
        DEPENDS ${originals} stack/pcb-index.patch VERBATIM)

    list(REMOVE_ITEM core ${originals})
    list(APPEND core ${patched})
    list(APPEND lwip_includes "${stage}/src/include")
endif()
list(APPEND lwip_includes "${lwip}/include")

option(VTCP_ISOLATED "Load a private lwIP namespace for each engine (glibc)" OFF)
set(kind STATIC)
if(VTCP_ISOLATED)
    set(kind SHARED)
endif()
add_library(experiment_lwip ${kind} ${core} ip4.c stack/clock.c)
target_include_directories(experiment_lwip PUBLIC ${lwip_includes})
target_compile_definitions(experiment_lwip PRIVATE
    LWIP_TCP_PCB_HASH_SIZE=${VTCP_PCB_BUCKETS} LWIP_TCP_PCB_HOT=1)
add_library(experiment_stack STATIC stack/engine.cpp)
if(VTCP_ISOLATED)
    add_dependencies(experiment_stack experiment_lwip)
    target_include_directories(experiment_stack PRIVATE ${lwip_includes})
    target_compile_definitions(experiment_stack PRIVATE VTCP_LWIP_PATH="$<TARGET_FILE:experiment_lwip>")
    target_link_libraries(experiment_stack PRIVATE ${CMAKE_DL_LIBS})
    target_link_options(experiment_lwip PRIVATE -Wl,-z,defs)
else()
    target_link_libraries(experiment_stack PRIVATE experiment_lwip)
endif()
target_compile_features(experiment_stack PRIVATE cxx_std_20)
target_compile_options(experiment_stack PRIVATE -Wall -Wextra -Wpedantic)

if(EXPERIMENT_COVERAGE)
    if(NOT CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        message(FATAL_ERROR "EXPERIMENT_COVERAGE requires GCC and gcov")
    endif()
    target_compile_options(experiment_stack PRIVATE --coverage)
    target_link_options(experiment_stack PUBLIC --coverage)
endif()

add_executable(tcp_checks tests/tcp.cpp)
target_compile_features(tcp_checks PRIVATE cxx_std_20)
target_link_libraries(tcp_checks PRIVATE experiment_stack)

foreach(section stream adapter index topology protocol loss reset pressure limits early partial)
    add_test(NAME tcp_${section} COMMAND tcp_checks ${section})
endforeach()

if(VTCP_ISOLATED)
    find_package(Threads REQUIRED)
    target_compile_definitions(tcp_checks PRIVATE VTCP_TEST_ISOLATION)
    target_link_libraries(tcp_checks PRIVATE Threads::Threads)
    add_test(NAME tcp_isolation COMMAND tcp_checks isolation)
endif()
