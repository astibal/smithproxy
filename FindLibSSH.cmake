find_path(LIBSSH_INCLUDE_DIR
        NAMES libssh/libssh.h
        PATH_SUFFIXES include)

find_library(LIBSSH_LIBRARY
        NAMES ssh libssh
        PATH_SUFFIXES lib lib64 lib/x86_64-linux-gnu)

if(LIBSSH_INCLUDE_DIR)
    file(STRINGS "${LIBSSH_INCLUDE_DIR}/libssh/libssh_version.h"
            LIBSSH_VERSION_DEFINITIONS
            REGEX "^#define LIBSSH_VERSION_(MAJOR|MINOR|MICRO)[ \\t]+[0-9]+")
    foreach(component MAJOR MINOR MICRO)
        string(REGEX MATCH
                "LIBSSH_VERSION_${component}[ \\t]+([0-9]+)"
                _libssh_version_match
                "${LIBSSH_VERSION_DEFINITIONS}")
        set(LIBSSH_VERSION_${component} "${CMAKE_MATCH_1}")
    endforeach()
    if(DEFINED LIBSSH_VERSION_MAJOR AND
       DEFINED LIBSSH_VERSION_MINOR AND
       DEFINED LIBSSH_VERSION_MICRO)
        set(LIBSSH_VERSION
                "${LIBSSH_VERSION_MAJOR}.${LIBSSH_VERSION_MINOR}.${LIBSSH_VERSION_MICRO}")
    endif()
endif()

include(FindPackageHandleStandardArgs)
find_package_handle_standard_args(LibSSH
        REQUIRED_VARS LIBSSH_LIBRARY LIBSSH_INCLUDE_DIR
        VERSION_VAR LIBSSH_VERSION)

if(LibSSH_FOUND AND NOT TARGET LibSSH::LibSSH)
    add_library(LibSSH::LibSSH UNKNOWN IMPORTED)
    set_target_properties(LibSSH::LibSSH PROPERTIES
            IMPORTED_LOCATION "${LIBSSH_LIBRARY}"
            INTERFACE_INCLUDE_DIRECTORIES "${LIBSSH_INCLUDE_DIR}")
endif()

mark_as_advanced(LIBSSH_INCLUDE_DIR LIBSSH_LIBRARY)
