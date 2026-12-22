# Refresh build identity on every build, including tag-only and source changes.
# Only this checkout's reachable numeric release tags define product releases.
function(status_git_identity directory prefix)
    set(version "unknown")
    set(commit "unknown")
    if(EXISTS "${directory}/.git")
        execute_process(COMMAND git rev-parse --short=8 HEAD
            WORKING_DIRECTORY "${directory}"
            OUTPUT_VARIABLE hash OUTPUT_STRIP_TRAILING_WHITESPACE
            RESULT_VARIABLE status ERROR_QUIET)
        if(status EQUAL 0)
            set(commit "${hash}")
        endif()
        execute_process(COMMAND git tag --merged HEAD
            WORKING_DIRECTORY "${directory}"
            OUTPUT_VARIABLE tags OUTPUT_STRIP_TRAILING_WHITESPACE
            RESULT_VARIABLE status ERROR_QUIET)
        set(matches)
        if(status EQUAL 0)
            string(REPLACE "\n" ";" tags "${tags}")
            foreach(tag IN LISTS tags)
                if(tag MATCHES "^v?[0-9]+\\.[0-9]+\\.[0-9]+(\\.[0-9]+)?$")
                    list(APPEND matches --match "${tag}")
                endif()
            endforeach()
        endif()
        if(matches)
            execute_process(COMMAND git describe --tags --long --dirty=-mod --abbrev=8 ${matches}
                WORKING_DIRECTORY "${directory}"
                OUTPUT_VARIABLE description OUTPUT_STRIP_TRAILING_WHITESPACE
                RESULT_VARIABLE status ERROR_QUIET)
            if(status EQUAL 0 AND description MATCHES "^(v?[0-9.]+)-([0-9]+)-g[0-9a-f]+(-mod)?$")
                set(version "${CMAKE_MATCH_1}")
                set(distance "${CMAKE_MATCH_2}")
                set(modified "${CMAKE_MATCH_3}")
                if(NOT distance STREQUAL "0")
                    string(APPEND version "+${distance}")
                endif()
                string(APPEND version "${modified}")
            endif()
        endif()
    endif()
    set(${prefix}_VERSION "${version}" PARENT_SCOPE)
    set(${prefix}_COMMIT "${commit}" PARENT_SCOPE)
endfunction()

# For a source export, run this script in the checkout with OUTPUT_FILE
# pointing to <export>/cmake/status_build_info.snapshot.hpp. Keep that
# snapshot with the exported sources, never in the original checkout.
set(status_snapshot "${SOURCE_DIR}/cmake/status_build_info.snapshot.hpp")
if(NOT EXISTS "${SOURCE_DIR}/.git" AND EXISTS "${status_snapshot}")
    configure_file("${status_snapshot}" "${OUTPUT_FILE}" COPYONLY)
    return()
endif()

status_git_identity("${SOURCE_DIR}" SX_STATUS)
status_git_identity("${SOURCE_DIR}/socle" SOCLE_STATUS)
status_git_identity("${SOURCE_DIR}/src/ext/lmhpp" LMHPP_STATUS)
configure_file("${SOURCE_DIR}/src/service/status_build_info.hpp.in"
    "${OUTPUT_FILE}" @ONLY)
