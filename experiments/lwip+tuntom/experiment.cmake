# Only the explicit experiment build includes this file. Keep normal Smithproxy
# configuration, source lists, installation and the production main untouched.
enable_testing()
add_subdirectory("${CMAKE_CURRENT_LIST_DIR}" experiment EXCLUDE_FROM_ALL)

# The complete set of sources and optional dependencies is known only at the
# end of the parent project. Match its integration tests, replacing just main.
function(add_tunnel_example)
    set(here "${CMAKE_CURRENT_FUNCTION_LIST_DIR}")
    get_target_property(sources smithproxy SOURCES)
    list(REMOVE_ITEM sources src/main.cpp)
    add_executable(mitm_demo EXCLUDE_FROM_ALL ${sources}
        "${here}/example.cpp" "${here}/packet_factory.cpp" "${here}/tests/admission.cpp")
    add_dependencies(mitm_demo smithproxy-status-version)
    target_compile_definitions(mitm_demo PRIVATE $<TARGET_PROPERTY:smithproxy,COMPILE_DEFINITIONS>)
    target_include_directories(mitm_demo PRIVATE $<TARGET_PROPERTY:smithproxy,INCLUDE_DIRECTORIES>)
    target_link_libraries(mitm_demo PRIVATE $<TARGET_PROPERTY:smithproxy,LINK_LIBRARIES> experiment_stack)
    set_source_files_properties("${here}/example.cpp" "${here}/tests/admission.cpp"
        PROPERTIES INCLUDE_DIRECTORIES "${TUNTOM_SOURCE}")

    if(EXPERIMENT_COVERAGE)
        set_source_files_properties("${here}/packet_factory.cpp" PROPERTIES COMPILE_OPTIONS --coverage)
    endif()

    foreach(route tls tls-symmetric)
        add_test(NAME mitm_${route} COMMAND python3 "${here}/tests/identity.py"
            $<TARGET_FILE:mitm_demo> ${route})
    endforeach()
    add_test(NAME mitm_exchange COMMAND mitm_demo exchange)
    add_test(NAME mitm_symmetric COMMAND mitm_demo symmetric)
    add_test(NAME mitm_admission COMMAND mitm_demo admission)
endfunction()

cmake_language(DEFER CALL add_tunnel_example)
