# Standalone client: no daemon, database or web resource dependency.
find_package(PkgConfig REQUIRED)
find_package(Boost 1.75 REQUIRED COMPONENTS json)
set(APISYNC_DEPENDENCIES
    Mantids30_Core_Memory
    Mantids30_Core_Threads
    Mantids30_Core_Helpers
    Mantids30_DataFormat_JWT
    Mantids30_Protocol_HTTP
    Mantids30_Network_Sockets
    Mantids30_Runtime_Logs
    Mantids30_DataFormat_JSON
    Mantids30_ConfigBuilder_DataFormat_JWT)
pkg_check_modules(APISYNC_DEPS REQUIRED IMPORTED_TARGET ${APISYNC_DEPENDENCIES})

add_library(uFastAuthD3_APISync SHARED apisync.cpp config_builder.cpp)
add_library(uFastAuthD3::APISync ALIAS uFastAuthD3_APISync)
set_target_properties(uFastAuthD3_APISync PROPERTIES
    VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR}
    WINDOWS_EXPORT_ALL_SYMBOLS ON)
target_include_directories(uFastAuthD3_APISync PUBLIC
    $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
# Mirror the installed include path for consumers in the build tree.
configure_file(apisync.h ${PROJECT_BINARY_DIR}/include/uFastAuthD3/APISync/apisync.h COPYONLY)
configure_file(config_builder.h ${PROJECT_BINARY_DIR}/include/uFastAuthD3/ConfigBuilder/DataFormat_JWT/config_builder.h COPYONLY)
target_link_libraries(uFastAuthD3_APISync PUBLIC PkgConfig::APISYNC_DEPS Boost::json)

install(TARGETS uFastAuthD3_APISync
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT apisync
        NAMELINK_COMPONENT apisync-devel
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT apisync
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT apisync-devel)
install(FILES apisync.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/uFastAuthD3/APISync COMPONENT apisync-devel)
install(FILES config_builder.h DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/uFastAuthD3/ConfigBuilder/DataFormat_JWT COMPONENT apisync-devel)
string(REPLACE ";" " " APISYNC_PC_REQUIRES "${APISYNC_DEPENDENCIES}")
configure_file(apisync.pc.in uFastAuthD3_APISync.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/uFastAuthD3_APISync.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig COMPONENT apisync-devel)

if(UFASTAUTHD3_BUILD_TESTS)
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    add_executable(ufastauthd3_apisync_tests ${PROJECT_SOURCE_DIR}/tests/apisync_client.cpp)
    target_link_libraries(ufastauthd3_apisync_tests PRIVATE uFastAuthD3::APISync)
    add_test(NAME apisync_client COMMAND ${Python3_EXECUTABLE}
        ${PROJECT_SOURCE_DIR}/tests/apisync_client.py $<TARGET_FILE:ufastauthd3_apisync_tests>)
    set_tests_properties(apisync_client PROPERTIES TIMEOUT 30
        ENVIRONMENT "LD_LIBRARY_PATH=$<TARGET_FILE_DIR:uFastAuthD3_APISync>:${CMAKE_INSTALL_PREFIX}/lib:${CMAKE_INSTALL_PREFIX}/lib64:$ENV{LD_LIBRARY_PATH}")
endif()
