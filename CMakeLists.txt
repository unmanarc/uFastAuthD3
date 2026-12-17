cmake_minimum_required(VERSION 3.12)

set(APP_NAME "uFastAuthD3")
set(SVERSION 3.0.0)

project(${APP_NAME})
project(${PROJECT_NAME} VERSION ${SVERSION} DESCRIPTION "Unmanarc's Fast Authentication Daemon 3")

include(GNUInstallDirs)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(UFASTAUTHD3_BUILD_SERVER "Build the authentication daemon" ON)
option(UFASTAUTHD3_BUILD_TESTS "Build security and APISync regression tests" OFF)
if(UFASTAUTHD3_BUILD_TESTS)
    enable_testing()
endif()
add_subdirectory(libraries/APISync)

if(NOT UFASTAUTHD3_BUILD_SERVER)
    return()
endif()
#set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -Wconversion -Wreturn-type")

configure_file(src/config.h.in ${${APP_NAME}_SOURCE_DIR}/src/config.h)

file(GLOB_RECURSE EDV_INCLUDE_FILES "src/*.h*")
file(GLOB_RECURSE EDV_SOURCE_FILES "src/*.c*")

file(GLOB_RECURSE EDV_INCLUDE_FILES2 "src/*/*.h*")
file(GLOB_RECURSE EDV_SOURCE_FILES2 "src/*/*.c*")

file(GLOB_RECURSE EDV_INCLUDE_FILES2 "src/*/*/*.h*")
file(GLOB_RECURSE EDV_SOURCE_FILES2 "src/*/*/*.c*")

add_executable( ${APP_NAME} ${EDV_INCLUDE_FILES} ${EDV_SOURCE_FILES} ${EDV_INCLUDE_FILES2} ${EDV_SOURCE_FILES2})

install( TARGETS ${APP_NAME} RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} )

if (EXTRAPREFIX)
    target_include_directories(${APP_NAME} PUBLIC ${EXTRAPREFIX}/include)
    target_link_libraries(${APP_NAME} "-L${EXTRAPREFIX}/lib")
    target_link_libraries(${APP_NAME} "-L${EXTRAPREFIX}/lib64")
endif()

if (CMAKE_INSTALL_PREFIX)
    target_include_directories(${APP_NAME} PUBLIC ${CMAKE_INSTALL_PREFIX}/include)
    target_include_directories(${APP_NAME} PUBLIC ${CMAKE_INSTALL_PREFIX}/usr/include)
    target_link_libraries(${APP_NAME} "-L${CMAKE_INSTALL_PREFIX}/lib")
    target_link_libraries(${APP_NAME} "-L${CMAKE_INSTALL_PREFIX}/lib64")
endif()

################################################################################
# PKG-CONFIG INIT:
find_package(PkgConfig REQUIRED)
################################################################################

################################################################################
# Find SQLite3
pkg_check_modules(SQLITE3 REQUIRED sqlite3)
include_directories(${SQLITE3_INCLUDE_DIRS})
link_directories(${SQLITE3_LIBRARY_DIRS})
target_link_libraries(${APP_NAME} ${SQLITE3_LIBRARIES})


################################################################################
# Boost Packages:
find_package(Boost REQUIRED COMPONENTS regex thread json)
include_directories(${Boost_INCLUDE_DIRS})
target_link_libraries(${APP_NAME} ${Boost_LIBRARIES})

################################################################################
# openssl package:
option(SSLRHEL7 "OpenSSL 1.1 For Red Hat 7.x provided by EPEL" OFF)
if (SSLRHEL7)
    pkg_check_modules(OPENSSL REQUIRED libssl11)
else()
    pkg_check_modules(OPENSSL REQUIRED libssl)
endif()
target_include_directories(${APP_NAME} PUBLIC ${OPENSSL_INCLUDE_DIRS})
target_compile_options(${APP_NAME} PUBLIC ${OPENSSL_CFLAGS_OTHER})
target_link_libraries(${APP_NAME} ${OPENSSL_LDFLAGS})

################################################################################
# List of Mantids30 libraries to link against (new libMantids30 layout, v3.0+)
set(Mantids30_LIBRARIES
    Mantids30_Server_WebRESTFul
    Mantids30_Protocol_HTTP
    Mantids30_Protocol_MIME
    Mantids30_Protocol_FastRPC1
    Mantids30_Protocol_LineRecv
    Mantids30_DB_Common
    Mantids30_DB_SQLite3
    Mantids30_Network_Sockets
    Mantids30_Network_Chains
    Mantids30_Core_Threads
    Mantids30_Core_Memory
    Mantids30_Core_Helpers
    Mantids30_Runtime_Service
    Mantids30_Runtime_Logs
    Mantids30_Runtime_Sensing
    Mantids30_Scripting_JSONExprEval
    Mantids30_Scripting_MantidsLang
    Mantids30_DataFormat_JWT
    Mantids30_DataFormat_JSON
    Mantids30_ConfigBuilder_Runtime_Logs
    Mantids30_ConfigBuilder_Server_WebRESTFul
    Mantids30_ConfigBuilder_DataFormat_JWT
)

#set(ENV{PKG_CONFIG_PATH} "mydevelpath/ROOT/lib64/pkgconfig:$ENV{PKG_CONFIG_PATH}")

# Iterate over the list of Mantids30 libraries and add include directories and linker flags to the target
foreach(LIBRARY ${Mantids30_LIBRARIES})
    # Find the library using pkg-config
    pkg_check_modules(${LIBRARY} REQUIRED ${LIBRARY})
    # Add include directory to target
    target_include_directories(${APP_NAME} PUBLIC ${${LIBRARY}_INCLUDEDIR})
    # Link target against the library
    target_link_libraries(${APP_NAME} ${${LIBRARY}_LDFLAGS})
endforeach()


# Add src directory to the include path globally
include_directories(${CMAKE_SOURCE_DIR}/src)

# This will ensure that any file including headers like #include "IdentityManager/identitymanager.h"
# will find them relative to the src/ directory, no matter where the cpp file is located.

if (UFASTAUTHD3_BUILD_TESTS)
    enable_testing()
    find_package(Python3 REQUIRED COMPONENTS Interpreter)
    find_program(UFASTAUTHD3_NODE_EXECUTABLE node)
    if(UFASTAUTHD3_NODE_EXECUTABLE)
        add_test(NAME pin_keypad COMMAND "${UFASTAUTHD3_NODE_EXECUTABLE}"
            "${CMAKE_SOURCE_DIR}/tests/pin_keypad.test.js")
        add_test(NAME auth_profile_image COMMAND "${UFASTAUTHD3_NODE_EXECUTABLE}"
            "${CMAKE_SOURCE_DIR}/tests/auth_profile_image.test.js")
    endif()
    add_test(NAME account_field_groups_migration COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_SOURCE_DIR}/tests/account_field_groups_migration.py)
    add_executable(ufastauthd3_template_renderer tests/template_renderer.cpp)
    target_include_directories(ufastauthd3_template_renderer PRIVATE ${Mantids30_Scripting_MantidsLang_INCLUDEDIR})
    target_link_libraries(ufastauthd3_template_renderer ${Mantids30_Scripting_MantidsLang_LDFLAGS}
        ${Mantids30_Scripting_JSONExprEval_LDFLAGS} ${Mantids30_DataFormat_JSON_LDFLAGS}
        ${Mantids30_Core_Memory_LDFLAGS} ${Mantids30_Core_Helpers_LDFLAGS} Boost::json)
    add_test(NAME mantidslang_templates COMMAND ${Python3_EXECUTABLE}
        ${CMAKE_SOURCE_DIR}/tests/mantidslang_templates.py
        --renderer $<TARGET_FILE:ufastauthd3_template_renderer>)
    set_tests_properties(mantidslang_templates PROPERTIES TIMEOUT 30
        ENVIRONMENT "LD_LIBRARY_PATH=${CMAKE_INSTALL_PREFIX}/lib:${CMAKE_INSTALL_PREFIX}/lib64:$ENV{LD_LIBRARY_PATH}")
    add_executable(ufastauthd3_restart_tests tests/process_restart.cpp src/processrestart.cpp src/globalsettings.cpp)
    target_link_libraries(ufastauthd3_restart_tests Boost::json pthread)
    add_test(NAME process_restart COMMAND ufastauthd3_restart_tests --restart-probe)
    set_tests_properties(process_restart PROPERTIES TIMEOUT 10)
    set(REGRESSION_SOURCES ${EDV_SOURCE_FILES} ${EDV_SOURCE_FILES2})
    list(REMOVE_DUPLICATES REGRESSION_SOURCES)
    list(REMOVE_ITEM REGRESSION_SOURCES "${CMAKE_SOURCE_DIR}/src/main.cpp")
    add_executable(ufastauthd3_security_tests tests/security_regressions.cpp ${REGRESSION_SOURCES})
    get_target_property(APP_INCLUDE_DIRECTORIES ${APP_NAME} INCLUDE_DIRECTORIES)
    get_target_property(APP_LINK_LIBRARIES ${APP_NAME} LINK_LIBRARIES)
    target_include_directories(ufastauthd3_security_tests PRIVATE ${APP_INCLUDE_DIRECTORIES})
    target_link_libraries(ufastauthd3_security_tests ${APP_LINK_LIBRARIES})
    add_test(NAME security_regressions COMMAND ufastauthd3_security_tests)
    set_tests_properties(security_regressions PROPERTIES TIMEOUT 60
        ENVIRONMENT "LD_LIBRARY_PATH=${CMAKE_INSTALL_PREFIX}/lib:${CMAKE_INSTALL_PREFIX}/lib64:$ENV{LD_LIBRARY_PATH}")
endif()
