cmake_minimum_required(VERSION 3.20)
project(WinShareSetup VERSION 0.1.0 LANGUAGES CXX)

find_package(Git QUIET)
if(GIT_FOUND)
    execute_process(
        COMMAND ${GIT_EXECUTABLE} rev-parse --short=8 HEAD
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        OUTPUT_VARIABLE WINSHARESETUP_GIT_COMMIT
        OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET
    )
endif()
if(NOT WINSHARESETUP_GIT_COMMIT)
    set(WINSHARESETUP_GIT_COMMIT "unknown")
endif()

configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/build_info.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/build_info.h
    @ONLY
)

if(NOT WIN32)
    message(FATAL_ERROR "WinShareSetup currently supports Windows only.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(WinShareSetup
    main.cpp
    src/ui/Wizard.cpp
    src/diagnostics/Diagnostics.cpp
    src/diagnostics/SecurityDiagnostics.cpp
    src/diagnostics/SystemSecurityDiagnostics.cpp
    src/config/SharePlan.cpp
    src/config/ShareBackup.cpp
    src/config/ShareAclPreview.cpp
    src/config/ShareAclApply.cpp
    src/config/ShareCreate.cpp
    src/config/ShareRestore.cpp
    src/config/PrinterShare.cpp
)

target_include_directories(WinShareSetup PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
    ${CMAKE_CURRENT_BINARY_DIR}
)

target_compile_definitions(WinShareSetup PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX)

if(MINGW)
    target_link_options(WinShareSetup PRIVATE -municode)
endif()

target_link_libraries(WinShareSetup PRIVATE
    advapi32
    netapi32
    ole32
    oleaut32
    winspool
    uuid
    iphlpapi
    ws2_32
)
