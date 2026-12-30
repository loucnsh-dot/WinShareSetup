cmake_minimum_required(VERSION 3.20)
project(WinShareSetup VERSION 0.1.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "WinShareSetup currently supports Windows only.")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(WinShareSetup
    main.cpp
    src/diagnostics/Diagnostics.cpp
    src/diagnostics/SecurityDiagnostics.cpp
    src/config/SharePlan.cpp
    src/config/ShareBackup.cpp
    src/config/ShareAclPreview.cpp
    src/config/ShareAclApply.cpp
    src/config/ShareCreate.cpp
    src/config/ShareRestore.cpp
)

target_include_directories(WinShareSetup PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_compile_definitions(WinShareSetup PRIVATE UNICODE _UNICODE WIN32_LEAN_AND_MEAN NOMINMAX WINSHARESETUP_VERSION=\"${PROJECT_VERSION}\" WINSHARESETUP_GIT_COMMIT=\"${WINSHARESETUP_GIT_COMMIT}\")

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
)
