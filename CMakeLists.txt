cmake_minimum_required(VERSION 3.13 FATAL_ERROR)

# Win64 MSVC simulation: no assembly sources; compiler probe must not use
# executables (cross-like environment under the VS developer shell).
if(THREADX_ARCH STREQUAL "win64")
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    project(netxduo LANGUAGES C)
else()
    # Set up the project
    project(netxduo
        LANGUAGES C ASM
    )
endif()

option(NXD_ENABLE_FILE_SERVERS "Includes a dependency on FileX to support 'server' protocol handlers" ON)
option(NXD_ENABLE_AZURE_IOT "Enable Azure IoT" OFF)
option(NXD_ENABLE_ADDONS "Build NetX Duo add-on modules" ON)
option(NXD_ENABLE_NX_SECURE "Build NetX Secure when packet chaining is enabled" ON)
option(NXD_DISABLE_PACKET_CHAIN "Build without packet chaining" OFF)

set(CUSTOM_INC_DIR ${CMAKE_CURRENT_BINARY_DIR}/custom_inc)
if(NOT NX_USER_FILE)
    message(STATUS "Using default nx_user.h file")
    set(NX_USER_FILE ${CMAKE_CURRENT_LIST_DIR}/common/inc/nx_user_sample.h)
else()
    message(STATUS "Using custom nx_user.h file from ${NX_USER_FILE}")
endif()
configure_file(${NX_USER_FILE} ${CUSTOM_INC_DIR}/nx_user.h COPYONLY)

if(NOT DEFINED THREADX_ARCH)
    message(FATAL_ERROR "Error: THREADX_ARCH not defined")
endif()
if(NOT DEFINED THREADX_TOOLCHAIN)
    message(FATAL_ERROR "Error: THREADX_TOOLCHAIN not defined")
endif()

# Define our target library and an alias for consumers
add_library(${PROJECT_NAME})
add_library("azrtos::${PROJECT_NAME}" ALIAS ${PROJECT_NAME})

# Define any required dependencies between this library and others
target_link_libraries(${PROJECT_NAME} PUBLIC "azrtos::threadx")

if(NXD_ENABLE_ADDONS AND NXD_ENABLE_FILE_SERVERS)
    message(STATUS "NXD_ENABLE_FILE_SERVERS - defined")
    target_link_libraries(${PROJECT_NAME} PUBLIC "azrtos::filex")
endif()

if(NXD_ENABLE_ADDONS AND NXD_ENABLE_AZURE_IOT)
    message(STATUS "NXD_ENABLE_AZURE_IOT - defined")
    target_link_libraries(${PROJECT_NAME} PUBLIC az_iot_hub az_iot_provisioning)
endif()

# Pick up the port specific stuff first
if(DEFINED NETXDUO_CUSTOM_PORT)
    add_subdirectory(${NETXDUO_CUSTOM_PORT} netxduo_port)
else()
    add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/ports/${THREADX_ARCH}/${THREADX_TOOLCHAIN})
endif()

# Then the common files
add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/common)

target_include_directories(${PROJECT_NAME} PUBLIC ${CUSTOM_INC_DIR})
target_compile_definitions(${PROJECT_NAME} PUBLIC NX_INCLUDE_USER_DEFINE_FILE)

include(CheckCSourceCompiles)
include(CMakePushCheckState)

function(nxd_configure_packet_chaining target)
    cmake_reset_check_state()
    set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
    set(CMAKE_REQUIRED_QUIET ON)
    get_property(CMAKE_REQUIRED_INCLUDES TARGET ${target} PROPERTY INCLUDE_DIRECTORIES)
    get_directory_property(directory_definitions COMPILE_DEFINITIONS)
    get_property(target_definitions TARGET ${target} PROPERTY COMPILE_DEFINITIONS)
    get_property(compile_options TARGET ${target} PROPERTY COMPILE_OPTIONS)

    # try_compile can import usage requirements, but not a local build target.
    add_library(netxduo_config_probe INTERFACE IMPORTED)
    target_compile_definitions(netxduo_config_probe INTERFACE ${directory_definitions} ${target_definitions})
    target_compile_options(netxduo_config_probe INTERFACE ${compile_options})
    # The ThreadX target can be defined after this one, or not at all.
    if(TARGET azrtos::threadx)
        foreach(usage INCLUDE_DIRECTORIES COMPILE_DEFINITIONS COMPILE_OPTIONS)
            get_target_property(threadx_usage azrtos::threadx INTERFACE_${usage})
            if(threadx_usage)
                set_property(TARGET netxduo_config_probe APPEND PROPERTY INTERFACE_${usage} ${threadx_usage})
            endif()
        endforeach()
    endif()
    set(CMAKE_REQUIRED_LIBRARIES netxduo_config_probe)

    # nx_api.h includes tx_api.h before nx_user.h, so user settings can depend on ThreadX.
    set(user_config "#include \"nx_user.h\"\n")
    unset(NXD_THREADX_API_COMPILES CACHE)
    check_c_source_compiles("#include \"tx_api.h\"\nint main(void) { return 0; }" NXD_THREADX_API_COMPILES)
    if(NXD_THREADX_API_COMPILES)
        string(PREPEND user_config "#include \"tx_api.h\"\n")
    endif()

    unset(NXD_USER_DISABLE_PACKET_CHAIN CACHE)
    check_c_source_compiles("${user_config}
        #ifndef NX_DISABLE_PACKET_CHAIN
        #error Packet chaining is enabled
        #endif
        int main(void) { return 0; }
    " NXD_USER_DISABLE_PACKET_CHAIN)

    set(no_packet_chain OFF)
    set(definitions)
    if(NXD_DISABLE_PACKET_CHAIN OR NXD_USER_DISABLE_PACKET_CHAIN)
        set(no_packet_chain ON)
        if(NOT NXD_USER_DISABLE_PACKET_CHAIN)
            list(APPEND definitions NX_DISABLE_PACKET_CHAIN)
            list(APPEND CMAKE_REQUIRED_DEFINITIONS -DNX_DISABLE_PACKET_CHAIN)
        endif()

        unset(NXD_USER_DISABLE_FRAGMENTATION CACHE)
        check_c_source_compiles("${user_config}
            #ifndef NX_DISABLE_FRAGMENTATION
            #error IP fragmentation is enabled
            #endif
            int main(void) { return 0; }
        " NXD_USER_DISABLE_FRAGMENTATION)
        if(NOT NXD_USER_DISABLE_FRAGMENTATION)
            list(APPEND definitions NX_DISABLE_FRAGMENTATION)
            list(APPEND CMAKE_REQUIRED_DEFINITIONS -DNX_DISABLE_FRAGMENTATION)
        endif()
    endif()

    unset(NXD_USER_CONFIG_COMPILES CACHE)
    check_c_source_compiles("${user_config}int main(void) { return 0; }" NXD_USER_CONFIG_COMPILES)
    if(NOT NXD_USER_CONFIG_COMPILES)
        # The parent project can add the missing build settings later.
        message(WARNING "Could not compile nx_user.h while configuring, so CMake cannot read its packet chaining "
            "setting. If nx_user.h defines NX_DISABLE_PACKET_CHAIN, set NXD_DISABLE_PACKET_CHAIN=ON. "
            "See the CMake configure log.")
    endif()

    target_compile_definitions(${target} PUBLIC ${definitions})
    set(NXD_NO_PACKET_CHAIN ${no_packet_chain} PARENT_SCOPE)
endfunction()

nxd_configure_packet_chaining(${PROJECT_NAME})

# Pick up the apps directory containing the protocol and app-layer components
if(NXD_ENABLE_ADDONS)
    add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/addons)
endif()

# Network security and crypto components
add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/crypto_libraries)
add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/nx_secure)

# Utility components
add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/utility)

# Link layer
add_subdirectory(${CMAKE_CURRENT_LIST_DIR}/tsn)

# Enable a build target that produces a ZIP file of all sources
set(CPACK_SOURCE_GENERATOR "ZIP")
set(CPACK_SOURCE_IGNORE_FILES
  \\.git/
  \\.github/
  _build/
  \\.git
  \\.gitattributes
  \\.gitignore
  ".*~$"
)
set(CPACK_VERBATIM_VARIABLES YES)
include(CPack)
# Portions of this file were generated with AI assistance.
