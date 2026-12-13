cmake_minimum_required(VERSION 3.24)
project(OmarchyKit VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_AUTOMOC ON)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release)
endif()

option(OMARCHYKIT_BUILD_TESTS "Build OmarchyKit unit test suites" ${PROJECT_IS_TOP_LEVEL})
option(OMARCHYKIT_BUILD_DBUS "Build OmarchyKit::Dbus target" ON)
option(OMARCHYKIT_BUILD_CRYPTO "Build OmarchyKit::Crypto target" ON)
option(OMARCHYKIT_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

find_package(Qt6 6.8 REQUIRED COMPONENTS Core Network)
if(OMARCHYKIT_BUILD_DBUS)
    find_package(Qt6 6.8 REQUIRED COMPONENTS DBus)
endif()
if(OMARCHYKIT_BUILD_CRYPTO)
    find_package(OpenSSL 3.5 REQUIRED)
endif()

set(OMARCHYKIT_WARN_FLAGS -Wall -Wextra -Wpedantic -Wnon-virtual-dtor)

function(omarchy_kit_apply_hardening target_name)
    target_compile_definitions(${target_name}
        PUBLIC
            QT_DISABLE_DEPRECATED_BEFORE=0x060800
    )
    target_compile_options(${target_name}
        PRIVATE
            ${OMARCHYKIT_WARN_FLAGS}
    )
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU" OR CMAKE_CXX_COMPILER_ID STREQUAL "Clang")
        target_compile_options(${target_name}
            PRIVATE
                -fstack-protector-strong
                -fstack-clash-protection
                -D_GLIBCXX_ASSERTIONS
                -Werror=format-security
        )
        if(NOT OMARCHYKIT_SANITIZERS AND NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
            target_compile_options(${target_name} PRIVATE -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3)
        endif()
        if(OMARCHYKIT_SANITIZERS)
            target_compile_definitions(${target_name} PUBLIC OMARCHYKIT_SANITIZERS_ENABLED=1)
            target_compile_options(${target_name} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g)
            target_link_options(${target_name} INTERFACE -fsanitize=address,undefined)
        endif()
    endif()
endfunction()

# ----------------------------------------------------------------------------
# OmarchyKit::Core (Qt6::Core + Qt6::Network only; ZERO Qt6::Gui, ZERO Qt6::DBus)
# ----------------------------------------------------------------------------
add_library(omarchy_kit_core STATIC
    include/omarchy_kit/core.hpp
    include/omarchy_kit/core/app_identity.hpp
    include/omarchy_kit/core/fs_util.hpp
    include/omarchy_kit/core/health_v2.hpp
    include/omarchy_kit/core/hyprland_ipc.hpp
    include/omarchy_kit/core/peer_provenance.hpp
    include/omarchy_kit/core/posix_listen_fds.hpp
    include/omarchy_kit/core/privacy_redactor.hpp
    include/omarchy_kit/core/single_instance.hpp
    include/omarchy_kit/core/unix_json_rpc_transport.hpp
    src/core/app_identity.cpp
    src/core/fs_util.cpp
    src/core/health_v2.cpp
    src/core/hyprland_ipc.cpp
    src/core/peer_provenance.cpp
    src/core/posix_listen_fds.cpp
    src/core/privacy_redactor.cpp
    src/core/single_instance.cpp
    src/core/unix_json_rpc_transport.cpp
)
add_library(OmarchyKit::Core ALIAS omarchy_kit_core)
set_target_properties(omarchy_kit_core PROPERTIES EXPORT_NAME Core)
target_include_directories(omarchy_kit_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
)
target_link_libraries(omarchy_kit_core
    PUBLIC
        Qt6::Core
        Qt6::Network
)
omarchy_kit_apply_hardening(omarchy_kit_core)

set(OMARCHYKIT_EXPORT_TARGETS omarchy_kit_core)

# ----------------------------------------------------------------------------
# OmarchyKit::Dbus (OmarchyKit::Core + Qt6::DBus; ZERO Qt6::Gui)
# ----------------------------------------------------------------------------
if(OMARCHYKIT_BUILD_DBUS)
    add_library(omarchy_kit_dbus STATIC
        include/omarchy_kit/dbus.hpp
        include/omarchy_kit/dbus/dbus_peer_provenance.hpp
        src/dbus/dbus_peer_provenance.cpp
    )
    add_library(OmarchyKit::Dbus ALIAS omarchy_kit_dbus)
    set_target_properties(omarchy_kit_dbus PROPERTIES EXPORT_NAME Dbus)
    target_include_directories(omarchy_kit_dbus
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    )
    target_link_libraries(omarchy_kit_dbus
        PUBLIC
            OmarchyKit::Core
            Qt6::DBus
    )
    omarchy_kit_apply_hardening(omarchy_kit_dbus)
    list(APPEND OMARCHYKIT_EXPORT_TARGETS omarchy_kit_dbus)
endif()

# ----------------------------------------------------------------------------
# OmarchyKit::Crypto (OmarchyKit::Core + OpenSSL::Crypto; ZERO Qt6::Gui, ZERO Qt6::DBus)
# ----------------------------------------------------------------------------
if(OMARCHYKIT_BUILD_CRYPTO)
    add_library(omarchy_kit_crypto STATIC
        include/omarchy_kit/crypto.hpp
        include/omarchy_kit/crypto/delegation_chain_verifier.hpp
        include/omarchy_kit/crypto/device_identity.hpp
        include/omarchy_kit/crypto/jcs_canonicalizer.hpp
        include/omarchy_kit/crypto/peer_key_store.hpp
        include/omarchy_kit/crypto/pqc_primitives.hpp
        include/omarchy_kit/crypto/receipt_signer.hpp
        include/omarchy_kit/crypto/sealed_box.hpp
        include/omarchy_kit/crypto/xwing_kem.hpp
        src/crypto/delegation_chain_verifier.cpp
        src/crypto/device_identity.cpp
        src/crypto/jcs_canonicalizer.cpp
        src/crypto/peer_key_store.cpp
        src/crypto/pqc_primitives.cpp
        src/crypto/receipt_signer.cpp
        src/crypto/sealed_box.cpp
        src/crypto/xwing_kem.cpp
    )
    add_library(OmarchyKit::Crypto ALIAS omarchy_kit_crypto)
    set_target_properties(omarchy_kit_crypto PROPERTIES EXPORT_NAME Crypto)
    target_include_directories(omarchy_kit_crypto
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    )
    target_link_libraries(omarchy_kit_crypto
        PUBLIC
            OmarchyKit::Core
            OpenSSL::Crypto
    )
    omarchy_kit_apply_hardening(omarchy_kit_crypto)
    list(APPEND OMARCHYKIT_EXPORT_TARGETS omarchy_kit_crypto)
endif()

# ----------------------------------------------------------------------------
# Install & CMake Package Config
# ----------------------------------------------------------------------------
install(TARGETS ${OMARCHYKIT_EXPORT_TARGETS}
    EXPORT OmarchyKitTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
install(DIRECTORY include/omarchy_kit
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)
install(EXPORT OmarchyKitTargets
    FILE OmarchyKitTargets.cmake
    NAMESPACE OmarchyKit::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/OmarchyKit
)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/OmarchyKitConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/OmarchyKitConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/OmarchyKit
)
write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/OmarchyKitConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/OmarchyKitConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/OmarchyKitConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/OmarchyKit
)
install(FILES LICENSE NOTICE
    DESTINATION ${CMAKE_INSTALL_DATADIR}/licenses/omarchy-kit
)

# ----------------------------------------------------------------------------
# Tests
# ----------------------------------------------------------------------------
if(OMARCHYKIT_BUILD_TESTS)
    find_package(Qt6 6.8 REQUIRED COMPONENTS Test)
    enable_testing()

    function(omarchy_kit_add_test_exe target_name source_file)
        add_executable(${target_name} ${source_file})
        target_compile_definitions(${target_name}
            PRIVATE
                OMARCHYKIT_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}"
        )
        target_compile_options(${target_name} PRIVATE ${OMARCHYKIT_WARN_FLAGS})
        if(OMARCHYKIT_SANITIZERS AND (CMAKE_CXX_COMPILER_ID STREQUAL "GNU" OR CMAKE_CXX_COMPILER_ID STREQUAL "Clang"))
            target_compile_options(${target_name} PRIVATE -fsanitize=address,undefined -fno-omit-frame-pointer -O1 -g)
            target_link_options(${target_name} PRIVATE -fsanitize=address,undefined)
        endif()
    endfunction()

    omarchy_kit_add_test_exe(omarchy_kit_core_tests tests/test_core.cpp)
    target_link_libraries(omarchy_kit_core_tests PRIVATE OmarchyKit::Core Qt6::Test)
    add_test(NAME omarchy_kit_core_tests COMMAND omarchy_kit_core_tests)

    if(OMARCHYKIT_BUILD_DBUS)
        omarchy_kit_add_test_exe(omarchy_kit_dbus_tests tests/test_dbus.cpp)
        target_link_libraries(omarchy_kit_dbus_tests PRIVATE OmarchyKit::Dbus Qt6::Test)
        add_test(NAME omarchy_kit_dbus_tests COMMAND omarchy_kit_dbus_tests)
    endif()

    if(OMARCHYKIT_BUILD_CRYPTO)
        omarchy_kit_add_test_exe(omarchy_kit_crypto_tests tests/test_crypto.cpp)
        target_link_libraries(omarchy_kit_crypto_tests PRIVATE OmarchyKit::Crypto Qt6::Test)
        add_test(NAME omarchy_kit_crypto_tests COMMAND omarchy_kit_crypto_tests)
    endif()
endif()
