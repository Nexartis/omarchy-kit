# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.24)
project(OmarchyKit VERSION 0.5.0 LANGUAGES CXX)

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
option(OMARCHYKIT_BUILD_CRYPTO_ONLY "Build only portable OmarchyKit::Crypto (+ Core) without Linux-only DBus/AgentMesh/GUI" OFF)
option(OMARCHYKIT_BUILD_DBUS "Build OmarchyKit::Dbus target" ON)
option(OMARCHYKIT_BUILD_CRYPTO "Build OmarchyKit::Crypto target" ON)
option(OMARCHYKIT_BUILD_AGENT_MESH "Build OmarchyKit::AgentMesh target" ON)
option(OMARCHYKIT_BUILD_PLAYLIST_REVIEW_TRUST "Build the same-host playlist review verifier" ${OMARCHYKIT_BUILD_AGENT_MESH})
option(OMARCHYKIT_BUILD_MESHD "Build omarchy-meshd headless mesh broker" ON)
option(OMARCHYKIT_BUILD_BROWSERD "Build omarchy-browserd headless browser broker" ON)
option(OMARCHYKIT_BUILD_PLATFORM_GUI "Build OmarchyKit::PlatformGui target" ON)
option(OMARCHYKIT_BUILD_UI "Build OmarchyKit::UI QML module target" ON)
if(OMARCHYKIT_BUILD_CRYPTO_ONLY)
    set(OMARCHYKIT_BUILD_DBUS OFF CACHE BOOL "" FORCE)
    set(OMARCHYKIT_BUILD_CRYPTO ON CACHE BOOL "" FORCE)
    set(OMARCHYKIT_BUILD_AGENT_MESH OFF CACHE BOOL "" FORCE)
    set(OMARCHYKIT_BUILD_PLAYLIST_REVIEW_TRUST OFF CACHE BOOL "" FORCE)
    set(OMARCHYKIT_BUILD_MESHD OFF CACHE BOOL "" FORCE)
    set(OMARCHYKIT_BUILD_BROWSERD OFF CACHE BOOL "" FORCE)
    set(OMARCHYKIT_BUILD_PLATFORM_GUI OFF CACHE BOOL "" FORCE)
    set(OMARCHYKIT_BUILD_UI OFF CACHE BOOL "" FORCE)
endif()
option(OMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK "Allow vanilla SQLite3 for standard contexts when SQLCipher is not installed" ON)
option(OMARCHYKIT_SANITIZERS "Enable AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
set(OMARCHYKIT_SYSTEMD_USER_DIR "" CACHE STRING "Install directory for systemd user units (defaults to lib/systemd/user, or share/systemd/user for ~/.local prefixes)")

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

find_package(Qt6 6.8 REQUIRED COMPONENTS Core Network)
if(OMARCHYKIT_BUILD_DBUS OR OMARCHYKIT_BUILD_AGENT_MESH OR OMARCHYKIT_BUILD_PLATFORM_GUI)
    set(OMARCHYKIT_BUILD_DBUS ON)
    find_package(Qt6 6.8 REQUIRED COMPONENTS DBus)
endif()
if(OMARCHYKIT_BUILD_CRYPTO OR OMARCHYKIT_BUILD_AGENT_MESH)
    set(OMARCHYKIT_BUILD_CRYPTO ON)
    find_package(OpenSSL 3.5 REQUIRED)
endif()

set(OMARCHYKIT_HAS_SQLCIPHER 0)
if(OMARCHYKIT_BUILD_AGENT_MESH)
    find_package(PkgConfig QUIET)
    if(PkgConfig_FOUND)
        pkg_check_modules(SQLCIPHER IMPORTED_TARGET sqlcipher)
        if(TARGET PkgConfig::SQLCIPHER)
            set(OMARCHYKIT_HAS_SQLCIPHER 1)
        endif()
    endif()
    if(NOT OMARCHYKIT_HAS_SQLCIPHER)
        if(OMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK)
            find_package(SQLite3 REQUIRED)
        else()
            message(FATAL_ERROR "sqlcipher not found and OMARCHYKIT_ALLOW_SQLITE3_DEV_FALLBACK is OFF")
        endif()
    endif()
endif()

if(OMARCHYKIT_BUILD_UI)
    set(OMARCHYKIT_BUILD_PLATFORM_GUI ON)
    find_package(Qt6 6.8 REQUIRED COMPONENTS Gui Qml Quick QuickControls2)
elseif(OMARCHYKIT_BUILD_PLATFORM_GUI)
    find_package(Qt6 6.8 REQUIRED COMPONENTS Gui Quick)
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
    include/omarchy_kit/core/cancellation_registry.hpp
    include/omarchy_kit/core/fs_util.hpp
    include/omarchy_kit/core/health_v2.hpp
    include/omarchy_kit/core/hyprland_ipc.hpp
    include/omarchy_kit/core/peer_provenance.hpp
    include/omarchy_kit/core/pidfd_process_guard.hpp
    include/omarchy_kit/core/posix_listen_fds.hpp
    include/omarchy_kit/core/privacy_redactor.hpp
    include/omarchy_kit/core/single_instance.hpp
    include/omarchy_kit/core/unix_json_rpc_transport.hpp
    src/core/app_identity.cpp
    src/core/cancellation_registry.cpp
    src/core/fs_util.cpp
    src/core/health_v2.cpp
    src/core/hyprland_ipc.cpp
    src/core/peer_provenance.cpp
    src/core/pidfd_process_guard.cpp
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
        include/omarchy_kit/crypto/approval_request_wire.hpp
        include/omarchy_kit/crypto/delegation_chain_verifier.hpp
        include/omarchy_kit/crypto/device_identity.hpp
        include/omarchy_kit/crypto/jcs_canonicalizer.hpp
        include/omarchy_kit/crypto/media_companion_wire.hpp
        include/omarchy_kit/crypto/peer_key_store.hpp
        include/omarchy_kit/crypto/playlist_handoff_wire.hpp
        include/omarchy_kit/crypto/pqc_primitives.hpp
        include/omarchy_kit/crypto/receipt_signer.hpp
        include/omarchy_kit/crypto/sealed_box.hpp
        include/omarchy_kit/crypto/vault_bundle.hpp
        include/omarchy_kit/crypto/xwing_kem.hpp
        src/crypto/approval_request_wire.cpp
        src/crypto/delegation_chain_verifier.cpp
        src/crypto/device_identity.cpp
        src/crypto/jcs_canonicalizer.cpp
        src/crypto/media_companion_wire.cpp
        src/crypto/peer_key_store.cpp
        src/crypto/playlist_handoff_wire.cpp
        src/crypto/pqc_primitives.cpp
        src/crypto/receipt_signer.cpp
        src/crypto/sealed_box.cpp
        src/crypto/vault_bundle.cpp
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
# OmarchyKit::AgentMesh (Core + Dbus + Crypto + SQLCipher/SQLite3; ZERO Qt6::Gui)
# ----------------------------------------------------------------------------
if(OMARCHYKIT_BUILD_AGENT_MESH)
    add_library(omarchy_kit_agent_mesh STATIC
        include/omarchy_kit/agent_mesh.hpp
        include/omarchy_kit/agent_mesh/acp_client.hpp
        include/omarchy_kit/agent_mesh/acp_server.hpp
        include/omarchy_kit/agent_mesh/action_gate.hpp
        include/omarchy_kit/agent_mesh/agents_dir_projection.hpp
        include/omarchy_kit/agent_mesh/browser_broker.hpp
        include/omarchy_kit/agent_mesh/browser_scope.hpp
        include/omarchy_kit/agent_mesh/collab_metadata.hpp
        include/omarchy_kit/agent_mesh/consent_store.hpp
        include/omarchy_kit/agent_mesh/door_presence_registry.hpp
        include/omarchy_kit/agent_mesh/headless_cli_client.hpp
        include/omarchy_kit/agent_mesh/loopback_ws_bridge.hpp
        include/omarchy_kit/agent_mesh/mcp_server.hpp
        include/omarchy_kit/agent_mesh/mesh_client.hpp
        include/omarchy_kit/agent_mesh/mesh_daemon.hpp
        include/omarchy_kit/agent_mesh/mesh_handoff_inbox.hpp
        include/omarchy_kit/agent_mesh/omarchy_host_probe.hpp
        include/omarchy_kit/agent_mesh/peer_admission_policy.hpp
        include/omarchy_kit/agent_mesh/privacy_shield_lock.hpp
        include/omarchy_kit/agent_mesh/runtime_grant_store.hpp
        include/omarchy_kit/agent_mesh/sqlite_store.hpp
        include/omarchy_kit/agent_mesh/taint_latch.hpp
        include/omarchy_kit/agent_mesh/task_group.hpp
        src/agent_mesh/acp_client.cpp
        src/agent_mesh/acp_permission_p.hpp
        src/agent_mesh/acp_server.cpp
        src/agent_mesh/action_gate.cpp
        src/agent_mesh/agents_dir_projection.cpp
        src/agent_mesh/browser_broker.cpp
        src/agent_mesh/browser_scope.cpp
        src/agent_mesh/collab_metadata.cpp
        src/agent_mesh/consent_store.cpp
        src/agent_mesh/door_presence_registry.cpp
        src/agent_mesh/headless_cli_client.cpp
        src/agent_mesh/loopback_ws_bridge.cpp
        src/agent_mesh/mcp_server.cpp
        src/agent_mesh/mesh_client.cpp
        src/agent_mesh/mesh_daemon.cpp
        src/agent_mesh/approval_routing.cpp
        src/agent_mesh/mesh_handoff_inbox.cpp
        src/agent_mesh/omarchy_host_probe.cpp
        src/agent_mesh/peer_admission_policy.cpp
        src/agent_mesh/privacy_shield_lock.cpp
        src/agent_mesh/runtime_grant_store.cpp
        src/agent_mesh/sqlite_store.cpp
        src/agent_mesh/taint_latch.cpp
        src/agent_mesh/task_group.cpp
    )
    add_library(OmarchyKit::AgentMesh ALIAS omarchy_kit_agent_mesh)
    set_target_properties(omarchy_kit_agent_mesh PROPERTIES EXPORT_NAME AgentMesh)
    target_include_directories(omarchy_kit_agent_mesh
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    )
    target_compile_definitions(omarchy_kit_agent_mesh
        PUBLIC
            OMARCHYKIT_HAS_SQLCIPHER=${OMARCHYKIT_HAS_SQLCIPHER}
    )
    target_link_libraries(omarchy_kit_agent_mesh
        PUBLIC
            OmarchyKit::Core
            OmarchyKit::Dbus
            OmarchyKit::Crypto
    )
    if(OMARCHYKIT_HAS_SQLCIPHER)
        target_link_libraries(omarchy_kit_agent_mesh PRIVATE PkgConfig::SQLCIPHER)
    else()
        target_link_libraries(omarchy_kit_agent_mesh PRIVATE SQLite3::SQLite3)
    endif()
    omarchy_kit_apply_hardening(omarchy_kit_agent_mesh)
    list(APPEND OMARCHYKIT_EXPORT_TARGETS omarchy_kit_agent_mesh)
endif()

if(OMARCHYKIT_BUILD_PLAYLIST_REVIEW_TRUST)
    if(NOT OMARCHYKIT_BUILD_AGENT_MESH)
        message(FATAL_ERROR "PlaylistReviewTrust requires OMARCHYKIT_BUILD_AGENT_MESH=ON")
    endif()
    add_library(omarchy_kit_playlist_review_trust STATIC
        include/omarchy_kit/agent_mesh/playlist_review_trust.hpp
        src/agent_mesh/playlist_review_trust.cpp
    )
    add_library(OmarchyKit::PlaylistReviewTrust ALIAS omarchy_kit_playlist_review_trust)
    set_target_properties(omarchy_kit_playlist_review_trust PROPERTIES EXPORT_NAME PlaylistReviewTrust)
    target_link_libraries(omarchy_kit_playlist_review_trust PUBLIC OmarchyKit::AgentMesh)
    omarchy_kit_apply_hardening(omarchy_kit_playlist_review_trust)
    list(APPEND OMARCHYKIT_EXPORT_TARGETS omarchy_kit_playlist_review_trust)
endif()

# ----------------------------------------------------------------------------
# omarchy-meshd (Headless Local Mesh Broker Executable; ZERO Qt6::Gui)
# ----------------------------------------------------------------------------
if(OMARCHYKIT_BUILD_MESHD)
    if(NOT OMARCHYKIT_BUILD_AGENT_MESH)
        message(FATAL_ERROR "OMARCHYKIT_BUILD_MESHD requires OMARCHYKIT_BUILD_AGENT_MESH=ON")
    endif()
    add_executable(omarchy-meshd src/meshd/main.cpp)
    target_link_libraries(omarchy-meshd PRIVATE OmarchyKit::AgentMesh)
    omarchy_kit_apply_hardening(omarchy-meshd)
    install(TARGETS omarchy-meshd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

    set(OMARCHYKIT_MESHD_EXEC "${CMAKE_INSTALL_FULL_BINDIR}/omarchy-meshd")
    configure_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/systemd/omarchy-meshd.service.in
        ${CMAKE_CURRENT_BINARY_DIR}/systemd/omarchy-meshd.service
        @ONLY
    )
    if(OMARCHYKIT_SYSTEMD_USER_DIR)
        set(_omarchykit_systemd_user_dir "${OMARCHYKIT_SYSTEMD_USER_DIR}")
    else()
        string(REGEX REPLACE "/+$" "" _omarchykit_clean_prefix "${CMAKE_INSTALL_PREFIX}")
        if(_omarchykit_clean_prefix MATCHES "/\\.local$")
            set(_omarchykit_systemd_user_dir "${CMAKE_INSTALL_DATADIR}/systemd/user")
        else()
            set(_omarchykit_systemd_user_dir "${CMAKE_INSTALL_LIBDIR}/systemd/user")
        endif()
    endif()
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/systemd/omarchy-meshd.service
        ${CMAKE_CURRENT_SOURCE_DIR}/systemd/omarchy-meshd.socket
        DESTINATION "${_omarchykit_systemd_user_dir}"
    )
endif()

# ----------------------------------------------------------------------------
# omarchy-browserd (Headless Local Browser Broker Executable; ZERO Qt6::Gui)
# ----------------------------------------------------------------------------
if(OMARCHYKIT_BUILD_BROWSERD)
    if(NOT OMARCHYKIT_BUILD_AGENT_MESH)
        message(FATAL_ERROR "OMARCHYKIT_BUILD_BROWSERD requires OMARCHYKIT_BUILD_AGENT_MESH=ON")
    endif()
    add_executable(omarchy-browserd src/browserd/main.cpp)
    target_link_libraries(omarchy-browserd PRIVATE OmarchyKit::AgentMesh)
    omarchy_kit_apply_hardening(omarchy-browserd)
    install(TARGETS omarchy-browserd RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR})

    set(OMARCHYKIT_BROWSERD_EXEC "${CMAKE_INSTALL_FULL_BINDIR}/omarchy-browserd")
    configure_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/systemd/omarchy-browserd.service.in
        ${CMAKE_CURRENT_BINARY_DIR}/systemd/omarchy-browserd.service
        @ONLY
    )
    if(OMARCHYKIT_SYSTEMD_USER_DIR)
        set(_omarchykit_browser_systemd_dir "${OMARCHYKIT_SYSTEMD_USER_DIR}")
    else()
        string(REGEX REPLACE "/+$" "" _omarchykit_clean_prefix "${CMAKE_INSTALL_PREFIX}")
        if(_omarchykit_clean_prefix MATCHES "/\\.local$")
            set(_omarchykit_browser_systemd_dir "${CMAKE_INSTALL_DATADIR}/systemd/user")
        else()
            set(_omarchykit_browser_systemd_dir "${CMAKE_INSTALL_LIBDIR}/systemd/user")
        endif()
    endif()
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/systemd/omarchy-browserd.service
        ${CMAKE_CURRENT_SOURCE_DIR}/systemd/omarchy-browserd.socket
        DESTINATION "${_omarchykit_browser_systemd_dir}"
    )
    if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/extensions/cubicle-browser-bridge")
        install(DIRECTORY extensions/cubicle-browser-bridge
            DESTINATION "${CMAKE_INSTALL_DATADIR}/omarchy-kit"
            PATTERN "test" EXCLUDE
        )
    endif()
endif()

# ----------------------------------------------------------------------------
# OmarchyKit::PlatformGui (Core + Dbus + Qt6::Gui + Qt6::Quick)
# ----------------------------------------------------------------------------
if(OMARCHYKIT_BUILD_PLATFORM_GUI)
    add_library(omarchy_kit_platform_gui STATIC
        include/omarchy_kit/platform_gui.hpp
        include/omarchy_kit/platform_gui/desktop_window_controller.hpp
        include/omarchy_kit/platform_gui/idle_inhibitor.hpp
        include/omarchy_kit/platform_gui/mpris_service.hpp
        include/omarchy_kit/platform_gui/theme.hpp
        include/omarchy_kit/platform_gui/translator.hpp
        src/platform_gui/desktop_window_controller.cpp
        src/platform_gui/idle_inhibitor.cpp
        src/platform_gui/mpris_service.cpp
        src/platform_gui/theme.cpp
        src/platform_gui/translator.cpp
    )
    add_library(OmarchyKit::PlatformGui ALIAS omarchy_kit_platform_gui)
    set_target_properties(omarchy_kit_platform_gui PROPERTIES EXPORT_NAME PlatformGui)
    target_include_directories(omarchy_kit_platform_gui
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    )
    target_link_libraries(omarchy_kit_platform_gui
        PUBLIC
            OmarchyKit::Core
            OmarchyKit::Dbus
            Qt6::Gui
            Qt6::Quick
    )
    omarchy_kit_apply_hardening(omarchy_kit_platform_gui)
    list(APPEND OMARCHYKIT_EXPORT_TARGETS omarchy_kit_platform_gui)
endif()

# ----------------------------------------------------------------------------
# OmarchyKit::UI (STATIC QML Module URI Omarchy.UI VERSION 1.0)
# ----------------------------------------------------------------------------
if(OMARCHYKIT_BUILD_UI)
    set(OMARCHYKIT_UI_QML_FILES
        src/ui/qml/Tokens.qml
        src/ui/qml/Sanitize.js
        src/ui/qml/CornerFlowController.qml
        src/ui/qml/GlassPanel.qml
        src/ui/qml/Keycap.qml
        src/ui/qml/PillBadge.qml
        src/ui/qml/ActionButton.qml
        src/ui/qml/IconButton.qml
        src/ui/qml/DragHandle.qml
        src/ui/qml/TouchpadWheelAccumulator.qml
        src/ui/qml/ExceptionGateSheet.qml
        src/ui/qml/InlineElicitation.qml
    )
    set_source_files_properties(src/ui/qml/Tokens.qml PROPERTIES QT_QML_SINGLETON_TYPE TRUE)
    foreach(_qml_file IN LISTS OMARCHYKIT_UI_QML_FILES)
        get_filename_component(_qml_name "${_qml_file}" NAME)
        set_source_files_properties("${_qml_file}" PROPERTIES QT_RESOURCE_ALIAS "${_qml_name}")
    endforeach()

    set(omarchykit_ui_targets "")
    qt_add_qml_module(omarchy_kit_ui_qml
        STATIC
        URI Omarchy.UI
        VERSION 1.0
        RESOURCE_PREFIX /qt/qml
        OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/qml/Omarchy/UI"
        OUTPUT_TARGETS omarchykit_ui_targets
        SOURCES
            include/omarchy_kit/ui.hpp
            include/omarchy_kit/ui/fractal_backdrop.hpp
            include/omarchy_kit/ui/waving_flag.hpp
            src/ui/fractal_backdrop.cpp
            src/ui/waving_flag.cpp
        QML_FILES
            ${OMARCHYKIT_UI_QML_FILES}
    )
    target_include_directories(omarchy_kit_ui_qml
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/include/omarchy_kit/ui
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    )
    target_link_libraries(omarchy_kit_ui_qml
        PUBLIC
            OmarchyKit::PlatformGui
            Qt6::Qml
            Qt6::Quick
            Qt6::QuickControls2
    )
    omarchy_kit_apply_hardening(omarchy_kit_ui_qml)

    add_library(omarchy_kit_ui INTERFACE)
    add_library(OmarchyKit::UI ALIAS omarchy_kit_ui)
    set_target_properties(omarchy_kit_ui PROPERTIES EXPORT_NAME UI)
    target_include_directories(omarchy_kit_ui
        INTERFACE
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    )
    target_link_libraries(omarchy_kit_ui
        INTERFACE
            omarchy_kit_ui_qml
            omarchy_kit_ui_qmlplugin
    )

    list(APPEND OMARCHYKIT_EXPORT_TARGETS
        omarchy_kit_ui_qml
        omarchy_kit_ui_qmlplugin
        ${omarchykit_ui_targets}
        omarchy_kit_ui
    )
    list(REMOVE_DUPLICATES OMARCHYKIT_EXPORT_TARGETS)
endif()

# ----------------------------------------------------------------------------
# Install & CMake Package Config
# ----------------------------------------------------------------------------
install(TARGETS ${OMARCHYKIT_EXPORT_TARGETS}
    EXPORT OmarchyKitTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    OBJECTS DESTINATION ${CMAKE_INSTALL_LIBDIR}/omarchy-kit/objects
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

    if(OMARCHYKIT_BUILD_AGENT_MESH)
        omarchy_kit_add_test_exe(omarchy_kit_agent_mesh_tests tests/test_agent_mesh.cpp)
        target_link_libraries(omarchy_kit_agent_mesh_tests PRIVATE OmarchyKit::AgentMesh Qt6::Test)
        add_test(NAME omarchy_kit_agent_mesh_tests COMMAND omarchy_kit_agent_mesh_tests)

        omarchy_kit_add_test_exe(omarchy_kit_acp_tests tests/test_acp.cpp)
        target_link_libraries(omarchy_kit_acp_tests PRIVATE OmarchyKit::AgentMesh Qt6::Test)
        add_test(NAME omarchy_kit_acp_tests COMMAND omarchy_kit_acp_tests)

        omarchy_kit_add_test_exe(omarchy_kit_collab_metadata_tests tests/test_collab_metadata.cpp)
        target_link_libraries(omarchy_kit_collab_metadata_tests PRIVATE OmarchyKit::AgentMesh Qt6::Test)
        add_test(NAME omarchy_kit_collab_metadata_tests COMMAND omarchy_kit_collab_metadata_tests)

        omarchy_kit_add_test_exe(omarchy_kit_browser_broker_tests tests/test_browser_broker.cpp)
        target_link_libraries(omarchy_kit_browser_broker_tests PRIVATE OmarchyKit::AgentMesh Qt6::Test)
        add_test(NAME omarchy_kit_browser_broker_tests COMMAND omarchy_kit_browser_broker_tests)
    endif()

    if(OMARCHYKIT_BUILD_PLAYLIST_REVIEW_TRUST)
        omarchy_kit_add_test_exe(omarchy_kit_playlist_review_tests tests/test_playlist_review_trust.cpp)
        target_link_libraries(omarchy_kit_playlist_review_tests PRIVATE OmarchyKit::PlaylistReviewTrust Qt6::Test)
        add_test(NAME omarchy_kit_playlist_review_tests COMMAND omarchy_kit_playlist_review_tests)
    endif()

    if(OMARCHYKIT_BUILD_MESHD)
        omarchy_kit_add_test_exe(omarchy_kit_meshd_tests tests/test_meshd.cpp)
        target_compile_definitions(omarchy_kit_meshd_tests
            PRIVATE
                OMARCHYKIT_MESHD_BIN="$<TARGET_FILE:omarchy-meshd>"
        )
        target_link_libraries(omarchy_kit_meshd_tests PRIVATE OmarchyKit::AgentMesh Qt6::Test)
        add_test(NAME omarchy_kit_meshd_tests COMMAND omarchy_kit_meshd_tests)

        omarchy_kit_add_test_exe(omarchy_kit_a2a_party_helper tests/a2a_party_helper.cpp)
        target_link_libraries(omarchy_kit_a2a_party_helper PRIVATE OmarchyKit::AgentMesh OpenSSL::Crypto)

        omarchy_kit_add_test_exe(omarchy_kit_a2a_party_playlist_tests tests/test_a2a_party_playlist.cpp)
        add_dependencies(omarchy_kit_a2a_party_playlist_tests omarchy-meshd omarchy_kit_a2a_party_helper)
        target_compile_definitions(omarchy_kit_a2a_party_playlist_tests
            PRIVATE
                OMARCHYKIT_MESHD_BIN="$<TARGET_FILE:omarchy-meshd>"
                OMARCHYKIT_PARTY_HELPER_BIN="$<TARGET_FILE:omarchy_kit_a2a_party_helper>"
        )
        target_link_libraries(omarchy_kit_a2a_party_playlist_tests PRIVATE OmarchyKit::AgentMesh Qt6::Test)
        add_test(NAME omarchy_kit_a2a_party_playlist_tests COMMAND omarchy_kit_a2a_party_playlist_tests)
    endif()

    if(OMARCHYKIT_BUILD_PLATFORM_GUI)
        omarchy_kit_add_test_exe(omarchy_kit_platform_gui_tests tests/test_platform_gui.cpp)
        target_link_libraries(omarchy_kit_platform_gui_tests PRIVATE OmarchyKit::PlatformGui Qt6::Test)
        if(OMARCHYKIT_BUILD_UI)
            target_link_libraries(omarchy_kit_platform_gui_tests PRIVATE OmarchyKit::UI)
            target_compile_definitions(omarchy_kit_platform_gui_tests PRIVATE OMARCHYKIT_HAS_UI=1)
        endif()
        add_test(NAME omarchy_kit_platform_gui_tests COMMAND omarchy_kit_platform_gui_tests)
        set_tests_properties(omarchy_kit_platform_gui_tests PROPERTIES ENVIRONMENT "QT_QPA_PLATFORM=offscreen;QT_IM_MODULE=none")
    endif()
endif()
