# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.24)
project(omarchy_minimal_daemon VERSION 0.1.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Headless consumer: requests only Core, Dbus, Crypto, and AgentMesh (zero Qt6::Gui/Quick)
find_package(OmarchyKit 0.1 REQUIRED CONFIG COMPONENTS Core Dbus Crypto AgentMesh)

add_executable(minimal-daemon main.cpp)
target_link_libraries(minimal-daemon PRIVATE OmarchyKit::AgentMesh)
