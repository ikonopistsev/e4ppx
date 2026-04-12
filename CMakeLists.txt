cmake_minimum_required(VERSION 3.18)

project(e4ppx VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(e4ppx INTERFACE)

target_include_directories(e4ppx INTERFACE 
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> 
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)

# i don't know for what
add_library(e4pp::e4ppx ALIAS e4ppx)