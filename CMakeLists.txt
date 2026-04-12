cmake_minimum_required(VERSION 3.20)

project(e4ppx VERSION 1.0.0 LANGUAGES CXX)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

set(E4PPX_E4PP_INCLUDE_DIR
    "${CMAKE_CURRENT_SOURCE_DIR}/../e4pp/include"
    CACHE PATH "path to e4pp/include")

add_library(e4ppx INTERFACE)
add_library(E4PPX::e4ppx ALIAS e4ppx)

target_include_directories(e4ppx INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)

target_compile_features(e4ppx INTERFACE cxx_std_20)

find_package(OpenSSL REQUIRED)
target_link_libraries(e4ppx INTERFACE OpenSSL::SSL OpenSSL::Crypto)

if (NOT TARGET E4PP::e4pp AND NOT TARGET e4pp)
    find_package(e4pp CONFIG QUIET)
endif()

if (TARGET E4PP::e4pp)
    get_target_property(E4PPX_E4PP_ALIASED_TARGET E4PP::e4pp ALIASED_TARGET)
    if (E4PPX_E4PP_ALIASED_TARGET)
        target_include_directories(e4ppx INTERFACE
            $<BUILD_INTERFACE:${E4PPX_E4PP_INCLUDE_DIR}>)
    else()
        target_link_libraries(e4ppx INTERFACE E4PP::e4pp)
    endif()
elseif (TARGET e4pp)
    target_include_directories(e4ppx INTERFACE
        $<BUILD_INTERFACE:${E4PPX_E4PP_INCLUDE_DIR}>)
elseif (EXISTS "${E4PPX_E4PP_INCLUDE_DIR}/e4pp/e4pp.hpp")
    target_include_directories(e4ppx INTERFACE
        $<BUILD_INTERFACE:${E4PPX_E4PP_INCLUDE_DIR}>)
else()
    message(WARNING
        "e4ppx headers include e4pp; add E4PP::e4pp or set "
        "E4PPX_E4PP_INCLUDE_DIR")
endif()

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR OR PULSEMOU_WITH_BUNDLED_E4PPX)
    install(TARGETS e4ppx
        EXPORT e4ppxTargets
        COMPONENT e4ppx_Development
    )

    install(DIRECTORY include/e4ppx/
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/e4ppx
        COMPONENT e4ppx_Development
    )

    configure_package_config_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/e4ppx-config.cmake.in
        ${CMAKE_CURRENT_BINARY_DIR}/e4ppx-config.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/e4ppx
    )

    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/e4ppx-config-version.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion
    )

    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/e4ppx-config.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/e4ppx-config-version.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/e4ppx
        COMPONENT e4ppx_Development
    )

    install(EXPORT e4ppxTargets
        FILE e4ppx-targets.cmake
        NAMESPACE E4PPX::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/e4ppx
        COMPONENT e4ppx_Development
    )
endif()
