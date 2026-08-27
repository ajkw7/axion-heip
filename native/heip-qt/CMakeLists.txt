# HEIP Native Inspector — a Qt Widgets companion to the primary Slint
# dashboard (crates/heip-gui), proving the C++ core (OpenFHE + HeSession)
# is directly usable without going through Rust at all.
#
# --- Qt6 -> Qt7 migration plan ---------------------------------------------
# This targets Qt6 today, structured so bumping to Qt7 later is a small,
# contained change rather than a rewrite:
#
#   1. HEIP_QT_MAJOR_VERSION below is the single place the major version is
#      chosen. `find_package(Qt${HEIP_QT_MAJOR_VERSION} ...)` means bumping
#      it to 7 (once Qt7's CMake package exists and is installed) is a
#      one-line change here.
#   2. Every target in this project links against the version-agnostic
#      `HeipQt::*` ALIAS targets defined below, never `Qt6::Widgets`
#      directly — so nothing outside this file needs to change at all when
#      the version bumps.
#   3. `qt_standard_project_setup()` / `qt_add_executable()` are Qt's own
#      versionless CMake command names (not `qt6_add_executable` etc.) —
#      Qt's own forward-compatibility design, which this project relies on
#      rather than working around.
#   4. Only currently-non-deprecated Qt6 APIs are used in src/ (no
#      QT_DISABLE_DEPRECATED_BEFORE violations, no Qt5 compat headers), so
#      there's no deprecated-API debt to pay down at migration time.
#
# When Qt7 lands: set HEIP_QT_MAJOR_VERSION to 7 (or pass
# -DHEIP_QT_MAJOR_VERSION=7), fix whatever the compiler flags as actually
# removed (should be little to nothing given point 4), and re-verify.

cmake_minimum_required(VERSION 3.21)
project(heip-qt-inspector LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(CMAKE_AUTOMOC ON)
set(CMAKE_AUTORCC ON)
set(CMAKE_AUTOUIC ON)

set(HEIP_QT_MAJOR_VERSION 6 CACHE STRING "Major Qt version to build against")
set_property(CACHE HEIP_QT_MAJOR_VERSION PROPERTY STRINGS 6 7)

find_package(Qt${HEIP_QT_MAJOR_VERSION} REQUIRED COMPONENTS Widgets)
qt_standard_project_setup()

add_library(HeipQt::Core ALIAS Qt${HEIP_QT_MAJOR_VERSION}::Core)
add_library(HeipQt::Gui ALIAS Qt${HEIP_QT_MAJOR_VERSION}::Gui)
add_library(HeipQt::Widgets ALIAS Qt${HEIP_QT_MAJOR_VERSION}::Widgets)

# --- OpenFHE ----------------------------------------------------------------
# Same install this repo's Rust side uses (see crates/heip-build-common,
# shared by every crate's build.rs); override with -DOpenFHE_DIR=... or
# OPENFHE_ROOT if it lives elsewhere. $ENV{HOME} is unset on Windows by
# default, so fall back to %USERPROFILE% there (mirrors
# heip_build_common::openfhe_root's HOME/USERPROFILE split).
if(DEFINED ENV{OPENFHE_ROOT})
    set(OPENFHE_ROOT_DEFAULT "$ENV{OPENFHE_ROOT}")
elseif(WIN32)
    set(OPENFHE_ROOT_DEFAULT "$ENV{USERPROFILE}/.local/openfhe")
else()
    set(OPENFHE_ROOT_DEFAULT "$ENV{HOME}/.local/openfhe")
endif()

find_package(OpenFHE REQUIRED
    PATHS "${OPENFHE_ROOT_DEFAULT}/lib/OpenFHE" "/usr/local/lib/OpenFHE"
)

qt_add_executable(heip-qt-inspector
    src/main.cpp
    src/MainWindow.h
    src/MainWindow.cpp
    src/HeSession.h
    src/HeSession.cpp
)

target_include_directories(heip-qt-inspector PRIVATE
    ${OpenFHE_INCLUDE}
    ${OpenFHE_INCLUDE}/core
    ${OpenFHE_INCLUDE}/pke
    ${OpenFHE_INCLUDE}/binfhe
)
target_compile_options(heip-qt-inspector PRIVATE ${OpenFHE_CXX_FLAGS})
target_link_directories(heip-qt-inspector PRIVATE ${OpenFHE_LIBDIR})
target_link_libraries(heip-qt-inspector PRIVATE
    HeipQt::Widgets
    ${OpenFHE_SHARED_LIBRARIES}
)

if(UNIX AND NOT APPLE)
    # OpenFHE's .so files carry no rpath of their own (see the same note
    # in crates/heip-server/build.rs) and have inter-dependencies (pke
    # needs binfhe), so use DT_RPATH (old-style, transitively inherited)
    # rather than the default DT_RUNPATH (direct-dependents-only).
    target_link_options(heip-qt-inspector PRIVATE
        "-Wl,--disable-new-dtags,-rpath,${OpenFHE_LIBDIR}"
    )
endif()

set_target_properties(heip-qt-inspector PROPERTIES
    CXX_STANDARD 17
    CXX_STANDARD_REQUIRED ON
)
