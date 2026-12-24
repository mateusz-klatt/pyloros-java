cmake_minimum_required(VERSION 3.20)
project(pyloros_java_native LANGUAGES C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_C_VISIBILITY_PRESET hidden)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(JNI REQUIRED)

if(MSVC)
  set(PYLOROS_WARNINGS /W4 /WX)
else()
  set(PYLOROS_WARNINGS -Wall -Wextra -Wpedantic -Wconversion -Wno-sign-conversion -Werror)
endif()

# Test double with the real library's file name, so the loader path is the same.
# PYLOROS_REAL_LIBRARY=/path/to/libpyloros.{so,dylib} or pyloros.dll uses a real
# build instead, copied next to the bridge under the same file name.
set(PYLOROS_REAL_LIBRARY "" CACHE FILEPATH "Real libpyloros to test against")
if(PYLOROS_REAL_LIBRARY)
  set(PYLOROS_BUILD_MOCK OFF)
  if(WIN32)
    set(real_copy "${CMAKE_BINARY_DIR}/pyloros.dll")
  else()
    set(real_copy "${CMAKE_BINARY_DIR}/${CMAKE_SHARED_LIBRARY_PREFIX}pyloros${CMAKE_SHARED_LIBRARY_SUFFIX}")
  endif()
  configure_file("${PYLOROS_REAL_LIBRARY}" "${real_copy}" COPYONLY)
  if(NOT WIN32)
    add_library(pyloros SHARED IMPORTED)
    set_target_properties(pyloros PROPERTIES IMPORTED_LOCATION "${real_copy}")
  endif()
else()
  option(PYLOROS_BUILD_MOCK "Build the libpyloros test double" ON)
endif()
if(PYLOROS_BUILD_MOCK)
  add_library(pyloros SHARED mock/pyloros_mock.c)
  target_include_directories(pyloros PRIVATE include)
  target_compile_options(pyloros PRIVATE ${PYLOROS_WARNINGS})
  if(WIN32)
    set_target_properties(pyloros PROPERTIES
      PREFIX ""
      OUTPUT_NAME "pyloros")
  else()
    find_package(Threads REQUIRED)
    target_link_libraries(pyloros PRIVATE Threads::Threads)
    if(APPLE)
      set_target_properties(pyloros PROPERTIES INSTALL_NAME_DIR "@rpath")
    endif()
  endif()
endif()

# On POSIX the bridge links libpyloros directly and finds it next to itself ($ORIGIN / @loader_path).
# On Windows pyloros_jni.dll imports ONLY Windows system DLLs (never pyloros.dll), links with
# /DEPENDENTLOADFLAG:0x800, and dynamically verifies + loads pyloros.dll via LoadLibraryExW.
if(WIN32)
  add_library(pyloros_jni SHARED
    jni/pyloros_jni.c
    jni/pyloros_win_loader.c
    "${CMAKE_CURRENT_SOURCE_DIR}/jni/pyloros_jni.def")
  target_include_directories(pyloros_jni PRIVATE include jni ${JNI_INCLUDE_DIRS})
  target_compile_options(pyloros_jni PRIVATE ${PYLOROS_WARNINGS})
  target_link_libraries(pyloros_jni PRIVATE advapi32 bcrypt)
  set_target_properties(pyloros_jni PROPERTIES
    PREFIX ""
    OUTPUT_NAME "pyloros_jni")
  set_property(TARGET pyloros_jni APPEND PROPERTY LINK_DEPENDS
    "${CMAKE_CURRENT_SOURCE_DIR}/jni/pyloros_jni.def")
  if(MSVC)
    target_link_options(pyloros_jni PRIVATE "/DEPENDENTLOADFLAG:0x800")
  elseif(MINGW AND CMAKE_C_COMPILER_ID STREQUAL "GNU")
    target_link_options(pyloros_jni PRIVATE "LINKER:--exclude-libs,ALL")
  endif()
  if(PYLOROS_REAL_LIBRARY)
    add_custom_command(TARGET pyloros_jni POST_BUILD
      COMMAND "${CMAKE_COMMAND}" -E copy_if_different
        "${PYLOROS_REAL_LIBRARY}" "$<TARGET_FILE_DIR:pyloros_jni>/pyloros.dll")
  endif()

  include(CTest)
  if(BUILD_TESTING)
    option(PYLOROS_REQUIRE_SYSTEM_DLLS_ONLY
      "Require pyloros_jni.dll to import only Windows system DLLs (for static CRT release builds)"
      OFF)
    set(PYLOROS_SYSTEM_DLLS_ONLY OFF)
    if(PYLOROS_REQUIRE_SYSTEM_DLLS_ONLY
        OR CMAKE_MSVC_RUNTIME_LIBRARY MATCHES "^MultiThreaded$")
      set(PYLOROS_SYSTEM_DLLS_ONLY ON)
    endif()
    set(PYLOROS_EXPECT_DEPENDENT_LOAD_FLAG OFF)
    if(MSVC)
      set(PYLOROS_EXPECT_DEPENDENT_LOAD_FLAG ON)
    endif()
    get_filename_component(PYLOROS_C_TOOL_DIR "${CMAKE_C_COMPILER}" DIRECTORY)
    get_filename_component(PYLOROS_REPOSITORY_DIR "${CMAKE_CURRENT_SOURCE_DIR}" DIRECTORY)
    set(PYLOROS_VERIFY_BRIDGE "${CMAKE_COMMAND}"
      "-DMODULE=$<TARGET_FILE:pyloros_jni>"
      "-DCOMPILER_DIR=${PYLOROS_C_TOOL_DIR}"
      "-DSYSTEM_DLLS_ONLY=${PYLOROS_SYSTEM_DLLS_ONLY}"
      "-DREQUIRE_DEPENDENT_LOAD_FLAG=${PYLOROS_EXPECT_DEPENDENT_LOAD_FLAG}")
    add_test(NAME verify_windows_bridge
      COMMAND ${PYLOROS_VERIFY_BRIDGE} "-DSOURCE_DIR=${PYLOROS_REPOSITORY_DIR}"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/verify_windows_bridge.cmake")
    # The bridge always contains the name of this import, so the check has to report it.
    add_test(NAME verify_windows_bridge_finds_a_path
      COMMAND ${PYLOROS_VERIFY_BRIDGE} "-DSOURCE_DIR=advapi32.DLL"
        -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/verify_windows_bridge.cmake")
    set_tests_properties(verify_windows_bridge_finds_a_path PROPERTIES
      PASS_REGULAR_EXPRESSION "contains the source path")
  endif()
else()
  add_library(pyloros_jni SHARED jni/pyloros_jni.c)
  target_include_directories(pyloros_jni PRIVATE include ${JNI_INCLUDE_DIRS})
  target_compile_options(pyloros_jni PRIVATE ${PYLOROS_WARNINGS})
  target_link_libraries(pyloros_jni PRIVATE pyloros ${CMAKE_DL_LIBS})
  option(PYLOROS_COVERAGE "Measure JNI bridge coverage with GCC" OFF)
  if(PYLOROS_COVERAGE)
    if(NOT CMAKE_C_COMPILER_ID STREQUAL "GNU")
      message(FATAL_ERROR "PYLOROS_COVERAGE requires GCC and gcov")
    endif()
    target_compile_options(pyloros_jni PRIVATE --coverage -fprofile-update=atomic)
    target_link_options(pyloros_jni PRIVATE --coverage)
  endif()
  if(APPLE)
    set_target_properties(pyloros_jni PROPERTIES
      BUILD_WITH_INSTALL_RPATH ON INSTALL_RPATH "@loader_path")
  elseif(UNIX)
    set_target_properties(pyloros_jni PROPERTIES
      BUILD_WITH_INSTALL_RPATH ON INSTALL_RPATH "$ORIGIN")
    # -z now: a libpyloros that the process loads later must not get any call of the bridge.
    target_link_options(pyloros_jni PRIVATE "LINKER:--no-undefined" "LINKER:-z,now")
  endif()
endif()
