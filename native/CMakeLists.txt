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
option(PYLOROS_BUILD_MOCK "Build the libpyloros test double" ON)
if(PYLOROS_BUILD_MOCK)
  add_library(pyloros SHARED mock/pyloros_mock.c)
  target_include_directories(pyloros PRIVATE include)
  target_compile_options(pyloros PRIVATE ${PYLOROS_WARNINGS})
  find_package(Threads REQUIRED)
  target_link_libraries(pyloros PRIVATE Threads::Threads)
  if(APPLE)
    set_target_properties(pyloros PROPERTIES INSTALL_NAME_DIR "@rpath")
  endif()
endif()

# The bridge links libpyloros and finds it next to itself.
add_library(pyloros_jni SHARED jni/pyloros_jni.c)
target_include_directories(pyloros_jni PRIVATE include ${JNI_INCLUDE_DIRS})
target_compile_options(pyloros_jni PRIVATE ${PYLOROS_WARNINGS})
target_link_libraries(pyloros_jni PRIVATE pyloros)
if(APPLE)
  set_target_properties(pyloros_jni PROPERTIES
    BUILD_WITH_INSTALL_RPATH ON INSTALL_RPATH "@loader_path")
elseif(UNIX)
  set_target_properties(pyloros_jni PROPERTIES
    BUILD_WITH_INSTALL_RPATH ON INSTALL_RPATH "$ORIGIN")
  target_link_options(pyloros_jni PRIVATE "LINKER:--no-undefined")
endif()
