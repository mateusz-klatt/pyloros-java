# Packaging and CI verification for Windows pyloros_jni.dll (see docs/native-loader.md).
# Enforces:
#  1. Filename is pyloros_jni.dll
#  2. Exact 1 PE export: JNI_OnLoad
#  3. Zero static import of pyloros.dll, OpenSSL, PC/SC, or PAM; only Windows system DLLs
#     when SYSTEM_DLLS_ONLY=ON (static CRT release builds)
#  4. PE Load Config DependentLoadFlags == 0x0800 (LOAD_LIBRARY_SEARCH_SYSTEM32) when
#     REQUIRE_DEPENDENT_LOAD_FLAG=ON (MSVC / clang-cl)
#  5. No path of the sources (SOURCE_DIR) in the file, in any letter case, with / or with \
if(NOT DEFINED MODULE)
    message(FATAL_ERROR "Expected -DMODULE=<path to pyloros_jni.dll>")
endif()

if(NOT DEFINED SOURCE_DIR OR SOURCE_DIR STREQUAL "")
    message(FATAL_ERROR "Expected -DSOURCE_DIR=<path to the sources>")
endif()

get_filename_component(module_name "${MODULE}" NAME)
string(TOLOWER "${module_name}" module_name_lower)
if(NOT module_name_lower STREQUAL "pyloros_jni.dll")
    message(FATAL_ERROR "Unexpected Windows JNI bridge filename: '${module_name}' (expected 'pyloros_jni.dll')")
endif()

set(tool_hints "")
if(DEFINED COMPILER_DIR AND NOT COMPILER_DIR STREQUAL "")
    list(APPEND tool_hints "${COMPILER_DIR}")
endif()

find_program(DUMPBIN_EXECUTABLE NAMES dumpbin HINTS ${tool_hints})
find_program(LLVM_OBJDUMP_EXECUTABLE NAMES llvm-objdump HINTS ${tool_hints})
find_program(OBJDUMP_EXECUTABLE NAMES objdump HINTS ${tool_hints})

set(symbols "")
set(import_dlls "")

if(DUMPBIN_EXECUTABLE)
    execute_process(
        COMMAND "${DUMPBIN_EXECUTABLE}" /NOLOGO /EXPORTS "${MODULE}"
        RESULT_VARIABLE exp_status
        OUTPUT_VARIABLE exp_output
        ERROR_VARIABLE exp_error
    )
    if(NOT exp_status EQUAL 0)
        message(FATAL_ERROR "dumpbin /EXPORTS failed: ${exp_error}")
    endif()
    string(REPLACE "\r\n" "\n" exp_output "${exp_output}")
    string(REPLACE "\n" ";" exp_lines "${exp_output}")
    set(in_exports FALSE)
    foreach(line IN LISTS exp_lines)
        if(line MATCHES "^[ \t]*ordinal[ \t]+hint[ \t]+RVA[ \t]+name")
            set(in_exports TRUE)
            continue()
        endif()
        if(in_exports)
            if(line MATCHES "^[ \t]*Summary")
                break()
            endif()
            if(line MATCHES "^[ \t]*[0-9]+[ \t]+[0-9A-Fa-f]+[ \t]+[0-9A-Fa-f]+[ \t]+([^ \t(]+)")
                list(APPEND symbols "${CMAKE_MATCH_1}")
            endif()
        endif()
    endforeach()

    execute_process(
        COMMAND "${DUMPBIN_EXECUTABLE}" /NOLOGO /IMPORTS "${MODULE}"
        RESULT_VARIABLE imp_status
        OUTPUT_VARIABLE imp_output
        ERROR_VARIABLE imp_error
    )
    if(NOT imp_status EQUAL 0)
        message(FATAL_ERROR "dumpbin /IMPORTS failed: ${imp_error}")
    endif()
    string(REPLACE "\r\n" "\n" imp_output "${imp_output}")
    string(REPLACE "\n" ";" imp_lines "${imp_output}")
    foreach(line IN LISTS imp_lines)
        if(line MATCHES "^[ \t]+([A-Za-z0-9._-]+\\.[Dd][Ll][Ll])[ \t]*$")
            list(APPEND import_dlls "${CMAKE_MATCH_1}")
        endif()
    endforeach()
elseif(LLVM_OBJDUMP_EXECUTABLE)
    execute_process(
        COMMAND "${LLVM_OBJDUMP_EXECUTABLE}" -p "${MODULE}"
        RESULT_VARIABLE obj_status
        OUTPUT_VARIABLE obj_output
        ERROR_VARIABLE obj_error
    )
    if(NOT obj_status EQUAL 0)
        message(FATAL_ERROR "llvm-objdump -p failed: ${obj_error}")
    endif()
    string(REPLACE "\r\n" "\n" obj_output "${obj_output}")
    string(REPLACE "\n" ";" obj_lines "${obj_output}")
    set(in_exports FALSE)
    foreach(line IN LISTS obj_lines)
        if(line MATCHES "^[ \t]*Ordinal[ \t]+RVA[ \t]+Name")
            set(in_exports TRUE)
            continue()
        endif()
        if(in_exports)
            if(line MATCHES "^[ \t]*$" OR line MATCHES "^[A-Za-z]")
                set(in_exports FALSE)
            elseif(line MATCHES "^[ \t]*[0-9]+[ \t]+0x[0-9A-Fa-f]+[ \t]+([^ \t]+)")
                list(APPEND symbols "${CMAKE_MATCH_1}")
            endif()
        endif()
        if(line MATCHES "DLL Name:[ \t]+([^ \t]+)")
            list(APPEND import_dlls "${CMAKE_MATCH_1}")
        endif()
    endforeach()
elseif(OBJDUMP_EXECUTABLE)
    execute_process(
        COMMAND "${OBJDUMP_EXECUTABLE}" -p "${MODULE}"
        RESULT_VARIABLE obj_status
        OUTPUT_VARIABLE obj_output
        ERROR_VARIABLE obj_error
    )
    if(NOT obj_status EQUAL 0)
        message(FATAL_ERROR "objdump -p failed: ${obj_error}")
    endif()
    string(REPLACE "\r\n" "\n" obj_output "${obj_output}")
    string(REPLACE "\n" ";" obj_lines "${obj_output}")
    set(in_exports FALSE)
    foreach(line IN LISTS obj_lines)
        if(line MATCHES "\\[Ordinal/Name Pointer\\] Table")
            set(in_exports TRUE)
            continue()
        endif()
        if(in_exports)
            if(line MATCHES "^[ \t]*$")
                set(in_exports FALSE)
            elseif(line MATCHES "^[ \t]*\\[[ \t]*[0-9]+\\][ \t]+([^ \t]+)")
                list(APPEND symbols "${CMAKE_MATCH_1}")
            endif()
        endif()
        if(line MATCHES "DLL Name:[ \t]+([^ \t]+)")
            list(APPEND import_dlls "${CMAKE_MATCH_1}")
        endif()
    endforeach()
else()
    message(FATAL_ERROR "No PE inspection tool found (expected dumpbin, llvm-objdump, or objdump)")
endif()

set(expected "JNI_OnLoad")
if(NOT symbols STREQUAL expected)
    message(FATAL_ERROR "Unexpected PE exports in ${MODULE}: '${symbols}' (expected '${expected}')")
endif()

list(LENGTH import_dlls import_count)
if(import_count EQUAL 0)
    message(FATAL_ERROR "PE import inspection reported zero imported DLLs for ${MODULE}")
endif()

set(allowed_system_dlls
    "advapi32.dll"
    "bcrypt.dll"
    "kernel32.dll"
    "ntdll.dll"
)
foreach(dll IN LISTS import_dlls)
    string(TOLOWER "${dll}" dll_lower)
    foreach(forbidden IN ITEMS "pyloros" "libssl" "libcrypto" "winscard" "pcsclite" "pcsc" "libpam")
        if(dll_lower MATCHES "${forbidden}")
            message(FATAL_ERROR "Forbidden DLL import in ${MODULE}: '${dll}'")
        endif()
    endforeach()
    if(SYSTEM_DLLS_ONLY)
        list(FIND allowed_system_dlls "${dll_lower}" sys_idx)
        if(sys_idx EQUAL -1)
            message(FATAL_ERROR "Non-system DLL import in ${MODULE}: '${dll}' (allowed: ${allowed_system_dlls})")
        endif()
    endif()
endforeach()

if(REQUIRE_DEPENDENT_LOAD_FLAG)
    set(dep_load_flag_hex "")
    if(DUMPBIN_EXECUTABLE)
        execute_process(
            COMMAND "${DUMPBIN_EXECUTABLE}" /NOLOGO /LOADCONFIG "${MODULE}"
            RESULT_VARIABLE lc_status
            OUTPUT_VARIABLE lc_output
            ERROR_VARIABLE lc_error
        )
        if(NOT lc_status EQUAL 0)
            message(FATAL_ERROR "dumpbin /LOADCONFIG failed: ${lc_error}")
        endif()
        if(lc_output MATCHES "[ \t]+([0-9A-Fa-f]+)[ \t]+Dependent Load Flag")
            set(dep_load_flag_hex "${CMAKE_MATCH_1}")
        endif()
    else()
        find_program(LLVM_READOBJ_EXECUTABLE NAMES llvm-readobj HINTS ${tool_hints})
        if(NOT LLVM_READOBJ_EXECUTABLE)
            message(FATAL_ERROR
                "REQUIRE_DEPENDENT_LOAD_FLAG is ON but neither dumpbin nor llvm-readobj was found")
        endif()
        execute_process(
            COMMAND "${LLVM_READOBJ_EXECUTABLE}" --coff-load-config "${MODULE}"
            RESULT_VARIABLE lc_status
            OUTPUT_VARIABLE lc_output
            ERROR_VARIABLE lc_error
        )
        if(NOT lc_status EQUAL 0)
            message(FATAL_ERROR "llvm-readobj --coff-load-config failed: ${lc_error}")
        endif()
        if(lc_output MATCHES "DependentLoadFlags:[ \t]+0[xX]([0-9A-Fa-f]+)")
            set(dep_load_flag_hex "${CMAKE_MATCH_1}")
        endif()
    endif()
    if(dep_load_flag_hex STREQUAL "")
        message(FATAL_ERROR "PE Load Config DependentLoadFlags field not found in ${MODULE}")
    endif()
    string(TOLOWER "${dep_load_flag_hex}" dep_load_flag_lower)
    string(REGEX REPLACE "^0+" "" dep_load_flag_trimmed "${dep_load_flag_lower}")
    if(NOT dep_load_flag_trimmed STREQUAL "800")
        message(FATAL_ERROR
            "Unexpected PE DependentLoadFlags in ${MODULE}: '0x${dep_load_flag_hex}' (expected 0x800 / LOAD_LIBRARY_SEARCH_SYSTEM32)")
    endif()
endif()

file(STRINGS "${MODULE}" module_strings)
string(TOLOWER "${module_strings}" module_strings)
string(REPLACE "\\" "/" module_strings "${module_strings}")
string(TOLOWER "${SOURCE_DIR}" source_dir)
string(REPLACE "\\" "/" source_dir "${source_dir}")
string(FIND "${module_strings}" "${source_dir}" source_dir_position)
if(NOT source_dir_position EQUAL -1)
    message(FATAL_ERROR "The bridge contains the source path: ${SOURCE_DIR}")
endif()
