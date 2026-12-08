set(VCPKG_TARGET_ARCHITECTURE x64)
set(VCPKG_CRT_LINKAGE static)
set(VCPKG_LIBRARY_LINKAGE static)
set(VCPKG_PLATFORM_TOOLSET v143)

set(_ds_vs_path "$ENV{VCPKG_VISUAL_STUDIO_PATH}")
if("${_ds_vs_path}" STREQUAL "")
    find_program(_ds_vswhere NAMES vswhere vswhere.exe
        PATHS "$ENV{ProgramFiles\(x86\)}/Microsoft Visual Studio/Installer"
              "$ENV{ProgramFiles}/Microsoft Visual Studio/Installer"
        NO_DEFAULT_PATH)
    if(_ds_vswhere)
        execute_process(
            COMMAND "${_ds_vswhere}" -version "[17.0,18.0)" -latest -products *
                    -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64
                    -property installationPath
            OUTPUT_VARIABLE _ds_vs_path
            OUTPUT_STRIP_TRAILING_WHITESPACE)
    endif()
endif()

set(_ds_vs_cmake_path "")
if(NOT "${_ds_vs_path}" STREQUAL "")
    file(TO_CMAKE_PATH "${_ds_vs_path}" _ds_vs_cmake_path)
    string(REGEX REPLACE "/+$" "" _ds_vs_cmake_path "${_ds_vs_cmake_path}")
    file(TO_NATIVE_PATH "${_ds_vs_cmake_path}" VCPKG_VISUAL_STUDIO_PATH)
endif()

set(_ds_toolset_ver "$ENV{DS_VCPKG_PLATFORM_TOOLSET_VERSION}")
if("${_ds_toolset_ver}" STREQUAL "" AND NOT "${_ds_vs_cmake_path}" STREQUAL "")
    set(_ds_ver_file "${_ds_vs_cmake_path}/VC/Auxiliary/Build/Microsoft.VCToolsVersion.v143.default.txt")
    if(EXISTS "${_ds_ver_file}")
        file(READ "${_ds_ver_file}" _ds_toolset_ver)
        string(STRIP "${_ds_toolset_ver}" _ds_toolset_ver)
    endif()
endif()

if(NOT "${_ds_toolset_ver}" STREQUAL "")
    set(VCPKG_PLATFORM_TOOLSET_VERSION "${_ds_toolset_ver}")
endif()

unset(_ds_vs_path)
unset(_ds_vs_cmake_path)
unset(_ds_vswhere)
unset(_ds_toolset_ver)
unset(_ds_ver_file)
