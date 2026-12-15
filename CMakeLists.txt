cmake_minimum_required(VERSION 3.20)
# 沙箱里 vcpkg 的 applocal.ps1 无法运行：关掉自动拷贝，下面用显式 POST_BUILD 复制运行期 DLL。
if(DEFINED VCPKG_APPLOCAL_DEPS)
  set(VCPKG_APPLOCAL_DEPS OFF CACHE BOOL "" FORCE)
endif()
project(SimpleSnitch LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(SDL3 CONFIG REQUIRED)
find_package(SDL3_ttf CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
find_package(SQLite3 REQUIRED)

set(WD_DIR "${CMAKE_CURRENT_SOURCE_DIR}/third_party/windivert")

# 拦截后端：wfp（默认，系统自带，免驱动） | windivert（需要内核驱动，火绒会拦）
set(SS_BACKEND "wfp" CACHE STRING "防火墙后端: wfp | windivert")
set_property(CACHE SS_BACKEND PROPERTY STRINGS wfp windivert)

file(GLOB_RECURSE SNITCH_SRC CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp")

if(SS_BACKEND STREQUAL "windivert")
  list(FILTER SNITCH_SRC EXCLUDE REGEX "/src/platform/win_wfp(_filter|_event)?\\.cpp$")
else()
  list(FILTER SNITCH_SRC EXCLUDE REGEX "/src/platform/win_backend(_recv)?\\.cpp$")
endif()

add_executable(SimpleSnitch WIN32 ${SNITCH_SRC})

target_include_directories(SimpleSnitch PRIVATE
  src
  src/core
  src/platform
  src/ui
  src/net
  src/service
  "${WD_DIR}/include"
)
target_link_libraries(SimpleSnitch PRIVATE
  SDL3::SDL3
  SDL3_ttf::SDL3_ttf
  nlohmann_json::nlohmann_json
  SQLite::SQLite3
  "${WD_DIR}/lib/WinDivert.lib"
  opengl32
  ws2_32
  iphlpapi
  psapi
  advapi32
  shell32
  user32
  dwmapi
  ole32
)
target_compile_options(SimpleSnitch PRIVATE /utf-8 /W4 /permissive- /wd4244 /wd4267
  "/FI${CMAKE_CURRENT_SOURCE_DIR}/src/platform/win_prelude.h")

target_link_options(SimpleSnitch PRIVATE /DEBUG)

add_custom_command(TARGET SimpleSnitch POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WD_DIR}/lib/WinDivert.dll" "$<TARGET_FILE_DIR:SimpleSnitch>"
  COMMAND ${CMAKE_COMMAND} -E copy_if_different "${WD_DIR}/lib/WinDivert64.sys" "$<TARGET_FILE_DIR:SimpleSnitch>"
)

# SDL3_ttf 运行期依赖（freetype / libpng / brotli / bzip2 / zlib），从 vcpkg 安装目录复制到 exe 旁。
set(SS_VCPKG_BIN "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin")
foreach(dll SDL3.dll SDL3_ttf.dll freetype.dll libpng16.dll brotlicommon.dll brotlidec.dll brotlienc.dll bz2.dll zlib1.dll sqlite3.dll)
  if(EXISTS "${SS_VCPKG_BIN}/${dll}")
    add_custom_command(TARGET SimpleSnitch POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different "${SS_VCPKG_BIN}/${dll}" "$<TARGET_FILE_DIR:SimpleSnitch>")
  endif()
endforeach()
