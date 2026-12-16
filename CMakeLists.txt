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

# 拦截后端固定为系统自带 WFP（fwpuclnt.dll 动态加载，免第三方驱动）。
file(GLOB_RECURSE SNITCH_SRC CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/src/*.cpp")

add_executable(SimpleSnitch WIN32 ${SNITCH_SRC})

target_include_directories(SimpleSnitch PRIVATE
  src
  src/core
  src/platform
  src/ui
  src/net
  src/service
)
target_link_libraries(SimpleSnitch PRIVATE
  SDL3::SDL3
  SDL3_ttf::SDL3_ttf
  nlohmann_json::nlohmann_json
  SQLite::SQLite3
  opengl32
  ws2_32
  iphlpapi
  psapi
  advapi32
  shell32
  user32
  dwmapi
  ole32
  wtsapi32
  dbghelp
  version
)
target_compile_options(SimpleSnitch PRIVATE /utf-8 /W4 /permissive- /wd4244 /wd4267
  "/FI${CMAKE_CURRENT_SOURCE_DIR}/src/platform/win_prelude.h")

target_link_options(SimpleSnitch PRIVATE /DEBUG)

# SDL3_ttf 运行期依赖（freetype / libpng / brotli / bzip2 / zlib），从 vcpkg 安装目录复制到 exe 旁。
set(SS_VCPKG_BIN "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin")
foreach(dll SDL3.dll SDL3_ttf.dll freetype.dll libpng16.dll brotlicommon.dll brotlidec.dll brotlienc.dll bz2.dll zlib1.dll sqlite3.dll)
  if(EXISTS "${SS_VCPKG_BIN}/${dll}")
    add_custom_command(TARGET SimpleSnitch POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different "${SS_VCPKG_BIN}/${dll}" "$<TARGET_FILE_DIR:SimpleSnitch>")
  endif()
endforeach()

# 单元测试：默认不编译（加快日常构建）。需要时显式打开：
#   cmake -S . -B build -DSNITCH_BUILD_TESTS=ON  然后  ctest -C Release
option(SNITCH_BUILD_TESTS "Build unit tests under tests/" OFF)
if(SNITCH_BUILD_TESTS)
  include(CTest)
  add_subdirectory(tests)
endif()
