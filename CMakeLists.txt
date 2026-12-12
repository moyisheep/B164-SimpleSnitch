cmake_minimum_required(VERSION 3.20)
project(SimpleSnitch LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release)
endif()

find_package(SDL3 CONFIG REQUIRED)
find_package(imgui CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)

add_executable(SimpleSnitch WIN32
  src/main.cpp
)

target_include_directories(SimpleSnitch PRIVATE src)
target_link_libraries(SimpleSnitch PRIVATE
  SDL3::SDL3
  imgui::imgui
  nlohmann_json::nlohmann_json
  opengl32
  ws2_32
  iphlpapi
  psapi
)
target_compile_options(SimpleSnitch PRIVATE /utf-8 /W4 /permissive-)