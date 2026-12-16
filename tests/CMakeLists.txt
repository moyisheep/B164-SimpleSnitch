# 单元测试（不依赖 SDL / 界面）：
#   cmake --build <build> --config Release && ctest --test-dir <build> -C Release --output-on-failure
set(SS_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/..")

set(SS_TEST_INCLUDES
  "${SS_ROOT}/src"
  "${SS_ROOT}/src/core"
  "${SS_ROOT}/src/platform"
  "${SS_ROOT}/src/net"
  "${SS_ROOT}/src/ui"
  "${SS_ROOT}/src/service"
)

set(SS_TEST_CORE
  "${SS_ROOT}/src/core/log.cpp"
  "${SS_ROOT}/src/platform/win_acl.cpp"
)

function(ss_add_test name)
  add_executable(${name} ${ARGN})
  target_include_directories(${name} PRIVATE ${SS_TEST_INCLUDES})
  target_compile_options(${name} PRIVATE /utf-8 /D_CRT_SECURE_NO_WARNINGS
    "/FI${SS_ROOT}/src/platform/win_prelude.h")
  target_link_libraries(${name} PRIVATE SQLite::SQLite3 nlohmann_json::nlohmann_json advapi32 user32)
  add_test(NAME ${name} COMMAND ${name})
endfunction()

ss_add_test(test_history
  "${CMAKE_CURRENT_SOURCE_DIR}/test_history.cpp"
  "${SS_ROOT}/src/core/history.cpp"
  "${SS_ROOT}/src/core/traffic.cpp"
  "${SS_ROOT}/src/net/etw_net.cpp"
  ${SS_TEST_CORE})

ss_add_test(test_downsample_export
  "${CMAKE_CURRENT_SOURCE_DIR}/test_downsample_export.cpp"
  "${SS_ROOT}/src/core/history.cpp"
  "${SS_ROOT}/src/core/traffic.cpp"
  "${SS_ROOT}/src/net/etw_net.cpp"
  ${SS_TEST_CORE})

ss_add_test(test_rules
  "${CMAKE_CURRENT_SOURCE_DIR}/test_rules.cpp"
  "${SS_ROOT}/src/core/rules.cpp"
  "${SS_ROOT}/src/core/engine.cpp"
  "${SS_ROOT}/src/core/transfer.cpp"
  "${SS_ROOT}/src/core/store.cpp"
  "${SS_ROOT}/src/core/traffic.cpp"
  "${SS_ROOT}/src/net/etw_net.cpp"
  ${SS_TEST_CORE})

ss_add_test(test_procinfo
  "${CMAKE_CURRENT_SOURCE_DIR}/test_procinfo.cpp"
  "${SS_ROOT}/src/platform/win_procinfo.cpp"
  "${SS_ROOT}/src/core/log.cpp")
target_link_libraries(test_procinfo PRIVATE iphlpapi wintrust crypt32 version)

ss_add_test(test_pe
  "${CMAKE_CURRENT_SOURCE_DIR}/test_pe.cpp"
  "${SS_ROOT}/src/platform/win_pe.cpp")

ss_add_test(test_netpolicy
  "${CMAKE_CURRENT_SOURCE_DIR}/test_netpolicy.cpp"
  "${SS_ROOT}/src/core/store.cpp"
  "${SS_ROOT}/src/core/rules.cpp"
  "${SS_ROOT}/src/core/traffic.cpp"
  "${SS_ROOT}/src/net/etw_net.cpp"
  ${SS_TEST_CORE})
