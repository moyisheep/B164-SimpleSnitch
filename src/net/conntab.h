#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "types.h"

namespace ssn {

// 系统当前 TCP 连接的一行（不含 LISTEN）。数据来自 iphlpapi 的连接表轮询，
// 标准用户即可读取——这是不提权时唯一稳定的"谁在连哪里"数据源。
// 没有字节数（接口不提供），所以只用于连接数/目标分布统计。
struct ConnRow {
    std::uint32_t pid = 0;
    Protocol proto = Protocol::Tcp;
    Ipv4 laddr = 0;
    std::uint16_t lport = 0;
    Ipv4 raddr = 0;
    std::uint16_t rport = 0;
    std::uint8_t state = 0;  // MIB_TCP_STATE 原值
    std::string name;        // 进程名（基名）；取不到为空
};

// 刷新连接表（整表替换，约 1ms，建议 1Hz 调用）。失败时 out 保持原样，返回 false。
bool PollConnTable(std::vector<ConnRow>* out);

// 连接状态的中文短名；未知值返回 "?"。
const char* TcpStateName(std::uint8_t state);

}  // namespace ssn
