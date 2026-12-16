#pragma once

// 程序图标抽取：把 exe 的图标转成 RGBA 像素，供界面缓存成纹理并落进元数据缓存库。
#include <cstdint>
#include <string>
#include <vector>

namespace ssn {

// 抽取 pathUtf8 指向文件的图标，size 为期望边长（像素，16~256）。
// 成功时 rgba 为自上而下的 w*h*4 字节（直通 alpha，不预乘）；文件不存在或没有图标时返回 false。
bool ExtractAppIconRgba(const std::string& pathUtf8, int size, std::vector<std::uint8_t>* rgba, int* w,
                        int* h);

}  // namespace ssn
