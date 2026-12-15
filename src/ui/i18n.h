#pragma once

// 界面多语言：以中文原文为 key，英文查表；缺省回退中文。
#include <string>

namespace ssn {

enum class Lang { Zh = 0, En = 1 };

void SetLang(Lang l);
Lang GetLang();
bool ParseLang(const std::string& code, Lang* out);
const char* LangCode();
std::string Tr(const char* zh);

}  // namespace ssn

// 注意：宏名不能用 T，会与 nlohmann/json 的模板参数名冲突
#define TR(s) ::ssn::Tr(s)
