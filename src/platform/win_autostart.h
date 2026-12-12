#pragma once

#include <string>

namespace ssn {

// HKCU Run èªå¯å¼å³ + æææ£æµ + ä»¥ç®¡çåéå¯ãå¨é¨ Win32ï¼åªå¨ platform/è£éå±ç¨ã
// æ³¨åè¡¨å¼ååºå® SimpleSnitchï¼æ°æ®ä¸º "<exe>" --minimizedã

bool IsElevated();

// exe å¨è·¯å¾ï¼UTF-8ï¼ï¼å¤±è´¥è¿åç©ºä¸²ã
std::string ExePathUtf8();

// HKCU\...\Run ä¸æ¯å¦å·²ææ¬ç¨åºçèªå¯é¡¹ã
bool AutostartEnabled();

bool SetAutostart(bool on, std::string* err);

// ShellExecuteExW runas æèµ·æ°å®ä¾ï¼æ²¿ç¨å½åå½ä»¤è¡åæ°ï¼ï¼ç¨æ·å¨ UAC éç¹å¦ä¼å¤±è´¥ã
bool RelaunchElevated(std::string* err);

}  // namespace ssn
