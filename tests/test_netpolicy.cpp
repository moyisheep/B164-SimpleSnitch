// 联网控制策略：IP/CIDR 解析、配置持久化与默认项裁剪回归。
#include <cstdio>
#include <string>
#include <vector>

#include "config.h"
#include "store.h"

using namespace ssn;

namespace {
int g_fail = 0;
void Check(bool cond, const char* what) {
    std::printf("%s %s\n", cond ? "[PASS]" : "[FAIL]", what);
    if (!cond) ++g_fail;
}
}  // namespace

int main() {
    PolicyAddr a;
    Check(ParsePolicyAddr("192.168.1.7", &a) && !a.v6 && a.prefix == 32 && a.b[0] == 192 && a.b[3] == 7,
          "P1: IPv4 exact");
    Check(ParsePolicyAddr("10.1.2.3/8", &a) && !a.v6 && a.prefix == 8 && a.b[0] == 10 && a.b[1] == 0 &&
              a.b[2] == 0 && a.b[3] == 0,
          "P2: IPv4 CIDR host bits cleared");
    Check(ParsePolicyAddr("2001:db8::1/32", &a) && a.v6 && a.prefix == 32 && a.b[0] == 0x20 &&
              a.b[1] == 0x01 && a.b[2] == 0x0d && a.b[3] == 0xb8 && a.b[4] == 0,
          "P3: IPv6 CIDR host bits cleared");
    Check(!ParsePolicyAddr("999.1.1.1", &a), "P4: invalid IPv4 rejected");
    Check(!ParsePolicyAddr("1.2.3.4/33", &a), "P5: IPv4 prefix > 32 rejected");
    Check(!ParsePolicyAddr("", &a), "P6: empty rejected");
    Check(LanRanges().size() >= 4, "P7: LAN ranges available");

    Config c;
    AppNetPolicy p;
    p.path = "C:\\Apps\\Demo.exe";
    p.enabled = false;
    p.allowLan = false;
    PolicyIpRule r;
    r.ip = "1.2.3.4/24";
    r.allow = false;
    p.ips.push_back(r);
    r.ip = "not-an-ip";
    p.ips.push_back(r);
    p.updated = 123;
    c.netPolicies.push_back(p);
    AppNetPolicy def;
    def.path = "C:\\Apps\\Default.exe";
    c.netPolicies.push_back(def);
    c.Clamp();
    Check(c.netPolicies.size() == 1, "P8: default policy dropped by Clamp");
    Check(c.netPolicies[0].ips.size() == 1 && c.netPolicies[0].ips[0].ip == "1.2.3.4/24" &&
              !c.netPolicies[0].ips[0].allow,
          "P9: invalid IP dropped, valid rule kept");

    const std::string text = Store::ConfigJson(c);
    Config loaded;
    std::string err;
    Check(Store::ConfigFromJson(text, &loaded, &err), "P10: ConfigFromJson roundtrip");
    Check(loaded.netPolicies.size() == 1 && loaded.netPolicies[0].path == "C:\\Apps\\Demo.exe" &&
              !loaded.netPolicies[0].enabled && !loaded.netPolicies[0].allowLan &&
              loaded.netPolicies[0].allowInternet && loaded.netPolicies[0].updated == 123 &&
              loaded.netPolicies[0].ips.size() == 1 && loaded.netPolicies[0].ips[0].ip == "1.2.3.4/24" &&
              !loaded.netPolicies[0].ips[0].allow,
          "P11: netPolicies persisted fields");
    Check(Store::ConfigFromJson("{\"format\":1}", &loaded, &err) && loaded.netPolicies.empty(),
          "P12: old config without netPolicies compatible");

    Config dup;
    AppNetPolicy d1;
    d1.path = "C:\\Apps\\Dup.exe";
    d1.enabled = false;
    d1.updated = 1;
    AppNetPolicy d2;
    d2.path = "c:\\apps\\dup.exe";
    d2.allowInternet = false;
    d2.updated = 2;
    dup.netPolicies.push_back(d1);
    dup.netPolicies.push_back(d2);
    dup.Clamp();
    Check(dup.netPolicies.size() == 1 && dup.netPolicies[0].updated == 2 && !dup.netPolicies[0].allowInternet,
          "P13: duplicate path keeps newest");

    std::printf(g_fail == 0 ? "ALL PASS (netpolicy)\n" : "FAILED: %d\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
