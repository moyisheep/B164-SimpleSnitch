// 规则匹配与模式默认动作测试：规则优先于模式、未命中按模式默认、优先级、禁用规则、
// 域名规则缺主机名降级、只观察降级、MakeFromFlow 收窄，以及导出/备份文件 ACL 收敛。
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <memory>
#include <string>

#ifdef _WIN32
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#endif

#include "engine.h"
#include "rules.h"
#include "win_acl.h"

using namespace ssn;

namespace {

int g_fail = 0;

void Check(bool cond, const char* what) {
    std::printf("%s %s\n", cond ? "[PASS]" : "[FAIL]", what);
    if (!cond) ++g_fail;
}

FlowEvent MakeEvent(const char* path, std::uint16_t rport, const char* host = nullptr) {
    FlowEvent ev;
    ev.path = path ? path : "";
    ev.flow.proto = Protocol::Tcp;
    ev.flow.direction = Direction::Out;
    ev.flow.pid = 1234;
    ev.flow.rport = rport;
    ev.flow.raddr = IpAddr::FromV4(0x08080808u);
    if (host) ev.flow.host = host;
    return ev;
}

Rule MakeProcRule(FilterAction act, const char* proc, std::uint16_t rport, const char* name) {
    Rule r;
    r.name = name;
    r.filter = act;
    r.spec.direction = Direction::Out;
    r.spec.proto = Protocol::Tcp;
    r.spec.procPattern = proc;
    if (rport != 0) {
        PortRange pr;
        pr.lo = rport;
        pr.hi = rport;
        r.spec.ports.push_back(pr);
    }
    return r;
}

struct Fixture {
    RuleSet set;
    RuleTable table;
    Engine eng;

    Fixture() { eng.Attach(&set, &table, nullptr, nullptr, nullptr); }

    void Publish() {
        table.Publish(std::make_shared<const CompiledRules>(set.Compile()));
    }
};

}  // namespace

int main() {
    namespace fs = std::filesystem;

    // ---------- A. 规则优先于模式默认 ----------
    {
        Fixture f;
        f.set.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\player.exe", 443, "allow-player"));
        f.Publish();

        f.eng.SetMode(AppMode::Alert);
        FlowVerdict v = f.eng.Decide(MakeEvent("C:\\Apps\\player.exe", 443));
        Check(v.matched && v.filter == FilterAction::Allow && !v.needsAsk &&
                  v.filterRuleId != SSN_INVALID_ID,
              "A1: Alert 模式命中 Allow 规则 -> 放行且标记 matched");

        f.eng.SetMode(AppMode::SilentDeny);
        v = f.eng.Decide(MakeEvent("C:\\Apps\\player.exe", 443));
        Check(v.matched && v.filter == FilterAction::Allow && !v.needsAsk,
              "A2: SilentDeny 模式命中 Allow 规则仍按规则放行（规则优先于模式）");

        f.eng.SetMode(AppMode::SilentAllow);
        f.set.ClearRules();
        f.set.AddRule(MakeProcRule(FilterAction::Deny, "C:\\Apps\\bad.exe", 0, "deny-bad"));
        f.Publish();
        v = f.eng.Decide(MakeEvent("C:\\Apps\\bad.exe", 80));
        Check(v.matched && v.filter == FilterAction::Deny && !v.needsAsk,
              "A3: SilentAllow 模式命中 Deny 规则仍按规则拒绝");

        f.set.ClearRules();
        f.set.AddRule(MakeProcRule(FilterAction::Ask, "C:\\Apps\\ask.exe", 0, "ask-app"));
        f.Publish();
        v = f.eng.Decide(MakeEvent("C:\\Apps\\ask.exe", 80));
        Check(v.matched && v.filter == FilterAction::Ask && v.needsAsk,
              "A4: SilentAllow 模式命中 Ask 规则仍需询问");
    }

    // ---------- B. 未命中规则时按模式默认 ----------
    {
        Fixture f;
        FlowEvent ev = MakeEvent("C:\\Windows\\other.exe", 80);

        f.eng.SetMode(AppMode::Alert);
        FlowVerdict v = f.eng.Decide(ev);
        Check(!v.matched && v.filter == FilterAction::Ask && v.needsAsk &&
                  v.filterRuleId == SSN_INVALID_ID && !v.degraded,
              "B1: Alert 未命中 -> 默认询问（matched=false, needsAsk=true）");

        f.eng.SetMode(AppMode::SilentAllow);
        v = f.eng.Decide(ev);
        Check(!v.matched && v.filter == FilterAction::Allow && !v.needsAsk && !v.degraded,
              "B2: SilentAllow 未命中 -> 默认放行");

        f.eng.SetMode(AppMode::SilentDeny);
        v = f.eng.Decide(ev);
        Check(!v.matched && v.filter == FilterAction::Deny && !v.needsAsk && !v.degraded,
              "B3: SilentDeny 未命中 -> 默认拒绝");

        f.eng.SetMode(AppMode::Observe);
        v = f.eng.Decide(ev);
        Check(!v.matched && v.filter == FilterAction::Allow && !v.needsAsk && !v.degraded,
              "B4: Observe 未命中 -> 默认放行（无 Deny/Ask 需要降级）");

        f.eng.SetMode(AppMode::Off);
        v = f.eng.Decide(ev);
        Check(!v.matched && v.filter == FilterAction::Allow && !v.needsAsk && !v.degraded,
              "B5: Off 未命中 -> 默认放行（无 Deny/Ask 需要降级）");
    }

    // ---------- C. 优先级：更具体的规则胜出 ----------
    {
        Fixture f;
        f.set.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\*", 0, "wild-allow"));
        const std::uint64_t exact = f.set.AddRule(
            MakeProcRule(FilterAction::Deny, "C:\\Apps\\browser.exe", 443, "exact-deny"));
        f.Publish();
        FlowVerdict v = f.eng.Decide(MakeEvent("C:\\Apps\\browser.exe", 443));
        Check(v.matched && v.filter == FilterAction::Deny && v.filterRuleId == exact,
              "C1: 精确路径+端口规则优先于通配规则");
        v = f.eng.Decide(MakeEvent("C:\\Apps\\browser.exe", 80));
        Check(v.matched && v.filter == FilterAction::Allow,
              "C2: 端口不匹配精确规则时回落到通配 Allow");
    }

    // ---------- D. 禁用规则 / 未启用分组不参与匹配 ----------
    {
        Fixture f;
        Rule r = MakeProcRule(FilterAction::Deny, "C:\\Apps\\bad.exe", 0, "disabled");
        r.enabled = false;
        f.set.AddRule(r);
        f.Publish();
        f.eng.SetMode(AppMode::SilentAllow);
        FlowVerdict v = f.eng.Decide(MakeEvent("C:\\Apps\\bad.exe", 80));
        Check(!v.matched && v.filter == FilterAction::Allow,
              "D1: 禁用规则不命中，回落到 SilentAllow 默认放行");

        Group g;
        g.name = "sub";
        g.enabled = false;
        const std::uint32_t gid = f.set.AddGroup(g);
        Rule gr = MakeProcRule(FilterAction::Deny, "C:\\Apps\\bad.exe", 0, "grouped");
        gr.groupId = gid;
        f.set.AddRule(gr);
        f.Publish();
        v = f.eng.Decide(MakeEvent("C:\\Apps\\bad.exe", 80));
        Check(!v.matched && v.filter == FilterAction::Allow,
              "D2: 所属订阅组被禁用时规则不生效");
    }

    // ---------- E. 域名规则：有主机名匹配 / 无主机名降级 ----------
    {
        Fixture f;
        Rule r;
        r.name = "domain";
        r.filter = FilterAction::Deny;
        r.spec.direction = Direction::Out;
        r.spec.proto = Protocol::Tcp;
        r.spec.netKind = NetKind::DomainSuffix;
        r.spec.netValue = "example.com";
        f.set.AddRule(r);
        f.Publish();

        f.eng.SetMode(AppMode::SilentAllow);
        FlowVerdict v = f.eng.Decide(MakeEvent("C:\\apps\\net.exe", 443, "img.example.com"));
        Check(v.matched && v.filter == FilterAction::Deny,
              "E1: DomainSuffix 规则匹配子域名 example.com");

        v = f.eng.Decide(MakeEvent("C:\\apps\\net.exe", 443, "notexample.com"));
        Check(!v.matched && v.filter == FilterAction::Allow && !v.degraded,
              "E2: 域名后缀边界正确（notexample.com 不匹配）");

        v = f.eng.Decide(MakeEvent("C:\\apps\\net.exe", 443));
        Check(!v.matched && v.degraded && v.filter == FilterAction::Allow,
              "E3: 无主机名时域名规则降级(degraded)并回落模式默认");
    }

    // ---------- F. 只观察 / ObserveOnly 降级 Deny ----------
    {
        Fixture f;
        f.set.AddRule(MakeProcRule(FilterAction::Deny, "C:\\Apps\\bad.exe", 0, "deny-bad"));
        f.Publish();
        f.eng.SetMode(AppMode::SilentDeny);
        f.set.SetObserveOnly(true);
        FlowVerdict v = f.eng.Decide(MakeEvent("C:\\Apps\\bad.exe", 80));
        Check(v.matched && v.filter == FilterAction::Allow && v.degraded,
              "F1: ObserveOnly 下命中 Deny 规则降级为放行并标记 degraded");
        f.set.SetObserveOnly(false);
        f.eng.SetMode(AppMode::Observe);
        v = f.eng.Decide(MakeEvent("C:\\Apps\\bad.exe", 80));
        Check(v.matched && v.filter == FilterAction::Allow && v.degraded,
              "F2: Observe 模式下命中 Deny 规则降级为放行并标记 degraded");
    }

    // ---------- G. MakeFromFlow 收窄与往返匹配 ----------
    {
        Fixture f;
        FlowEvent ev = MakeEvent("C:\\Apps\\web.exe", 8443, "api.example.com");
        ProcRef p;
        p.pid = ev.flow.pid;
        p.path = ev.path.c_str();
        Rule r = RuleSet::MakeFromFlow(ev.flow, p, FilterAction::Allow, true, true, 0);
        f.set.AddRule(r);
        f.Publish();
        FlowVerdict v = f.eng.Decide(ev);
        Check(v.matched && v.filter == FilterAction::Allow,
              "G1: MakeFromFlow(narrowToPort&Proto) 生成的规则可命中原流量");
        FlowEvent other = MakeEvent("C:\\Apps\\web.exe", 8444, "api.example.com");
        v = f.eng.Decide(other);
        Check(!v.matched, "G2: 收窄端口后同应用其他端口不命中");
    }

    // ---------- H. 匹配函数基础 ----------
    {
        Check(PathMatch("C:\\Apps\\*.exe", "c:/apps/PLAYER.EXE"), "H1: 路径通配大小写与斜杠不敏感");
        Check(!PathMatch("C:\\Apps\\*.exe", "C:\\Apps\\player.exe.bak"), "H2: 路径通配不误匹配后缀");
        Check(HostnameMatch("Example.COM.", "example.com"), "H3: 主机名忽略大小写与末尾点");
        Check(DomainSuffixMatch("example.com", "example.com"), "H4: 后缀匹配裸域名");
    }

    // ---------- I. 导出文件 / 目录 ACL 收敛（Windows） ----------
#ifdef _WIN32
    {
        const fs::path d = fs::temp_directory_path() / "SimpleSnitchTest_acl";
        std::error_code ec;
        fs::remove_all(d, ec);
        fs::create_directories(d, ec);
        const fs::path file = d / "export.csv";
        {
            std::ofstream out(file, std::ios::binary);
            out << "a,b\r\n1,2\r\n";
        }
        Check(HardenFileAcl(file.string()), "I1: HardenFileAcl 在导出/备份文件上成功");

        PSECURITY_DESCRIPTOR sd = nullptr;
        PACL dacl = nullptr;
        if (GetNamedSecurityInfoW(file.wstring().c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, &dacl, nullptr, &sd) == ERROR_SUCCESS && sd) {
            SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
            DWORD rev = 0;
            GetSecurityDescriptorControl(sd, &ctrl, &rev);
            Check((ctrl & SE_DACL_PROTECTED) != 0, "I2: 导出文件 DACL 受保护（不继承父目录 ACE）");
            Check(dacl != nullptr && dacl->AceCount == 3, "I3: 导出文件仅 3 条 ACE（SYSTEM/Admins/所有者）");
            LocalFree(sd);
        } else {
            Check(false, "I2/I3: 读取导出文件安全描述符失败");
        }
        {
            std::ifstream in(file, std::ios::binary);
            std::string line;
            std::getline(in, line);
            if (!line.empty() && line.back() == '\r') line.pop_back();
            Check(line == "a,b", "I4: 收紧 ACL 后文件仍可读");
        }
        Check(HardenDirAcl(d.string()), "I5: HardenDirAcl 成功");
        PSECURITY_DESCRIPTOR dsd = nullptr;
        PACL ddacl = nullptr;
        if (GetNamedSecurityInfoW(d.wstring().c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                                  nullptr, nullptr, &ddacl, nullptr, &dsd) == ERROR_SUCCESS && dsd) {
            SECURITY_DESCRIPTOR_CONTROL ctrl = 0;
            DWORD rev = 0;
            GetSecurityDescriptorControl(dsd, &ctrl, &rev);
            const bool prot = (ctrl & SE_DACL_PROTECTED) != 0;
            const DWORD aces = ddacl ? ddacl->AceCount : 0;
            // 仅允许 SYSTEM / Administrators / Users 三类主体（Users 的通用读执行权限
            // 会被系统拆成两条 ACE），不应出现 Everyone 等其他主体。
            bool onlyExpected = aces >= 3 && aces <= 4;
            for (DWORD ai = 0; onlyExpected && ddacl && ai < aces; ++ai) {
                void* ace = nullptr;
                if (!GetAce(ddacl, ai, &ace) || !ace) {
                    onlyExpected = false;
                    break;
                }
                ACCESS_ALLOWED_ACE* aa = static_cast<ACCESS_ALLOWED_ACE*>(ace);
                LPWSTR s = nullptr;
                if (!ConvertSidToStringSidW(&aa->SidStart, &s) || !s) {
                    onlyExpected = false;
                    break;
                }
                const std::wstring sid = s;
                LocalFree(s);
                if (sid != L"S-1-5-18" && sid != L"S-1-5-32-544" && sid != L"S-1-5-32-545")
                    onlyExpected = false;
            }
            Check(prot && onlyExpected, "I6: 目录 DACL 受保护且仅 SYSTEM/Administrators/Users");
            LocalFree(dsd);
        }
        fs::remove_all(d, ec);
    }
#endif

    std::printf(g_fail == 0 ? "ALL PASS (rules)\n" : "FAILED: %d\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
