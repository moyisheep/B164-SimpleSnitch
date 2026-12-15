// 规则匹配与模式默认动作测试：规则优先于模式、未命中按模式默认、优先级、禁用规则、
// 域名规则缺主机名降级、只观察降级、MakeFromFlow 收窄，以及导出/备份文件 ACL 收敛。
#include <algorithm>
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
#include "transfer.h"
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

    // ---------- J. 规则冲突检测 ----------
    {
        // J1: 同应用同端口 Allow vs Deny -> 1 条 kind=1，且 ruleA < ruleB
        {
            RuleSet set;
            const std::uint64_t a = set.AddRule(
                MakeProcRule(FilterAction::Allow, "C:\\Apps\\browser.exe", 443, "allow-browser"));
            const std::uint64_t b = set.AddRule(
                MakeProcRule(FilterAction::Deny, "C:\\Apps\\browser.exe", 443, "deny-browser"));
            const std::vector<RuleConflict> cs = DetectRuleConflicts(set.Rules());
            Check(cs.size() == 1 && cs[0].kind == 1 && cs[0].ruleA == a && cs[0].ruleB == b &&
                      cs[0].ruleA < cs[0].ruleB && !cs[0].reason.empty(),
                  "J1: 同应用同端口 Allow vs Deny -> 1 条 kind=1 冲突（ruleA < ruleB）");
        }

        // J2: 通配 C:\Apps\* Allow 与精确 C:\Apps\browser.exe Deny -> 冲突
        {
            RuleSet set;
            set.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\*", 443, "wild-allow"));
            set.AddRule(MakeProcRule(FilterAction::Deny, "C:\\Apps\\browser.exe", 443, "exact-deny"));
            const std::vector<RuleConflict> cs = DetectRuleConflicts(set.Rules());
            Check(cs.size() == 1 && cs[0].kind == 1,
                  "J2: 通配 C:\\Apps\\* Allow 与精确 browser.exe Deny -> 冲突");
        }

        // J3: 两个不同精确路径 a.exe / b.exe -> 不冲突
        {
            RuleSet set;
            set.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\a.exe", 443, "a"));
            set.AddRule(MakeProcRule(FilterAction::Deny, "C:\\Apps\\b.exe", 443, "b"));
            Check(DetectRuleConflicts(set.Rules()).empty(),
                  "J3: 两个不同精确路径 a.exe/b.exe -> 不冲突");
        }

        // J4: 不同端口 80 / 443 -> 不冲突
        {
            RuleSet set;
            set.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\browser.exe", 80, "p80"));
            set.AddRule(MakeProcRule(FilterAction::Deny, "C:\\Apps\\browser.exe", 443, "p443"));
            Check(DetectRuleConflicts(set.Rules()).empty(),
                  "J4: 同应用不同端口 80/443 -> 不冲突");
        }

        // J5: 相同条件相同动作 -> kind=2 重复
        {
            RuleSet set;
            const std::uint64_t a = set.AddRule(
                MakeProcRule(FilterAction::Allow, "C:\\Apps\\browser.exe", 443, "dup1"));
            const std::uint64_t b = set.AddRule(
                MakeProcRule(FilterAction::Allow, "C:\\Apps\\browser.exe", 443, "dup2"));
            const std::vector<RuleConflict> cs = DetectRuleConflicts(set.Rules());
            Check(cs.size() == 1 && cs[0].kind == 2 && cs[0].ruleA == a && cs[0].ruleB == b,
                  "J5: 相同条件相同动作 -> 1 条 kind=2 重复规则");
        }

        // J6: 相同条件不同动作但其中一条 enabled=false -> 不冲突
        {
            RuleSet set;
            set.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\browser.exe", 443, "on"));
            Rule off = MakeProcRule(FilterAction::Deny, "C:\\Apps\\browser.exe", 443, "off");
            off.enabled = false;
            set.AddRule(off);
            Check(DetectRuleConflicts(set.Rules()).empty(),
                  "J6: 相同条件不同动作但一条 enabled=false -> 不冲突");
        }

        // J7: 端口范围重叠判定
        {
            auto mkRange = [](FilterAction act, std::uint16_t lo, std::uint16_t hi) {
                Rule r;
                r.filter = act;
                r.spec.direction = Direction::Out;
                r.spec.proto = Protocol::Tcp;
                r.spec.procPattern = "C:\\Apps\\browser.exe";
                PortRange pr;
                pr.lo = lo;
                pr.hi = hi;
                r.spec.ports.push_back(pr);
                return r;
            };
            RuleSet set;
            set.AddRule(mkRange(FilterAction::Allow, 80, 90));
            set.AddRule(mkRange(FilterAction::Deny, 90, 100));
            const std::vector<RuleConflict> cs = DetectRuleConflicts(set.Rules());
            Check(cs.size() == 1 && cs[0].kind == 1,
                  "J7a: 端口范围 [80,90] vs [90,100] 端点重叠 -> 冲突");

            RuleSet set2;
            set2.AddRule(mkRange(FilterAction::Allow, 80, 89));
            set2.AddRule(mkRange(FilterAction::Deny, 90, 100));
            Check(DetectRuleConflicts(set2.Rules()).empty(),
                  "J7b: 端口范围 [80,89] vs [90,100] 不重叠 -> 不冲突");
        }

        // J8: 域名后缀 / 主机名
        {
            auto mkNet = [](FilterAction act, NetKind kind, const char* value) {
                Rule r;
                r.filter = act;
                r.spec.direction = Direction::Out;
                r.spec.proto = Protocol::Tcp;
                r.spec.netKind = kind;
                r.spec.netValue = value;
                return r;
            };
            RuleSet set;
            set.AddRule(mkNet(FilterAction::Allow, NetKind::DomainSuffix, "example.com"));
            set.AddRule(mkNet(FilterAction::Deny, NetKind::Hostname, "img.example.com"));
            const std::vector<RuleConflict> cs = DetectRuleConflicts(set.Rules());
            Check(cs.size() == 1 && cs[0].kind == 1,
                  "J8a: DomainSuffix example.com 与 Hostname img.example.com -> 冲突");

            RuleSet set2;
            set2.AddRule(mkNet(FilterAction::Allow, NetKind::DomainSuffix, "example.com"));
            set2.AddRule(mkNet(FilterAction::Deny, NetKind::DomainSuffix, "notexample.com"));
            Check(DetectRuleConflicts(set2.Rules()).empty(),
                  "J8b: DomainSuffix example.com 与 notexample.com -> 不冲突");
        }

        // J9: 域名规则 vs IPv4 精确规则 -> 不冲突（按约定避免 CDN 误报）
        {
            Rule domain;
            domain.filter = FilterAction::Allow;
            domain.spec.direction = Direction::Out;
            domain.spec.proto = Protocol::Tcp;
            domain.spec.netKind = NetKind::DomainSuffix;
            domain.spec.netValue = "example.com";
            Rule ip;
            ip.filter = FilterAction::Deny;
            ip.spec.direction = Direction::Out;
            ip.spec.proto = Protocol::Tcp;
            ip.spec.netKind = NetKind::Ipv4Exact;
            ip.spec.net.addr = 0x08080808u;
            ip.spec.net.mask = 0xFFFFFFFFu;
            RuleSet set;
            set.AddRule(domain);
            set.AddRule(ip);
            Check(DetectRuleConflicts(set.Rules()).empty(),
                  "J9: 域名规则 vs IPv4 精确规则 -> 不冲突");
        }

        // J10: profileTag 不同（非 Any）-> 不冲突
        {
            Rule a = MakeProcRule(FilterAction::Allow, "C:\\Apps\\browser.exe", 443, "p1");
            a.spec.profileTag = 1;
            Rule b = MakeProcRule(FilterAction::Deny, "C:\\Apps\\browser.exe", 443, "p2");
            b.spec.profileTag = 2;
            RuleSet set;
            set.AddRule(a);
            set.AddRule(b);
            Check(DetectRuleConflicts(set.Rules()).empty(),
                  "J10: profileTag 不同（非 Any）-> 不冲突");
        }

        // J11: direction Both vs Out 同范围 -> 冲突
        {
            Rule a = MakeProcRule(FilterAction::Allow, "C:\\Apps\\browser.exe", 443, "both");
            a.spec.direction = Direction::Both;
            Rule b = MakeProcRule(FilterAction::Deny, "C:\\Apps\\browser.exe", 443, "out");
            b.spec.direction = Direction::Out;
            RuleSet set;
            set.AddRule(a);
            set.AddRule(b);
            const std::vector<RuleConflict> cs = DetectRuleConflicts(set.Rules());
            Check(cs.size() == 1 && cs[0].kind == 1,
                  "J11: direction Both vs Out 同范围 -> 冲突");
        }

        // J12: 多对冲突按 (min(id), max(id)) 稳定排序
        {
            RuleSet set;
            const std::uint64_t id1 = set.AddRule(
                MakeProcRule(FilterAction::Allow, "C:\\Apps\\x.exe", 443, "x-allow"));
            const std::uint64_t id2 = set.AddRule(
                MakeProcRule(FilterAction::Deny, "C:\\Apps\\x.exe", 443, "x-deny"));
            const std::uint64_t id3 = set.AddRule(
                MakeProcRule(FilterAction::Deny, "C:\\Apps\\*", 443, "wild-deny"));
            set.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\y.exe", 80, "y-allow"));
            // id2 与 id3 同为 Deny 且范围重叠，不属于“动作冲突/完全重复”，不报告。
            const std::vector<RuleConflict> cs = DetectRuleConflicts(set.Rules());
            Check(cs.size() == 2 && cs[0].ruleA == id1 && cs[0].ruleB == id2 &&
                      cs[1].ruleA == id1 && cs[1].ruleB == id3,
                  "J12: 多对冲突按 (min(id), max(id)) 稳定排序，同动作重叠不误报");
        }

        // J13: id 为 0 的未签名规则按索引 + 1 排序，输出仍保留原 id
        {
            std::vector<Rule> rules;
            rules.push_back(MakeProcRule(FilterAction::Allow, "C:\\Apps\\x.exe", 443, "u1"));
            rules.push_back(MakeProcRule(FilterAction::Deny, "C:\\Apps\\x.exe", 443, "u2"));
            const std::vector<RuleConflict> cs = DetectRuleConflicts(rules);
            Check(cs.size() == 1 && cs[0].ruleA == 0 && cs[0].ruleB == 0 && cs[0].kind == 1,
                  "J13: id 为 0 的未签名规则按索引排序并保留原 id");
        }

        // J14: 启用规则过多时跳过 O(n^2) 冲突扫描（诊断页/规则页按同一阈值判定）
        {
            std::vector<Rule> rules;
            for (int i = 0; i <= static_cast<int>(kRuleConflictScanLimit); ++i) {
                const std::string path = "C:\\Apps\\app" + std::to_string(i) + ".exe";
                const std::string name = "r" + std::to_string(i);
                rules.push_back(MakeProcRule(FilterAction::Allow, path.c_str(), 443, name.c_str()));
            }
            rules.push_back(MakeProcRule(FilterAction::Deny, "C:\\Apps\\app0.exe", 443, "conflict"));
            Check(DetectRuleConflicts(rules).empty(),
                  "J14a: 启用规则 > kRuleConflictScanLimit 时跳过扫描");
            rules.resize(static_cast<std::size_t>(kRuleConflictScanLimit) - 2);
            rules.push_back(MakeProcRule(FilterAction::Deny, "C:\\Apps\\app0.exe", 443, "conflict"));
            Check(!DetectRuleConflicts(rules).empty(),
                  "J14b: 启用规则 <= 阈值时仍正常检测出冲突");
        }

        // K 系列：规则导入合并语义与畸形输入防护
        {
            RuleSet cur;
            cur.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\a.exe", 443, "a"));
            cur.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\b.exe", 80, "b"));
            RuleSet src;
            src.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\a.exe", 443, "a"));  // 与现有重复
            src.AddRule(MakeProcRule(FilterAction::Deny, "C:\\Apps\\c.exe", 8080, "c"));
            const std::string text = Transfer::BuildExportJson(src);
            const ImportStat st = Transfer::ParseImportJson(text, &cur, false);
            Check(st.ok, "K1: 合并导入成功");
            Check(cur.Rules().size() == 3, "K1: 合并导入保留 2 条旧规则并新增 1 条");
            Check(st.added == 1 && st.skippedDup == 1,
                  "K1: added/skippedDup 计数正确且无无符号下溢");
            std::vector<std::string> names;
            for (const Rule& r : cur.Rules()) names.push_back(r.name);
            Check(std::find(names.begin(), names.end(), "a") != names.end() &&
                      std::find(names.begin(), names.end(), "b") != names.end() &&
                      std::find(names.begin(), names.end(), "c") != names.end(),
                  "K1: a/b/c 三条规则都在（旧规则未被误删）");
        }
        {
            RuleSet cur;
            cur.AddRule(MakeProcRule(FilterAction::Allow, "C:\\Apps\\a.exe", 443, "a"));
            RuleSet src;
            src.AddRule(MakeProcRule(FilterAction::Deny, "C:\\Apps\\c.exe", 8080, "c"));
            std::string bad = Transfer::BuildExportJson(src);
            const std::size_t pos = bad.find("\"format\": 2");
            if (pos != std::string::npos) bad.replace(pos, 11, "\"format\": \"oops\"");
            const ImportStat st = Transfer::ParseImportJson(bad, &cur, false);
            Check(!st.ok && cur.Rules().size() == 1,
                  "K2: format 非数字时优雅失败、不抛异常且不改动规则集");
        }
    }

    std::printf(g_fail == 0 ? "ALL PASS (rules)\n" : "FAILED: %d\n", g_fail);
    return g_fail == 0 ? 0 : 1;
}
