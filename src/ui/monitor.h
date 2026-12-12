#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "backend.h"
#include "engine.h"
#include "rules.h"
#include "stats.h"
#include "types.h"

namespace ssn {

class DnsSnoop;  // src/net/dns_snoop.hï¼ä»æéåç½®å£°æ

// å®æ¶æ²çº¿çªå£ï¼æ¯ç§ä¸ä¸ªéæ ·ç¹ï¼ä¿çæè¿ 120 ç§ã
constexpr std::size_t SSN_RATE_WINDOW = 120;

// ä¸»çªå£ï¼é¡¶é¨éçº§çº¢æ¡ + å·¥å·æ¡ + åä¸ªè§å¾ï¼è¿æ¥/è§å/Profile/æ¥å¿ï¼ã
// åªä¾èµ core å¤´ï¼ä¸ include ä»»ä½ platform å¤´ï¼åå±ç¡¬çº¦æï¼ã
class MonitorPanel {
public:
    void Attach(Engine* engine, IFirewallBackend* backend, Stats* stats, RuleSet* set,
                RuleTable* table, DnsSnoop* dns);

    // æ¯å¸§ç»å¶ä¸æ¬¡ï¼ShouldQuit/Paused ç±è£éå±å¨ Render ä¹åè¯»åã
    void Render();
    bool ShouldQuit() const { return quit_; }
    bool Paused() const { return paused_; }

    // æ¥ EngineHooks.onVerdictï¼ä»åæ²çº¿è®¡æ°ï¼æ°æ®æ¬ä½å¨ Statsã
    void OnVerdict(const FlowEvent& ev, const FlowVerdict& v);

    // è§å/åç»ä»»ä½æ¹å¨åç½®èï¼è£éå±èæµè½çåè° MarkSavedã
    bool Dirty() const { return dirty_; }
    void MarkSaved() { dirty_ = false; }

private:
    void RenderBanner();
    void RenderToolbar();
    void RenderConnections();
    void RenderRules();
    void RenderProfile();
    void RenderLog();
    void SampleTick(std::uint64_t now);
    // å­ä¸²è¿æ»¤ï¼å¤§å°åææå³å¯ï¼è·¯å¾/ååæ¬æ¥å°±å°åï¼ï¼ä¸¤ä¸ª TU å±ç¨ã
    static bool Hit(const char* needle, const std::string& hay);
    // Compile + Publish å¿«ç§ + InvalidateCache + ç½®èï¼è§åæ¹å¨çå¯ä¸åºå£ã
    void PublishRules();
    static std::string BaseNameOf(const std::string& path);
    static std::string FmtAddr(Ipv4 ip);

    Engine* engine_ = nullptr;
    IFirewallBackend* backend_ = nullptr;
    Stats* stats_ = nullptr;
    RuleSet* set_ = nullptr;
    RuleTable* table_ = nullptr;
    DnsSnoop* dns_ = nullptr;  // å¯ç©ºï¼ä»çº¢æ¡å¤æ¾ç¤ºè¡¨å¤§å°

    int tab_ = 0;  // 0 è¿æ¥ 1 è§å 2 Profile 3 æ¥å¿
    bool quit_ = false;
    bool dirty_ = false;
    bool paused_ = false;
    char filter_[128] = { 0 };
    char newGroup_[96] = { 0 };
    char relaunchMsg_[160] = { 0 };  // ä»¥ç®¡çåéå¯å¤±è´¥æ¶çä¸æ¬¡æ§æç¤º

    std::uint64_t secMark_ = 0;
    std::uint64_t secAllow_ = 0;
    std::uint64_t secDeny_ = 0;
    std::vector<float> allowRate_;
    std::vector<float> denyRate_;
};

}  // namespace ssn
