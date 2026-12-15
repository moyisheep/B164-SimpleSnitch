#include "style.h"

namespace ssn {
namespace ui {
namespace {

Palette MakeDark() {
    Palette p;
    p.dark = true;
    p.bg = Hex(0x0D0E10);
    p.sidebar = Hex(0x101113);
    p.card = Hex(0x17181B);
    p.cardHover = Hex(0x1F2124);
    p.surface2 = Hex(0x25272B);
    p.border = Hex(0x27292D);
    p.borderHi = Hex(0x36393F);
    p.text = Hex(0xECEDEF);
    p.dim = Hex(0x9A9DA3);
    p.faint = Hex(0x696D75);
    p.accent = Hex(0x4C8DF6);
    p.teal = Hex(0x2FB3A3);
    p.allow = Hex(0x35C28F);
    p.deny = Hex(0xEF6A6A);
    p.warn = Hex(0xE6B341);
    p.onAccent = Hex(0xFFFFFF);
    p.onAllow = Hex(0x062018);
    p.onWarn = Hex(0x1A1406);
    p.toggleOff = Hex(0x2C2F34);
    p.overlay = Rgba(0, 0, 0, 150);
    p.shadow = Rgba(0, 0, 0, 110);
    p.bannerText = Hex(0xFFD9DC);
    p.caption = Hex(0x101113);
    p.captionBorder = Hex(0x27292D);
    return p;
}

Palette MakeLight() {
    Palette p;
    p.dark = false;
    p.bg = Hex(0xF2F3F5);
    p.sidebar = Hex(0xFFFFFF);
    p.card = Hex(0xFFFFFF);
    p.cardHover = Hex(0xF3F4F6);
    p.surface2 = Hex(0xECEEF1);
    p.border = Hex(0xE0E2E6);
    p.borderHi = Hex(0xC7CBD2);
    p.text = Hex(0x17191C);
    p.dim = Hex(0x5B616A);
    p.faint = Hex(0x878D96);
    p.accent = Hex(0x2F6FE4);
    p.teal = Hex(0x0E9F8E);
    p.allow = Hex(0x12A66A);
    p.deny = Hex(0xD64A4A);
    p.warn = Hex(0xC98A12);
    p.onAccent = Hex(0xFFFFFF);
    p.onAllow = Hex(0xFFFFFF);
    p.onWarn = Hex(0x2A1F00);
    p.toggleOff = Hex(0xC4C9D0);
    p.overlay = Rgba(15, 18, 22, 90);
    p.shadow = Rgba(15, 20, 30, 28);
    p.bannerText = Hex(0xA32626);
    p.caption = Hex(0xFFFFFF);
    p.captionBorder = Hex(0xE0E2E6);
    return p;
}

int gTheme = 0;
Palette gPal = MakeDark();

}  // namespace

Palette& Pal() { return gPal; }

void SetTheme(int theme) {
    gTheme = (theme == 1) ? 1 : 0;
    gPal = gTheme == 1 ? MakeLight() : MakeDark();
}

int Theme() { return gTheme; }

}  // namespace ui
}  // namespace ssn
