#include "win_pe.h"

#ifdef _WIN32
#include <windows.h>

#include <cstdint>
#include <cstring>

namespace ssn {
namespace {

std::wstring WidenAscii(const char* s, std::size_t len) {
    std::wstring w;
    w.reserve(len);
    for (std::size_t i = 0; i < len; ++i) w.push_back(static_cast<unsigned char>(s[i]));
    return w;
}

}  // namespace

std::vector<std::wstring> PeImportDlls(const std::wstring& path) {
    std::vector<std::wstring> names;
    HANDLE f = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (f == INVALID_HANDLE_VALUE) return names;
    LARGE_INTEGER fsz{};
    if (!GetFileSizeEx(f, &fsz) || fsz.QuadPart < 0x200) {
        CloseHandle(f);
        return names;
    }
    const std::size_t size = static_cast<std::size_t>(fsz.QuadPart);
    HANDLE m = CreateFileMappingW(f, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!m) {
        CloseHandle(f);
        return names;
    }
    const unsigned char* base =
        static_cast<const unsigned char*>(MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0));
    if (!base) {
        CloseHandle(m);
        CloseHandle(f);
        return names;
    }
    auto rd16 = [&](std::size_t off) -> std::uint16_t {
        std::uint16_t v = 0;
        if (off + 2 <= size) std::memcpy(&v, base + off, 2);
        return v;
    };
    auto rd32 = [&](std::size_t off) -> std::uint32_t {
        std::uint32_t v = 0;
        if (off + 4 <= size) std::memcpy(&v, base + off, 4);
        return v;
    };
    if (rd16(0) == 0x5A4D) {  // 'MZ'
        const std::size_t pe = rd32(0x3C);
        if (pe + 24 <= size && rd32(pe) == 0x00004550u) {  // 'PE\0\0'
            const std::size_t opt = pe + 24;
            const bool pe64 = rd16(opt) == 0x20B;
            const std::size_t dd = opt + (pe64 ? 112u : 96u);  // DataDirectory[0] 起始
            const std::uint32_t impRva = rd32(dd + 8);         // DataDirectory[1] = 导入表
            const std::uint16_t nsec = rd16(pe + 6);
            const std::uint16_t optSize = rd16(pe + 20);
            const std::size_t sec = opt + optSize;
            auto rva2off = [&](std::uint32_t rva) -> std::size_t {
                for (std::uint16_t i = 0; i < nsec; ++i) {
                    const std::size_t s = sec + static_cast<std::size_t>(i) * 40u;
                    if (s + 40 > size) break;
                    const std::uint32_t va = rd32(s + 12);
                    const std::uint32_t vsz = rd32(s + 8);
                    const std::uint32_t raw = rd32(s + 20);
                    const std::uint32_t rawSz = rd32(s + 16);
                    const std::uint32_t span = vsz ? vsz : rawSz;
                    if (rva >= va && rva < va + span) return raw + (rva - va);
                }
                return 0;
            };
            if (impRva) {
                std::size_t off = rva2off(impRva);
                for (int i = 0; i < 512 && off && off + 20 <= size; ++i, off += 20) {
                    const std::uint32_t nameRva = rd32(off + 12);
                    const std::uint32_t firstThunk = rd32(off + 16);
                    if (!nameRva && !firstThunk) break;
                    const std::size_t no = rva2off(nameRva);
                    if (!no || no >= size) continue;
                    std::size_t len = 0;
                    while (no + len < size && base[no + len] != 0 && len < 260) ++len;
                    if (len > 0)
                        names.push_back(WidenAscii(reinterpret_cast<const char*>(base + no), len));
                }
            }
        }
    }
    UnmapViewOfFile(base);
    CloseHandle(m);
    CloseHandle(f);
    return names;
}

bool SystemDllExists(const std::wstring& name) {
    wchar_t sys[MAX_PATH] = { 0 };
    const UINT n = GetSystemDirectoryW(sys, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return false;
    std::wstring p(sys, n);
    if (p.empty() || p.back() != L'\\') p += L'\\';
    p += name;
    return GetFileAttributesW(p.c_str()) != INVALID_FILE_ATTRIBUTES;
}

bool IsApiSetName(const std::wstring& name) {
    std::wstring low;
    low.reserve(name.size());
    for (wchar_t c : name) low.push_back(c >= L'A' && c <= L'Z' ? c - L'A' + L'a' : c);
    return low.rfind(L"api-ms-win-", 0) == 0 || low.rfind(L"ext-ms-win-", 0) == 0;
}

}  // namespace ssn

#else

namespace ssn {
std::vector<std::wstring> PeImportDlls(const std::wstring&) { return {}; }
bool SystemDllExists(const std::wstring&) { return true; }
bool IsApiSetName(const std::wstring&) { return false; }
}  // namespace ssn

#endif
