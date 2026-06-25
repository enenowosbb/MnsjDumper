#include "common.h"
#include <fstream>
#include <sstream>
#include "cJSON.h"

namespace fs = std::filesystem;

namespace dumper {

extern bool aes128Cfb8Decrypt(const uint8_t key[16], const uint8_t iv[16], uint8_t* data, size_t len);

struct PackMeta {
    std::string itemId;
    std::string name;
    std::vector<std::string> resourcePackDirs;
    std::vector<std::string> behaviorPackDirs;
};

struct DirInfo {
    std::wstring labelDir;
    std::string displayName;
};

static std::string jsString(const cJSON* obj, const char* field) {
    const cJSON* v = cJSON_GetObjectItemCaseSensitive(obj, field);
    if (!cJSON_IsString(v) || !v->valuestring) return {};
    return std::string(v->valuestring);
}

static std::vector<std::string> jsObjectKeys(const cJSON* obj, const char* field) {
    std::vector<std::string> out;
    const cJSON* dict = cJSON_GetObjectItemCaseSensitive(obj, field);
    if (!cJSON_IsObject(dict)) return out;
    const cJSON* it = nullptr;
    cJSON_ArrayForEach(it, dict) {
        if (it->string) out.emplace_back(it->string);
    }
    return out;
}

static std::vector<PackMeta> loadAddonRecords() {
    std::vector<PackMeta> out;
    auto root = appdataPath("Roaming\\MinecraftPC_Netease_PB\\storge\\stream\\resource_management\\addon_records");
    if (!fs::exists(root)) {
        log("[!] addon_records missing: %ls", root.wstring().c_str());
        return out;
    }
    for (auto& e : fs::directory_iterator(root)) {
        if (!e.is_regular_file()) continue;
        if (e.path().extension() != ".json") continue;
        std::ifstream f(e.path(), std::ios::binary);
        if (!f) continue;
        std::stringstream ss;
        ss << f.rdbuf();
        std::string body = ss.str();

        cJSON* rootObj = cJSON_Parse(body.c_str());
        if (!rootObj) {
            log("[!] cJSON parse failed: %s", e.path().filename().u8string().c_str());
            continue;
        }

        PackMeta m;
        m.itemId = jsString(rootObj, "item_id");
        m.name = jsString(rootObj, "name");
        m.resourcePackDirs = jsObjectKeys(rootObj, "resource_packs");
        m.behaviorPackDirs = jsObjectKeys(rootObj, "behavior_packs");
        if (m.itemId.empty()) m.itemId = e.path().stem().string();
        cJSON_Delete(rootObj);
        out.push_back(std::move(m));
    }
    log("[*] loaded %zu addon records", out.size());
    return out;
}

static std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return {};
    std::wstring w(n, 0);
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), w.data(), n);
    return w;
}

static std::wstring sanitizePathComponent(const std::string& utf8) {
    std::wstring s = utf8ToWide(utf8);
    std::wstring r;
    r.reserve(s.size());
    for (wchar_t c : s) {
        if (c < 32) { r += L'_'; continue; }
        switch (c) {
            case L'<': case L'>': case L':': case L'"':
            case L'/': case L'\\': case L'|': case L'?': case L'*':
                r += L'_';
                break;
            default:
                r += c;
        }
    }
    while (!r.empty() && (r.back() == L' ' || r.back() == L'.')) r.pop_back();
    if (r.empty()) r = L"_";
    return r;
}

static bool readFile(const fs::path& p, std::vector<uint8_t>& out) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return false;
    f.seekg(0, std::ios::end);
    auto n = f.tellg();
    if (n <= 0) return false;
    f.seekg(0);
    out.resize((size_t)n);
    f.read((char*)out.data(), n);
    return (bool)f;
}

static bool writeFile(const fs::path& p, const uint8_t* data, size_t len) {
    fs::create_directories(p.parent_path());
    std::ofstream f(p, std::ios::binary | std::ios::trunc);
    if (!f) return false;
    f.write((const char*)data, len);
    return (bool)f;
}

static std::string pickKeyForFile(const std::vector<uint8_t>& enc) {
    if (enc.size() < 64) return {};
    uint32_t magic;
    memcpy(&magic, enc.data(), 4);
    if (magic != 19930512u) return {};
    std::string fileUuid((const char*)enc.data() + 4, 36);

    std::lock_guard<std::mutex> lk(gKeysMtx);
    auto it = gUuidToKey.find(fileUuid);
    if (it != gUuidToKey.end()) return it->second;
    return {};
}

static int decryptOne(const fs::path& src, const fs::path& dst) {
    std::error_code ec;
    if (fs::exists(dst, ec) && fs::file_size(dst, ec) > 0) return 1;

    std::vector<uint8_t> buf;
    if (!readFile(src, buf)) return -1;
    std::string key = pickKeyForFile(buf);
    if (key.empty()) return -1;

    uint8_t k[16], iv[16];
    memcpy(k, key.data(), 16);
    memcpy(iv, key.data(), 16);

    size_t ctLen = buf.size() - 0x40;
    if (!aes128Cfb8Decrypt(k, iv, buf.data() + 0x40, ctLen)) return -1;

    return writeFile(dst, buf.data() + 0x40, ctLen) ? 0 : -1;
}

static int copyPassthrough(const fs::path& src, const fs::path& dst) {
    std::error_code ec;
    if (fs::exists(dst, ec) && fs::file_size(dst, ec) > 0) return 1;
    fs::create_directories(dst.parent_path());
    return fs::copy_file(src, dst, fs::copy_options::overwrite_existing, ec) ? 0 : -1;
}

static bool fileIsEncrypted(const fs::path& p) {
    std::ifstream f(p, std::ios::binary);
    if (!f) return false;
    uint32_t m = 0;
    f.read((char*)&m, 4);
    return f.gcount() == 4 && m == 19930512u;
}

static void processPackDir(const fs::path& packRoot, const fs::path& outRoot) {
    if (!fs::exists(packRoot)) return;
    size_t nDec = 0, nDecSkip = 0, nDecFail = 0, nCopy = 0, nCopySkip = 0;
    for (auto it = fs::recursive_directory_iterator(packRoot, fs::directory_options::skip_permission_denied);
         it != fs::recursive_directory_iterator(); ++it)
    {
        if (!it->is_regular_file()) continue;
        auto rel = fs::relative(it->path(), packRoot);
        auto dst = outRoot / rel;

        if (fileIsEncrypted(it->path())) {
            int r = decryptOne(it->path(), dst);
            if (r == 0) {
                ++nDec;
                auto u8dst = dst.u8string();
                log("[dec] %s", std::string(u8dst.begin(), u8dst.end()).c_str());
            } else if (r == 1) ++nDecSkip;
            else ++nDecFail;
        } else {
            int r = copyPassthrough(it->path(), dst);
            if (r == 0) {
                ++nCopy;
                auto u8dst = dst.u8string();
                log("[cp ] %s", std::string(u8dst.begin(), u8dst.end()).c_str());
            } else if (r == 1) ++nCopySkip;
        }
    }
    auto u8 = packRoot.filename().u8string();
    log("    [%s] decrypted=%zu skip=%zu fail=%zu  copied=%zu skip=%zu",
        std::string(u8.begin(), u8.end()).c_str(), nDec, nDecSkip, nDecFail, nCopy, nCopySkip);
}

static std::mutex gScanMtx;

void scanAndDecryptAll() {
    std::unique_lock<std::mutex> lk(gScanMtx, std::try_to_lock);
    if (!lk.owns_lock()) {
        log("[scan] already running, skip");
        return;
    }

    auto packs = loadAddonRecords();
    auto resRoot = appdataPath("Roaming\\MinecraftPC_Netease_PB\\games\\com.netease\\resource_packs");
    auto bhvRoot = appdataPath("Roaming\\MinecraftPC_Netease_PB\\games\\com.netease\\behavior_packs");
    auto outRoot = appdataPath("Roaming\\mnsjdumps");
    fs::create_directories(outRoot);

    log("[scan] starting sweep into %ls", outRoot.wstring().c_str());

    std::unordered_map<std::string, DirInfo> rmap, bmap;
    for (auto& m : packs) {
        std::wstring label = sanitizePathComponent(m.itemId + (m.name.empty() ? "" : " - " + m.name));
        for (auto& d : m.resourcePackDirs) rmap[d] = { label, m.name };
        for (auto& d : m.behaviorPackDirs) bmap[d] = { label, m.name };
    }

    auto sweep = [&](const fs::path& parent, const std::unordered_map<std::string, DirInfo>& lookup, const char* kind) {
        if (!fs::exists(parent)) return;
        for (auto& e : fs::directory_iterator(parent)) {
            if (!e.is_directory()) continue;
            std::string name = e.path().filename().string();
            std::wstring wlabel = sanitizePathComponent(name);
            std::string display;
            auto it = lookup.find(name);
            if (it != lookup.end()) {
                wlabel = it->second.labelDir;
                display = it->second.displayName;
            }
            auto outDir = appdataPath("Roaming\\mnsjdumps") / wlabel / kind;
            log("[pack] %s :: %s", kind, name.c_str());
            if (!display.empty()) log("       name=%s", display.c_str());
            processPackDir(e.path(), outDir);
        }
    };

    sweep(resRoot, rmap, "resource_packs");
    sweep(bhvRoot, bmap, "behavior_packs");

    auto u8out = outRoot.u8string();
    log("[scan] sweep complete.  keys known: %zu  output: %s", gUuidToKey.size(), std::string(u8out.begin(), u8out.end()).c_str());
}

}
