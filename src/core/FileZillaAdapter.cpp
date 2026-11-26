#include "FileZillaAdapter.h"
#include "SftpClient.h"
#include "SftpInternal.h"     // EncryptString
#include "CoreUtils.h"        // MimeDecode (base64)
#include "global.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shlobj.h>

#include "ImportIoUtil.h"
#include "MiniXml.h"

#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>
#include <utility>
#include <vector>
#include <memory>
#include <mutex>
#include <unordered_map>
#include <unordered_set>

namespace sftp {

using namespace xml;

namespace {

// FileZilla client stores its site manager in a single XML file that lives
// next to the user's application data. On portable installs the same file
// name appears wherever the user placed the FileZilla directory tree, so
// the custom channel just accepts an absolute path to that file.
constexpr const wchar_t* kStandardRelativePath = L"FileZilla\\sitemanager.xml";

std::wstring GetStandardSitemanagerPath()
{
    wchar_t buf[MAX_PATH] = {};
    HRESULT hr = SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr,
                                    SHGFP_TYPE_CURRENT, buf);
    if (FAILED(hr) || !buf[0]) return {};
    std::wstring full = buf;
    if (!full.empty() && full.back() != L'\\') full.push_back(L'\\');
    full += kStandardRelativePath;
    return full;
}

// FileZilla stores the display name of a `<Server>` or `<Folder>` element
// as its text node — not as a child `<Name>` element. Preserve that but
// also fall back to `<Name>` for very old / hand-edited files.
std::string ElementDisplayName(const XmlNode& node)
{
    std::string t = TrimAscii(node.text);
    if (!t.empty()) return t;
    return ChildText(node, "Name");
}

// FileZilla `<Protocol>` numeric enum stored in sitemanager.xml.
// Only SFTP is in scope for this plugin — everything else is skipped.
//   0 = FTP (with optional encryption)
//   1 = SFTP                                    ← accepted
//   3 = FTPS (implicit)
//   4 = FTPES (explicit)
//   5 = INSECURE_FTP
//   6 = INSECURE_WEBDAV
//   7 = WEBDAV                                  (non-numeric in newer builds)
//   8 = S3
// Anything else is a non-SSH transport we cannot serve.
bool ProtocolIsSftp(int protoRaw) noexcept { return protoRaw == 1; }

// -------------------------------------------------------------------------
// Session tree walk
//
// Sessions live under <Servers>. Each direct child of <Servers> is either
// another <Server> (a leaf) or a <Folder> (a subtree). Flatten the tree
// to `/`-joined display names so nested folders render as nested
// subfolders in the panel.
// -------------------------------------------------------------------------

using SiteList = std::vector<std::pair<std::string, const XmlNode*>>;

void CollectSites(const XmlNode& node, const std::string& prefix, SiteList& out)
{
    for (const auto& child : node.children) {
        if (_stricmp(child.name.c_str(), "Server") == 0) {
            // Skip non-SFTP entries so FTP / FTPS / S3 / WebDAV rows do
            // not appear in the panel only to fail silently on Enter.
            const std::string protoStr = ChildText(child, "Protocol");
            const int protoRaw = protoStr.empty() ? 0 : std::atoi(protoStr.c_str());
            if (!ProtocolIsSftp(protoRaw)) continue;

            std::string leaf = ElementDisplayName(child);
            if (leaf.empty()) leaf = ChildText(child, "Host");
            if (leaf.empty()) continue;
            out.emplace_back(prefix.empty() ? leaf : (prefix + "/" + leaf), &child);
        } else if (_stricmp(child.name.c_str(), "Folder") == 0) {
            std::string folderName = ElementDisplayName(child);
            if (folderName.empty()) folderName = "(unnamed)";
            CollectSites(child, prefix.empty() ? folderName : (prefix + "/" + folderName), out);
        }
    }
}

std::string LowerAscii(std::string s)
{
    for (auto& c : s)
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// Every SFTP site in the tree with the name it is listed under. FileZilla
// lets two sites in one folder share a name, or differ only in case, which
// the panel cannot tell apart; the later one gets " (2)", " (3)" and so on,
// in the order the file lists them, so each stays reachable.
SiteList ListSites(const XmlNode& servers)
{
    SiteList sites;
    CollectSites(servers, "", sites);
    std::unordered_set<std::string> taken;
    taken.reserve(sites.size() * 2);
    for (auto& site : sites) {
        std::string name = site.first;
        for (int n = 2; taken.count(LowerAscii(name)); ++n)
            name = site.first + " (" + std::to_string(n) + ")";
        taken.insert(LowerAscii(name));
        site.first = std::move(name);
    }
    return sites;
}

// Load `<Servers>` root from an XML file path. Returns false if the
// file is missing / malformed / lacks the expected root elements.
bool LoadServersRoot(const std::wstring& xmlPath, XmlNode& outServers)
{
    std::string bytes;
    if (!ReadFileAsBytes(xmlPath, bytes)) return false;
    StripUtf8Bom(bytes);

    XmlNode doc;
    if (!ParseDocument(bytes, doc)) return false;

    // Root should be <FileZilla3>, containing exactly one <Servers>.
    for (auto& child : doc.children) {
        if (_stricmp(child.name.c_str(), "Servers") == 0) {
            outServers = std::move(child);
            return true;
        }
    }
    return false;
}

// One parsed sitemanager.xml: its sites under their listed names. A scan
// asks for every site of the file in turn, so the file is parsed once and
// kept while its size and time stay the same.
struct ParsedSites {
    XmlNode servers;
    SiteList sites;   // points into `servers`
    std::unordered_map<std::string, const XmlNode*> byName;
};

std::shared_ptr<const ParsedSites> LoadParsedSites(const std::wstring& xmlPath)
{
    WIN32_FILE_ATTRIBUTE_DATA fad{};
    if (!GetFileAttributesExW(xmlPath.c_str(), GetFileExInfoStandard, &fad) ||
        (fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return nullptr;

    static std::mutex cacheMutex;
    static std::wstring cachedPath;
    static WIN32_FILE_ATTRIBUTE_DATA cachedStamp{};
    static std::shared_ptr<const ParsedSites> cached;
    {
        std::lock_guard<std::mutex> lock(cacheMutex);
        if (cached && _wcsicmp(cachedPath.c_str(), xmlPath.c_str()) == 0 &&
            cachedStamp.nFileSizeHigh == fad.nFileSizeHigh && cachedStamp.nFileSizeLow == fad.nFileSizeLow &&
            CompareFileTime(&cachedStamp.ftLastWriteTime, &fad.ftLastWriteTime) == 0)
            return cached;
    }

    auto parsed = std::make_shared<ParsedSites>();
    if (!LoadServersRoot(xmlPath, parsed->servers))
        return nullptr;
    parsed->sites = ListSites(parsed->servers);
    parsed->byName.reserve(parsed->sites.size());
    for (const auto& site : parsed->sites)
        parsed->byName.emplace(site.first, site.second);

    std::lock_guard<std::mutex> lock(cacheMutex);
    cachedPath = xmlPath;
    cachedStamp = fad;
    cached = parsed;
    return parsed;
}

// Enumerate a specific XML file into `r`. Used by both the standard
// and portable channels — they only differ by which path they hand in.
EnumerationResult EnumerateFile(const std::wstring& xmlPath,
                                 const std::string& sourceOrigin)
{
    EnumerationResult r;

    const DWORD attrs = GetFileAttributesW(xmlPath.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        r.status = EnumerationStatus::Unreachable;
        return r;
    }

    const auto parsed = LoadParsedSites(xmlPath);
    if (!parsed) {
        r.status = EnumerationStatus::Unreachable;
        return r;
    }
    for (const auto& site : parsed->sites) {
        ExternalSessionEntry e;
        e.displayName  = site.first;
        e.sourceOrigin = sourceOrigin;
        r.sessions.push_back(std::move(e));
    }

    r.status = r.sessions.empty()
        ? EnumerationStatus::OkEmpty
        : EnumerationStatus::OkWithSessions;
    return r;
}

}  // namespace

bool FileZillaAdapter::DetectStandard() const noexcept
{
    const std::wstring p = GetStandardSitemanagerPath();
    if (p.empty()) return false;
    const DWORD a = GetFileAttributesW(p.c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

std::string FileZillaAdapter::ChangeStamp() const
{
    const std::wstring p = GetStandardSitemanagerPath();
    if (p.empty()) return {};
    const size_t slash = p.find_last_of(L'\\');
    return FileChangeStamp({ p, p.substr(0, slash + 1) + L"filezilla.xml" });
}

std::string FileZillaAdapter::CustomPathStamp(const std::string& path) const
{
    const std::wstring p = Utf8PathToWide(path);
    const size_t slash = p.find_last_of(L'\\');
    if (slash == std::wstring::npos) return FileChangeStamp({ p });
    return FileChangeStamp({ p, p.substr(0, slash + 1) + L"filezilla.xml" });
}

EnumerationResult FileZillaAdapter::EnumerateStandard()
{
    const std::wstring p = GetStandardSitemanagerPath();
    SFTP_LOG("FILEZILLA", "EnumerateStandard: path present=%d", !p.empty());
    if (p.empty()) {
        EnumerationResult r;
        r.status = EnumerationStatus::Unreachable;
        return r;
    }
    EnumerationResult r = EnumerateFile(p, "standard");
    SFTP_LOG("FILEZILLA", "EnumerateStandard done: status=%d sessions=%zu",
             static_cast<int>(r.status), r.sessions.size());
    return r;
}

EnumerationResult FileZillaAdapter::EnumerateCustomPath(const std::string& path)
{
    const std::wstring wide = Utf8PathToWide(path);
    if (wide.empty()) {
        EnumerationResult r;
        r.status = EnumerationStatus::Unreachable;
        return r;
    }

    EnumerationResult r = EnumerateFile(wide, path);
    SFTP_LOG("FILEZILLA", "EnumerateCustomPath done: status=%d sessions=%zu path='%s'",
             static_cast<int>(r.status), r.sessions.size(), path.c_str());
    return r;
}

// FileZilla keeps one proxy for the whole program in `filezilla.xml`, beside
// `sitemanager.xml`; a site says only whether it opts out. So the question
// "does this site go through a proxy" is answered by two files, and a site
// that opts out is unaffected however the global setting is configured.
// A proxy of a kind the plugin speaks is described in `dep` so the site can
// be copied with it; any other kind is only marked, and stays a refusal.
static void DescribeGlobalProxy(const std::wstring& sitemanagerPath, SessionDependency& dep)
{
    const size_t slash = sitemanagerPath.find_last_of(L'\\');
    if (slash == std::wstring::npos)
        return;
    const std::wstring settingsPath =
        sitemanagerPath.substr(0, slash + 1) + L"filezilla.xml";

    // No settings file is FileZilla never having saved any: no proxy. One
    // that is there but cannot be read (locked, no access) leaves the
    // answer unknown, which is not taken as "no proxy".
    std::string text;
    if (!ReadFileAsBytes(settingsPath, text)) {
        if (GetFileAttributesW(settingsPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
            dep.kind   = SessionDependency::Kind::Proxy;
            dep.detail = "FileZilla proxy settings could not be read (filezilla.xml)";
        }
        return;
    }

    // The settings file is a flat list of <Setting name="...">value</Setting>,
    // so it is read by name rather than walked as a tree.
    auto settingValue = [&text](const char* name) -> std::string {
        const std::string open = std::string("<Setting name=\"") + name + "\">";
        const size_t at = text.find(open);
        if (at == std::string::npos)
            return {};
        const size_t from = at + open.size();
        const size_t to = text.find('<', from);
        return to == std::string::npos ? std::string() : DecodeEntities(text.substr(from, to - from));
    };

    const int method = std::atoi(settingValue("Proxy type").c_str());
    if (method == 0)
        return;

    const std::string host = settingValue("Proxy host");
    dep.kind   = SessionDependency::Kind::Proxy;
    dep.detail = host;

    // FileZilla numbers its generic proxy 1 HTTP, 2 SOCKS5, 3 SOCKS4.
    Proxy type{};
    switch (method) {
        case 1: type = Proxy::http;   break;
        case 2: type = Proxy::socks5; break;
        case 3: type = Proxy::socks4; break;
        default: return;
    }
    const int port = std::atoi(settingValue("Proxy port").c_str());
    DescribeProxy(type, host, port > 0 ? static_cast<DWORD>(port) : 0,
                  settingValue("Proxy user"), dep);
}

bool FileZillaAdapter::LoadSettings(const ExternalSessionEntry& entry,
                                     pConnectSettings out,
                                     SessionDependency* dependency)
{
    if (!out) return false;

    // Pick the sitemanager.xml path for the entry's channel. Standard
    // entries resolve to %APPDATA%\FileZilla\sitemanager.xml; portable
    // entries carry the literal picked path in sourceOrigin.
    std::wstring xmlPath;
    if (entry.sourceOrigin == "standard") {
        xmlPath = GetStandardSitemanagerPath();
    } else {
        xmlPath = Utf8PathToWide(entry.sourceOrigin);
    }
    if (xmlPath.empty()) return false;

    // The name it is listed under; none when the file was edited since the
    // listing and the name no longer matches.
    const auto parsed = LoadParsedSites(xmlPath);
    if (!parsed) return false;
    const auto found = parsed->byName.find(entry.displayName);
    const XmlNode* srv = found == parsed->byName.end() ? nullptr : found->second;
    if (!srv) {
        SFTP_LOG("FILEZILLA", "LoadSettings: server not found for path='%s'",
                 entry.displayName.c_str());
        return false;
    }

    // Protocol gate — anything that is not SFTP silently disappears.
    // Absent <Protocol> defaults to 0 (FTP) which is unsupported, so
    // the check also excludes malformed / partial rows.
    const std::string protoStr = ChildText(*srv, "Protocol");
    const int protoRaw = protoStr.empty() ? 0 : std::atoi(protoStr.c_str());
    if (!ProtocolIsSftp(protoRaw)) {
        SFTP_LOG("FILEZILLA", "  protocol %d — skipped", protoRaw);
        return false;
    }

    const std::string host = ChildText(*srv, "Host");
    if (host.empty()) return false;

    if (dependency && ChildText(*srv, "BypassProxy") != "1")
        DescribeGlobalProxy(xmlPath, *dependency);

    const std::string portStr = ChildText(*srv, "Port");
    const int port = portStr.empty() ? 0 : std::atoi(portStr.c_str());

    out->server = ComposeServer(host, port > 0 && port <= 65535 ? static_cast<unsigned long>(port) : 0);

    const std::string user = ChildText(*srv, "User");
    if (!user.empty()) out->user = user;

    // <Keyfile> holds the private-key path when <Logontype> is 5 (Key file)
    // and is absent otherwise; it is read whatever the logon type.
    std::string keyFile = ExpandEnv(ChildText(*srv, "Keyfile"));
    AssignImportedKeyFile(keyFile, out->privkeyfile, out->pubkeyfile);

    // <EncodingType>: "Auto" → leave defaults; "UTF-8" → utf8=1;
    // "Custom" → resolve via <CustomEncoding>. Any other literal (rare)
    // is passed to ParseLineCodePage as-is.
    const std::string encType   = ChildText(*srv, "EncodingType");
    const std::string customEnc = ChildText(*srv, "CustomEncoding");
    std::string encName;
    if (_stricmp(encType.c_str(), "UTF-8") == 0)      encName = "UTF-8";
    else if (_stricmp(encType.c_str(), "Custom") == 0) encName = customEnc;
    else if (!encType.empty() &&
             _stricmp(encType.c_str(), "Auto") != 0)   encName = encType;

    if (!encName.empty()) {
        int cpUtf8 = 0, cpNum = 0;
        if (ParseLineCodePage(encName, cpUtf8, cpNum)) {
            out->utf8names = static_cast<char>(cpUtf8);
            if (!cpUtf8 && cpNum > 0) out->codepage = cpNum;
        }
    }

    // Optional password import. `<Pass encoding="base64">` is a plain
    // reversible obfuscation FileZilla writes when the "Save password"
    // radio is chosen. Master-password mode uses `encoding="crypt"`
    // (Argon2 + AES-GCM under the master password) — skipped, the plugin
    // falls back to the interactive prompt on connect.
    const XmlNode* passNode = FindChild(*srv, "Pass");
    if (passNode) {
        std::string encAttr;
        for (const auto& a : passNode->attrs) {
            if (_stricmp(a.first.c_str(), "encoding") == 0) { encAttr = a.second; break; }
        }
        const std::string b64 = TrimAscii(passNode->text);
        if (!b64.empty() && _stricmp(encAttr.c_str(), "base64") == 0 && entry.passwordPresenceOnly) {
            out->password = "*";   // a scan notes the password, not decodes it
        } else if (!b64.empty() && _stricmp(encAttr.c_str(), "base64") == 0) {
            std::vector<char> decoded(b64.size());
            const int n = MimeDecode(b64.c_str(), b64.size(),
                                       decoded.data(), decoded.size());
            if (n > 0) {
                std::string plain(decoded.data(), static_cast<size_t>(n));
                std::array<char, 1024> encBuf{};
                EncryptString(plain.c_str(), encBuf.data(),
                              static_cast<UINT>(encBuf.size()));
                out->password = encBuf.data();
                SecureZeroMemory(encBuf.data(), encBuf.size());
                sftp::SecureWipe(plain);
            }
            sftp::SecureWipe(decoded);
        }
    }

    SFTP_LOG("FILEZILLA",
             "LoadSettings ok display='%s' server='%s' user='%s' pass=%s",
             entry.displayName.c_str(), out->server.c_str(),
             out->user.c_str(), out->password.empty() ? "no" : "yes");
    return true;
}

}  // namespace sftp
