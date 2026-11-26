#include "SuperPuttyAdapter.h"
#include "ImportIoUtil.h"
#include "KittyAdapter.h"
#include "MiniXml.h"
#include "PuttyAdapter.h"
#include "SftpClient.h"
#include "SftpInternal.h"     // EncryptString
#include "UnicodeHelpers.h"
#include "global.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <shlobj.h>

#include <array>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace sftp {

namespace {

constexpr const char* kPuttySessionsRoot   = "Software\\SimonTatham\\PuTTY\\Sessions";
constexpr const char* kKittySessionsRoot   = "Software\\9bis.com\\KiTTY\\Sessions";
constexpr const char* kPuttyDefaultSession = "Default Settings";
constexpr const wchar_t* kSettingsFileName = L"SuperPuTTY.settings";
// Collections inside collections, as deep as this.
constexpr int kMaxCollectionDepth = 8;

std::wstring ShellFolder(int csidl)
{
    wchar_t buf[MAX_PATH] = {};
    if (FAILED(SHGetFolderPathW(nullptr, csidl, nullptr, SHGFP_TYPE_CURRENT, buf)) || !buf[0])
        return {};
    return buf;
}

bool IsFile(const std::wstring& path)
{
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && !(attrs & FILE_ATTRIBUTE_DIRECTORY);
}

bool IsFolder(const std::wstring& path)
{
    const DWORD attrs = GetFileAttributesW(path.c_str());
    return attrs != INVALID_FILE_ATTRIBUTES && (attrs & FILE_ATTRIBUTE_DIRECTORY);
}

// The folder part of a path, empty when it has none.
std::wstring ParentFolder(const std::wstring& path)
{
    const size_t slash = path.find_last_of(L"\\/");
    return slash == std::wstring::npos ? std::wstring() : path.substr(0, slash);
}

// The path with "." and ".." resolved, so that two spellings of one file
// compare equal; the path as given when it cannot be resolved.
std::wstring FullPath(const std::wstring& path)
{
    const DWORD need = GetFullPathNameW(path.c_str(), 0, nullptr, nullptr);
    if (!need)
        return path;
    std::wstring full(need, L'\0');
    const DWORD got = GetFullPathNameW(path.c_str(), need, full.data(), nullptr);
    if (!got || got >= need)
        return path;
    full.resize(got);
    return full;
}

// SuperPuTTY reads the first SuperPuTTY.settings it finds in the user's
// profile folder, then beside its exe. The exe of a portable copy is not
// known here: for a picked sessions file the folder holding it, and the one
// above, stand in for it. Empty `sessionsPath` is the standard channel.
std::wstring SettingsFilePath(const std::wstring& sessionsPath)
{
    const std::wstring profile = ShellFolder(CSIDL_PROFILE);
    const std::wstring inProfile = profile.empty() ? std::wstring() : profile + L"\\" + kSettingsFileName;
    if (sessionsPath.empty() || IsFile(inProfile))
        return inProfile;
    std::wstring folder = ParentFolder(sessionsPath);
    for (int up = 0; up < 2 && !folder.empty(); ++up, folder = ParentFolder(folder)) {
        const std::wstring beside = folder + L"\\" + kSettingsFileName;
        if (IsFile(beside))
            return beside;
    }
    return inProfile;
}

// The settings file, parsed; an empty node when it is missing or unreadable.
xml::XmlNode ReadSettings(const std::wstring& path)
{
    xml::XmlNode root;
    std::string bytes;
    if (path.empty() || !xml::ReadFileAsBytes(path, bytes))
        return root;
    xml::StripUtf8Bom(bytes);
    if (!xml::ParseDocument(bytes, root))
        root = xml::XmlNode{};
    return root;
}

// A setting is a child of <Settings>, or of the element for this machine
// when SuperPuTTY keeps it per machine.
std::string Setting(const xml::XmlNode& root, const char* name)
{
    if (const xml::XmlNode* direct = xml::FindChild(root, name))
        return xml::TrimAscii(direct->text);
    for (const auto& child : root.children)
        if (const xml::XmlNode* nested = xml::FindChild(child, name))
            return xml::TrimAscii(nested->text);
    return {};
}

// Sessions.XML in the settings folder the settings name, or in the default
// one SuperPuTTY offers on its first start.
std::wstring StandardSessionsPath()
{
    std::wstring folder = unicode_util::utf8_to_wstring(
        Setting(ReadSettings(SettingsFilePath({})), "SettingsFolder"));
    if (folder.empty()) {
        const std::wstring documents = ShellFolder(CSIDL_PERSONAL);
        if (documents.empty())
            return {};
        folder = documents + L"\\SuperPuTTY";
    }
    while (!folder.empty() && (folder.back() == L'\\' || folder.back() == L'/'))
        folder.pop_back();
    return folder + L"\\Sessions.XML";
}

// An entry's sessions file and settings file, by its channel.
std::wstring SessionsPathOf(const std::string& origin)
{
    return origin == "standard" ? StandardSessionsPath() : Utf8PathToWide(origin);
}

std::wstring SettingsPathOf(const std::string& origin)
{
    return SettingsFilePath(origin == "standard" ? std::wstring() : Utf8PathToWide(origin));
}

// Where the sessions SuperPuTTY loads with -load are kept. That is KiTTY's
// store when the exe it starts is named "kitty…", as SuperPuTTY tells the
// two apart, and PuTTY's otherwise. KiTTY keeps its sessions as files in
// the Sessions folder beside its exe when there is one, under its registry
// key otherwise.
struct SessionStore {
    const char* registryRoot = kPuttySessionsRoot;
    bool        kitty = false;
    std::string kittyDir;   // the Sessions folder; empty for a registry store
};

SessionStore StoreOf(const xml::XmlNode& settings)
{
    SessionStore store;
    const std::wstring exe = unicode_util::utf8_to_wstring(ExpandEnv(Setting(settings, "PuttyExe")));
    const size_t slash = exe.find_last_of(L"\\/");
    const std::wstring name = slash == std::wstring::npos ? exe : exe.substr(slash + 1);
    if (_wcsnicmp(name.c_str(), L"kitty", 5) != 0)
        return store;
    store.kitty        = true;
    store.registryRoot = kKittySessionsRoot;
    if (slash != std::wstring::npos) {
        const std::wstring dir = exe.substr(0, slash) + L"\\Sessions";
        if (IsFolder(dir))
            store.kittyDir = unicode_util::wstring_to_utf8(dir);
    }
    return store;
}

std::string StoreStamp(const SessionStore& store)
{
    return store.kittyDir.empty() ? RegistryChangeStamp(store.registryRoot)
                                  : FolderChangeStamp(Utf8PathToWide(store.kittyDir));
}

bool LoadFromStore(const SessionStore& store, const std::string& name, bool passwordPresenceOnly,
                   pConnectSettings out, SessionDependency* dependency)
{
    // KittyAdapter reads its registry too, the saved password with it.
    if (store.kitty)
        return KittyAdapter::LoadTemplate(store.kittyDir, name, passwordPresenceOnly, out, dependency);
    return PuttyAdapter::LoadTemplate(store.registryRoot, name, out, dependency);
}

struct SuperPuttySession {
    std::string id;
    std::string proto;
    std::string host;
    unsigned long port = 0;
    std::string user;
    std::string puttySession;
    std::string extraArgs;
};

struct ParsedSessions {
    std::vector<std::wstring>      files;   // the sessions file and every collection read with it
    std::string                    stamp;   // of `files`, each taken before it was read
    std::vector<SuperPuttySession> sessions;
};

// A collection's location as a local path: "file://" dropped, a relative
// one taken from the folder of the file that names it. Empty for a web
// address, which SuperPuTTY downloads and the plugin does not.
std::wstring CollectionPath(const std::string& location, const std::wstring& parentFile)
{
    std::string loc = xml::TrimAscii(location);
    if (_strnicmp(loc.c_str(), "http://", 7) == 0 || _strnicmp(loc.c_str(), "https://", 8) == 0)
        return {};
    if (_strnicmp(loc.c_str(), "file://", 7) == 0)
        loc.erase(0, 7);
    // file:///C:/x leaves "/C:/x"
    if (loc.size() > 2 && loc[0] == '/' && loc[2] == ':')
        loc.erase(0, 1);
    std::wstring path = unicode_util::utf8_to_wstring(loc);
    if (path.empty())
        return {};
    const bool absolute = (path.size() > 1 && path[1] == L':') || path[0] == L'\\' || path[0] == L'/';
    if (!absolute)
        path = ParentFolder(parentFile) + L"\\" + path;
    return FullPath(path);
}

// Reads the sessions of `path` into `out`, as SuperPuTTY loads them: an
// entry with a CollectionLocation is replaced, in its place, by the
// sessions of the file it names, their ids under its CollectionID. Every
// file is noted in `into` for the change stamp, a missing one too. A file
// already on `chain`, the way down to this one, is not read again.
bool ReadSessionsFile(const std::wstring& path, int depth, std::vector<std::wstring>& chain,
                      ParsedSessions& into, std::vector<SuperPuttySession>& out)
{
    into.stamp += FileChangeStamp({ path });
    into.files.push_back(path);

    std::string bytes;
    if (!xml::ReadFileAsBytes(path, bytes))
        return false;
    xml::StripUtf8Bom(bytes);
    xml::XmlNode root;
    if (!xml::ParseDocument(bytes, root) || _stricmp(root.name.c_str(), "ArrayOfSessionData") != 0) {
        SFTP_LOG("SUPERPUTTY", "  not a SuperPuTTY sessions file: '%s'",
                 unicode_util::wstring_to_utf8(path).c_str());
        return false;
    }

    for (const auto& node : root.children) {
        if (_stricmp(node.name.c_str(), "SessionData") != 0)
            continue;
        const std::string collection = xml::Attr(node, "CollectionLocation");
        if (collection.empty()) {
            SuperPuttySession s;
            s.id           = xml::Attr(node, "SessionId");
            s.proto        = xml::Attr(node, "Proto");
            s.host         = xml::TrimAscii(xml::Attr(node, "Host"));
            s.port         = std::strtoul(xml::Attr(node, "Port").c_str(), nullptr, 10);
            s.user         = xml::Attr(node, "Username");
            s.puttySession = xml::Attr(node, "PuttySession");
            s.extraArgs    = xml::Attr(node, "ExtraArgs");
            out.push_back(std::move(s));
            continue;
        }

        const std::wstring child = CollectionPath(collection, path);
        bool onChain = false;
        for (const auto& p : chain)
            onChain = onChain || _wcsicmp(p.c_str(), child.c_str()) == 0;
        if (child.empty() || onChain || depth >= kMaxCollectionDepth) {
            SFTP_LOG("SUPERPUTTY", "  collection '%s' not followed", collection.c_str());
            continue;
        }
        std::vector<SuperPuttySession> nested;
        chain.push_back(child);
        if (!ReadSessionsFile(child, depth + 1, chain, into, nested))
            SFTP_LOG("SUPERPUTTY", "  collection '%s' not read", collection.c_str());
        chain.pop_back();

        std::string prefix = xml::Attr(node, "CollectionID");
        while (!prefix.empty() && prefix.front() == '/') prefix.erase(0, 1);
        while (!prefix.empty() && prefix.back() == '/')  prefix.pop_back();
        for (auto& s : nested) {
            if (!prefix.empty()) {
                size_t lead = 0;
                while (lead < s.id.size() && s.id[lead] == '/') ++lead;
                s.id = prefix + "/" + s.id.substr(lead);
            }
            out.push_back(std::move(s));
        }
    }
    return true;
}

// One parse per change of the file or a collection it reads: a scan reads
// every session from it.
std::shared_ptr<const ParsedSessions> LoadSessionsFile(const std::wstring& path)
{
    static std::mutex s_mutex;
    static std::map<std::wstring, std::shared_ptr<const ParsedSessions>> s_parsed;

    std::shared_ptr<const ParsedSessions> cached;
    {
        std::lock_guard<std::mutex> lock(s_mutex);
        const auto it = s_parsed.find(path);
        if (it != s_parsed.end())
            cached = it->second;
    }
    if (cached && FileChangeStamp(cached->files) == cached->stamp)
        return cached;

    auto parsed = std::make_shared<ParsedSessions>();
    std::vector<std::wstring> chain{ FullPath(path) };
    if (!ReadSessionsFile(path, 0, chain, *parsed, parsed->sessions))
        return nullptr;

    std::lock_guard<std::mutex> lock(s_mutex);
    s_parsed[path] = parsed;
    return parsed;
}

// The settings file, the sessions file with its collections, and the store
// of the sessions they load.
std::string SourceStamp(const std::string& origin)
{
    const std::wstring settingsPath = SettingsPathOf(origin);
    const std::wstring sessionsPath = SessionsPathOf(origin);
    const auto parsed = sessionsPath.empty() ? nullptr : LoadSessionsFile(sessionsPath);
    return FileChangeStamp({ settingsPath }) +
           (parsed ? parsed->stamp : FileChangeStamp({ sessionsPath })) +
           StoreStamp(StoreOf(ReadSettings(settingsPath)));
}

// A session id is the path shown under [SuperPuTTY]: folders separated by
// '/', none of them empty or "..".
bool UsableSessionId(const std::string& id)
{
    if (id.empty() || id.find('\\') != std::string::npos)
        return false;
    size_t start = 0;
    while (start <= id.size()) {
        size_t end = id.find('/', start);
        if (end == std::string::npos)
            end = id.size();
        const std::string segment = id.substr(start, end - start);
        if (segment.empty() || segment == "..")
            return false;
        start = end + 1;
    }
    return true;
}

EnumerationResult Enumerate(const std::wstring& path, const std::string& sourceOrigin)
{
    EnumerationResult r;
    const auto parsed = path.empty() ? nullptr : LoadSessionsFile(path);
    if (!parsed) {
        r.status = EnumerationStatus::Unreachable;
        return r;
    }
    for (const auto& s : parsed->sessions) {
        // RDP, VNC, Telnet, a local shell and the rest are not SSH.
        if (_stricmp(s.proto.c_str(), "SSH") != 0 || s.host.empty())
            continue;
        if (!UsableSessionId(s.id)) {
            SFTP_LOG("SUPERPUTTY", "  session id '%s' skipped", s.id.c_str());
            continue;
        }
        ExternalSessionEntry e;
        e.displayName  = s.id;
        e.sourceOrigin = sourceOrigin;
        r.sessions.push_back(std::move(e));
    }
    r.status = r.sessions.empty() ? EnumerationStatus::OkEmpty : EnumerationStatus::OkWithSessions;
    return r;
}

// Splits a command line the way PuTTY's does: whitespace separates, double
// quotes group and are dropped.
std::vector<std::string> SplitArgs(const std::string& args)
{
    std::vector<std::string> out;
    std::string current;
    bool quoted = false, any = false;
    for (char c : args) {
        if (c == '"') {
            quoted = !quoted;
            any = true;
        } else if (!quoted && (c == ' ' || c == '\t' || c == '\r' || c == '\n')) {
            if (any)
                out.push_back(std::move(current));
            current.clear();
            any = false;
        } else {
            current.push_back(c);
            any = true;
        }
    }
    if (any)
        out.push_back(std::move(current));
    return out;
}

}  // namespace

bool ParseSuperPuttyArgs(const std::string& args, SuperPuttyArgs& into)
{
    if (!into.refusedArg.empty())
        return false;
    // Each of these sends the connection through something else first, or
    // makes it another kind of connection.
    static constexpr const char* kRouteArgs[] = {
        "-J", "-proxycmd", "-nc", "-load", "-serial", "-telnet", "-rlogin", "-raw", "-supdup",
    };
    std::vector<std::string> tokens = SplitArgs(args);
    for (size_t i = 0; i < tokens.size(); ++i) {
        const std::string& arg = tokens[i];
        const bool hasValue = i + 1 < tokens.size();
        for (const char* route : kRouteArgs) {
            if (arg == route) {
                into.refusedArg = arg;
                return false;
            }
        }
        if (arg == "-P" && hasValue) {
            into.port = std::strtoul(tokens[++i].c_str(), nullptr, 10);
        } else if (arg == "-l" && hasValue) {
            into.user = tokens[++i];
        } else if (arg == "-i" && hasValue) {
            into.keyFile = tokens[++i];
        } else if (arg == "-pw" && hasValue) {
            SecureWipe(into.password);
            into.password = tokens[++i];
            into.hasPassword = true;
        } else if (arg == "-agent") {
            into.agent = 1;
        } else if (arg == "-noagent") {
            into.agent = 0;
        }
    }
    for (auto& t : tokens)
        SecureWipe(t);
    return true;
}

bool SuperPuttyAdapter::DetectStandard() const noexcept
{
    try {
        const std::wstring path = StandardSessionsPath();
        return !path.empty() && GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
    } catch (...) {
        return false;
    }
}

std::string SuperPuttyAdapter::ChangeStamp() const
{
    return SourceStamp("standard");
}

std::string SuperPuttyAdapter::CustomPathStamp(const std::string& path) const
{
    return SourceStamp(path);
}

EnumerationResult SuperPuttyAdapter::EnumerateStandard()
{
    return Enumerate(StandardSessionsPath(), "standard");
}

EnumerationResult SuperPuttyAdapter::EnumerateCustomPath(const std::string& path)
{
    return Enumerate(Utf8PathToWide(path), path);
}

bool SuperPuttyAdapter::LoadSettings(const ExternalSessionEntry& entry,
                                     pConnectSettings out,
                                     SessionDependency* dependency)
{
    if (!out) return false;

    const std::wstring path = SessionsPathOf(entry.sourceOrigin);
    const auto parsed = path.empty() ? nullptr : LoadSessionsFile(path);
    if (!parsed) return false;
    const SuperPuttySession* s = nullptr;
    for (const auto& candidate : parsed->sessions) {
        if (candidate.id == entry.displayName) {
            s = &candidate;
            break;
        }
    }
    if (!s || s->host.empty()) return false;

    // The PuTTY (or KiTTY) session gives everything SuperPuTTY does not:
    // key, agent, codepage, and the route — a proxy refuses, a jump host
    // comes along. PuTTY loads its "Default Settings" for a name it does
    // not have.
    const xml::XmlNode settings = ReadSettings(SettingsPathOf(entry.sourceOrigin));
    const SessionStore store = StoreOf(settings);
    const std::string template_ = s->puttySession.empty() ? kPuttyDefaultSession : s->puttySession;
    if (!LoadFromStore(store, template_, entry.passwordPresenceOnly, out, dependency) &&
        !LoadFromStore(store, kPuttyDefaultSession, entry.passwordPresenceOnly, out, dependency))
        out->useagent = true;   // PuTTY's own default

    SuperPuttyArgs args;
    args.port = s->port;
    args.user = s->user;
    ScopedWipe wipePassword(args.password);
    const bool routeOk =
        ParseSuperPuttyArgs(Setting(settings, "PuttyDefaultParameters"), args) &&
        ParseSuperPuttyArgs(s->extraArgs, args);
    if (!routeOk && dependency) {
        dependency->kind   = SessionDependency::Kind::Tunnel;
        dependency->detail = "SuperPuTTY arguments: " + args.refusedArg;
    }

    out->server = ComposeServer(s->host, args.port);
    if (!args.user.empty())
        out->user = args.user;
    if (!args.keyFile.empty()) {
        out->privkeyfile.clear();
        out->pubkeyfile.clear();
        AssignImportedKeyFile(ExpandEnv(args.keyFile), out->privkeyfile, out->pubkeyfile);
    }
    if (args.agent >= 0)
        out->useagent = args.agent != 0;

    if (args.hasPassword && !args.password.empty()) {
        if (entry.passwordPresenceOnly) {
            out->password = "*";
        } else {
            std::array<char, 1024> encBuf{};
            EncryptString(args.password.c_str(), encBuf.data(), static_cast<UINT>(encBuf.size()));
            out->password = encBuf.data();
            SecureZeroMemory(encBuf.data(), encBuf.size());
        }
    }

    SFTP_LOG("SUPERPUTTY", "LoadSettings '%s' server='%s' user='%s' putty='%s' store='%s' key='%s' jump='%s'%s",
             entry.displayName.c_str(), out->server.c_str(), out->user.c_str(), template_.c_str(),
             store.kittyDir.empty() ? store.registryRoot : store.kittyDir.c_str(),
             out->privkeyfile.c_str(), out->jump_host.c_str(),
             routeOk ? "" : " refused-arg");
    return true;
}

}  // namespace sftp
