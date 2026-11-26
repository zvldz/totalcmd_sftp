#include "SuperPuttyAdapter.h"
#include "ImportIoUtil.h"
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
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

namespace sftp {

namespace {

constexpr const char* kPuttySessionsRoot   = "Software\\SimonTatham\\PuTTY\\Sessions";
constexpr const char* kPuttyDefaultSession = "Default Settings";

std::wstring ShellFolder(int csidl)
{
    wchar_t buf[MAX_PATH] = {};
    if (FAILED(SHGetFolderPathW(nullptr, csidl, nullptr, SHGFP_TYPE_CURRENT, buf)) || !buf[0])
        return {};
    return buf;
}

// SuperPuTTY keeps its settings in the user's profile folder, or beside its
// exe for a portable copy (that one is reached as a custom location).
std::wstring SettingsFilePath()
{
    const std::wstring profile = ShellFolder(CSIDL_PROFILE);
    return profile.empty() ? std::wstring() : profile + L"\\SuperPuTTY.settings";
}

// The settings file, parsed; an empty node when it is missing or unreadable.
xml::XmlNode ReadSettings()
{
    xml::XmlNode root;
    const std::wstring path = SettingsFilePath();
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
    std::wstring folder = unicode_util::utf8_to_wstring(Setting(ReadSettings(), "SettingsFolder"));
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

struct SuperPuttySession {
    std::string id;
    std::string proto;
    std::string host;
    unsigned long port = 0;
    std::string user;
    std::string puttySession;
    std::string extraArgs;
    std::string collection;
};

struct ParsedSessions {
    std::string                    stamp;
    std::vector<SuperPuttySession> sessions;
};

// One parse per change of the file: a scan reads every session from it.
std::shared_ptr<const ParsedSessions> LoadSessionsFile(const std::wstring& path)
{
    static std::mutex s_mutex;
    static std::map<std::wstring, std::shared_ptr<const ParsedSessions>> s_parsed;

    const std::string stamp = FileChangeStamp({ path });
    {
        std::lock_guard<std::mutex> lock(s_mutex);
        const auto it = s_parsed.find(path);
        if (it != s_parsed.end() && it->second->stamp == stamp)
            return it->second;
    }

    std::string bytes;
    if (!xml::ReadFileAsBytes(path, bytes))
        return nullptr;
    xml::StripUtf8Bom(bytes);
    xml::XmlNode root;
    if (!xml::ParseDocument(bytes, root) || _stricmp(root.name.c_str(), "ArrayOfSessionData") != 0) {
        SFTP_LOG("SUPERPUTTY", "  not a SuperPuTTY sessions file: '%s'",
                 unicode_util::wstring_to_utf8(path).c_str());
        return nullptr;
    }

    auto parsed = std::make_shared<ParsedSessions>();
    parsed->stamp = stamp;
    for (const auto& node : root.children) {
        if (_stricmp(node.name.c_str(), "SessionData") != 0)
            continue;
        SuperPuttySession s;
        s.id           = xml::Attr(node, "SessionId");
        s.proto        = xml::Attr(node, "Proto");
        s.host         = xml::TrimAscii(xml::Attr(node, "Host"));
        s.port         = std::strtoul(xml::Attr(node, "Port").c_str(), nullptr, 10);
        s.user         = xml::Attr(node, "Username");
        s.puttySession = xml::Attr(node, "PuttySession");
        s.extraArgs    = xml::Attr(node, "ExtraArgs");
        s.collection   = xml::Attr(node, "CollectionLocation");
        parsed->sessions.push_back(std::move(s));
    }

    std::lock_guard<std::mutex> lock(s_mutex);
    s_parsed[path] = parsed;
    return parsed;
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
        // RDP, VNC, Telnet, a local shell and the rest are not SSH; a
        // collection is a link to sessions elsewhere.
        if (_stricmp(s.proto.c_str(), "SSH") != 0 || s.host.empty() || !s.collection.empty())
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
    return FileChangeStamp({ SettingsFilePath(), StandardSessionsPath() }) +
           RegistryChangeStamp(kPuttySessionsRoot);
}

std::string SuperPuttyAdapter::CustomPathStamp(const std::string& path) const
{
    return FileChangeStamp({ SettingsFilePath(), Utf8PathToWide(path) }) +
           RegistryChangeStamp(kPuttySessionsRoot);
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

    const std::wstring path = entry.sourceOrigin == "standard"
        ? StandardSessionsPath()
        : Utf8PathToWide(entry.sourceOrigin);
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

    // The PuTTY session gives everything SuperPuTTY does not: key, agent,
    // codepage, and the route — a proxy refuses, a jump host comes along.
    // PuTTY loads its "Default Settings" for a name it does not have.
    const std::string template_ = s->puttySession.empty() ? kPuttyDefaultSession : s->puttySession;
    if (!PuttyAdapter::LoadTemplate(template_, out, dependency) &&
        !PuttyAdapter::LoadTemplate(kPuttyDefaultSession, out, dependency))
        out->useagent = true;   // PuTTY's own default

    SuperPuttyArgs args;
    args.port = s->port;
    args.user = s->user;
    ScopedWipe wipePassword(args.password);
    const bool routeOk =
        ParseSuperPuttyArgs(Setting(ReadSettings(), "PuttyDefaultParameters"), args) &&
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

    SFTP_LOG("SUPERPUTTY", "LoadSettings '%s' server='%s' user='%s' putty='%s' key='%s' jump='%s'%s",
             entry.displayName.c_str(), out->server.c_str(), out->user.c_str(), template_.c_str(),
             out->privkeyfile.c_str(), out->jump_host.c_str(),
             routeOk ? "" : " refused-arg");
    return true;
}

}  // namespace sftp
