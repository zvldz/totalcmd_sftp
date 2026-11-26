#include "KittyAdapter.h"
#include "PuttyAdapter.h"
#include "SftpClient.h"
#include "SftpInternal.h"     // EncryptString for password re-wrap
#include "KittyDecrypt.h"     // DecryptKittyPassword (native, no external exe)
#include "global.h"

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>

#include "ImportIoUtil.h"
#include "UnicodeHelpers.h"

#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <string>

namespace sftp {

namespace {

// KiTTY session files live in a `Sessions` subdirectory of the install root.
// This name is fixed by KiTTY itself and does not vary between versions.
constexpr const char* kSessionsDirName = "Sessions";

// KiTTY's default store: registry sessions with PuTTY's keys.
constexpr const char* kKittyRegistryRoot = "Software\\9bis.com\\KiTTY\\Sessions";

// Paths in this adapter are UTF-8, like every string an adapter handles.
bool PathIsDirectory(const std::string& path)
{
    const DWORD a = GetFileAttributesW(Utf8PathToWide(path).c_str());
    return a != INVALID_FILE_ATTRIBUTES && (a & FILE_ATTRIBUTE_DIRECTORY);
}

bool PathIsFile(const std::string& path)
{
    const DWORD a = GetFileAttributesW(Utf8PathToWide(path).c_str());
    return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

std::string JoinPath(const std::string& a, const char* b)
{
    if (a.empty()) return b;
    if (a.back() == '\\' || a.back() == '/') return a + b;
    return a + "\\" + b;
}

// -------------------------------------------------------------------------
// KiTTY session file reader
//
// Format is intentionally NOT INI:
//   HostName\example.com\
//   PortNumber\22\
//   Protocol\ssh\
//   ...
// Each line: `KeyName<backslash>URL-encoded value<backslash>`. The value is
// bounded by the first '\' and the **last** '\' on the same line — values
// that contain a literal '\' get percent-encoded (as `%5C`) so the parser
// can rely on the last-slash rule. Empty lines and lines without a '\'
// separator are silently skipped.
//
// Value is returned URL-decoded, in UTF-8. Missing key → false, no `out`
// write.
// -------------------------------------------------------------------------

// The whole session file. False when it cannot be read.
bool ReadKittyFile(const std::string& filePath, std::string& content)
{
    HANDLE h = CreateFileW(Utf8PathToWide(filePath).c_str(), GENERIC_READ, FILE_SHARE_READ,
                           nullptr, OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > (2 * 1024 * 1024)) {
        CloseHandle(h);
        return false;    // reject absurd sizes; KiTTY session files are ~2 KB.
    }
    content.assign(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD read = 0;
    const BOOL ok = ReadFile(h, content.data(),
                              static_cast<DWORD>(content.size()), &read, nullptr);
    CloseHandle(h);
    if (!ok) return false;
    content.resize(read);
    return true;
}

// One key of a session file already read.
bool KittyString(const std::string& content, const char* key, std::string& out)
{
    const size_t keyLen = std::strlen(key);
    size_t pos = 0;
    while (pos < content.size()) {
        const size_t eol = content.find('\n', pos);
        std::string line;
        if (eol == std::string::npos) {
            line.assign(content, pos, content.size() - pos);
            pos = content.size();
        } else {
            line.assign(content, pos, eol - pos);
            pos = eol + 1;
        }
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;

        const size_t firstSep = line.find('\\');
        if (firstSep == std::string::npos) continue;
        if (firstSep != keyLen) continue;
        if (_strnicmp(line.c_str(), key, keyLen) != 0) continue;

        const size_t lastSep = line.rfind('\\');
        if (lastSep <= firstSep) continue;

        out = DecodedNameToUtf8(PuttyUrlDecode(line.substr(firstSep + 1, lastSep - firstSep - 1)));
        return true;
    }
    return false;
}

bool KittyDword(const std::string& content, const char* key, DWORD& out)
{
    std::string s;
    if (!KittyString(content, key, s) || s.empty()) return false;
    char* endp = nullptr;
    const unsigned long v = std::strtoul(s.c_str(), &endp, 10);
    if (endp == s.c_str()) return false;
    out = static_cast<DWORD>(v);
    return true;
}

bool ReadKittyString(const std::string& filePath, const char* key, std::string& out)
{
    std::string content;
    return ReadKittyFile(filePath, content) && KittyString(content, key, out);
}

// -------------------------------------------------------------------------
// Standard-location detection
//
// Three cheap file probes cover the common install layouts:
//   %APPDATA%\KiTTY\Sessions\          — portable ZIP dropped into AppData
//   %LOCALAPPDATA%\KiTTY\Sessions\     — likewise, Windows 10/11 preference
//   %USERPROFILE%\KiTTY\Sessions\      — user-home extract
// If none match, HKCR\.kitty (registered by the installer for the `.kitty`
// script file association) points at the KiTTY exe; strip its filename and
// probe `<dir>\Sessions\` there too.
// -------------------------------------------------------------------------
constexpr const char* kProbeSuffix = "\\KiTTY\\Sessions";

std::string TryEnvProbe(const char* envVarPercent)
{
    const std::string base = ExpandEnv(envVarPercent);
    // ExpandEnv leaves `%FOO%` untouched when FOO is not set — reject that.
    if (base.empty() || base == envVarPercent) return {};
    const std::string full = base + kProbeSuffix;
    return PathIsDirectory(full) ? full : std::string();
}

// Parse `HKCR\.kitty` (default value = ProgID) → `HKCR\<ProgID>\shell\open\
// command` (default value = handler cmdline) → extract the exe path (first
// quoted token or first whitespace-terminated token) → strip filename.
// Empty result if any step fails.
std::string TryHkcrProbe()
{
    HKEY key = nullptr;
    LONG rc = RegOpenKeyExA(HKEY_CLASSES_ROOT, ".kitty", 0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS) return {};

    std::string progId;
    const bool gotProgId = ReadRegString(key, "", progId);
    RegCloseKey(key);
    if (!gotProgId) return {};

    const std::string cmdKey = progId + "\\shell\\open\\command";
    rc = RegOpenKeyExW(HKEY_CLASSES_ROOT, Utf8PathToWide(cmdKey).c_str(), 0, KEY_READ, &key);
    if (rc != ERROR_SUCCESS) return {};

    std::string handler;
    const bool gotHandler = ReadRegString(key, "", handler);
    RegCloseKey(key);
    if (!gotHandler) return {};
    handler = ExpandEnv(handler);

    // Extract exe path: quoted form `"C:\Path\kitty.exe" "%1"` or bare form
    // `C:\Path\kitty.exe %1`.
    std::string exe;
    if (!handler.empty() && handler.front() == '"') {
        const size_t end = handler.find('"', 1);
        if (end != std::string::npos) exe = handler.substr(1, end - 1);
    } else {
        const size_t sp = handler.find(' ');
        exe = handler.substr(0, sp == std::string::npos ? handler.size() : sp);
    }
    if (exe.empty()) return {};

    const size_t sl = exe.find_last_of("\\/");
    if (sl == std::string::npos) return {};
    const std::string dir = exe.substr(0, sl);
    const std::string full = JoinPath(dir, kSessionsDirName);
    return PathIsDirectory(full) ? full : std::string();
}

// One-stop shop: return the first sessions directory that exists, or empty.
std::string ResolveStandardSessionsDir()
{
    std::string p;
    p = TryEnvProbe("%APPDATA%");      if (!p.empty()) return p;
    p = TryEnvProbe("%LOCALAPPDATA%"); if (!p.empty()) return p;
    p = TryEnvProbe("%USERPROFILE%");  if (!p.empty()) return p;
    return TryHkcrProbe();
}

// A user-picked path can point at either the sessions directory itself or
// at the KiTTY install root (which contains `Sessions\` as a sibling of
// `kitty.exe`). Accept both and return the actual sessions directory,
// empty string if neither shape holds.
std::string NormalizeCustomPath(const std::string& raw)
{
    if (raw.empty()) return {};
    // Direct hit: the caller pointed at `Sessions\` already.
    if (PathIsDirectory(raw)) {
        // Heuristic — a `Sessions\` folder does not usually contain other
        // `Sessions\`; the install root does. Prefer descending when a
        // child `Sessions\` exists.
        const std::string child = JoinPath(raw, kSessionsDirName);
        if (PathIsDirectory(child)) return child;
        return raw;
    }
    return {};
}

// -------------------------------------------------------------------------
// Enumeration
//
// Walk the sessions directory, keep every regular file whose
// `Protocol=ssh`. `Default%20Settings` is KiTTY's template fallback
// and must be filtered out.
// -------------------------------------------------------------------------
EnumerationResult EnumerateSessionsDir(const std::string& dir,
                                       const std::string& sourceOrigin)
{
    EnumerationResult r;
    if (dir.empty() || !PathIsDirectory(dir)) {
        r.status = EnumerationStatus::Unreachable;
        return r;
    }

    const std::string pattern = JoinPath(dir, "*");
    WIN32_FIND_DATAW fd{};
    HANDLE hFind = FindFirstFileW(Utf8PathToWide(pattern).c_str(), &fd);
    if (hFind == INVALID_HANDLE_VALUE) {
        r.status = EnumerationStatus::OkEmpty;
        return r;
    }

    int filtered = 0;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        const std::string encName = unicode_util::wstring_to_utf8(fd.cFileName);
        if (encName.empty() || encName == "." || encName == "..") continue;
        if (_stricmp(encName.c_str(), "Default%20Settings") == 0) { ++filtered; continue; }

        const std::string filePath = JoinPath(dir, encName.c_str());
        std::string proto;
        if (!ReadKittyString(filePath, "Protocol", proto)) continue;
        if (_stricmp(proto.c_str(), "ssh") != 0) { ++filtered; continue; }

        ExternalSessionEntry e;
        e.displayName  = DecodedNameToUtf8(PuttyUrlDecode(encName));
        e.sourceOrigin = sourceOrigin;
        r.sessions.push_back(std::move(e));
    } while (FindNextFileW(hFind, &fd));
    FindClose(hFind);

    SFTP_LOG("KITTY", "EnumerateSessionsDir dir='%s' sessions=%zu filtered=%d",
             dir.c_str(), r.sessions.size(), filtered);

    r.status = r.sessions.empty()
        ? EnumerationStatus::OkEmpty
        : EnumerationStatus::OkWithSessions;
    return r;
}

// Password import: KiTTY's obfuscated `Password` blob, as the session's file
// or registry key holds it, decoded with our built-in KittyDecrypt and
// re-wrapped with the plugin's own EncryptString, as sftpplug.ini keeps
// passwords. Silent no-op when nothing is stored — KiTTY leaves `Password`
// absent for sessions the user did not opt to save. With `presenceOnly` the
// blob is only noted, not decoded.
void ImportKittyPassword(const std::string& encPass,
                          std::string term,
                          const std::string& host,
                          pConnectSettings out,
                          bool presenceOnly)
{
    if (encPass.empty())
        return;
    if (presenceOnly) {
        out->password = "*";
        return;
    }

    if (term.empty())
        term = "xterm";

    std::string plain;
    sftp::ScopedWipe wipePlain(plain);
    if (!DecryptKittyPassword(encPass, host, term, plain) || plain.empty()) {
        SFTP_LOG("KITTY", "  password present but decrypt failed for host='%s'",
                 host.c_str());
        return;
    }

    // KiTTY keeps the password in the system codepage; the plugin's
    // passwords are UTF-8, as typed in its dialog.
    std::wstring wide = unicode_util::narrow_to_wide(plain, CP_ACP);
    std::string utf8 = unicode_util::wstring_to_utf8(wide);
    sftp::ScopedWipe wipeUtf8(utf8);
    SecureZeroMemory(wide.data(), wide.size() * sizeof(wchar_t));

    std::array<char, 1024> encBuf{};
    EncryptString(utf8.c_str(), encBuf.data(),
                  static_cast<UINT>(encBuf.size()));
    out->password = encBuf.data();
    SecureZeroMemory(encBuf.data(), encBuf.size());
}

// The password of the registry session `name`; the key is derived from
// its HostName as stored.
void ImportKittyRegistryPassword(const std::string& name, pConnectSettings out, bool presenceOnly)
{
    std::string encPass, term, host;
    sftp::ScopedWipe wipeEnc(encPass);
    if (!PuttyAdapter::ReadRegistryValue(kKittyRegistryRoot, name, "Password", encPass))
        return;
    PuttyAdapter::ReadRegistryValue(kKittyRegistryRoot, name, "TerminalType", term);
    PuttyAdapter::ReadRegistryValue(kKittyRegistryRoot, name, "HostName", host);
    ImportKittyPassword(encPass, term, host, out, presenceOnly);
}

bool RegistryStoreExists()
{
    HKEY key = nullptr;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, kKittyRegistryRoot, 0, KEY_READ, &key) != ERROR_SUCCESS)
        return false;
    RegCloseKey(key);
    return true;
}

}  // namespace

bool KittyAdapter::DetectStandard() const noexcept
{
    return !ResolveStandardSessionsDir().empty() || RegistryStoreExists();
}

std::string KittyAdapter::ChangeStamp() const
{
    const std::string dir = ResolveStandardSessionsDir();
    return (dir.empty() ? std::string() : FolderChangeStamp(Utf8PathToWide(dir))) +
           RegistryChangeStamp(kKittyRegistryRoot);
}

std::string KittyAdapter::CustomPathStamp(const std::string& path) const
{
    // The picked folder may be the install root; the sessions sit below it.
    const std::string dir = NormalizeCustomPath(path);
    return dir.empty() ? FileChangeStamp({ Utf8PathToWide(path) })
                       : FolderChangeStamp(Utf8PathToWide(dir));
}

EnumerationResult KittyAdapter::EnumerateStandard()
{
    // The file store and the registry; a name in both (after KiTTY's
    // -convert-dir) is the file's.
    const std::string dir = ResolveStandardSessionsDir();
    SFTP_LOG("KITTY", "EnumerateStandard: dir='%s'", dir.c_str());
    EnumerationResult r = EnumerateSessionsDir(dir, "standard");
    const EnumerationResult reg = PuttyAdapter::EnumerateRegistry(kKittyRegistryRoot, true, "standard");
    if (reg.status == EnumerationStatus::Unreachable)
        return r;
    size_t added = 0;
    for (const auto& e : reg.sessions) {
        bool listed = false;
        for (const auto& have : r.sessions)
            listed = listed || have.displayName == e.displayName;
        if (!listed) {
            r.sessions.push_back(e);
            ++added;
        }
    }
    SFTP_LOG("KITTY", "EnumerateStandard: registry sessions=%zu added=%zu",
             reg.sessions.size(), added);
    r.status = r.sessions.empty() ? EnumerationStatus::OkEmpty : EnumerationStatus::OkWithSessions;
    return r;
}

EnumerationResult KittyAdapter::EnumerateCustomPath(const std::string& path)
{
    const std::string dir = NormalizeCustomPath(path);
    SFTP_LOG("KITTY", "EnumerateCustomPath: raw='%s' resolved='%s'",
             path.c_str(), dir.c_str());
    // sourceOrigin carries the user-supplied path verbatim so LoadSettings
    // can re-normalise later.
    return EnumerateSessionsDir(dir, path);
}

bool KittyAdapter::LoadSettings(const ExternalSessionEntry& entry,
                                 pConnectSettings out,
                                 SessionDependency* dependency)
{
    if (!out) return false;

    // Resolve the directory this entry lives in. The standard channel also
    // holds the registry's sessions, read when the file store has no such
    // file.
    std::string dir;
    if (entry.sourceOrigin == "standard") {
        dir = ResolveStandardSessionsDir();
        if (!dir.empty() && LoadSessionFile(dir, entry, true, out, dependency))
            return true;
        return LoadRegistrySession(entry.displayName, true, entry.passwordPresenceOnly,
                                   out, dependency);
    }
    dir = NormalizeCustomPath(entry.sourceOrigin);
    if (dir.empty()) return false;
    return LoadSessionFile(dir, entry, true, out, dependency);
}

bool KittyAdapter::LoadRegistrySession(const std::string& name, bool requireHost,
                                       bool passwordPresenceOnly, pConnectSettings out,
                                       SessionDependency* dependency)
{
    const bool ok = requireHost
        ? PuttyAdapter::LoadRegistrySession(kKittyRegistryRoot, name, out, dependency)
        : PuttyAdapter::LoadTemplate(kKittyRegistryRoot, name, out, dependency);
    if (!ok)
        return false;
    ImportKittyRegistryPassword(name, out, passwordPresenceOnly);
    SFTP_LOG("KITTY", "LoadSettings ok (registry): display='%s' server='%s' user='%s' pass=%s",
             name.c_str(), out->server.c_str(), out->user.c_str(),
             out->password.empty() ? "no" : "yes");
    return true;
}

bool KittyAdapter::LoadTemplate(const std::string& sessionsDir, const std::string& name,
                                bool passwordPresenceOnly, pConnectSettings out,
                                SessionDependency* dependency)
{
    if (!out) return false;
    if (sessionsDir.empty())
        return LoadRegistrySession(name, false, passwordPresenceOnly, out, dependency);
    ExternalSessionEntry entry;
    entry.displayName          = name;
    entry.passwordPresenceOnly = passwordPresenceOnly;
    return LoadSessionFile(sessionsDir, entry, false, out, dependency);
}

bool KittyAdapter::LoadSessionFile(const std::string& dir, const ExternalSessionEntry& entry,
                                   bool requireHost, pConnectSettings out,
                                   SessionDependency* dependency)
{
    // KiTTY encodes the file name from the system codepage; a UTF-8 spelling
    // is tried first in case a copy came from elsewhere.
    std::string filePath = JoinPath(dir, PuttyUrlEncode(entry.displayName).c_str());
    if (!PathIsFile(filePath)) {
        const std::string acpName = unicode_util::wide_to_narrow(
            unicode_util::utf8_to_wstring(entry.displayName), CP_ACP);
        filePath = JoinPath(dir, PuttyUrlEncode(acpName).c_str());
    }
    if (!PathIsFile(filePath)) {
        SFTP_LOG("KITTY", "LoadSettings: file missing '%s'", filePath.c_str());
        return false;
    }

    // Read once: every key below comes from the same file contents, so a
    // file locked between two reads cannot make a proxy look absent.
    std::string content;
    if (!ReadKittyFile(filePath, content)) {
        SFTP_LOG("KITTY", "LoadSettings: cannot read '%s'", filePath.c_str());
        return false;
    }

    // Protocol gate — same as EnumerateSessionsDir, in case a subsequent
    // KiTTY edit changed the transport away from SSH. A template takes the
    // protocol from its caller's command line.
    std::string proto;
    if (requireHost && (!KittyString(content, "Protocol", proto) ||
                        _stricmp(proto.c_str(), "ssh") != 0)) {
        return false;
    }

    std::string host;
    KittyString(content, "HostName", host);
    if (requireHost && host.empty()) return false;

    DWORD port = 0;
    const bool hasPort = KittyDword(content, "PortNumber", port);

    std::string userName, keyFile, lineCodePage;
    KittyString(content, "UserName", userName);
    if (KittyString(content, "PublicKeyFile", keyFile))
        keyFile = ExpandEnv(keyFile);
    KittyString(content, "LineCodePage", lineCodePage);

    // TryAgent is "authenticate with Pageant", on unless turned off;
    // AgentFwd only forwards the agent to the server.
    DWORD useAgent = 0;
    if (!KittyDword(content, "TryAgent", useAgent))
        useAgent = 1;

    DWORD enterSendsCrLf = 0;
    const bool hasEnterSendsCrLf = KittyDword(content, "EnterSendsCrLf",
                                                    enterSendsCrLf);

    // KiTTY inherits PuTTY's key names and method numbers, so a non-zero
    // method means the same thing here: the session goes through a proxy,
    // which F5 can bring across when it is one the plugin speaks.
    DWORD proxyMethod = 0;
    if (dependency && KittyDword(content, "ProxyMethod", proxyMethod) && proxyMethod != 0) {
        std::string proxyHost, proxyUser;
        DWORD proxyPort = 0;
        KittyString(content, "ProxyHost", proxyHost);
        KittyDword(content, "ProxyPort", proxyPort);
        KittyString(content, "ProxyUsername", proxyUser);
        proxyHost = PuttyUrlDecode(proxyHost);
        dependency->kind   = SessionDependency::Kind::Proxy;
        dependency->detail = proxyHost;
        DescribePuttyProxy(proxyMethod, proxyHost, proxyPort,
                           PuttyUrlDecode(proxyUser), *dependency);
    }

    // Compose the connect fields.
    out->server = ComposeServer(host, hasPort ? port : 0);
    out->user     = userName;
    out->useagent = (useAgent != 0);

    AssignImportedKeyFile(keyFile, out->privkeyfile, out->pubkeyfile);

    if (!lineCodePage.empty()) {
        int cpUtf8 = 0, cpNum = 0;
        if (ParseLineCodePage(lineCodePage, cpUtf8, cpNum)) {
            out->utf8names = static_cast<char>(cpUtf8);
            if (!cpUtf8 && cpNum > 0) out->codepage = cpNum;
        }
    }

    if (hasEnterSendsCrLf)
        out->unixlinebreaks = enterSendsCrLf ? 1 : 0;

    // Password decoder derives its key from the raw HostName field, not
    // the composed `host:port` string — pass `host` here, never `out->server`.
    std::string encPass, term;
    sftp::ScopedWipe wipeEnc(encPass);
    KittyString(content, "Password", encPass);
    KittyString(content, "TerminalType", term);
    ImportKittyPassword(encPass, term, host, out, entry.passwordPresenceOnly);

    SFTP_LOG("KITTY",
             "LoadSettings ok: display='%s' server='%s' user='%s' priv='%s' pass=%s",
             entry.displayName.c_str(), out->server.c_str(), out->user.c_str(),
             out->privkeyfile.c_str(), out->password.empty() ? "no" : "yes");
    return true;
}

}  // namespace sftp
