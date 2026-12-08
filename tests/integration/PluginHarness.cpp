// Drives a built SFTPplug.wfx through the exported Fs* entry points Total
// Commander uses, against a real SSH server, without Total Commander.
//
//   plugin_harness <plugin.wfx> <ini-dir> <session> <remote-base> <mode>
//
//   ini-dir      directory holding the sftpplug.ini the plugin is pointed at
//   session      section of that ini to connect with
//   remote-base  existing writable remote directory, e.g. /tmp
//   mode         the transfer mode the session is set up for (sftp, scp,
//                scponly, shell, text, text-scp, text-scponly, nosub,
//                nosub-bad, postcmd, key-*, classic-gate, secrets, magic, imports, jump-*,
//                pass-store, socks5*, socks4*, http-*, ipv6, hostkey, netfail,
//                php*); the
//                text* modes also run the text-mode (CRLF <-> LF) checks; php*
//                (PHP Agent) skips the chmod checks; secrets needs
//                no server: it checks where passwords end up when sessions are
//                imported, exported, copied, renamed and deleted; hostkey and
//                netfail run checks of their own, the others the whole suite
//                through their route
//
// Environment: SFTP_IT_POSTCMD_EXPECT, the line the post-login command
// prints (mode postcmd); SFTP_IT_RESTART_CMD, a command that restarts the
// server mid-run, after which the session has to reconnect (mode nosub);
// SFTP_IT_HOSTKEY_CMD, one that gives the server a new host key and restarts
// it (mode hostkey); SFTP_IT_STORE, "name=password|..." entries for Total
// Commander's password manager, which the run then provides.
//
// Non-destructive by construction: everything the run creates lives in
// <remote-base>/sftpplug-it-<random>, and only that directory is removed.
// The plugin's prompts are answered by policy, never by a person: a host key
// is accepted only when SFTP_IT_ACCEPT_NEW_HOSTKEY=1, and any other unexpected
// prompt is declined and fails the run.

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <bcrypt.h>

#include <array>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cwchar>
#include <fstream>
#include <iterator>
#include <map>
#include <mutex>
#include <random>
#include <string>
#include <thread>
#include <vector>

// Total Commander's plugin header uses an anonymous union.
#include "fsplugin.h"

#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "ws2_32.lib")

namespace {

// ---------------------------------------------------------------------------
// Plugin exports
// ---------------------------------------------------------------------------
struct Plugin {
    HMODULE module = nullptr;
    int (WINAPI* InitW)(int, tProgressProcW, tLogProcW, tRequestProcW) = nullptr;
    void (WINAPI* SetDefaultParams)(FsDefaultParamStruct*) = nullptr;
    HANDLE (WINAPI* FindFirstW)(LPCWSTR, LPWIN32_FIND_DATAW) = nullptr;
    BOOL (WINAPI* FindNextW)(HANDLE, LPWIN32_FIND_DATAW) = nullptr;
    int (WINAPI* FindClose)(HANDLE) = nullptr;
    BOOL (WINAPI* MkDirW)(LPCWSTR) = nullptr;
    BOOL (WINAPI* RemoveDirW)(LPCWSTR) = nullptr;
    BOOL (WINAPI* DeleteFileW)(LPCWSTR) = nullptr;
    int (WINAPI* PutFileW)(LPCWSTR, LPCWSTR, int) = nullptr;
    int (WINAPI* GetFileW)(LPCWSTR, LPWSTR, int, RemoteInfoStruct*) = nullptr;
    int (WINAPI* RenMovFileW)(LPCWSTR, LPCWSTR, BOOL, BOOL, RemoteInfoStruct*) = nullptr;
    int (WINAPI* ExecuteFileW)(HWND, LPWSTR, LPCWSTR) = nullptr;
    BOOL (WINAPI* SetTimeW)(LPCWSTR, LPFILETIME, LPFILETIME, LPFILETIME) = nullptr;
    BOOL (WINAPI* Disconnect)(LPCSTR) = nullptr;
    void (WINAPI* StatusInfoW)(LPCWSTR, int, int) = nullptr;
    void (WINAPI* SetCryptCallbackW)(tCryptProcW, int, int) = nullptr;
    int (WINAPI* ServerSupportsChecksumsW)(LPCWSTR) = nullptr;
    HANDLE (WINAPI* StartFileChecksumW)(int, LPCWSTR) = nullptr;
    int (WINAPI* GetFileChecksumResultW)(BOOL, HANDLE, LPCWSTR, LPSTR, int) = nullptr;

    template <class F> bool Bind(F& fn, const char* name)
    {
        fn = reinterpret_cast<F>(GetProcAddress(module, name));
        if (!fn)
            std::printf("FATAL export %s missing\n", name);
        return fn != nullptr;
    }

    bool Load(const wchar_t* path)
    {
        module = LoadLibraryW(path);
        if (!module) {
            std::printf("FATAL cannot load plugin (error %lu)\n", GetLastError());
            return false;
        }
        return Bind(InitW, "FsInitW") && Bind(SetDefaultParams, "FsSetDefaultParams") &&
               Bind(FindFirstW, "FsFindFirstW") && Bind(FindNextW, "FsFindNextW") && Bind(FindClose, "FsFindClose") &&
               Bind(MkDirW, "FsMkDirW") && Bind(RemoveDirW, "FsRemoveDirW") && Bind(DeleteFileW, "FsDeleteFileW") &&
               Bind(PutFileW, "FsPutFileW") && Bind(GetFileW, "FsGetFileW") && Bind(RenMovFileW, "FsRenMovFileW") &&
               Bind(ExecuteFileW, "FsExecuteFileW") && Bind(SetTimeW, "FsSetTimeW") && Bind(Disconnect, "FsDisconnect") &&
               Bind(StatusInfoW, "FsStatusInfoW") && Bind(SetCryptCallbackW, "FsSetCryptCallbackW") &&
               Bind(ServerSupportsChecksumsW, "FsServerSupportsChecksumsW") &&
               Bind(StartFileChecksumW, "FsStartFileChecksumW") &&
               Bind(GetFileChecksumResultW, "FsGetFileChecksumResultW");
    }
} g_plugin;

// ---------------------------------------------------------------------------
// Callbacks
// ---------------------------------------------------------------------------
int g_unexpectedPrompts = 0;
int g_hostKeyPrompts = 0;
int g_passphrasePrompts = 0;
// A proxy password asked for is always cancelled (mode netfail).
int g_proxyPasswordPrompts = 0;
// A jump host password asked for is cancelled (mode netfail).
bool g_cancelJumpPassword = false;
int g_jumpPasswordPrompts = 0;
// The first passphrase asked for is answered wrong (mode key-cp1251).
bool g_wrongPassphraseFirst = false;
int g_messages = 0;
std::wstring g_lastMessage;
bool g_verbose = false;

std::string Narrow(const std::wstring& w)
{
    if (w.empty())
        return {};
    const int n = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    std::string s(static_cast<size_t>(n), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), s.data(), n, nullptr, nullptr);
    return s;
}

bool EnvIs(const wchar_t* name, const wchar_t* value)
{
    wchar_t buf[16] = {};
    return GetEnvironmentVariableW(name, buf, 16) > 0 && std::wcscmp(buf, value) == 0;
}

int WINAPI OnProgress(int, LPCWSTR, LPCWSTR, int) { return 0; }

// What the plugin writes to Total Commander's log window. Background
// transfers log from their own threads.
std::vector<std::wstring> g_logLines;
std::mutex g_logMutex;

void WINAPI OnLog(int, int, LPCWSTR text)
{
    if (text) {
        std::lock_guard<std::mutex> lock(g_logMutex);
        g_logLines.emplace_back(text);
    }
    if (g_verbose && text)
        std::printf("      log: %s\n", Narrow(text).c_str());
}

// How many times the plugin reported a new connection in TC's log.
int CountConnects()
{
    std::lock_guard<std::mutex> lock(g_logMutex);
    int n = 0;
    for (const auto& line : g_logLines)
        if (line.rfind(L"CONNECT ", 0) == 0)
            ++n;
    return n;
}

std::wstring EnvString(const wchar_t* name)
{
    wchar_t buf[1024] = {};
    const DWORD n = GetEnvironmentVariableW(name, buf, 1024);
    return n > 0 && n < 1024 ? std::wstring(buf, n) : std::wstring();
}

BOOL WINAPI OnRequest(int, int type, LPCWSTR title, LPCWSTR text, LPWSTR returned, int maxlen)
{
    const std::wstring t = text ? text : L"";
    const std::wstring all = (title ? std::wstring(title) + L" | " : std::wstring()) + t;
    // The message follows Total Commander's language, the title does not.
    const bool aboutHostKey = (title && std::wcscmp(title, L"SFTP Security Warning") == 0) ||
                              t.find(L"ingerprint") != std::wstring::npos;
    if ((type == RT_MsgYesNo || type == RT_MsgOKCancel) && aboutHostKey) {
        const bool accept = EnvIs(L"SFTP_IT_ACCEPT_NEW_HOSTKEY", L"1");
        ++g_hostKeyPrompts;
        std::printf("      prompt (host key, %s): %s\n", accept ? "accepted" : "declined", Narrow(all).c_str());
        if (!accept)
            ++g_unexpectedPrompts;
        return accept;
    }
    // The proxy password asked for before the connect is answered empty, so
    // the run reaches the one asked for on the way through the proxy, which
    // is cancelled.
    if (type == RT_PasswordFirewall && returned && maxlen > 0) {
        returned[0] = 0;
        std::printf("      prompt (proxy password, answered empty): %s\n", Narrow(all).c_str());
        return TRUE;
    }
    if (type == RT_Password && title && std::wcsstr(title, L"proxy password")) {
        ++g_proxyPasswordPrompts;
        std::printf("      prompt (proxy password, cancelled): %s\n", Narrow(all).c_str());
        return FALSE;
    }
    if (g_cancelJumpPassword && type == RT_Password && title && std::wcsstr(title, L"Jump host password")) {
        ++g_jumpPasswordPrompts;
        std::printf("      prompt (jump host password, cancelled): %s\n", Narrow(all).c_str());
        return FALSE;
    }
    // A key passphrase, when the run supplies one: typed the same way for
    // every key, the plugin works out the bytes the key was protected with.
    wchar_t passphrase[128] = {};
    if (type == RT_Password && returned && maxlen > 0 &&
        GetEnvironmentVariableW(L"SFTP_IT_PASSPHRASE", passphrase, 128) > 0) {
        const bool wrong = g_wrongPassphraseFirst && g_passphrasePrompts == 0;
        ++g_passphrasePrompts;
        wcsncpy_s(returned, static_cast<size_t>(maxlen), wrong ? L"wrong" : passphrase, _TRUNCATE);
        std::printf("      prompt (passphrase, answered%s): %s\n", wrong ? " wrong" : "", Narrow(all).c_str());
        return TRUE;
    }
    if (type == RT_MsgOK) {
        ++g_messages;
        g_lastMessage = all;
        std::printf("      message: %s\n", Narrow(all).c_str());
        return TRUE;
    }
    std::printf("      UNEXPECTED prompt type %d declined: %s\n", type, Narrow(all).c_str());
    ++g_unexpectedPrompts;
    return FALSE;
}

// Total Commander's password manager, kept in memory: the master password
// counts as entered, so nothing is ever asked.
std::map<std::wstring, std::wstring> g_store;

int WINAPI OnCrypt(int, int, int mode, LPCWSTR name, LPWSTR password, int maxlen)
{
    const std::wstring key = name ? name : L"";
    switch (mode) {
    case FS_CRYPT_SAVE_PASSWORD:
        g_store[key] = password ? password : L"";
        return FS_FILE_OK;
    case FS_CRYPT_LOAD_PASSWORD:
    case FS_CRYPT_LOAD_PASSWORD_NO_UI: {
        const auto it = g_store.find(key);
        if (it == g_store.end())
            return FS_FILE_READERROR;
        wcsncpy_s(password, static_cast<size_t>(maxlen), it->second.c_str(), _TRUNCATE);
        return FS_FILE_OK;
    }
    case FS_CRYPT_COPY_PASSWORD:
    case FS_CRYPT_MOVE_PASSWORD: {
        const auto it = g_store.find(key);
        if (it == g_store.end())
            return FS_FILE_READERROR;
        const std::wstring value = it->second;
        if (mode == FS_CRYPT_MOVE_PASSWORD)
            g_store.erase(it);
        g_store[password] = value;
        return FS_FILE_OK;
    }
    case FS_CRYPT_DELETE_PASSWORD:
        g_store.erase(key);
        return FS_FILE_OK;
    }
    return FS_FILE_NOTSUPPORTED;
}

std::wstring StoreValue(const std::wstring& key)
{
    const auto it = g_store.find(key);
    return it == g_store.end() ? L"(none)" : it->second;
}

// A local TCP port that misbehaves: `closeAtOnce` closes every connection
// as soon as it is accepted (a proxy that drops the client), otherwise each
// connection is held open with nothing ever sent (a server that hangs).
// Runs until the process ends.
void ServeBadPort(unsigned short port, bool closeAtOnce)
{
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (listener == INVALID_SOCKET || bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
        listen(listener, 8) != 0) {
        std::printf("FATAL cannot listen on %u\n", port);
        return;
    }
    std::thread([listener, closeAtOnce] {
        std::vector<SOCKET> held;
        for (;;) {
            SOCKET c = accept(listener, nullptr, nullptr);
            if (c == INVALID_SOCKET)
                return;
            if (closeAtOnce)
                closesocket(c);
            else
                held.push_back(c);
        }
    }).detach();
}

// ---------------------------------------------------------------------------
// Checks and helpers
// ---------------------------------------------------------------------------
int g_passed = 0;
int g_failed = 0;

// The plugin's debug log (DebugLog=1 in the bench's INI), shared by every
// run of the bench. The mark is where it ended at the last check, so what
// follows it is what the plugin logged for the current one.
std::wstring PluginLogPath()
{
    wchar_t dir[MAX_PATH + 1] = {};
    const DWORD n = GetTempPathW(MAX_PATH + 1, dir);
    if (n == 0 || n > MAX_PATH)
        return {};
    return std::wstring(dir) + L"sftpplug-plugin_harness.log";
}

long long g_logMark = 0;

long long PluginLogSize()
{
    WIN32_FILE_ATTRIBUTE_DATA fa{};
    if (!GetFileAttributesExW(PluginLogPath().c_str(), GetFileExInfoStandard, &fa))
        return 0;
    return (static_cast<long long>(fa.nFileSizeHigh) << 32) | fa.nFileSizeLow;
}

void MarkPluginLog()
{
    g_logMark = PluginLogSize();
}

// The last lines the plugin logged since the mark. A log that is shorter
// than the mark has been moved to .old past its size limit and is read from
// its start.
void PrintPluginLogSinceMark()
{
    const size_t kMaxLines = 40;
    std::ifstream in(PluginLogPath(), std::ios::binary);
    if (!in)
        return;
    const long long size = PluginLogSize();
    in.seekg(size < g_logMark ? 0 : g_logMark);
    std::vector<std::string> lines;
    std::string line;
    while (std::getline(in, line)) {
        if (!line.empty() && line.back() == '\r')
            line.pop_back();
        lines.push_back(line);
    }
    if (lines.empty()) {
        std::printf("      (nothing in the plugin's log)\n");
        return;
    }
    const size_t from = lines.size() > kMaxLines ? lines.size() - kMaxLines : 0;
    if (from)
        std::printf("      ... %zu earlier lines of the plugin's log\n", from);
    for (size_t i = from; i < lines.size(); ++i)
        std::printf("      | %s\n", lines[i].c_str());
}

bool Check(bool ok, const std::string& what)
{
    std::printf("  %s %s\n", ok ? "ok  " : "FAIL", what.c_str());
    (ok ? g_passed : g_failed)++;
    if (!ok)
        PrintPluginLogSinceMark();
    MarkPluginLog();
    return ok;
}

// A failure already listed as open work: shown, but not counted against
// the run, and reported as passing once it is fixed.
int g_known = 0;

void Known(bool ok, const std::string& what)
{
    std::printf("  %s %s\n", ok ? "ok  " : "KNOWN", what.c_str());
    (ok ? g_passed : g_known)++;
}

bool LocalExists(const std::wstring& path)
{
    return GetFileAttributesW(path.c_str()) != INVALID_FILE_ATTRIBUTES;
}

std::string Sha256File(const std::wstring& path)
{
    std::ifstream in(path, std::ios::binary);
    if (!in)
        return "unreadable";
    BCRYPT_ALG_HANDLE alg = nullptr;
    BCRYPT_HASH_HANDLE hash = nullptr;
    BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0);
    BCryptCreateHash(alg, &hash, nullptr, 0, nullptr, 0, 0);
    std::vector<char> buf(1 << 16);
    while (in) {
        in.read(buf.data(), static_cast<std::streamsize>(buf.size()));
        if (in.gcount() > 0)
            BCryptHashData(hash, reinterpret_cast<PUCHAR>(buf.data()), static_cast<ULONG>(in.gcount()), 0);
    }
    UCHAR digest[32] = {};
    BCryptFinishHash(hash, digest, sizeof(digest), 0);
    BCryptDestroyHash(hash);
    BCryptCloseAlgorithmProvider(alg, 0);
    std::string hex;
    for (UCHAR b : digest) {
        char two[3];
        std::snprintf(two, sizeof(two), "%02x", b);
        hex += two;
    }
    return hex;
}

void WriteFileBytes(const std::wstring& path, const std::string& bytes)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
}

std::string RandomBytes(size_t n, uint32_t seed)
{
    std::mt19937 rng(seed);
    std::string s(n, '\0');
    for (auto& c : s)
        c = static_cast<char>(rng() & 0xFF);
    return s;
}

struct RemoteEntry {
    uint64_t size = 0;
    DWORD attributes = 0;
    DWORD unixMode = 0;
    FILETIME mtime{};
};

std::map<std::wstring, RemoteEntry> ListDir(const std::wstring& tcPath, bool& ok)
{
    std::map<std::wstring, RemoteEntry> entries;
    WIN32_FIND_DATAW fd{};
    HANDLE h = g_plugin.FindFirstW(tcPath.c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) {
        ok = GetLastError() == ERROR_NO_MORE_FILES;
        return entries;
    }
    ok = true;
    do {
        const std::wstring name = fd.cFileName;
        if (name == L"." || name == L"..")
            continue;
        RemoteEntry e;
        e.size = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
        e.attributes = fd.dwFileAttributes;
        e.unixMode = (fd.dwFileAttributes & FS_ATTR_UNIXMODE) ? fd.dwReserved0 : 0;
        e.mtime = fd.ftLastWriteTime;
        entries[name] = e;
    } while (g_plugin.FindNextW(h, &fd));
    g_plugin.FindClose(h);
    return entries;
}

// Total Commander always passes what its listing knows about the source of a
// download; the plugin relies on the size it gets here.
RemoteInfoStruct InfoFor(const std::wstring& dir, const std::wstring& name)
{
    RemoteInfoStruct ri{};
    bool ok = false;
    const auto entries = ListDir(dir, ok);
    const auto it = entries.find(name);
    if (it != entries.end()) {
        ri.SizeLow = static_cast<DWORD>(it->second.size & 0xFFFFFFFFu);
        ri.SizeHigh = static_cast<DWORD>(it->second.size >> 32);
        ri.Attr = it->second.attributes;
    }
    return ri;
}

std::wstring NewTempDir(const wchar_t* tag)
{
    wchar_t base[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, base);
    std::wstring dir = std::wstring(base) + L"sftpplug-it-" + tag + L"-" + std::to_wstring(GetCurrentProcessId());
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir + L"\\";
}

} // namespace

int wmain(int argc, wchar_t** argv)
{
    SetConsoleOutputCP(CP_UTF8);
    if (argc < 6) {
        std::printf("usage: plugin_harness <plugin.wfx> <ini-dir> <session> <remote-base> <mode>\n");
        return 2;
    }
    const std::wstring pluginPath = argv[1];
    const std::wstring iniDir = argv[2];
    const std::wstring session = argv[3];
    std::wstring remoteBase = argv[4];
    const std::wstring mode = argv[5];
    const bool textChecks = mode.rfind(L"text", 0) == 0;
    const bool shellMode = mode == L"scponly" || mode == L"shell" || mode == L"text-scponly" ||
                           mode == L"scponly-noisy" || mode == L"shell-noisy";
    // PHP Agent: a transport without Unix permissions, so no chmod checks.
    const bool phpMode = mode.rfind(L"php", 0) == 0;
    g_verbose = EnvIs(L"SFTP_IT_VERBOSE", L"1");
    // This key comes with its .pub: the server is asked before the key is
    // read, so a wrong passphrase shows only when it is used to sign.
    g_wrongPassphraseFirst = mode == L"key-cp1251";
    g_cancelJumpPassword = mode == L"netfail";

    for (auto& c : remoteBase)
        if (c == L'/') c = L'\\';
    if (!remoteBase.empty() && remoteBase.back() == L'\\')
        remoteBase.pop_back();

    MarkPluginLog();
    if (!g_plugin.Load(pluginPath.c_str()))
        return 2;
    g_plugin.InitW(1, OnProgress, OnLog, OnRequest);
    // The magic-names mode runs the plugin in Russian, on an ini of its own
    // holding one proxy record.
    std::wstring iniUsed = iniDir;
    // The imports mode: an ini of its own naming a portable WinSCP.ini, which
    // holds one session on the bench in a folder, and a SuperPuTTY
    // Sessions.XML with one session there, one through a jump host and a
    // collection naming a second file with one more there. The SuperPuTTY
    // sessions load a PuTTY session that does not exist, so the key comes
    // from their arguments.
    if (mode == L"imports") {
        iniUsed = NewTempDir(L"imports");
        iniUsed.pop_back();
        const std::string key = Narrow(EnvString(L"SFTP_IT_IMPORT_KEY"));
        const std::string winscpIni = Narrow(iniUsed + L"\\WinSCP.ini");
        WriteFileBytes(iniUsed + L"\\WinSCP.ini",
                       "[Sessions\\it/bench]\r\nHostName=127.0.0.1\r\nPortNumber=2222\r\nUserName=tester\r\n"
                       "PublicKeyFile=" + key + "\r\nTryAgent=0\r\nFSProtocol=2\r\n");
        const std::string superputtyXml = Narrow(iniUsed + L"\\Sessions.XML");
        WriteFileBytes(iniUsed + L"\\Sessions.XML",
                       "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<ArrayOfSessionData>\r\n"
                       "  <SessionData SessionId=\"it/bench\" Host=\"127.0.0.1\" Port=\"2222\" Proto=\"SSH\" "
                       "PuttySession=\"sftpplug-it-no-such-session\" Username=\"tester\" "
                       "ExtraArgs=\"-noagent -i &quot;" + key + "&quot;\" />\r\n"
                       "  <SessionData SessionId=\"it/jumped\" Host=\"127.0.0.1\" Port=\"2222\" Proto=\"SSH\" "
                       "PuttySession=\"sftpplug-it-no-such-session\" Username=\"tester\" "
                       "ExtraArgs=\"-J tester@127.0.0.1:2222\" />\r\n"
                       "  <SessionData SessionId=\"team\" CollectionID=\"it2\" CollectionLocation=\"team.xml\" />\r\n"
                       "</ArrayOfSessionData>\r\n");
        WriteFileBytes(iniUsed + L"\\team.xml",
                       "<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<ArrayOfSessionData>\r\n"
                       "  <SessionData SessionId=\"bench\" Host=\"127.0.0.1\" Port=\"2222\" Proto=\"SSH\" "
                       "PuttySession=\"sftpplug-it-no-such-session\" Username=\"tester\" "
                       "ExtraArgs=\"-noagent -i &quot;" + key + "&quot;\" />\r\n"
                       "</ArrayOfSessionData>\r\n");
        WriteFileBytes(iniUsed + L"\\sftpplug.ini",
                       "[Configuration]\r\nDebugLog=1\r\n[Imports]\r\nwinscp.custom_paths=" + winscpIni +
                       "\r\nsuperputty.custom_paths=" + superputtyXml + "\r\n");
    }
    if (mode == L"magic") {
        iniUsed = NewTempDir(L"names");
        iniUsed.pop_back();
        WriteFileBytes(iniUsed + L"\\sftpplug.ini",
                       "[Configuration]\r\nLanguage=Russian\r\nDebugLog=1\r\n"
                       "[proxy]\r\nproxytype=2\r\nproxyserver=127.0.0.1:1080\r\n");
    }
    FsDefaultParamStruct dps{};
    dps.size = sizeof(dps);
    dps.PluginInterfaceVersionLow = 30;
    dps.PluginInterfaceVersionHi = 2;
    WideCharToMultiByte(CP_ACP, 0, (iniUsed + L"\\fsplugin.ini").c_str(), -1, dps.DefaultIniName, MAX_PATH, nullptr, nullptr);
    g_plugin.SetDefaultParams(&dps);

    // Passwords the run keeps in Total Commander's password manager, which
    // is then offered to the plugin as TC offers it.
    {
        std::wstring entries = EnvString(L"SFTP_IT_STORE");
        if (!entries.empty()) {
            size_t at = 0;
            while (at <= entries.size()) {
                const size_t bar = entries.find(L'|', at);
                const std::wstring entry = entries.substr(at, bar == std::wstring::npos ? std::wstring::npos : bar - at);
                const size_t eq = entry.find(L'=');
                if (eq != std::wstring::npos)
                    g_store[entry.substr(0, eq)] = entry.substr(eq + 1);
                if (bar == std::wstring::npos)
                    break;
                at = bar + 1;
            }
            g_plugin.SetCryptCallbackW(OnCrypt, 1, FS_CRYPTOPT_MASTERPASS_SET);
        }
    }

    // A random suffix keeps parallel or repeated runs apart.
    std::random_device rd;
    const std::wstring runName = L"sftpplug-it-" + std::to_wstring(rd() % 1000000000u);
    const std::wstring root = L"\\" + session + remoteBase;
    const std::wstring dir = root + L"\\" + runName;
    std::printf("session %s, remote directory %s\n", Narrow(session).c_str(), Narrow(dir).c_str());

    if (mode == L"magic") {
        // The plugin's own folders and entries show in the language in use;
        // a path naming a root folder in any shipped language still leads
        // there, an entry inside a folder only in English or that language.
        bool ok = false;
        const auto rootList = ListDir(L"\\", ok);
        Check(ok && rootList.count(L"[Импорт]") && rootList.count(L"[Прокси]"),
              "the root shows [Импорт] and [Прокси]");
        Check(!rootList.count(L"[Imports]") && !rootList.count(L"[Proxies]"),
              "and not the English names");
        for (const wchar_t* path : { L"\\[Импорт]", L"\\[Imports]", L"\\[Importe]", L"\\[导入]" }) {
            const auto sources = ListDir(path, ok);
            Check(ok && sources.count(L"[PuTTY]"), Narrow(path) + " lists the import sources");
        }
        const auto proxies = ListDir(L"\\[Proxies]", ok);
        Check(ok && proxies.size() == 1, "\\[Proxies] lists the proxy record");
        const auto putty = ListDir(L"\\[Imports]\\[PuTTY]", ok);
        Check(ok && putty.count(L"[Обновить]") && !putty.count(L"[Refresh]"),
              "a source shows [Обновить]");

        // F3 on a pseudo entry gives its help text, which names it in English.
        const std::wstring local = NewTempDir(L"names");
        const auto helpOf = [&](const std::wstring& remote) {
            const std::wstring out = local + L"help.txt";
            DeleteFileW(out.c_str());
            RemoteInfoStruct ri{};
            if (g_plugin.GetFileW(remote.c_str(), const_cast<LPWSTR>(out.c_str()), FS_COPYFLAGS_OVERWRITE, &ri) != FS_FILE_OK)
                return std::string();
            std::ifstream in(out, std::ios::binary);
            return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        };
        Check(helpOf(L"\\[Импорт]\\[PuTTY]\\[Обновить]").find("[Refresh] action") != std::string::npos,
              "[Обновить] is the Refresh action");
        Check(helpOf(L"\\[Imports]\\[PuTTY]\\[Refresh]").find("[Refresh] action") != std::string::npos,
              "[Refresh] in English still is");
        Check(helpOf(L"\\[Imports]\\[PuTTY]\\[Aktualisieren]").find("[Refresh] action") == std::string::npos,
              "[Aktualisieren], German, is not taken for it inside a folder");
        std::printf("%d passed, %d failed, %d known\n", g_passed, g_failed, g_known);
        return g_failed == 0 ? 0 : 1;
    }

    if (mode == L"imports") {
        // A connected imported session keeps its [Imports] path: every path
        // the plugin hands back names it there, never by its internal alias.
        const auto noAlias = [](const std::wstring& s) {
            return s.find(L"__vimp") == std::wstring::npos && s.find(L"__import.") == std::wstring::npos;
        };
        const std::wstring source = L"\\[Imports]\\[WinSCP]";
        const std::wstring sessionPath = source + L"\\it\\bench";
        bool ok = false;

        std::wstring refresh = source + L"\\[Refresh]";
        refresh.resize(MAX_PATH);
        g_plugin.ExecuteFileW(nullptr, refresh.data(), L"open");
        const auto folder = ListDir(source + L"\\it", ok);
        Check(ok && folder.count(L"bench"), "the WinSCP.ini session is listed in its folder");

        // Straight to a path inside the session, as a tab or a hotlist entry
        // after a restart would go: no Enter on the row first.
        const auto top = ListDir(sessionPath + remoteBase, ok);
        Check(ok, "a path inside the session connects on its own");
        int connects = 0;
        bool connectClean = true;
        {
            std::lock_guard<std::mutex> lock(g_logMutex);
            for (const auto& line : g_logLines) {
                if (line.rfind(L"CONNECT ", 0) != 0)
                    continue;
                ++connects;
                connectClean = connectClean && line == L"CONNECT " + sessionPath;
            }
        }
        Check(connects == 1 && connectClean, "the connection is announced as " + Narrow(sessionPath));

        // Enter on the row leads into the session at the same path.
        std::wstring enter = sessionPath;
        enter.resize(MAX_PATH);
        const int rc = g_plugin.ExecuteFileW(nullptr, enter.data(), L"open");
        enter.resize(wcslen(enter.c_str()));
        Check(rc == FS_EXEC_SYMLINK && _wcsicmp(enter.c_str(), sessionPath.c_str()) == 0,
              "Enter on the row leads to " + Narrow(enter));

        // Files inside the session.
        const std::wstring dir = sessionPath + remoteBase + L"\\" + runName;
        Check(g_plugin.MkDirW(dir.c_str()) != FALSE, "a folder is made inside the session");
        const std::wstring local = NewTempDir(L"imports");
        const std::string payload = RandomBytes(100000, 7);
        WriteFileBytes(local + L"up.bin", payload);
        Check(g_plugin.PutFileW((local + L"up.bin").c_str(), (dir + L"\\up.bin").c_str(), 0) == FS_FILE_OK,
              "a file is uploaded into it");
        Check(g_plugin.RenMovFileW((dir + L"\\up.bin").c_str(), (dir + L"\\moved.bin").c_str(), TRUE, FALSE, nullptr) == FS_FILE_OK,
              "and renamed there");
        RemoteInfoStruct ri = InfoFor(dir, L"moved.bin");
        const std::wstring down = local + L"down.bin";
        DeleteFileW(down.c_str());
        Check(g_plugin.GetFileW((dir + L"\\moved.bin").c_str(), const_cast<LPWSTR>(down.c_str()), 0, &ri) == FS_FILE_OK &&
              Sha256File(down) == Sha256File(local + L"up.bin"),
              "and downloaded back unchanged");
        Check(g_plugin.DeleteFileW((dir + L"\\moved.bin").c_str()) != FALSE, "and deleted");
        Check(g_plugin.RemoveDirW(dir.c_str()) != FALSE, "the folder is removed");

        // [Active Sessions] names it by its source and name.
        const auto active = ListDir(L"\\[Active Sessions]", ok);
        Check(ok && active.count(L"[WinSCP] it/bench"), "[Active Sessions] lists [WinSCP] it/bench");

        // Disconnecting by the announced root closes the connection.
        Check(g_plugin.Disconnect(Narrow(sessionPath).c_str()) != FALSE, "disconnecting by its path succeeds");
        const auto after = ListDir(L"\\[Active Sessions]", ok);
        Check(!after.count(L"[WinSCP] it/bench"), "and it is gone from [Active Sessions]");

        // SuperPuTTY: its sessions are listed by their id; one connects with
        // the key its arguments give, one with -J is refused, not connected
        // straight to the host.
        const std::wstring superputty = L"\\[Imports]\\[SuperPuTTY]";
        std::wstring spRefresh = superputty + L"\\[Refresh]";
        spRefresh.resize(MAX_PATH);
        g_plugin.ExecuteFileW(nullptr, spRefresh.data(), L"open");
        const auto spFolder = ListDir(superputty + L"\\it", ok);
        Check(ok && spFolder.count(L"bench") && spFolder.count(L"jumped"),
              "the SuperPuTTY sessions are listed in their folder");
        ListDir(superputty + L"\\it\\bench" + remoteBase, ok);
        Check(ok, "a SuperPuTTY session connects with the key from its arguments");
        Check(g_plugin.Disconnect(Narrow(superputty + L"\\it\\bench").c_str()) != FALSE,
              "and disconnects by its path");
        g_lastMessage.clear();
        ListDir(superputty + L"\\it\\jumped" + remoteBase, ok);
        Check(!ok && g_lastMessage.find(L"was not") != std::wstring::npos,
              "a SuperPuTTY session with -J is refused, not connected directly");
        const auto spCollection = ListDir(superputty + L"\\it2", ok);
        Check(ok && spCollection.count(L"bench"),
              "a SuperPuTTY collection lists the sessions of its file under its id");
        ListDir(superputty + L"\\it2\\bench" + remoteBase, ok);
        Check(ok, "and one of them connects");
        Check(g_plugin.Disconnect(Narrow(superputty + L"\\it2\\bench").c_str()) != FALSE,
              "and disconnects by its path");

        bool logClean = true;
        {
            std::lock_guard<std::mutex> lock(g_logMutex);
            for (const auto& line : g_logLines)
                logClean = logClean && noAlias(line);
        }
        Check(logClean, "no line in TC's log names the internal alias or cache section");
        std::printf("%d passed, %d failed, %d known\n", g_passed, g_failed, g_known);
        return g_failed == 0 ? 0 : 1;
    }

    if (mode == L"nosub-bad") {
        // A server without the sftp subsystem and a server command that
        // does not exist: the connection fails, and soon.
        const ULONGLONG start = GetTickCount64();
        bool listedBad = true;
        ListDir(root, listedBad);
        const ULONGLONG seconds = (GetTickCount64() - start) / 1000;
        Check(!listedBad, "a wrong SFTP server command fails to connect");
        Check(seconds < 30, "and gives up in " + std::to_string(seconds) + " s, no hang");
        std::printf("%d passed, %d failed, %d known\n", g_passed, g_failed, g_known);
        return g_failed == 0 ? 0 : 1;
    }

    if (mode == L"classic-gate") {
        // A PHP Agent session pointed at the SSH bench, with a key that
        // works there: the classic build refuses it, and must not connect
        // over SSH instead.
        bool listedGate = true;
        ListDir(root, listedGate);
        Check(!listedGate, "a PHP Agent session is not connected by the classic build");
        Check(g_lastMessage.find(L"extra build") != std::wstring::npos,
              "the refusal names the extra build");
        std::printf("%d passed, %d failed, %d known\n", g_passed, g_failed, g_known);
        return g_failed == 0 ? 0 : 1;
    }

    if (mode == L"netfail") {
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
        ServeBadPort(2291, true);
        ServeBadPort(2292, false);
        const auto timed = [](const wchar_t* path, bool& listed) {
            const ULONGLONG start = GetTickCount64();
            ListDir(path, listed);
            return (GetTickCount64() - start) / 1000;
        };
        bool listed = true;
        ULONGLONG seconds = timed(L"\\it-netfail-close", listed);
        Check(!listed && seconds < 15,
              "a proxy that drops the connection fails it, in " + std::to_string(seconds) + " s");
        listed = true;
        seconds = timed(L"\\it-netfail-longproxy", listed);
        Check(!listed && seconds < 15,
              "a proxy name too long for its buffer is refused, in " + std::to_string(seconds) + " s");
        listed = true;
        seconds = timed(L"\\it-netfail-silent", listed);
        Check(!listed && seconds < 45,
              "a server that never answers the handshake is given up on, in " + std::to_string(seconds) + " s");
        // A proxy that takes the connection and never answers: given up on
        // the same way, with an error.
        listed = true;
        const int messagesBeforeSilentProxy = g_messages;
        seconds = timed(L"\\it-netfail-silentproxy", listed);
        Check(!listed && seconds < 45 && g_messages > messagesBeforeSilentProxy,
              "a proxy that never answers is given up on, in " + std::to_string(seconds) + " s");
        // The proxy refuses the user's password: an error naming the proxy,
        // not a hang and not an SSH login attempt.
        listed = true;
        const int messagesBefore = g_messages;
        seconds = timed(L"\\it-netfail-socks5pass", listed);
        Check(!listed && seconds < 15,
              "a SOCKS5 proxy refusing the password fails the connect, in " + std::to_string(seconds) + " s");
        Check(g_messages > messagesBefore && g_lastMessage.find(L"SOCKS") != std::wstring::npos,
              "the error names the SOCKS proxy");
        // The same for an HTTP proxy: its status line ("HTTP/1.0 401" from
        // tinyproxy for a wrong password, 407 without one) is in the error.
        listed = true;
        const int messagesBeforeHttp = g_messages;
        seconds = timed(L"\\it-netfail-httppass", listed);
        Check(!listed && seconds < 15,
              "an HTTP proxy refusing the password fails the connect, in " + std::to_string(seconds) + " s");
        Check(g_messages > messagesBeforeHttp && g_lastMessage.find(L"HTTP/1.") != std::wstring::npos,
              "the error carries the proxy's status");
        // No password kept for the proxy user, and Cancel when it is asked
        // for: the connect ends there, with nothing to report.
        listed = true;
        const int messagesBeforeCancel = g_messages;
        const int proxyPromptsBefore = g_proxyPasswordPrompts;
        timed(L"\\it-netfail-httpcancel", listed);
        Check(!listed && g_messages == messagesBeforeCancel && g_proxyPasswordPrompts == proxyPromptsBefore + 1,
              "Cancel at an HTTP proxy password ends the connect without an error box");
        // The same for a SOCKS5 proxy that picks user/password.
        listed = true;
        const int messagesBeforeSocksCancel = g_messages;
        const int socksPromptsBefore = g_proxyPasswordPrompts;
        timed(L"\\it-netfail-socks5cancel", listed);
        Check(!listed && g_messages == messagesBeforeSocksCancel && g_proxyPasswordPrompts == socksPromptsBefore + 1,
              "Cancel at a SOCKS5 proxy password ends the connect without an error box");
        // A SOCKS5 proxy that takes no authentication asks for nothing.
        listed = false;
        const int nonePromptsBefore = g_proxyPasswordPrompts;
        timed(L"\\it-netfail-socks5none", listed);
        Check(listed && g_proxyPasswordPrompts == nonePromptsBefore,
              "a SOCKS5 proxy without authentication asks no password");
        // The same at the jump host password.
        listed = true;
        const int messagesBeforeJump = g_messages;
        const int jumpPromptsBefore = g_jumpPasswordPrompts;
        timed(L"\\it-jump-cancel", listed);
        Check(!listed && g_messages == messagesBeforeJump && g_jumpPasswordPrompts == jumpPromptsBefore + 1,
              "Cancel at the jump host password ends the connect without an error box");
        Check(g_unexpectedPrompts == 0, "no unexpected prompts");
        std::printf("%d passed, %d failed, %d known\n", g_passed, g_failed, g_known);
        return g_failed == 0 ? 0 : 1;
    }

    if (mode == L"utf8-detect") {
        // Sessions with no utf8= of their own: the connect detects it and
        // keeps the answer in the INI.
        const std::wstring iniPath = iniDir + L"\\sftpplug.ini";
        const auto detected = [&](const wchar_t* session) {
            bool listedUtf8 = false;
            ListDir(std::wstring(L"\\") + session, listedUtf8);
            wchar_t buf[16] = {};
            GetPrivateProfileStringW(session, L"utf8", L"(none)", buf, 16, iniPath.c_str());
            return listedUtf8 ? std::wstring(buf) : std::wstring(L"(not connected)");
        };
        std::wstring v = detected(L"it-utf8-posix");
        Check(v == L"1", "a POSIX locale is taken as UTF-8 (utf8=" + Narrow(v) + ")");
        v = detected(L"it-utf8-koi8");
        Check(v == L"0", "a KOI8-R locale keeps the codepage (utf8=" + Narrow(v) + ")");
        v = detected(L"it-utf8-win");
        Check(v == L"1", "a server named OpenSSH_for_Windows is UTF-8 whatever its locale (utf8=" +
                         Narrow(v) + ")");
        std::printf("%d passed, %d failed, %d known\n", g_passed, g_failed, g_known);
        return g_failed == 0 ? 0 : 1;
    }

    if (mode == L"hostkey") {
        // The server gets a new host key while the session is open. The
        // reconnect that follows has to ask about it, as the first connect
        // did about the first key — not fail without a word.
        bool listedHk = false;
        ListDir(root, listedHk);
        Check(listedHk, "connect and list");
        const int promptsBefore = g_hostKeyPrompts;
        const std::wstring cmd = EnvString(L"SFTP_IT_HOSTKEY_CMD");
        Check(!cmd.empty() && _wsystem(cmd.c_str()) == 0, "the server gets a new host key");
        bool again = false;
        for (int attempt = 0; attempt < 10 && !again; ++attempt) {
            Sleep(1000);
            ListDir(root, again);
        }
        Check(again && g_hostKeyPrompts == promptsBefore + 1,
              "the reconnect asks about the changed host key (" +
              std::to_string(g_hostKeyPrompts - promptsBefore) + " question)");
        std::printf("%d passed, %d failed, %d known\n", g_passed, g_failed, g_known);
        return g_failed == 0 ? 0 : 1;
    }

    if (mode == L"secrets") {
        g_plugin.SetCryptCallbackW(OnCrypt, 1, FS_CRYPTOPT_MASTERPASS_SET);
        const std::wstring iniPath = iniDir + L"\\sftpplug.ini";
        const auto iniValue = [&](const wchar_t* section, const wchar_t* key) {
            wchar_t buf[512] = {};
            GetPrivateProfileStringW(section, key, L"(none)", buf, 512, iniPath.c_str());
            return std::wstring(buf);
        };
        const std::wstring local = NewTempDir(L"secrets");
        RemoteInfoStruct ri{};

        // A session file with passwords, copied into the plugin: they land
        // in the password manager, the INI holding "!".
        WriteFileBytes(local + L"in.ini", "[x]\r\nserver=127.0.0.1:1\r\nuser=u\r\n"
                                          "password=plain:secret1\r\njumppassword=plain:jsecret\r\n");
        // TC copies in the background the way it does everything else:
        // START and END around it, for the plugin root. Nothing there to
        // connect to (with a connection dialog this run would hang).
        g_plugin.StatusInfoW(L"\\", FS_STATUS_START, FS_STATUS_OP_PUT_MULTI_THREAD);
        Check(g_plugin.PutFileW((local + L"in.ini").c_str(), L"\\it-imp.ini", 0) == FS_FILE_OK,
              "a session file is copied into the plugin");
        g_plugin.StatusInfoW(L"\\", FS_STATUS_END, FS_STATUS_OP_PUT_MULTI_THREAD);
        Check(iniValue(L"it-imp", L"password") == L"!" && iniValue(L"it-imp", L"jumppassword") == L"!",
              "its passwords are not in the INI, only \"!\"");
        Check(StoreValue(L"it-imp") == L"secret1" && StoreValue(L"it-imp$$jump") == L"jsecret",
              "its passwords are in the password manager");

        // "!" in a foreign file must not bind to this machine's entry of the
        // same name.
        g_store[L"it-victim"] = L"realpw";
        WriteFileBytes(local + L"evil.ini", "[x]\r\nserver=127.0.0.1:2\r\npassword=!\r\njumppassword=!\r\n");
        Check(g_plugin.PutFileW((local + L"evil.ini").c_str(), L"\\it-victim.ini", FS_COPYFLAGS_OVERWRITE) == FS_FILE_OK,
              "a session file with \"!\" is copied into the plugin");
        Check(iniValue(L"it-victim", L"password") == L"(none)" &&
              iniValue(L"it-victim", L"jumppassword") == L"(none)",
              "\"!\" from a file brings no password");

        // Out to a file: the passwords readable, loaded from the manager.
        const std::wstring out = local + L"out.ini";
        Check(g_plugin.GetFileW(L"\\it-imp", const_cast<LPWSTR>(out.c_str()), FS_COPYFLAGS_OVERWRITE, &ri) == FS_FILE_OK,
              "a session is copied out to a file");
        std::string exported;
        {
            std::ifstream in(out, std::ios::binary);
            exported.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
        }
        Check(exported.find("password=plain:secret1") != std::string::npos &&
              exported.find("jumppassword=plain:jsecret") != std::string::npos,
              "the file has its passwords as plain:");

        // Rename and copy inside the plugin carry the manager's entries.
        Check(g_plugin.RenMovFileW(L"\\it-imp", L"\\it-imp2", TRUE, FALSE, &ri) == FS_FILE_OK,
              "a session is renamed");
        Check(StoreValue(L"it-imp2") == L"secret1" && StoreValue(L"it-imp2$$jump") == L"jsecret" &&
              StoreValue(L"it-imp") == L"(none)" && StoreValue(L"it-imp$$jump") == L"(none)",
              "its passwords move with it");
        Check(g_plugin.RenMovFileW(L"\\it-imp2", L"\\it-imp3", FALSE, FALSE, &ri) == FS_FILE_OK,
              "a session is copied");
        Check(StoreValue(L"it-imp3") == L"secret1" && StoreValue(L"it-imp3$$jump") == L"jsecret" &&
              StoreValue(L"it-imp2") == L"secret1",
              "the copy has its own passwords, the original keeps its");

        // Deleting a session deletes what the manager keeps for it.
        Check(g_plugin.DeleteFileW(L"\\it-imp3") != FALSE, "a session is deleted");
        Check(StoreValue(L"it-imp3") == L"(none)" && StoreValue(L"it-imp3$$jump") == L"(none)",
              "its passwords leave the password manager");

        // A file copied onto a saved session: TC is told it exists, asks,
        // and copies again with overwrite. The old passwords go with the old
        // settings.
        WriteFileBytes(local + L"in2.ini", "[x]\r\nserver=127.0.0.1:3\r\npassword=plain:secret9\r\n");
        Check(g_plugin.PutFileW((local + L"in2.ini").c_str(), L"\\it-imp2", 0) == FS_FILE_EXISTS,
              "a session file onto a saved session reports that it exists");
        Check(g_plugin.PutFileW((local + L"in2.ini").c_str(), L"\\it-imp2", FS_COPYFLAGS_OVERWRITE) == FS_FILE_OK,
              "and replaces it when told to overwrite");
        Check(StoreValue(L"it-imp2") == L"secret9" && StoreValue(L"it-imp2$$jump") == L"(none)" &&
              iniValue(L"it-imp2", L"server") == L"127.0.0.1:3",
              "the replaced session has the file's settings and passwords only");
        DeleteFileW((local + L"in2.ini").c_str());

        // Names: brackets of its own are fine and read back; the plugin's own
        // sections, "$$" and a place inside another session are refused.
        WriteFileBytes(local + L"plain.ini", "[x]\r\nserver=127.0.0.1:6\r\n");
        Check(g_plugin.PutFileW((local + L"plain.ini").c_str(), L"\\web [old].ini", 0) == FS_FILE_OK,
              "a session named with brackets is imported");
        {
            bool okRoot = false;
            const auto rootList = ListDir(L"\\", okRoot);
            Check(okRoot && rootList.count(L"web [old]") == 1, "and is listed under that name");
            // Read through the plugin (F3): Windows' own profile API ends a
            // section name at its first ']'.
            const std::wstring shown = local + L"shown.ini";
            std::string text;
            if (g_plugin.GetFileW(L"\\web [old]", const_cast<LPWSTR>(shown.c_str()), FS_COPYFLAGS_OVERWRITE, &ri) == FS_FILE_OK) {
                std::ifstream in(shown, std::ios::binary);
                text.assign(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
            }
            DeleteFileW(shown.c_str());
            Check(text.find("server=127.0.0.1:6") != std::string::npos, "and its settings read back");
        }
        g_plugin.DeleteFileW(L"\\web [old]");
        Check(g_plugin.PutFileW((local + L"plain.ini").c_str(), L"\\proxy3.ini", 0) == FS_FILE_USERABORT &&
              iniValue(L"proxy3", L"server") == L"(none)",
              "a session named like a proxy record is refused");
        Check(g_plugin.PutFileW((local + L"plain.ini").c_str(), L"\\a$$b.ini", 0) == FS_FILE_USERABORT,
              "a session name with $$ is refused");
        Check(g_plugin.RenMovFileW(L"\\it-imp2", L"\\it-secrets\\inside", FALSE, FALSE, &ri) == FS_FILE_USERABORT &&
              iniValue(L"it-secrets/inside", L"server") == L"(none)",
              "a session copied to a place inside another session is refused");
        // A rename that changes only the case of the name takes effect.
        Check(g_plugin.RenMovFileW(L"\\it-imp2", L"\\IT-IMP2", TRUE, FALSE, &ri) == FS_FILE_OK,
              "a rename that changes only the case is done");
        {
            bool okRoot = false;
            const auto rootList = ListDir(L"\\", okRoot);
            Check(okRoot && rootList.count(L"IT-IMP2") == 1 && rootList.count(L"it-imp2") == 0 &&
                  StoreValue(L"IT-IMP2") == L"secret9",
                  "and the session and its password go by the new name");
            g_plugin.RenMovFileW(L"\\IT-IMP2", L"\\it-imp2", TRUE, FALSE, &ri);
        }
        DeleteFileW((local + L"plain.ini").c_str());

        // A session file that names a proxy without describing it is not
        // imported: without its proxy it would connect directly.
        WriteFileBytes(local + L"noproxy.ini", "[x]\r\nserver=127.0.0.1:4\r\nproxynr=2\r\n");
        Check(g_plugin.PutFileW((local + L"noproxy.ini").c_str(), L"\\it-noproxy.ini", 0) == FS_FILE_USERABORT &&
              iniValue(L"it-noproxy", L"server") == L"(none)",
              "a session whose proxy the file does not describe is refused");
        DeleteFileW((local + L"noproxy.ini").c_str());

        // One that describes it gets a local record, not the file's number.
        WriteFileBytes(local + L"proxied.ini", "[x]\r\nserver=127.0.0.1:5\r\nproxynr=7\r\n"
                                               "[proxy]\r\nproxytype=2\r\nproxyserver=10.9.8.7:3128\r\n");
        Check(g_plugin.PutFileW((local + L"proxied.ini").c_str(), L"\\it-proxied.ini", 0) == FS_FILE_OK,
              "a session with its proxy described is imported");
        {
            const std::wstring nr = iniValue(L"it-proxied", L"proxynr");
            const std::wstring record = nr == L"1" ? L"proxy" : L"proxy" + nr;
            Check(nr != L"(none)" && nr != L"0" && nr != L"7" &&
                  iniValue(record.c_str(), L"proxyserver") == L"10.9.8.7:3128",
                  "it points at a local record of that proxy");
        }
        // With a jump host as well, connecting would skip the proxy: refused
        // before any connection is made.
        WriteFileBytes(local + L"both.ini", "[x]\r\nserver=127.0.0.1:5\r\nproxynr=7\r\n"
                                            "usejumphost=1\r\njumphost=127.0.0.1\r\njumpport=6\r\n"
                                            "[proxy]\r\nproxytype=2\r\nproxyserver=10.9.8.7:3128\r\n");
        Check(g_plugin.PutFileW((local + L"both.ini").c_str(), L"\\it-both.ini", 0) == FS_FILE_OK,
              "a session with a proxy and a jump host is imported");
        {
            bool listedBoth = true;
            g_lastMessage.clear();
            ListDir(L"\\it-both", listedBoth);
            Check(!listedBoth && g_lastMessage.find(L"jump host") != std::wstring::npos,
                  "it is not connected: the proxy would be skipped");
        }
        g_plugin.DeleteFileW(L"\\it-both");
        DeleteFileW((local + L"both.ini").c_str());

        g_plugin.DeleteFileW(L"\\it-proxied");
        DeleteFileW((local + L"proxied.ini").c_str());

        // A folder of sessions named with a trailing separator, as TC does
        // before copying a file into it, is listed, not connected to.
        Check(g_plugin.PutFileW((local + L"in.ini").c_str(), L"\\it-fold\\s1.ini", 0) == FS_FILE_OK,
              "a session file is copied into a folder of sessions");
        {
            WIN32_FIND_DATAW fd{};
            const HANDLE h = g_plugin.FindFirstW(L"\\it-fold\\", &fd);
            Check(h != INVALID_HANDLE_VALUE, "the folder lists with a trailing separator");
            if (h != INVALID_HANDLE_VALUE)
                g_plugin.FindClose(h);
        }
        g_plugin.DeleteFileW(L"\\it-fold\\s1");

        g_plugin.DeleteFileW(L"\\it-imp2");
        g_plugin.DeleteFileW(L"\\it-victim");
        DeleteFileW((local + L"in.ini").c_str());
        DeleteFileW((local + L"evil.ini").c_str());
        DeleteFileW(out.c_str());
        RemoveDirectoryW(local.c_str());
        Check(g_unexpectedPrompts == 0, "no unexpected prompts");
        std::printf("%d passed, %d failed, %d known\n", g_passed, g_failed, g_known);
        return g_failed == 0 ? 0 : 1;
    }

    bool listed = false;
    ListDir(root, listed);
    if (!Check(listed && g_unexpectedPrompts == 0, "connect and list " + Narrow(remoteBase)))
        return 1;

    if (g_wrongPassphraseFirst)
        Check(g_passphrasePrompts >= 2, "a wrong key passphrase is asked for again (" +
              std::to_string(g_passphrasePrompts) + " prompts)");

    if (mode == L"postcmd") {
        // The command's output reaches the log as whole lines, a Cyrillic
        // word at the end of one included.
        const std::wstring expect = EnvString(L"SFTP_IT_POSTCMD_EXPECT");
        bool found = false;
        for (const auto& line : g_logLines) {
            std::wstring t = line;
            while (!t.empty() && (t.back() == L'\r' || t.back() == L'\n' || t.back() == L' '))
                t.pop_back();
            if (!expect.empty() && t.size() >= expect.size() &&
                t.compare(t.size() - expect.size(), expect.size(), expect) == 0)
                found = true;
        }
        Check(found, "the post-login command's output is in the log, whole (" + Narrow(expect) + ")");
    }
    if (!Check(g_plugin.MkDirW(dir.c_str()) == TRUE, "create the run directory"))
        return 1;

    // F7 on a folder that is already there: TC shows nothing of its own, so
    // the plugin says so. The same folder made while TC creates a copied
    // tree is no news and says nothing.
    if (!phpMode) {
        const int before = g_messages;
        g_plugin.StatusInfoW(root.c_str(), FS_STATUS_START, FS_STATUS_OP_MKDIR);
        const BOOL again = g_plugin.MkDirW(dir.c_str());
        g_plugin.StatusInfoW(root.c_str(), FS_STATUS_END, FS_STATUS_OP_MKDIR);
        Check(!again && g_messages == before + 1 && g_lastMessage.find(L"already exists") != std::wstring::npos,
              "F7 on an existing folder says it exists");
        const BOOL inCopy = g_plugin.MkDirW(dir.c_str());
        Check(!inCopy && g_messages == before + 1, "the same outside F7 says nothing");
        // A folder the server refuses: /usr is readable, not writable.
        const std::wstring denied = L"\\" + session + L"\\usr\\" + runName;
        g_plugin.StatusInfoW(root.c_str(), FS_STATUS_START, FS_STATUS_OP_MKDIR);
        const BOOL refused = g_plugin.MkDirW(denied.c_str());
        g_plugin.StatusInfoW(root.c_str(), FS_STATUS_END, FS_STATUS_OP_MKDIR);
        Check(!refused && g_messages == before + 2 && g_lastMessage.find(L"could not be created") != std::wstring::npos,
              "F7 refused by the server says it was not created");
    }

    const std::wstring local = NewTempDir(L"src");
    const std::wstring back = NewTempDir(L"dst");

    struct Sample { std::wstring name; std::string content; };
    std::vector<Sample> samples = {
        {L"random.bin", RandomBytes(3000017, 1)},
        {L"empty.dat", std::string()},
        {L"zażółć gęślą jaźń.txt", "Polish name\n"},
        {L"unicode ✓ данные.txt", "outside the ANSI code page\n"},
        {L"it's a ; $(x) & `y` [z].bin", RandomBytes(70000, 2)},
    };

    std::map<std::wstring, std::string> expectedHash;
    for (const auto& s : samples) {
        WriteFileBytes(local + s.name, s.content);
        expectedHash[s.name] = Sha256File(local + s.name);
        const int rc = g_plugin.PutFileW((local + s.name).c_str(), (dir + L"\\" + s.name).c_str(), 0);
        Check(rc == FS_FILE_OK, "upload " + Narrow(s.name) + " (rc=" + std::to_string(rc) + ")");
    }

    {
        const int rc = g_plugin.PutFileW((local + samples[0].name).c_str(), (dir + L"\\" + samples[0].name).c_str(), 0);
        Check(rc == FS_FILE_EXISTS || rc == FS_FILE_EXISTSRESUMEALLOWED,
              "a second upload without overwrite reports the existing file (rc=" + std::to_string(rc) + ")");
    }

    bool ok = false;
    auto entries = ListDir(dir, ok);
    Check(ok, "list the run directory");
    for (const auto& s : samples) {
        const auto it = entries.find(s.name);
        Check(it != entries.end() && it->second.size == s.content.size(),
              "listing shows " + Narrow(s.name) + " with " + std::to_string(s.content.size()) + " bytes");
    }

    // Checksums on the server (Synchronize directories by content): SHA-256
    // from the server's own tool, read without blocking. None over the
    // persistent shell only, nor over PHP Agent.
    {
        const int mask = g_plugin.ServerSupportsChecksumsW((dir + L"\\" + samples[0].name).c_str());
        const bool expected = !phpMode && mode != L"shell" && mode != L"shell-noisy";
        Check(mask == (expected ? FS_CHK_SHA256 : 0),
              "server checksums offered: " + std::to_string(mask));
        // Polls the way Total Commander does until the hash is ready.
        const auto checksumOf = [&](const std::wstring& path, std::string& out) {
            HANDLE h = g_plugin.StartFileChecksumW(FS_CHK_SHA256, path.c_str());
            if (!h)
                return -100;
            std::array<char, 200> buf{};
            int rc = FS_CHK_ERR_BUSY;
            for (int i = 0; i < 6000 && rc == FS_CHK_ERR_BUSY; ++i) {
                rc = g_plugin.GetFileChecksumResultW(TRUE, h, path.c_str(), buf.data(), static_cast<int>(buf.size()));
                if (rc == FS_CHK_ERR_BUSY)
                    Sleep(10);
            }
            out = buf.data();
            return rc;
        };
        if (expected) {
            // Text modes may change a .txt on the way up; binaries never.
            for (const auto& s : samples) {
                if (textChecks && s.name.ends_with(L".txt"))
                    continue;
                const std::wstring& name = s.name;
                std::string hash;
                const int rc = checksumOf(dir + L"\\" + name, hash);
                Check(rc == 0 && hash == expectedHash[name],
                      "server SHA-256 of " + Narrow(name) + " (rc=" + std::to_string(rc) + ", " + hash + ")");
            }
            std::string none;
            Check(checksumOf(dir + L"\\no such file", none) != 0, "no checksum for a file that is not there");

            const std::wstring path = dir + L"\\" + samples[0].name;
            HANDLE h = g_plugin.StartFileChecksumW(FS_CHK_SHA256, path.c_str());
            std::array<char, 200> buf{};
            Check(h != nullptr, "a checksum starts");
            g_plugin.GetFileChecksumResultW(FALSE, h, path.c_str(), buf.data(), static_cast<int>(buf.size()));
            Check(g_plugin.GetFileChecksumResultW(TRUE, h, path.c_str(), buf.data(), static_cast<int>(buf.size())) == FS_CHK_ERR_FAIL,
                  "a dropped checksum's handle is not accepted again");
        }
    }

    for (const auto& s : samples) {
        std::wstring target = back + s.name;
        RemoteInfoStruct ri = InfoFor(dir, s.name);
        const int rc = g_plugin.GetFileW((dir + L"\\" + s.name).c_str(), target.data(), FS_COPYFLAGS_OVERWRITE, &ri);
        Check(rc == FS_FILE_OK && Sha256File(target) == expectedHash[s.name],
              "download " + Narrow(s.name) + " is byte-identical (rc=" + std::to_string(rc) + ")");
    }

    {
        const int rc = g_plugin.RenMovFileW((dir + L"\\random.bin").c_str(), (dir + L"\\renamed.bin").c_str(), TRUE, FALSE, nullptr);
        entries = ListDir(dir, ok);
        Check(rc == FS_FILE_OK && entries.count(L"renamed.bin") && !entries.count(L"random.bin"),
              "rename random.bin to renamed.bin (rc=" + std::to_string(rc) + ")");
    }

    {
        const std::string full = RandomBytes(2000003, 3);
        WriteFileBytes(local + L"resume.bin", full.substr(0, 700001));
        g_plugin.PutFileW((local + L"resume.bin").c_str(), (dir + L"\\resume.bin").c_str(), 0);
        WriteFileBytes(local + L"resume.bin", full);
        const int rc = g_plugin.PutFileW((local + L"resume.bin").c_str(), (dir + L"\\resume.bin").c_str(), FS_COPYFLAGS_RESUME);
        if (rc == FS_FILE_NOTSUPPORTED) {
            Check(true, "resumed upload not offered in this mode");
        } else {
            std::wstring target = back + L"resume.bin";
            RemoteInfoStruct ri = InfoFor(dir, L"resume.bin");
            const int get = g_plugin.GetFileW((dir + L"\\resume.bin").c_str(), target.data(), FS_COPYFLAGS_OVERWRITE, &ri);
            Check(rc == FS_FILE_OK && get == FS_FILE_OK && Sha256File(target) == Sha256File(local + L"resume.bin"),
                  "resumed upload completes a partial file (rc=" + std::to_string(rc) + ")");

            // The other way: a partial local copy is continued from its end.
            WriteFileBytes(target, full.substr(0, 900001));
            const int resumed = g_plugin.GetFileW((dir + L"\\resume.bin").c_str(), target.data(), FS_COPYFLAGS_RESUME, &ri);
            if (resumed == FS_FILE_NOTSUPPORTED)
                Check(true, "resumed download not offered in this mode");
            else
                Check(resumed == FS_FILE_OK && Sha256File(target) == Sha256File(local + L"resume.bin"),
                      "resumed download completes a partial local file (rc=" + std::to_string(resumed) + ")");
        }
    }

    {
        // F6 onto an existing file: refused without overwrite, and with it the
        // target holds the source and the source is gone.
        WriteFileBytes(local + L"f6-src.bin", RandomBytes(40000, 5));
        WriteFileBytes(local + L"f6-dst.bin", RandomBytes(30000, 6));
        g_plugin.PutFileW((local + L"f6-src.bin").c_str(), (dir + L"\\f6-src.bin").c_str(), 0);
        g_plugin.PutFileW((local + L"f6-dst.bin").c_str(), (dir + L"\\f6-dst.bin").c_str(), 0);
        RemoteInfoStruct ri = InfoFor(dir, L"f6-src.bin");
        const int refused = g_plugin.RenMovFileW((dir + L"\\f6-src.bin").c_str(), (dir + L"\\f6-dst.bin").c_str(), TRUE, FALSE, &ri);
        // The PHP agent answers an existing target with HTTP 409, which the
        // client reports as a write error with a message of its own (open in
        // TODO).
        const std::string asks = "a move onto an existing file asks first (rc=" + std::to_string(refused) + ")";
        if (phpMode)
            Known(refused == FS_FILE_EXISTS, asks);
        else
            Check(refused == FS_FILE_EXISTS, asks);
        const int moved = g_plugin.RenMovFileW((dir + L"\\f6-src.bin").c_str(), (dir + L"\\f6-dst.bin").c_str(), TRUE, TRUE, &ri);
        entries = ListDir(dir, ok);
        std::wstring target = back + L"f6-dst.bin";
        RemoteInfoStruct dri = InfoFor(dir, L"f6-dst.bin");
        const int get = g_plugin.GetFileW((dir + L"\\f6-dst.bin").c_str(), target.data(), FS_COPYFLAGS_OVERWRITE, &dri);
        Check(moved == FS_FILE_OK && !entries.count(L"f6-src.bin") && get == FS_FILE_OK &&
              Sha256File(target) == Sha256File(local + L"f6-src.bin"),
              "a move with overwrite replaces the target and removes the source (rc=" + std::to_string(moved) + ")");
    }

    {
        // A time set on a remote file is what the listing shows. Whole minutes,
        // a few days back: an `ls` listing shows no seconds, and no time at
        // all for a date half a year old.
        SYSTEMTIME st{};
        GetSystemTime(&st);
        FILETIME ft{};
        SystemTimeToFileTime(&st, &ft);
        ULARGE_INTEGER t{};
        t.LowPart = ft.dwLowDateTime;
        t.HighPart = ft.dwHighDateTime;
        constexpr ULONGLONG kMinute = 60ULL * 10000000ULL;
        t.QuadPart = (t.QuadPart - 3ULL * 24 * 60 * kMinute) / kMinute * kMinute;
        ft.dwLowDateTime = t.LowPart;
        ft.dwHighDateTime = t.HighPart;
        const BOOL set = g_plugin.SetTimeW((dir + L"\\f6-dst.bin").c_str(), nullptr, nullptr, &ft);
        entries = ListDir(dir, ok);
        const auto it = entries.find(L"f6-dst.bin");
        ULARGE_INTEGER got{};
        if (it != entries.end()) {
            got.LowPart = it->second.mtime.dwLowDateTime;
            got.HighPart = it->second.mtime.dwHighDateTime;
        }
        const long long diffSeconds = (static_cast<long long>(got.QuadPart) - static_cast<long long>(t.QuadPart)) / 10000000LL;
        const std::string listedBack = "a modification time set is listed back (set=" +
              std::to_string(set) + ", listed " + std::to_string(diffSeconds) + " s off)";
        // The PHP agent has no request that sets a time (open in TODO).
        if (phpMode)
            Known(set && got.QuadPart == t.QuadPart, listedBack);
        else
            Check(set && got.QuadPart == t.QuadPart, listedBack);
    }

    if (!phpMode) {
        // A command's exit status is the verb's result; its output goes to
        // the log.
        std::wstring target = dir;
        const size_t logBefore = g_logLines.size();
        const int okRc = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote echo it-quote-marker");
        bool logged = false;
        {
            std::lock_guard<std::mutex> lock(g_logMutex);
            for (size_t i = logBefore; i < g_logLines.size(); ++i)
                logged = logged || g_logLines[i].find(L"it-quote-marker") != std::wstring::npos;
        }
        Check(okRc == FS_EXEC_OK && logged, "a command that succeeds is reported so, with its output in the log");
        target = dir;
        const int failRc = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote false");
        Check(failRc == FS_EXEC_ERROR, "a command that fails is reported as an error");
        if (mode == L"shell" || mode == L"shell-noisy") {
            // On the persistent shell a command may be silent for longer than
            // a service command is waited for (a `cp` of a large file).
            target = dir;
            const size_t slowBefore = g_logLines.size();
            const int slowRc = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote sleep 12 && echo it-slow-marker");
            bool slowLogged = false;
            {
                std::lock_guard<std::mutex> lock(g_logMutex);
                for (size_t i = slowBefore; i < g_logLines.size(); ++i)
                    slowLogged = slowLogged || g_logLines[i].find(L"it-slow-marker") != std::wstring::npos;
            }
            Check(slowRc == FS_EXEC_OK && slowLogged, "a command silent for longer than 10 s still succeeds");

            // Each command runs in a subshell of the shell, as over an exec
            // channel in a shell of its own.
            target = dir;
            g_plugin.ExecuteFileW(nullptr, target.data(), L"quote umask 0777");
            const size_t umaskBefore = g_logLines.size();
            target = dir;
            const int umaskRc = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote umask");
            std::wstring umaskShown;
            {
                std::lock_guard<std::mutex> lock(g_logMutex);
                for (size_t i = umaskBefore; i < g_logLines.size(); ++i) {
                    std::wstring t = g_logLines[i];
                    while (!t.empty() && (t.back() == L'\r' || t.back() == L'\n' || t.back() == L' '))
                        t.pop_back();
                    if (t.size() == 4 && t.find_first_not_of(L"01234567") == std::wstring::npos)
                        umaskShown = t;
                }
            }
            Check(umaskRc == FS_EXEC_OK && !umaskShown.empty() && umaskShown != L"0777",
                  "a command's umask does not reach the next one (" + Narrow(umaskShown) + ")");

            target = dir;
            const int exitRc = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote exit 3");
            const size_t afterBefore = g_logLines.size();
            target = dir;
            const int afterRc = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote echo it-after-exit");
            bool afterLogged = false;
            {
                std::lock_guard<std::mutex> lock(g_logMutex);
                for (size_t i = afterBefore; i < g_logLines.size(); ++i)
                    afterLogged = afterLogged || g_logLines[i].find(L"it-after-exit") != std::wstring::npos;
            }
            Check(exitRc == FS_EXEC_ERROR && afterRc == FS_EXEC_OK && afterLogged,
                  "`exit` in a command ends only that command");
        }
        if (mode == L"sftp" || mode == L"shell" || mode == L"shell-noisy") {
            // The connection dies while a command runs (its sshd is killed):
            // the command fails at once rather than waiting on a dead socket,
            // and the next one connects again. Over an exec channel (sftp)
            // and on the persistent shell.
            target = dir;
            const ULONGLONG dropStart = GetTickCount64();
            const int dropRc = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote kill -9 $PPID");
            const ULONGLONG dropSeconds = (GetTickCount64() - dropStart) / 1000;
            target = dir;
            const int againRc = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote echo it-after-drop");
            Check(dropRc == FS_EXEC_ERROR && dropSeconds < 15,
                  "a connection lost during a command fails it, in " + std::to_string(dropSeconds) + " s");
            // The next command finds the connection dead, connects again
            // and runs on the new connection.
            Check(againRc == FS_EXEC_OK, "the next command runs on a new connection");
        }
        if (mode == L"scponly" || mode == L"shell") {
            // The connection dies and the next step is a transfer, with no
            // listing in between: the transfer finds the connection dead,
            // connects again and copies the file. An upload, then a download.
            const std::string payload = RandomBytes(50000, 11);
            WriteFileBytes(local + L"drop-up.bin", payload);
            target = dir;
            g_plugin.ExecuteFileW(nullptr, target.data(), L"quote kill -9 $PPID");
            const ULONGLONG putStart = GetTickCount64();
            const int putRc = g_plugin.PutFileW((local + L"drop-up.bin").c_str(), (dir + L"\\drop.bin").c_str(),
                                                FS_COPYFLAGS_OVERWRITE);
            const ULONGLONG putSeconds = (GetTickCount64() - putStart) / 1000;
            Check(putRc == FS_FILE_OK && putSeconds < 15,
                  "an upload after a lost connection connects again, in " + std::to_string(putSeconds) + " s");

            RemoteInfoStruct ri = InfoFor(dir, L"drop.bin");
            const std::wstring down = local + L"drop-down.bin";
            DeleteFileW(down.c_str());
            target = dir;
            g_plugin.ExecuteFileW(nullptr, target.data(), L"quote kill -9 $PPID");
            const ULONGLONG getStart = GetTickCount64();
            const int getRc = g_plugin.GetFileW((dir + L"\\drop.bin").c_str(), const_cast<LPWSTR>(down.c_str()), 0, &ri);
            const ULONGLONG getSeconds = (GetTickCount64() - getStart) / 1000;
            Check(getRc == FS_FILE_OK && getSeconds < 15 && Sha256File(down) == Sha256File(local + L"drop-up.bin"),
                  "a download after a lost connection connects again, in " + std::to_string(getSeconds) + " s");
            g_plugin.DeleteFileW((dir + L"\\drop.bin").c_str());
        }
        if (mode == L"sftp-openssl") {
            // The checksums above matched with sha256sum out of reach, so
            // openssl made them: the plugin knows no third tool.
            target = dir;
            const int noSum = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote command -v sha256sum");
            target = dir;
            const int haveSsl = g_plugin.ExecuteFileW(nullptr, target.data(), L"quote command -v openssl");
            Check(noSum == FS_EXEC_ERROR && haveSsl == FS_EXEC_OK,
                  "this user has openssl and no sha256sum");
        }
    }

    {
        // Names with control characters reach the server as names, or not at
        // all: never as part of a command, which would leave other files.
        const auto before = ListDir(dir, ok);
        const wchar_t* ctl[] = { L"ctl\x1B[31m.txt", L"ctl\tname.txt", L"ctl\x15.txt" };
        WriteFileBytes(local + L"ctl.txt", "control\n");
        std::vector<std::wstring> stored;
        for (const wchar_t* n : ctl) {
            if (g_plugin.PutFileW((local + L"ctl.txt").c_str(), (dir + L"\\" + n).c_str(), 0) == FS_FILE_OK)
                stored.push_back(n);
        }
        const auto after = ListDir(dir, ok);
        bool exact = ok;
        for (const auto& e : after) {
            if (before.count(e.first))
                continue;
            if (std::find(stored.begin(), stored.end(), e.first) == stored.end())
                exact = false;
        }
        for (const auto& n : stored)
            exact = exact && after.count(n) == 1;
        Check(exact, "names with control characters are stored as they are or refused (" +
                     std::to_string(stored.size()) + " stored)");
    }

    if (!phpMode) {
        std::wstring target = dir + L"\\renamed.bin";
        const int rc = g_plugin.ExecuteFileW(nullptr, target.data(), L"chmod 640");
        entries = ListDir(dir, ok);
        const auto it = entries.find(L"renamed.bin");
        const DWORD mode = it != entries.end() ? (it->second.unixMode & 0777) : 0;
        char octal[8];
        std::snprintf(octal, sizeof(octal), "%03lo", static_cast<unsigned long>(mode));
        Check(rc == FS_EXEC_OK && mode == 0640, std::string("chmod 640 is reported back as ") + octal);
    }

    {
        // A missing directory is an error, an empty one an empty listing.
        bool listedMissing = true;
        ListDir(dir + L"\\no-such-dir", listedMissing);
        Check(!listedMissing, "listing a missing directory fails");
        const std::wstring emptyDir = dir + L"\\empty-dir";
        bool listedEmpty = false;
        const bool made = g_plugin.MkDirW(emptyDir.c_str()) == TRUE;
        const auto emptyEntries = ListDir(emptyDir, listedEmpty);
        Check(made && listedEmpty && emptyEntries.empty(), "an empty directory lists as empty");
        Check(g_plugin.RemoveDirW(emptyDir.c_str()) == TRUE, "remove the empty directory");
    }

    if (!phpMode) {
        // A file the server refuses to read: the download fails and leaves
        // no local file, and a local file it was to overwrite stays intact.
        // The shell paths learn of the refusal only after the download has
        // started, so they write to a file beside the target and replace it
        // only at the end.
        const std::wstring name = L"unreadable.bin";
        WriteFileBytes(local + name, RandomBytes(5000, 4));
        g_plugin.PutFileW((local + name).c_str(), (dir + L"\\" + name).c_str(), 0);
        std::wstring remote = dir + L"\\" + name;
        const int chmod = g_plugin.ExecuteFileW(nullptr, remote.data(), L"chmod 000");
        Check(chmod == FS_EXEC_OK, "chmod 000 on " + Narrow(name));

        std::wstring target = back + name;
        DeleteFileW(target.c_str());
        RemoteInfoStruct ri = InfoFor(dir, name);
        const int messagesBefore = g_messages;
        int rc = g_plugin.GetFileW(remote.c_str(), target.data(), 0, &ri);
        const std::string fresh = "download of an unreadable file fails, no local file left (rc=" + std::to_string(rc) + ")";
        Check(rc != FS_FILE_OK && !LocalExists(target), fresh);

        WriteFileBytes(target, "previous local copy");
        const std::string keepHash = Sha256File(target);
        rc = g_plugin.GetFileW(remote.c_str(), target.data(), FS_COPYFLAGS_OVERWRITE, &ri);
        const std::string over = "overwrite from an unreadable file keeps the local copy (rc=" + std::to_string(rc) + ")";
        Check(rc != FS_FILE_OK && Sha256File(target) == keepHash, over);
        // Total Commander reports the failed download itself; the plugin
        // adds no dialog of its own, least of all one blaming scp.
        Check(g_messages == messagesBefore, "no extra message box for an unreadable file");
        DeleteFileW(target.c_str());
        g_plugin.ExecuteFileW(nullptr, remote.data(), L"chmod 644");
    }

    if (textChecks) {
        // CRLF pairs straddle every chunk boundary the transfer code uses.
        std::string crlf;
        while (crlf.size() < 1500000)
            crlf += "line of text " + std::to_string(crlf.size()) + "\r\n";
        std::string lf;
        for (char c : crlf)
            if (c != '\r') lf += c;
        WriteFileBytes(local + L"text.txt", crlf);
        // Total Commander selects the transfer mode through this verb.
        std::wstring modeTarget = dir;
        g_plugin.ExecuteFileW(nullptr, modeTarget.data(), L"mode A");
        const int up = g_plugin.PutFileW((local + L"text.txt").c_str(), (dir + L"\\text.txt").c_str(), 0);
        entries = ListDir(dir, ok);
        const auto it = entries.find(L"text.txt");
        Check(up == FS_FILE_OK && it != entries.end() && it->second.size == lf.size(),
              "text upload stores LF line ends (" + std::to_string(lf.size()) + " bytes)");
        std::wstring target = back + L"text.txt";
        RemoteInfoStruct ri = InfoFor(dir, L"text.txt");
        const int get = g_plugin.GetFileW((dir + L"\\text.txt").c_str(), target.data(), FS_COPYFLAGS_OVERWRITE, &ri);
        Check(get == FS_FILE_OK && Sha256File(target) == Sha256File(local + L"text.txt"),
              "text download restores CRLF line ends");

        // Copied to another session (same server and folder, also with Unix
        // line ends) the file arrives byte for byte: the copy goes through a
        // local temporary file, and converting only one of its two legs
        // would add a CR to every line.
        if (mode == L"text") {
            const std::wstring copyTarget = L"\\it-copy-target" + remoteBase + L"\\" + runName + L"\\copied.txt";
            RemoteInfoStruct cri = InfoFor(dir, L"text.txt");
            const int copied = g_plugin.RenMovFileW((dir + L"\\text.txt").c_str(), copyTarget.c_str(), FALSE, FALSE, &cri);
            entries = ListDir(dir, ok);
            const auto c = entries.find(L"copied.txt");
            Check(copied == FS_FILE_OK && c != entries.end() && c->second.size == lf.size(),
                  "a text file copied to another session keeps its bytes");
            g_plugin.Disconnect("\\it-copy-target");
        }
        g_plugin.ExecuteFileW(nullptr, modeTarget.data(), L"mode I");
    }

    if (mode == L"nosub") {
        const std::wstring restart = EnvString(L"SFTP_IT_RESTART_CMD");
        if (!restart.empty()) {
            // The server goes away under the open session; the next request
            // has to reconnect, and on this server only the server command
            // can start SFTP.
            const int rc = _wsystem(restart.c_str());
            Check(rc == 0, "restart the server (rc=" + std::to_string(rc) + ")");
            bool again = false;
            for (int attempt = 0; attempt < 3 && !again; ++attempt) {
                if (attempt)
                    Sleep(2000);
                ListDir(dir, again);
            }
            Check(again, "after a server restart the session reconnects through the server command");
        }
    }

    if (mode == L"sftp") {
        // Two background transfers on the session, overlapping the way TC
        // runs them: each opens its own connection at START and closes it
        // at END. The first to end must not close the other's connection
        // (still in use) or the panel's (still open).
        HANDLE aListed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE bListed = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        HANDLE aEnded = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        bool okA = false, okB1 = false, okB2 = false;
        std::thread a([&] {
            g_plugin.StatusInfoW(dir.c_str(), FS_STATUS_START, FS_STATUS_OP_GET_MULTI_THREAD);
            ListDir(dir, okA);
            SetEvent(aListed);
            WaitForSingleObject(bListed, 60000);
            g_plugin.StatusInfoW(dir.c_str(), FS_STATUS_END, FS_STATUS_OP_GET_MULTI_THREAD);
            SetEvent(aEnded);
        });
        std::thread b([&] {
            WaitForSingleObject(aListed, 60000);
            g_plugin.StatusInfoW(dir.c_str(), FS_STATUS_START, FS_STATUS_OP_GET_MULTI_THREAD);
            ListDir(dir, okB1);
            SetEvent(bListed);
            WaitForSingleObject(aEnded, 60000);
            const int connects = CountConnects();
            ListDir(dir, okB2);
            okB2 = okB2 && CountConnects() == connects;
            g_plugin.StatusInfoW(dir.c_str(), FS_STATUS_END, FS_STATUS_OP_GET_MULTI_THREAD);
        });
        a.join();
        b.join();
        CloseHandle(aListed);
        CloseHandle(bListed);
        CloseHandle(aEnded);
        Check(okA && okB1, "two background transfers list the directory");
        Check(okB2, "a background transfer keeps its connection when another one ends (no reconnect)");
        const int connectsBefore = CountConnects();
        bool okMain = false;
        ListDir(dir, okMain);
        Check(okMain && CountConnects() == connectsBefore,
              "the panel's connection survives background transfers ending (no reconnect)");
    }

    {
        // Names the listing has to give back exactly: spaces at either end,
        // two in the middle, an arrow in a name that is not a link, and a
        // byte that is not UTF-8 ("café" in cp1252: U+DCE9 stands for 0xE9).
        // They are deleted with the rest below, by these names.
        const std::wstring namesDir = NewTempDir(L"names");
        WriteFileBytes(namesDir + L"n.txt", "name\n");
        const wchar_t* odd[] = { L" lead", L"trail ", L"a  b", L"x -> y", L"caf\xDCE9" };
        bool uploaded = true;
        for (const wchar_t* n : odd) {
            std::wstring remote = dir + L"\\" + n;
            uploaded = g_plugin.PutFileW((namesDir + L"n.txt").c_str(), remote.c_str(), 0) == FS_FILE_OK && uploaded;
        }
        const auto listed = ListDir(dir, ok);
        bool exact = ok;
        for (const wchar_t* n : odd) {
            if (listed.count(n) == 1)
                continue;
            exact = false;
            std::string units;
            for (const wchar_t* p = n; *p; ++p) {
                char hex[8];
                std::snprintf(hex, sizeof(hex), "%04X ", static_cast<unsigned>(*p));
                units += hex;
            }
            std::printf("      not listed: %s\n", units.c_str());
        }
        if (!exact) {
            for (const auto& e : listed) {
                std::string units;
                for (wchar_t c : e.first) {
                    char hex[8];
                    std::snprintf(hex, sizeof(hex), "%04X ", static_cast<unsigned>(c));
                    units += hex;
                }
                std::printf("      listed: %s\n", units.c_str());
            }
        }
        // The PHP agent trims the whole path, which drops a trailing space of
        // the last name, and carries names as UTF-8 only, so a byte that is
        // not UTF-8 comes back as U+FFFD (open in TODO).
        if (phpMode)
            Known(uploaded && exact, "names with edge spaces and arrows are listed exactly");
        else
            Check(uploaded && exact, "names with edge spaces and arrows are listed exactly");

        // Names Windows would not store as they are: a device name sends the
        // data nowhere, a trailing dot is dropped. They land under a name of
        // the same length instead.
        bool saved = true;
        for (const auto& [remoteName, localName] : { std::pair{ L"nul", L"nu_" }, std::pair{ L"end.", L"end_" } }) {
            const std::wstring remote = dir + L"\\" + remoteName;
            std::wstring local = namesDir + remoteName;
            local.resize(local.size() + 1);
            saved = g_plugin.PutFileW((namesDir + L"n.txt").c_str(), remote.c_str(), 0) == FS_FILE_OK && saved;
            RemoteInfoStruct ri = InfoFor(dir, remoteName);
            saved = g_plugin.GetFileW(remote.c_str(), local.data(), FS_COPYFLAGS_OVERWRITE, &ri) == FS_FILE_OK &&
                    LocalExists(namesDir + localName) && saved;
            DeleteFileW((namesDir + localName).c_str());
        }
        Check(saved, "a remote name Windows cannot store is saved under one it can");
        DeleteFileW((namesDir + L"n.txt").c_str());
        RemoveDirectoryW(namesDir.c_str());
    }

    // Cleanup: only what this run created.
    entries = ListDir(dir, ok);
    for (const auto& e : entries)
        Check(g_plugin.DeleteFileW((dir + L"\\" + e.first).c_str()) == TRUE, "delete " + Narrow(e.first));
    Check(g_plugin.RemoveDirW(dir.c_str()) == TRUE, "remove the run directory");
    auto rootEntries = ListDir(root, ok);
    Check(ok && !rootEntries.count(runName), "the run directory is gone");

    const std::string sessionRoot = "\\" + Narrow(session);
    g_plugin.Disconnect(sessionRoot.c_str());
    Check(g_unexpectedPrompts == 0, "no unexpected prompts");

    std::printf("%d passed, %d failed, %d known\n", g_passed, g_failed, g_known);
    return g_failed == 0 ? 0 : 1;
}
