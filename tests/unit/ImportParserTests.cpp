#include "Test.h"
#include "global.h"
#include "SftpClient.h"
#include "ImportIoUtil.h"
#include "IExternalSessionSource.h"
#include "OpenSshAdapter.h"
#include "FileZillaAdapter.h"
#include "KittyAdapter.h"
#include "PuttyAdapter.h"
#include "SecureCrtAdapter.h"
#include "SuperPuttyAdapter.h"

#include <windows.h>
#include <algorithm>
#include <array>
#include <cstring>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace {

// A fresh folder in the temporary folder, removed with what is in it when
// the test ends.
struct TempDir {
    std::string path;
    explicit TempDir(const char* tag)
    {
        std::array<char, MAX_PATH> dir{};
        GetTempPathA(static_cast<DWORD>(dir.size()), dir.data());
        path = std::string(dir.data()) + "sftpplug-unit-" + tag + "-" + std::to_string(GetCurrentProcessId());
        Remove(path);
        CreateDirectoryA(path.c_str(), nullptr);
    }
    ~TempDir() { Remove(path); }
    std::string File(const std::string& name, const std::string& bytes) const
    {
        const std::string p = path + "\\" + name;
        std::ofstream out(p, std::ios::binary | std::ios::trunc);
        out.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
        return p;
    }
    std::string Dir(const std::string& name) const
    {
        const std::string p = path + "\\" + name;
        CreateDirectoryA(p.c_str(), nullptr);
        return p;
    }
    static void Remove(const std::string& dir)
    {
        WIN32_FIND_DATAA fd{};
        HANDLE h = FindFirstFileA((dir + "\\*").c_str(), &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                const std::string name = fd.cFileName;
                if (name == "." || name == "..")
                    continue;
                const std::string p = dir + "\\" + name;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                    Remove(p);
                else
                    DeleteFileA(p.c_str());
            } while (FindNextFileA(h, &fd));
            FindClose(h);
        }
        RemoveDirectoryA(dir.c_str());
    }
};

std::vector<std::string> Names(const sftp::EnumerationResult& r)
{
    std::vector<std::string> names;
    for (const auto& e : r.sessions)
        names.push_back(e.displayName);
    return names;
}

bool Has(const std::vector<std::string>& names, const char* name)
{
    return std::find(names.begin(), names.end(), name) != names.end();
}

struct Loaded {
    bool ok = false;
    tConnectSettings settings;
    sftp::SessionDependency dependency;
};

void Load(sftp::IExternalSessionSource& source, const std::string& origin, const char* name, Loaded& out)
{
    sftp::ExternalSessionEntry entry;
    entry.displayName = name;
    entry.sourceOrigin = origin;
    out.ok = source.LoadSettings(entry, &out.settings, &out.dependency);
}

} // namespace

TEST_CASE("import: server and port composed, IPv6 in brackets")
{
    CHECK_EQ(sftp::ComposeServer("host", 22), std::string("host"));
    CHECK_EQ(sftp::ComposeServer("host", 0), std::string("host"));
    CHECK_EQ(sftp::ComposeServer("host", 2222), std::string("host:2222"));
    CHECK_EQ(sftp::ComposeServer("fe80::1", 2222), std::string("[fe80::1]:2222"));
    CHECK_EQ(sftp::ComposeServer("fe80::1", 22), std::string("fe80::1"));
    CHECK_EQ(sftp::ComposeServer("[fe80::1]", 2222), std::string("[fe80::1]:2222"));
    CHECK_EQ(sftp::ComposeServer("", 2222), std::string(""));
}

TEST_CASE("import: code page names")
{
    int utf8 = -1, cp = -1;
    CHECK(sftp::ParseLineCodePage("UTF-8", utf8, cp));
    CHECK(utf8 == 1 && cp == 0);
    CHECK(sftp::ParseLineCodePage(" utf8 ", utf8, cp));
    CHECK(utf8 == 1);
    CHECK(sftp::ParseLineCodePage("CP65001", utf8, cp));
    CHECK(utf8 == 1 && cp == 0);
    CHECK(sftp::ParseLineCodePage("KOI8-R", utf8, cp));
    CHECK(utf8 == 0 && cp == 20866);
    CHECK(sftp::ParseLineCodePage("KOI8-U", utf8, cp));
    CHECK(cp == 21866);
    CHECK(sftp::ParseLineCodePage("ISO-8859-2", utf8, cp));
    CHECK(cp == 28592);
    CHECK(sftp::ParseLineCodePage("ISO-8859-15", utf8, cp));
    CHECK(cp == 28605);
    CHECK(sftp::ParseLineCodePage("CP1251", utf8, cp));
    CHECK(cp == 1251);
    CHECK(sftp::ParseLineCodePage("Windows-1250", utf8, cp));
    CHECK(cp == 1250);
    CHECK(sftp::ParseLineCodePage("WIN-1252", utf8, cp));
    CHECK(cp == 1252);
    CHECK(sftp::ParseLineCodePage("866", utf8, cp));
    CHECK(cp == 866);
    CHECK(!sftp::ParseLineCodePage("", utf8, cp));
    CHECK(!sftp::ParseLineCodePage("Use font encoding", utf8, cp));
    CHECK(!sftp::ParseLineCodePage("CP12x", utf8, cp));
}

TEST_CASE("import: PuTTY name encoding round trip")
{
    CHECK_EQ(sftp::PuttyUrlEncode("my server"), std::string("my%20server"));
    CHECK_EQ(sftp::PuttyUrlEncode(".hidden"), std::string("%2Ehidden"));
    CHECK_EQ(sftp::PuttyUrlEncode("a.b(c)@d"), std::string("a.b(c)@d"));
    CHECK_EQ(sftp::PuttyUrlEncode("50%*?\\"), std::string("50%25%2A%3F%5C"));
    CHECK_EQ(sftp::PuttyUrlDecode("my%20server"), std::string("my server"));
    CHECK_EQ(sftp::PuttyUrlDecode("100%"), std::string("100%"));
    CHECK_EQ(sftp::PuttyUrlDecode("%zz%4"), std::string("%zz%4"));
    std::string all;
    for (int i = 1; i < 256; ++i)
        all.push_back(static_cast<char>(i));
    CHECK_BYTES(sftp::PuttyUrlDecode(sftp::PuttyUrlEncode(all)), all);
}

TEST_CASE("import: a session file name stays below its folder")
{
    CHECK(sftp::IsNameBelowRoot("web"));
    CHECK(sftp::IsNameBelowRoot("folder/web"));
    CHECK(sftp::IsNameBelowRoot("folder\\web"));
    CHECK(sftp::IsNameBelowRoot("..web"));
    CHECK(sftp::IsNameBelowRoot("a/...b"));
    CHECK(!sftp::IsNameBelowRoot(""));
    CHECK(!sftp::IsNameBelowRoot(".."));
    CHECK(!sftp::IsNameBelowRoot("../web"));
    CHECK(!sftp::IsNameBelowRoot("a/../../web"));
    CHECK(!sftp::IsNameBelowRoot("a\\..\\web"));
    CHECK(!sftp::IsNameBelowRoot("a/.."));
    CHECK(!sftp::IsNameBelowRoot("\\web"));
    CHECK(!sftp::IsNameBelowRoot("/web"));
    CHECK(!sftp::IsNameBelowRoot("C:web"));
    CHECK(!sftp::IsNameBelowRoot("C:\\Windows\\web"));
}

TEST_CASE("openssh: hosts listed once, patterns left out")
{
    TempDir dir("openssh-list");
    const std::string config = dir.File("config",
        "Host *\n"
        "  ServerAliveInterval 30\n"
        "Host web web.lan\n"
        "  HostName 10.0.0.5\n"
        "Host db?  !bad Web\n"
        "  Port 2222\n");
    sftp::OpenSshAdapter adapter;
    const auto names = Names(adapter.EnumerateCustomPath(config));
    CHECK_EQ(names.size(), size_t(2));
    CHECK(Has(names, "web"));
    CHECK(Has(names, "web.lan"));
}

TEST_CASE("openssh: first value wins, Include and Match apply")
{
    TempDir dir("openssh-resolve");
    const std::string inc = dir.File("extra.conf",
        "Host web\n"
        "  User fromInclude\n"
        "  Port 2200\n");
    const std::string config = dir.File("config",
        "Host web\n"
        "  HostName 10.0.0.5\n"
        "  Include " + inc + "\n"
        "Match host 10.0.0.5\n"
        "  IdentityFile C:\\keys\\matched\n"
        "Host web\n"
        "  HostName ignored.example\n"
        "  User ignored\n");
    sftp::OpenSshAdapter adapter;
    Loaded l;
    Load(adapter, config, "web", l);
    CHECK(l.ok);
    CHECK_EQ(l.settings.server, std::string("10.0.0.5:2200"));
    CHECK_EQ(l.settings.user, std::string("fromInclude"));
    CHECK_EQ(l.settings.privkeyfile, std::string("C:\\keys\\matched"));
    CHECK(!l.dependency.blocks());
}

TEST_CASE("openssh: an Include in a block that does not apply brings nothing")
{
    TempDir dir("openssh-inactive");
    const std::string inc = dir.File("other.conf",
        "Host *\n"
        "  User leaked\n");
    const std::string config = dir.File("config",
        "Host other\n"
        "  Include " + inc + "\n"
        "Host web\n"
        "  HostName web.example\n"
        "  User right\n");
    sftp::OpenSshAdapter adapter;
    Loaded l;
    Load(adapter, config, "web", l);
    CHECK(l.ok);
    CHECK_EQ(l.settings.user, std::string("right"));
}

TEST_CASE("openssh: an Include that includes itself stops")
{
    TempDir dir("openssh-loop");
    const std::string config = dir.path + "\\config";
    dir.File("config",
        "Include " + config + "\n"
        "Host web\n"
        "  HostName web.example\n");
    sftp::OpenSshAdapter adapter;
    Loaded l;
    Load(adapter, config, "web", l);
    CHECK(l.ok);
    CHECK_EQ(l.settings.server, std::string("web.example"));
}

TEST_CASE("openssh: a route in a Match that cannot be told is refused")
{
    TempDir dir("openssh-match");
    const std::string config = dir.File("config",
        "Match exec \"test -f /x\"\n"
        "  ProxyJump bastion\n"
        "Host web\n"
        "  HostName web.example\n");
    sftp::OpenSshAdapter adapter;
    Loaded l;
    Load(adapter, config, "web", l);
    CHECK(l.ok);
    CHECK(l.dependency.blocks());
    CHECK(l.dependency.kind == sftp::SessionDependency::Kind::Bastion);
}

TEST_CASE("openssh: one ProxyJump hop becomes the jump host")
{
    TempDir dir("openssh-jump");
    const std::string config = dir.File("config",
        "Host bastion\n"
        "  HostName jump.example\n"
        "  User jumper\n"
        "  Port 2022\n"
        "Host web\n"
        "  HostName web.example\n"
        "  ProxyJump bastion\n"
        "Host chain\n"
        "  ProxyJump a,b\n"
        "Host cmd\n"
        "  ProxyCommand nc %h %p\n");
    sftp::OpenSshAdapter adapter;
    Loaded l;
    Load(adapter, config, "web", l);
    CHECK(l.ok);
    CHECK(!l.dependency.blocks());
    CHECK(l.settings.use_jump_host);
    CHECK_EQ(l.settings.jump_host, std::string("jump.example"));
    CHECK_EQ(l.settings.jump_user, std::string("jumper"));
    CHECK_EQ(int(l.settings.jump_port), 2022);

    Loaded chain;
    Load(adapter, config, "chain", chain);
    CHECK(chain.dependency.blocks());
    Loaded cmd;
    Load(adapter, config, "cmd", cmd);
    CHECK(cmd.dependency.blocks());
}

TEST_CASE("filezilla: sites with one name stay apart, other protocols are left out")
{
    TempDir dir("filezilla");
    const std::string xml = dir.File("sitemanager.xml",
        "\xEF\xBB\xBF<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
        "<FileZilla3><Servers>\n"
        "<Server><Host>one.example</Host><Port>22</Port><Protocol>1</Protocol><Name>web</Name></Server>\n"
        "<Server><Host>two.example</Host><Port>2222</Port><Protocol>1</Protocol><Name>Web</Name></Server>\n"
        "<Server><Host>three.example</Host><Protocol>1</Protocol><Name>web (2)</Name></Server>\n"
        "<Server><Host>ftp.example</Host><Protocol>0</Protocol><Name>ftp</Name></Server>\n"
        "<Folder>Team<Server><Host>fe80::1</Host><Port>2200</Port><Protocol>1</Protocol>"
        "<User>me</User><Name>v6 &amp; more</Name></Server></Folder>\n"
        "</Servers></FileZilla3>\n");
    sftp::FileZillaAdapter adapter;
    const auto names = Names(adapter.EnumerateCustomPath(xml));
    CHECK_EQ(names.size(), size_t(4));
    CHECK(Has(names, "web"));
    CHECK(Has(names, "Web (2)"));
    CHECK(Has(names, "web (2) (2)"));
    CHECK(Has(names, "Team/v6 & more"));
    CHECK(!Has(names, "ftp"));

    Loaded second;
    Load(adapter, xml, "Web (2)", second);
    CHECK(second.ok);
    CHECK_EQ(second.settings.server, std::string("two.example:2222"));

    Loaded v6;
    Load(adapter, xml, "Team/v6 & more", v6);
    CHECK(v6.ok);
    CHECK_EQ(v6.settings.server, std::string("[fe80::1]:2200"));
    CHECK_EQ(v6.settings.user, std::string("me"));
}

TEST_CASE("kitty: session files read, templates and other protocols left out")
{
    TempDir dir("kitty");
    const std::string sessions = dir.Dir("Sessions");
    dir.File("Sessions\\my%20web",
        "HostName\\web.example\\\r\n"
        "PortNumber\\2222\\\r\n"
        "Protocol\\ssh\\\r\n"
        "UserName\\deploy\\\r\n"
        "LineCodePage\\KOI8-R\\\r\n"
        "TryAgent\\0\\\r\n"
        "PublicKeyFile\\C:%5Ckeys%5Cid.ppk\\\r\n");
    dir.File("Sessions\\telnet",
        "HostName\\old.example\\\r\n"
        "Protocol\\telnet\\\r\n");
    dir.File("Sessions\\Default%20Settings",
        "HostName\\\\\r\n"
        "Protocol\\ssh\\\r\n");
    sftp::KittyAdapter adapter;
    const auto names = Names(adapter.EnumerateCustomPath(dir.path));
    CHECK_EQ(names.size(), size_t(1));
    CHECK(Has(names, "my web"));

    Loaded l;
    Load(adapter, dir.path, "my web", l);
    CHECK(l.ok);
    CHECK_EQ(l.settings.server, std::string("web.example:2222"));
    CHECK_EQ(l.settings.user, std::string("deploy"));
    CHECK_EQ(l.settings.privkeyfile, std::string("C:\\keys\\id.ppk"));
    CHECK_EQ(l.settings.codepage, 20866);
    CHECK(!l.settings.useagent);
    CHECK(l.settings.password.empty());
    (void)sessions;
}

TEST_CASE("superputty: SSH sessions are listed by their id, the rest left out")
{
    TempDir dir("superputty");
    const std::string xml = dir.File("Sessions.XML",
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"
        "<ArrayOfSessionData xmlns:xsd=\"http://www.w3.org/2001/XMLSchema\">\n"
        "  <SessionData SessionId=\"Team/web\" SessionName=\"web\" Host=\"web.example\" Port=\"2222\" "
        "Proto=\"SSH\" PuttySession=\"Default Settings\" Username=\"me\" />\n"
        "  <SessionData SessionId=\"desk\" Host=\"desk.example\" Port=\"3389\" Proto=\"RDP\" />\n"
        "  <SessionData SessionId=\"nohost\" Host=\"\" Port=\"22\" Proto=\"SSH\" />\n"
        "  <SessionData SessionId=\"more\" Host=\"x\" Proto=\"SSH\" CollectionLocation=\"other.xml\" />\n"
        "  <SessionData SessionId=\"../out\" Host=\"y\" Proto=\"SSH\" />\n"
        "  <SessionData SessionId=\"a &amp; b\" Host=\"z.example\" Port=\"22\" Proto=\"SSH\" />\n"
        "</ArrayOfSessionData>\n");
    sftp::SuperPuttyAdapter adapter;
    const auto names = Names(adapter.EnumerateCustomPath(xml));
    CHECK_EQ(names.size(), size_t(2));
    CHECK(Has(names, "Team/web"));
    CHECK(Has(names, "a & b"));

    const std::string other = dir.File("other.XML", "<FileZilla3></FileZilla3>");
    CHECK(adapter.EnumerateCustomPath(other).status == sftp::EnumerationStatus::Unreachable);
}

TEST_CASE("superputty: a collection brings the sessions of its file, under its id")
{
    TempDir dir("superputty-col");
    dir.Dir("sub");
    const std::string abs = dir.File("abs.xml",
        "<ArrayOfSessionData>\n"
        "  <SessionData SessionId=\"x\" Host=\"x.example\" Proto=\"SSH\" />\n"
        "</ArrayOfSessionData>\n");
    std::string absUrl = "file:///" + abs;
    for (char& c : absUrl)
        if (c == '\\') c = '/';
    const std::string xml = dir.File("Sessions.XML",
        "<ArrayOfSessionData>\n"
        "  <SessionData SessionId=\"local\" Host=\"a.example\" Proto=\"SSH\" />\n"
        "  <SessionData SessionId=\"ops\" CollectionID=\"/Ops/\" CollectionLocation=\"sub\\ops.xml\" />\n"
        "  <SessionData SessionId=\"web\" CollectionID=\"web\" CollectionLocation=\"https://example.com/s.xml\" />\n"
        "  <SessionData SessionId=\"abs\" CollectionID=\"abs\" CollectionLocation=\"" + absUrl + "\" />\n"
        "</ArrayOfSessionData>\n");
    dir.File("sub\\ops.xml",
        "<ArrayOfSessionData>\n"
        "  <SessionData SessionId=\"/db\" Host=\"db.example\" Port=\"2200\" Proto=\"SSH\" />\n"
        "  <SessionData SessionId=\"loop\" CollectionID=\"loop\" CollectionLocation=\"..\\Sessions.XML\" />\n"
        "  <SessionData SessionId=\"more\" CollectionID=\"more\" CollectionLocation=\"more.xml\" />\n"
        "</ArrayOfSessionData>\n");
    const std::string more = dir.File("sub\\more.xml",
        "<ArrayOfSessionData>\n"
        "  <SessionData SessionId=\"cache\" Host=\"cache.example\" Port=\"2201\" Proto=\"SSH\" />\n"
        "</ArrayOfSessionData>\n");

    sftp::SuperPuttyAdapter adapter;
    auto names = Names(adapter.EnumerateCustomPath(xml));
    CHECK_EQ(names.size(), size_t(4));
    CHECK(Has(names, "local"));
    CHECK(Has(names, "Ops/db"));
    CHECK(Has(names, "Ops/more/cache"));
    CHECK(Has(names, "abs/x"));

    Loaded l;
    Load(adapter, xml, "Ops/more/cache", l);
    CHECK(l.ok);
    CHECK_EQ(l.settings.server, std::string("cache.example:2201"));

    // An edit of a collection file is a change of the source.
    const std::string before = adapter.CustomPathStamp(xml);
    dir.File("sub\\more.xml",
        "<ArrayOfSessionData>\n"
        "  <SessionData SessionId=\"cache\" Host=\"cache.example\" Proto=\"SSH\" />\n"
        "  <SessionData SessionId=\"queue\" Host=\"queue.example\" Proto=\"SSH\" />\n"
        "</ArrayOfSessionData>\n");
    HANDLE h = CreateFileA(more.c_str(), FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    CHECK(h != INVALID_HANDLE_VALUE);
    FILETIME old{ 0x12345678u, 0x01D00000u };
    SetFileTime(h, nullptr, nullptr, &old);
    CloseHandle(h);
    CHECK(adapter.CustomPathStamp(xml) != before);
    names = Names(adapter.EnumerateCustomPath(xml));
    CHECK_EQ(names.size(), size_t(5));
    CHECK(Has(names, "Ops/more/queue"));
}

TEST_CASE("registry sessions: listed by protocol, loaded, values read")
{
    // A key of the test's own, under the same layout as PuTTY's and KiTTY's.
    const std::string base = "Software\\sftpplug-unit-" + std::to_string(GetCurrentProcessId());
    const std::string root = base + "\\Sessions";
    // Removed however the test ends, so no key is left in the user's registry.
    struct Cleanup {
        const std::string& key;
        ~Cleanup()
        {
            HKEY h = nullptr;
            if (RegOpenKeyExA(HKEY_CURRENT_USER, key.c_str(), 0,
                              DELETE | KEY_ENUMERATE_SUB_KEYS | KEY_QUERY_VALUE | KEY_SET_VALUE,
                              &h) == ERROR_SUCCESS) {
                RegDeleteTreeA(h, nullptr);
                RegCloseKey(h);
            }
            RegDeleteKeyA(HKEY_CURRENT_USER, key.c_str());
        }
    };
    std::optional<Cleanup> cleanup(Cleanup{ base });
    auto put = [&](const char* session, const char* name, const char* value) {
        HKEY key = nullptr;
        RegCreateKeyExA(HKEY_CURRENT_USER, (root + "\\" + session).c_str(), 0, nullptr, 0,
                        KEY_WRITE, nullptr, &key, nullptr);
        RegSetValueExA(key, name, 0, REG_SZ, reinterpret_cast<const BYTE*>(value),
                       static_cast<DWORD>(std::strlen(value) + 1));
        RegCloseKey(key);
    };
    put("my%20web", "HostName", "web.example");
    put("my%20web", "Protocol", "ssh");
    put("my%20web", "UserName", "deploy");
    put("my%20web", "Password", "opaque");
    put("plain", "HostName", "plain.example");
    put("old", "HostName", "old.example");
    put("old", "Protocol", "telnet");
    put("Default%20Settings", "UserName", "nobody");
    put("nohost", "Protocol", "ssh");

    const auto all = Names(sftp::PuttyAdapter::EnumerateRegistry(root.c_str(), "standard"));
    CHECK_EQ(all.size(), size_t(4));
    CHECK(Has(all, "my web"));
    CHECK(Has(all, "old"));

    tConnectSettings s;
    sftp::SessionDependency dep;
    CHECK(sftp::PuttyAdapter::LoadRegistrySession(root.c_str(), "my web", &s, &dep));
    CHECK_EQ(s.server, std::string("web.example"));
    CHECK_EQ(s.user, std::string("deploy"));
    tConnectSettings none;
    CHECK(!sftp::PuttyAdapter::LoadRegistrySession(root.c_str(), "nohost", &none, &dep));
    tConnectSettings telnet;
    CHECK(!sftp::PuttyAdapter::LoadRegistrySession(root.c_str(), "old", &telnet, &dep));
    tConnectSettings noProtocol;
    CHECK(sftp::PuttyAdapter::LoadRegistrySession(root.c_str(), "plain", &noProtocol, &dep));
    tConnectSettings tmpl;
    CHECK(sftp::PuttyAdapter::LoadTemplate(root.c_str(), "nohost", &tmpl, &dep));

    std::string value;
    CHECK(sftp::PuttyAdapter::ReadRegistryValue(root.c_str(), "my web", "Password", value));
    CHECK_EQ(value, std::string("opaque"));
    CHECK(!sftp::PuttyAdapter::ReadRegistryValue(root.c_str(), "plain", "Password", value));

    cleanup.reset();
    CHECK_EQ(int(sftp::PuttyAdapter::EnumerateRegistry(root.c_str(), "standard").status),
             int(sftp::EnumerationStatus::Unreachable));
}

TEST_CASE("putty: a .reg export lists SSH sessions only")
{
    TempDir dir("putty-reg");
    const std::string reg = dir.File("putty.reg",
        "Windows Registry Editor Version 5.00\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\web]\r\n"
        "\"HostName\"=\"web.example\"\r\n"
        "\"Protocol\"=\"ssh\"\r\n"
        "\"PortNumber\"=dword:000008ae\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\old]\r\n"
        "\"HostName\"=\"old.example\"\r\n"
        "\"Protocol\"=\"telnet\"\r\n\r\n"
        "[HKEY_CURRENT_USER\\Software\\SimonTatham\\PuTTY\\Sessions\\plain]\r\n"
        "\"HostName\"=\"plain.example\"\r\n");
    sftp::PuttyAdapter adapter;
    const auto names = Names(adapter.EnumerateCustomPath(reg));
    CHECK_EQ(names.size(), size_t(3));

    Loaded web, old, plain;
    Load(adapter, reg, "web", web);
    CHECK(web.ok);
    CHECK_EQ(web.settings.server, std::string("web.example:2222"));
    Load(adapter, reg, "old", old);
    CHECK(!old.ok);
    Load(adapter, reg, "plain", plain);
    CHECK(plain.ok);
}

TEST_CASE("kitty: a template needs neither host nor SSH")
{
    TempDir dir("kitty-template");
    dir.File("base",
        "Protocol\\telnet\\\r\n"
        "UserName\\deploy\\\r\n"
        "TryAgent\\0\\\r\n"
        "PublicKeyFile\\C:%5Ckeys%5Cid.ppk\\\r\n");
    tConnectSettings s;
    sftp::SessionDependency dep;
    CHECK(sftp::KittyAdapter::LoadTemplate(dir.path, "base", false, &s, &dep));
    CHECK(s.server.empty());
    CHECK_EQ(s.user, std::string("deploy"));
    CHECK_EQ(s.privkeyfile, std::string("C:\\keys\\id.ppk"));
    CHECK(!s.useagent);
    tConnectSettings none;
    CHECK(!sftp::KittyAdapter::LoadTemplate(dir.path, "missing", false, &none, &dep));
}

TEST_CASE("superputty: arguments set port, user, key and password; a route refuses")
{
    sftp::SuperPuttyArgs args;
    args.port = 22;
    CHECK(sftp::ParseSuperPuttyArgs("-P 2200 -l \"admin user\" -i \"C:\keys\my key.ppk\" -pw s3cret -X", args));
    CHECK_EQ(args.port, 2200ul);
    CHECK_EQ(args.user, std::string("admin user"));
    CHECK_EQ(args.keyFile, std::string("C:\keys\my key.ppk"));
    CHECK(args.hasPassword);
    CHECK_EQ(args.password, std::string("s3cret"));
    CHECK(sftp::ParseSuperPuttyArgs("-noagent -P 2300", args));
    CHECK_EQ(args.agent, 0);
    CHECK_EQ(args.port, 2300ul);

    sftp::SuperPuttyArgs jump;
    CHECK(!sftp::ParseSuperPuttyArgs("-l me -J bastion.example", jump));
    CHECK_EQ(jump.refusedArg, std::string("-J"));
    CHECK(!sftp::ParseSuperPuttyArgs("-P 1", jump));

    sftp::SuperPuttyArgs proxy;
    CHECK(!sftp::ParseSuperPuttyArgs("-proxycmd \"nc %host %port\"", proxy));
    CHECK_EQ(proxy.refusedArg, std::string("-proxycmd"));
}
