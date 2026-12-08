#include "global.h"
#include "TerminalText.h"
#include <windows.h>
#include <array>
#include <string>
#include <string_view>
#include <cctype>
#include "SftpClient.h"
#include "PluginEntryPoints.h"
#include "SftpInternal.h"
#include "IniFile.h"
#include "res/resource.h"

static void ToUpperInPlace(char* s) noexcept
{
    for (; *s; ++s)
        *s = (char)std::toupper((unsigned char)*s);
}

static void SaveAutoDetectResult(pConnectSettings cs, const char* key, int value)
{
    if (cs->DisplayName != s_quickconnect)
        IniWriteString(cs->DisplayName.c_str(), key, value ? "1" : "0", cs->IniFileName.c_str());
}

// Servers that name files in UTF-8 whatever the locale says: Windows ones
// (names are UTF-16 there) and SFTP servers of their own. Matched anywhere in
// the server's identification string, in any case.
static bool IsUtf8ServerBanner(const char* banner)
{
    if (!banner || !banner[0])
        return false;
    std::string upper(banner);
    ToUpperInPlace(upper.data());
    static constexpr const char* kUtf8Servers[] = {
        "FOR_WINDOWS", "WIN32-OPENSSH", "BITVISE", "FLOWSSH", "REBEX",
        "FILEZILLA", "SFTPGO", "CRUSHFTP", "WINGFTP", "COREFTP",
        "COMPLETEFTP", "CERBERUS", "PARAMIKO", "ASYNCSSH", "SSHD-CORE", "RUSSH",
    };
    for (const char* name : kUtf8Servers)
        if (upper.find(name) != std::string::npos)
            return true;
    return false;
}

// A locale names UTF-8 as "UTF-8", "utf8" (en_US.utf8) or "UTF_8", in any case.
static bool NamesUtf8(const char* upperText) noexcept
{
    return strstr(upperText, "UTF-8") || strstr(upperText, "UTF8") || strstr(upperText, "UTF_8");
}

// A locale that names a single-byte or a legacy multi-byte charset.
static bool NamesLegacyCharset(const char* upperText) noexcept
{
    static constexpr const char* kLegacyCharsets[] = {
        "ISO-8859", "ISO8859", "KOI8",
        "CP125", "CP866", "CP850", "CP437", "CP852", "WINDOWS-125",
        "EUC-", "EUCJP", "EUCKR", "EUCCN", "SHIFT_JIS", "SJIS",
        "GBK", "GB2312", "GB18030", "BIG5",
        "IBM8", "IBM4", "LATIN", "TIS-620", "TIS620", "PT154", "ARMSCII", "VISCII",
    };
    for (const char* name : kLegacyCharsets)
        if (strstr(upperText, name))
            return true;
    return false;
}

int SftpSessionDetectUtf8(pConnectSettings ConnectSettings)
{
    if (ConnectSettings->session && IsUtf8ServerBanner(ConnectSettings->session->bannerGet())) {
        SFTP_LOG("CONN", "UTF-8 detection: the server's banner names a UTF-8 server");
        SaveAutoDetectResult(ConnectSettings, "utf8", AUTODETECT_ON);
        return AUTODETECT_ON;
    }

    std::array<char, 8192> reply{};
    // Only a locale that names a legacy charset keeps the Windows codepage.
    // One that names none (C, POSIX, no variable at all, a shell such as
    // cmd.exe that does not expand them, busybox without `locale`) says
    // nothing about the names: UTF-8 is what other clients write there,
    // where the Windows codepage would leave names nothing on the server
    // can read.
    int hr = AUTODETECT_ON;

    reply[0] = 0;
    if (SftpQuoteCommand2(ConnectSettings, nullptr, "echo $LC_ALL $LC_CTYPE $LANG", reply.data(), reply.size()-1, 3000, 8000) == 0) {
        ToUpperInPlace(reply.data());
        if (NamesUtf8(reply.data())) {
            hr = AUTODETECT_ON;
        } else if (NamesLegacyCharset(reply.data())) {
            hr = AUTODETECT_OFF;
        } else {
            reply[0] = 0;
            if (SftpQuoteCommand2(ConnectSettings, nullptr, "locale", reply.data(), reply.size()-1, 3000, 8000) == 0) {
                ToUpperInPlace(reply.data());
                if (!NamesUtf8(reply.data()) && NamesLegacyCharset(reply.data()))
                    hr = AUTODETECT_OFF;
            }
        }
    } else {
        // No command runs at all: an SFTP-only account (internal-sftp). The
        // server says nothing about its names, and UTF-8 is what SFTP servers
        // use in practice. Nothing was found out, so nothing is saved: the
        // next connection asks again.
        SFTP_LOG("CONN", "UTF-8 detection: no shell, UTF-8 assumed for this connection");
        return AUTODETECT_ON;
    }
    SaveAutoDetectResult(ConnectSettings, "utf8", hr);
    return hr;
}

int SftpSessionDetectLineBreaks(pConnectSettings ConnectSettings)
{
    std::array<char, 8192> reply{};
    int hr = 0;

    reply[0] = 0;
    if (SftpQuoteCommand2(ConnectSettings, nullptr, "echo $OSTYPE", reply.data(), reply.size()-1, 3000, 8000) == 0) {
        ToUpperInPlace(reply.data());
        if (strstr(reply.data(), "LINUX") || strstr(reply.data(), "UNIX") || strstr(reply.data(), "AIX")) {
            hr = AUTODETECT_ON;
        } else {
            global_detectcrlf = -1;
            reply[0] = 0;
            if (SftpQuoteCommand2(ConnectSettings, nullptr, "ls -l", reply.data(), reply.size()-1, 3000, 8000) == 0) {
                if (global_detectcrlf == 0)
                    hr = 1;
            }
        }
    }
    SaveAutoDetectResult(ConnectSettings, "unixlinebreaks", hr);
    return hr;
}

namespace {

// Shows one chunk of the command's output as a status line, without terminal
// control sequences (colours, titles) and the surrounding whitespace. Bytes
// above 0x7F belong to UTF-8 text and stay.
void ShowCommandOutput(std::string_view raw)
{
    const std::string plain = terminal_text::StripControls(raw);
    std::string_view text = plain;
    const auto isSpace = [](char c) { return static_cast<unsigned char>(c) <= ' '; };
    while (!text.empty() && isSpace(text.front()))
        text.remove_prefix(1);
    while (!text.empty() && isSpace(text.back()))
        text.remove_suffix(1);
    if (!text.empty())
        ShowStatus(std::string(text).c_str());
}

// Runs the profile's post-login command as an exec request on its own
// channel. Modes 0 and 1 show its output until it ends (mode 0 then also
// closes the channel); mode 2 does not wait for it.
void SendUserCommand(pConnectSettings ConnectSettings, LPCSTR progressText, int progress, int* ploop, SYSTICKS* plasttime)
{
    auto channel = ConnectChannel(ConnectSettings->session.get(), ConnectSettings->sock);
    SftpLogLastError("ConnectChannel: ", ConnectSettings->session->lastErrno());
    if (!channel)
        return;

    if (ConnectSettings->sendcommandmode <= 1) {
        if (SendChannelCommand(ConnectSettings->session.get(), channel.get(),
                               ConnectSettings->connectsendcommand.c_str(), ConnectSettings->sock)) {
            // Shown until it ends: waits on the socket while it is quiet, and
            // can be cancelled from the progress dialog.
            std::array<char, 1024> chunk{};
            while (!channel->eof()) {
                if (ProgressLoop(progressText, progress, progress + 10, ploop, plasttime))
                    break;
                const auto errLen = channel->readStderr(chunk.data(), chunk.size());
                if (errLen > 0)
                    ShowCommandOutput({ chunk.data(), static_cast<size_t>(errLen) });
                if (channel->eof())
                    break;
                const auto outLen = channel->read(chunk.data(), chunk.size());
                if (outLen > 0)
                    ShowCommandOutput({ chunk.data(), static_cast<size_t>(outLen) });
                else if (errLen <= 0)
                    WaitForSshIo(ConnectSettings);
            }
        }
        if (ConnectSettings->sendcommandmode == 0)
            DisconnectShell(channel.get());
        return;
    }

    // Started without waiting for it; starting it is bounded like any other
    // request, and can be cancelled.
    const SYSTICKS start = get_sys_ticks();
    for (;;) {
        int rc = channel->exec(ConnectSettings->connectsendcommand.c_str());
        if (rc >= 0)
            break;
        if (rc == -1)
            rc = ConnectSettings->session->lastErrno();
        if (rc != LIBSSH2_ERROR_EAGAIN || EscapePressed())
            break;
        if (get_ticks_between(start) > SSH_AUTH_STAGE_TIMEOUT_MS) {
            SFTP_LOG("CONN", "post-login command did not start in time");
            break;
        }
        WaitForSshIo(ConnectSettings);
    }
}

} // namespace

void RunPostAuthAutoDetect(pConnectSettings ConnectSettings)
{
    SFTP_LOG("CONN", "Post-auth init start: scponly=%d scpfordata=%d utf8=%d unixlinebreaks=%d large=%d",
             ConnectSettings->scponly ? 1 : 0,
             ConnectSettings->scpfordata ? 1 : 0,
             ConnectSettings->utf8names,
             ConnectSettings->unixlinebreaks,
             ConnectSettings->scpserver64bit);

    // Shell-only sessions skip the other probes, but not this one: every
    // file name they send goes through the shell in this encoding, and
    // leaving it undecided would mean the Windows codepage, unreadable on
    // the server.
    if (ConnectSettings->utf8names == AUTODETECT_PENDING) {
        ShowStatusId(IDS_LOG_DETECT_UTF8, nullptr, true);
        ConnectSettings->codepage = 0;
        ConnectSettings->utf8names = AUTODETECT_OFF;
        int rc = SftpSessionDetectUtf8(ConnectSettings);
        ConnectSettings->utf8names = (rc == AUTODETECT_ON) ? AUTODETECT_ON : AUTODETECT_OFF;
    }
    if (ConnectSettings->scponly)
        return;
    if (ConnectSettings->unixlinebreaks == AUTODETECT_PENDING) {
        ShowStatusId(IDS_LOG_DETECT_LINEBREAK, nullptr, true);
        ConnectSettings->unixlinebreaks = AUTODETECT_OFF;
        int rc = SftpSessionDetectLineBreaks(ConnectSettings);
        ConnectSettings->unixlinebreaks = (rc == AUTODETECT_ON) ? AUTODETECT_ON : AUTODETECT_OFF;
    }
}

void RunPostAuthUserCommand(pConnectSettings ConnectSettings, LPCSTR progressText, int progress, int* loop, SYSTICKS* lasttime)
{
    if (ConnectSettings->scponly || ConnectSettings->connectsendcommand.empty())
        return;

    ShowStatusId(IDS_LOG_USER_COMMAND, nullptr, true);
    ShowStatus(ConnectSettings->connectsendcommand.c_str());
    SendUserCommand(ConnectSettings, progressText, progress, loop, lasttime);

    static constexpr int kPostCommandPollIterations = 10;
    static constexpr int kPostCommandPollSleepMs = 100;
    for (int wait = 0; wait < kPostCommandPollIterations && !EscapePressed(); wait++) {
        ProgressLoop(progressText, progress, progress + 5, loop, lasttime);
        Sleep(kPostCommandPollSleepMs);
    }
}

void ResolveScpLargeFileProbe(pConnectSettings ConnectSettings)
{
    if (ConnectSettings->scponly && ConnectSettings->scpserver64bit == AUTODETECT_PENDING) {
        ConnectSettings->scpserver64bit = AUTODETECT_OFF;
        SFTP_LOG("CONN", "SCP-only: forcing largefilesupport=0, skipping 'which scp' probe");
        if (ConnectSettings->DisplayName != s_quickconnect)
            IniWriteString(ConnectSettings->DisplayName.c_str(), "largefilesupport", "0", ConnectSettings->IniFileName.c_str());
        return;
    }

    if (!(ConnectSettings->scpfordata && ConnectSettings->scpserver64bit == AUTODETECT_PENDING))
        return;

    ConnectSettings->scpserver64bit = AUTODETECT_OFF;
    SFTP_LOG("CONN", "SCP data mode: probing scp binary architecture");
    std::array<char, 8192> reply{};
    reply[0] = 0;
    if (SftpQuoteCommand2(ConnectSettings, nullptr, "file `which scp`", reply.data(), reply.size()-1) == 0) {
        ToUpperInPlace(reply.data());
        if (strstr(reply.data(), "64-BIT")) {
            ShowStatusId(IDS_LOG_SCP64, nullptr, true);
            ConnectSettings->scpserver64bit = 1;
        }
    }
    if (ConnectSettings->DisplayName != s_quickconnect)
        IniWriteString(ConnectSettings->DisplayName.c_str(), "largefilesupport",
                       ConnectSettings->scpserver64bit ? "1" : "0",
                       ConnectSettings->IniFileName.c_str());
}
