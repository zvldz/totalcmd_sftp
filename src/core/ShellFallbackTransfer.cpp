#include "global.h"
#include <windows.h>
#include <array>
#include <memory>
#include <string>
#include <vector>
#include <stdint.h>
#include <stdio.h>
#include <span>
#include "SftpClient.h"
#include "PluginEntryPoints.h"
#include "SftpInternal.h"
#include "TransferUtils.h"
#include "ScpTransfer.h"
#include "ScpTransferInternal.h"
#include "TextConversion.h"
#include "res/resource.h"

// An upload carries its data inside the command line, and the shell reads
// that line through a terminal, which holds at most 4095 bytes of one line.
// A shell that takes base64 spread over lines inside one quoted word gets
// 48 KiB per command in lines of 76 characters; any other gets one line of
// 1 KiB (1368 characters plus the command around them).
static constexpr size_t SHELL_DD_UPLOAD_CHUNK_BYTES  = 1024;
static constexpr size_t SHELL_DD_UPLOAD_LARGE_CHUNK  = 48 * 1024;
static constexpr size_t SHELL_B64_LINE_CHARS         = 76;
static constexpr size_t SHELL_DD_DOWNLOAD_BLOCK      = 65536;

#define SHELL_DD_LOG(fmt, ...) SFTP_LOG("SHELL_DD", fmt, ##__VA_ARGS__)

// ---- minimal base64 helpers (no external dependency) ----
static constexpr std::string_view kB64Chars =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static std::string ShellB64Encode(std::span<const uint8_t> data)
{
    std::string out;
    const size_t len = data.size();
    out.reserve(((len + 2) / 3) * 4 + 1);
    for (size_t i = 0; i < len; i += 3) {
        uint32_t b = (uint32_t)data[i] << 16;
        if (i + 1 < len) b |= (uint32_t)data[i + 1] << 8;
        if (i + 2 < len) b |= (uint32_t)data[i + 2];
        out += kB64Chars[(b >> 18) & 0x3F];
        out += kB64Chars[(b >> 12) & 0x3F];
        out += (i + 1 < len) ? kB64Chars[(b >> 6) & 0x3F] : '=';
        out += (i + 2 < len) ? kB64Chars[b & 0x3F]        : '=';
    }
    return out;
}

// Breaks base64 text into lines; `base64 -d` skips the line ends.
static std::string ShellB64WrapLines(const std::string& b64)
{
    std::string out;
    out.reserve(b64.size() + b64.size() / SHELL_B64_LINE_CHARS + 1);
    for (size_t i = 0; i < b64.size(); i += SHELL_B64_LINE_CHARS) {
        if (i)
            out += '\n';
        out.append(b64, i, SHELL_B64_LINE_CHARS);
    }
    return out;
}

static size_t ShellB64Decode(std::string_view in, std::span<uint8_t> out)
{
    // MimeDecode takes (const char*, size_t) and never calls strlen — no copy needed.
    return static_cast<size_t>(MimeDecode(in.data(), in.size(), out.data(), out.size()));
}

// The shell commands address a file by the path they were given. A relative
// path would be looked up inside the login directory.
static std::string ShellNormalizeScpPath(const std::string& path)
{
    return path.empty() ? "." : path;
}

static std::unique_ptr<ISshChannel> OpenShellDdChannel(pConnectSettings cs, const char* where)
{
    if (!cs || !cs->session)
        return {};

    for (int attempt = 0; attempt < 3; ++attempt) {
        auto raw = ConnectChannel(cs->session.get(), cs->sock);
        if (raw)
            return raw;

        SHELL_DD_LOG("%s: ConnectChannel failed (attempt %d/3)", where ? where : "ShellDd", attempt + 1);
        if (attempt == 0) {
            // First retry: give server a small window to close previous channel.
            Sleep(120);
        } else {
            // Next retries: force lightweight reconnect and retry.
            if (!ReconnectSFTPChannelIfNeeded(cs))
                break;
            Sleep(120);
        }
    }
    return {};
}

static const char* ShellTrimLeft(const char* p) noexcept
{
    while (p && *p && static_cast<unsigned char>(*p) <= 0x20)
        ++p;
    return p ? p : "";
}

static bool ShellIsEchoOrPromptLine(const char* line) noexcept
{
    const char* p = ShellTrimLeft(line);
    if (!p[0])
        return false;
    if (_strnicmp(p, "echo ", 5) == 0)
        return true;
    if (strstr(p, "$ echo ") != nullptr)
        return true;
    return false;
}

template <typename LineHandler>
// `outExitCode`, when given, receives what the command answered: the status is
// appended to the end marker, and the marker line is consumed here rather than
// passed on, so a caller has no other way to learn it. Left at -1 when the
// command did not get that far.
// `untimed`: a command the user runs (a `cp` of a large file) may be silent
// for minutes; it is waited for as long as the shell lives, with Total
// Commander's progress dialog to cancel it from.
static bool ShellExecPersistentProcessLines(
    pConnectSettings cs,
    const std::string& payload,
    LineHandler onLine,
    int* outExitCode = nullptr,
    bool untimed = false)
{
    if (outExitCode)
        *outExitCode = -1;

    if (!cs)
        return false;
    if (!EnsureScpShell(cs))
        return false;
    if (!cs->scpShellChannel)
        return false;

    cs->scpShellMsgBuf.clear();
    cs->scpShellErrBuf.clear();

    // Per-command markers keep this command's output apart from prompt noise,
    // echoed commands and late lines of earlier ones on the shared channel.
    if (!ShellCommandIsSafe(payload))
        return false;
    const std::string beginMarker = ShellMarker("__WFX_DD_BEGIN__");
    const std::string endMarker   = ShellMarker("__WFX_DD_END__");
    const size_t endMarkerLen = endMarker.size();

    // The end marker goes out split by an empty string, "__WFX_DD_""END__n":
    // the shell joins it when the command runs, but a terminal that still
    // echoes (a host without `stty`) never shows it whole - so the echo of a
    // command's last line cannot pass for the command having finished.
    std::string fullCmd = "echo \"";
    fullCmd += beginMarker.data();
    fullCmd += "\"; ";
    fullCmd += payload;
    fullCmd += "; echo \"__WFX_DD_\"\"";
    fullCmd += endMarker.data() + strlen("__WFX_DD_");
    fullCmd += "\":$?\n";

    if (!WriteShellCommand(cs, fullCmd, 15000)) {
        CloseScpShell(cs);
        return false;
    }

    // Each line is waited for by ReadChannelLine's own idle and total limits,
    // so a large download of many lines has no overall time limit. An
    // untimed command is read in short steps instead, until the channel or
    // the socket is gone or the user cancels.
    bool gotBeginMarker = false;
    bool gotEndMarker = false;
    std::array<char, 8192> line{};
    constexpr DWORD kUntimedProgressStartMs = 2000;
    const SYSTICKS waitStart = get_sys_ticks();
    int progressLoop = 0;
    SYSTICKS progressTime = waitStart;
    const auto readLine = [&]() -> bool {
        if (!untimed)
            return ReadChannelLine(cs->scpShellChannel.get(), line.data(), line.size() - 1,
                                   cs->scpShellMsgBuf, cs->scpShellErrBuf, cs->sock);
        while (true) {
            bool broken = false;
            if (ReadChannelLine(cs->scpShellChannel.get(), line.data(), line.size() - 1,
                                cs->scpShellMsgBuf, cs->scpShellErrBuf, cs->sock, 1000, 1000, &broken))
                return true;
            if (broken || cs->scpShellChannel->eof() || IsSocketError(cs->sock))
                return false;
            if (get_ticks_between(waitStart) > static_cast<int>(kUntimedProgressStartMs) &&
                ProgressLoop("QUOTE", 0, 100, &progressLoop, &progressTime))
                return false;
        }
    };

    while (readLine())
    {
        StripEscapeSequences(line.data());
        const char* p = ShellTrimLeft(line.data());
        if (!p[0])
            continue;

        // A terminal that still echoes shows the marker first inside the
        // echoed command, then again as the command's output; neither is data.
        if (strstr(p, beginMarker.data()) != nullptr) {
            if (!gotBeginMarker)
                SFTP_LOG("SCP", "Detected BEGIN marker: %s", beginMarker.data());
            gotBeginMarker = true;
            continue;
        }
        if (!gotBeginMarker)
            continue;

        // Prefer exact line-start marker matching, but also accept marker anywhere
        // in the line for shells that inject prompt prefixes.
        if (!ShellIsEchoOrPromptLine(p) && strncmp(p, endMarker.data(), endMarkerLen) == 0) {
            gotEndMarker = true;
            if (outExitCode) {
                const char* colon = strrchr(p, ':');
                if (colon)
                    *outExitCode = atoi(colon + 1);
            }
            break;
        }
        if (const char* at = strstr(p, endMarker.data())) {
            gotEndMarker = true;
            if (outExitCode) {
                const char* colon = strchr(at, ':');
                if (colon)
                    *outExitCode = atoi(colon + 1);
            }
            break;
        }

        if (!onLine(p, strlen(p))) {
            CloseScpShell(cs);
            return false;
        }

        if (EscapePressed()) {
            CloseScpShell(cs);
            return false;
        }
    }
    if (!gotBeginMarker || !gotEndMarker) {
        CloseScpShell(cs);
        return false;
    }
    return true;
}

static bool ShellExecPersistentCollectLines(
    pConnectSettings cs,
    const std::string& payload,
    std::vector<std::string>& outLines,
    int* outExitCode = nullptr,
    bool untimed = false)
{
    outLines.clear();
    return ShellExecPersistentProcessLines(cs, payload,
        [&](const char* p, size_t len) -> bool {
            outLines.emplace_back(p, len);
            return true;
        }, outExitCode, untimed);
}

// A command the user runs: untimed, see ShellExecPersistentProcessLines.
bool ShellRunPersistentCommand(pConnectSettings cs, const std::string& command,
                               std::vector<std::string>& outLines, int* outExitCode)
{
    return ShellExecPersistentCollectLines(cs, command, outLines, outExitCode, true);
}

// ---- helper: get remote file size via "wc -c" ----

static int64_t ShellGetRemoteFileSize(pConnectSettings cs, const std::string& remotePath)
{
    if (!cs || !cs->session)
        return -1;

    const std::string normalizedPath = ShellNormalizeScpPath(remotePath);
    std::string cmd = "wc -c < '" + string_util::ShellQuoteSingle(normalizedPath) + "' 2>/dev/null";

    auto parseOutput = [](const std::vector<std::string>& lines) -> int64_t {
        for (const auto& l : lines) {
            const char* p = l.c_str();
            while (*p == ' ' || *p == '\t') p++;
            if (*p >= '0' && *p <= '9') {
                return _atoi64(p);
            }
        }
        return -1;
    };

    // If shell fallback is forced or base64 fallback is active, use persistent shell
    // to bypass potential blocks on opening new exec channels.
    if (cs->shell_transfer_force || cs->shell_dd_b64only) {
        std::vector<std::string> lines;
        if (ShellExecPersistentCollectLines(cs, cmd, lines)) {
            return parseOutput(lines);
        }
        return -1;
    }

    std::unique_ptr<ISshChannel> ch = OpenShellDdChannel(cs, "ShellGetRemoteFileSize");
    if (!ch) {
        // Fallback to persistent shell if opening an exec channel fails.
        std::vector<std::string> lines;
        if (ShellExecPersistentCollectLines(cs, cmd, lines)) {
            return parseOutput(lines);
        }
        return -1;
    }

    if (!SendExecCommand(cs, ch, cmd.c_str(), true)) {
        DisconnectShell(ch.get());
        return -1;
    }

    std::string msgbuf, errbuf;
    std::array<char, 256> line{};
    int64_t size = -1;
    while (ReadChannelLine(ch.get(), line.data(), line.size() - 1,
                           msgbuf, errbuf, cs->sock)) {
        StripEscapeSequences(line.data());
        const char* p = line.data();
        while (*p == ' ' || *p == '\t') p++;
        if (*p >= '0' && *p <= '9') {
            size = _atoi64(p);
            break;
        }
    }
    DisconnectShell(ch.get());
    return size;
}

// ---- helper: set the modification time via "touch" ----

bool ShellSetRemoteMtime(pConnectSettings cs, const std::string& remotePath, long mtime)
{
    if (!cs || !cs->session || mtime <= 0)
        return false;
    // POSIX `touch -t`, read as UTC: GNU, BSD and BusyBox all take it.
    const time_t t = static_cast<time_t>(mtime);
    tm utc{};
    if (gmtime_s(&utc, &t) != 0)
        return false;
    const std::string stamp = std::format("{:04}{:02}{:02}{:02}{:02}.{:02}", utc.tm_year + 1900,
                                          utc.tm_mon + 1, utc.tm_mday, utc.tm_hour, utc.tm_min, utc.tm_sec);
    const std::string cmd = "TZ=UTC0 touch -m -c -t " + stamp + " '" +
                            string_util::ShellQuoteSingle(ShellNormalizeScpPath(remotePath)) +
                            "' 2>/dev/null; echo $?";
    const auto okFrom = [](const std::vector<std::string>& lines) {
        for (const auto& l : lines) {
            const char* p = l.c_str();
            while (*p == ' ' || *p == '\t') p++;
            if (*p >= '0' && *p <= '9')
                return atoi(p) == 0;
        }
        return false;
    };
    std::vector<std::string> lines;
    if (cs->shell_transfer_force || cs->shell_dd_b64only)
        return ShellExecPersistentCollectLines(cs, cmd, lines) && okFrom(lines);

    std::unique_ptr<ISshChannel> ch = OpenShellDdChannel(cs, "ShellSetRemoteMtime");
    if (!ch)
        return ShellExecPersistentCollectLines(cs, cmd, lines) && okFrom(lines);
    if (!SendExecCommand(cs, ch, cmd.c_str(), true)) {
        DisconnectShell(ch.get());
        return false;
    }
    std::string msgbuf, errbuf;
    std::array<char, 256> line{};
    while (ReadChannelLine(ch.get(), line.data(), line.size() - 1, msgbuf, errbuf, cs->sock)) {
        StripEscapeSequences(line.data());
        lines.emplace_back(line.data());
    }
    DisconnectShell(ch.get());
    return okFrom(lines);
}

// ---- raw binary download: exec "cat file" / "tail -c +N file" ----

static int ShellDdDownloadRaw(
    pConnectSettings cs,
    const std::string& remotePath,
    LPCWSTR remoteNameW,
    HANDLE localfile,
    LPCWSTR localNameW,
    int64_t hintedSize,
    int64_t resumeFrom,
    bool textMode,
    int64_t* outSizeLoaded)
{
    *outSizeLoaded = resumeFrom;

    // Build remote command. "tail -c +N" skips the first N-1 bytes.
    std::string cmd;
    const std::string normalizedPath = ShellNormalizeScpPath(remotePath);
    const std::string quotedPath = string_util::ShellQuoteSingle(normalizedPath);
    if (resumeFrom > 0) {
        char skipBuf[64];
        _snprintf_s(skipBuf, sizeof(skipBuf), _TRUNCATE, "%lld", (long long)(resumeFrom + 1));
        cmd = "tail -c +" + std::string(skipBuf) + " '" + quotedPath + "' 2>/dev/null";
    } else {
        cmd = "cat '" + quotedPath + "' 2>/dev/null";
    }

    std::unique_ptr<ISshChannel> ch = OpenShellDdChannel(cs, "ShellDdDownloadRaw");
    if (!ch)
        return SFTP_FAILED;

    // Sent without EOF: it goes out separately below.
    if (!SendExecCommand(cs, ch, cmd.c_str(), false)) {
        DisconnectShell(ch.get());
        return SFTP_READFAILED;
    }
    // Signal our side is done writing (we never write on a download).
    ch->sendEof();

    std::vector<char> buf(SHELL_DD_DOWNLOAD_BLOCK);
    // Decided and converted by `text` (binary at a NUL in the first bytes).
    text_conversion::DownloadText text(textMode);
    std::vector<char> converted;
    const SYSTICKS starttime = get_sys_ticks();
    SYSTICKS lastIoTime = get_sys_ticks();

    while (true) {
        int rc = (int)ch->read(buf.data(), buf.size());
        if (rc > 0) {
            // The count stays in server bytes, which the size checks use;
            // only what is written to disk is converted.
            converted.clear();
            text.Feed(buf.data(), static_cast<size_t>(rc), converted);
            const char* out = converted.data();
            size_t outLen = converted.size();
            DWORD written = 0;
            if (!WriteFile(localfile, out, (DWORD)outLen, &written, nullptr) || written != (DWORD)outLen) {
                DisconnectShell(ch.get());
                return SFTP_WRITEFAILED;
            }
            *outSizeLoaded += rc;
            lastIoTime = get_sys_ticks();
            int64_t totalForPct = (hintedSize > 0) ? hintedSize : *outSizeLoaded;
            if (UpdatePercentBar(cs, GetPercent(*outSizeLoaded, totalForPct), remoteNameW, localNameW)) {
                DisconnectShell(ch.get());
                return SFTP_ABORT;
            }
        } else if (rc == LIBSSH2_ERROR_EAGAIN) {
            if (EscapePressed()) {
                DisconnectShell(ch.get());
                return SFTP_ABORT;
            }
            if (get_ticks_between(lastIoTime) > (int)SFTP_SCP_READ_IDLE_TIMEOUT_MS) {
                SHELL_DD_LOG("raw download timeout after %lld bytes", (long long)*outSizeLoaded);
                DisconnectShell(ch.get());
                return SFTP_READFAILED;
            }
            WaitForSshIo(cs);
        } else if (rc == 0 || ch->eof()) {
            break; // clean EOF
        } else {
            SHELL_DD_LOG("raw download read error rc=%d", rc);
            DisconnectShell(ch.get());
            return SFTP_READFAILED;
        }
    }
    {
        converted.clear();
        text.Finish(converted);
        DWORD written = 0;
        if (!converted.empty() &&
            (!WriteFile(localfile, converted.data(), static_cast<DWORD>(converted.size()), &written, nullptr) ||
             written != static_cast<DWORD>(converted.size()))) {
            DisconnectShell(ch.get());
            return SFTP_WRITEFAILED;
        }
    }

    // A file that cannot be read gives no output at all, which alone would
    // pass for an empty file; `cat` says otherwise in its exit status.
    int status = -1;
    DisconnectShell(ch.get(), &status);
    if (status != 0) {
        SHELL_DD_LOG("raw download: remote command exit status %d", status);
        return SFTP_READFAILED;
    }
    ShowTransferSpeedIfLarge("Shell-raw DL", *outSizeLoaded - resumeFrom, starttime);
    return SFTP_OK;
}

// ---- base64 download: "base64 file | fold -w 76", lines of 76 characters ----
// A resumed download reads from "tail -c +N file" instead.

static int ShellDdDownloadBase64(
    pConnectSettings cs,
    const std::string& remotePath,
    LPCWSTR remoteNameW,
    HANDLE localfile,
    LPCWSTR localNameW,
    int64_t hintedSize,
    int64_t resumeFrom,
    bool textMode,
    int64_t* outSizeLoaded)
{
    *outSizeLoaded = resumeFrom;
    SHELL_DD_LOG("b64 DL start: path='%s' hinted=%lld resume=%lld",
                 remotePath.c_str(), (long long)hintedSize, (long long)resumeFrom);

    std::string payload;
    const std::string normalizedPath = ShellNormalizeScpPath(remotePath);
    const std::string quotedPath = string_util::ShellQuoteSingle(normalizedPath);
    if (resumeFrom > 0) {
        char skipBuf[64];
        _snprintf_s(skipBuf, sizeof(skipBuf), _TRUNCATE, "%lld", (long long)(resumeFrom + 1));
        payload = "tail -c +";
        payload += skipBuf;
        payload += " '";
        payload += quotedPath;
        payload += "' 2>/dev/null | base64 | fold -w 76";
    } else {
        // `fold`: macOS base64 writes one line for the whole file, longer
        // than a line the reader takes. The pipeline's status is then
        // fold's, so whether the file can be read is asked first.
        payload = "test -r '";
        payload += quotedPath;
        payload += "' && base64 '";
        payload += quotedPath;
        payload += "' 2>/dev/null | fold -w 76";
    }
    SHELL_DD_LOG("b64 DL payload: %s", payload.c_str());

    std::vector<uint8_t> decodeBuf(SHELL_DD_DOWNLOAD_BLOCK);
    // Decided and converted by `text` (binary at a NUL in the first bytes).
    text_conversion::DownloadText text(textMode);
    std::vector<char> converted;
    const SYSTICKS starttime = get_sys_ticks();
    int lineCount = 0;    
    int64_t decodedTotal = resumeFrom;
    int streamRc = SFTP_OK;
    int exitCode = -1;
    bool ok = ShellExecPersistentProcessLines(cs, payload,
        [&](const char* p, size_t lineLen) -> bool {
            lineCount++;
            if (lineLen > 0 && (lineCount <= 3 || (lineCount % 100) == 0)) {
                SHELL_DD_LOG("b64 DL line[%d] len=%llu", lineCount, (unsigned long long)lineLen);
            }
            if (lineLen == 0)
                return true;

            size_t decoded = ShellB64Decode(std::string_view(p, lineLen), std::span<uint8_t>(decodeBuf.data(), decodeBuf.size()));
            if (decoded == 0)
                return true;
            // The counts stay in server bytes, which the size checks use;
            // only what is written to disk is converted.
            converted.clear();
            text.Feed(reinterpret_cast<const char*>(decodeBuf.data()), decoded, converted);
            const size_t outLen = converted.size();
            DWORD written = 0;
            if (outLen && (!WriteFile(localfile, converted.data(), (DWORD)outLen, &written, nullptr) ||
                           written != (DWORD)outLen)) {
                SHELL_DD_LOG("b64 DL write failed decoded=%llu written=%lu",
                            (unsigned long long)decoded, (unsigned long)written);
                streamRc = SFTP_WRITEFAILED;
                return false;
            }
            *outSizeLoaded += (int64_t)decoded;
            decodedTotal += (int64_t)decoded;

            int64_t totalForPct = (hintedSize > 0) ? hintedSize : *outSizeLoaded;
            if (UpdatePercentBar(cs, GetPercent(*outSizeLoaded, totalForPct), remoteNameW, localNameW)) {
                SHELL_DD_LOG("b64 DL aborted by user/progress");
                streamRc = SFTP_ABORT;
                return false;
            }
            if (EscapePressed()) {
                SHELL_DD_LOG("b64 DL aborted by escape");
                streamRc = SFTP_ABORT;
                return false;
            }
            return true;
        }, &exitCode);
    if (!ok) {
        if (streamRc != SFTP_OK)
            return streamRc;
        SHELL_DD_LOG("b64 DL: persistent shell command failed");
        return SFTP_READFAILED;
    }
    {
        converted.clear();
        text.Finish(converted);
        DWORD written = 0;
        if (!converted.empty() &&
            (!WriteFile(localfile, converted.data(), static_cast<DWORD>(converted.size()), &written, nullptr) ||
             written != static_cast<DWORD>(converted.size())))
            return SFTP_WRITEFAILED;
    }
    SHELL_DD_LOG("b64 DL end: lines=%d decodedTotal=%lld out=%lld exit=%d",
                 lineCount, (long long)decodedTotal, (long long)*outSizeLoaded, exitCode);

    // A file that could not be read (missing, no permission) gives no output
    // at all - indistinguishable from an empty file except by base64's status.
    // A resumed read is a pipeline whose status is the encoder's; its
    // completeness is checked by size below.
    if (resumeFrom == 0 && exitCode != 0) {
        SHELL_DD_LOG("b64 DL failed: base64 exited with %d", exitCode);
        return SFTP_READFAILED;
    }

    if (lineCount == 0 && hintedSize > resumeFrom) {
        SHELL_DD_LOG("b64 DL failed: no lines returned for non-empty file");
        return SFTP_READFAILED;
    }
    // The stream carries no end-of-file status of its own, so a read that
    // stopped early on the server only shows as a short count.
    if (hintedSize > 0 && *outSizeLoaded != hintedSize) {
        SHELL_DD_LOG("b64 DL size mismatch: got %lld expected %lld",
                     (long long)*outSizeLoaded, (long long)hintedSize);
        return SFTP_READFAILED;
    }

    ShowTransferSpeedIfLarge("Shell-b64 DL", *outSizeLoaded - resumeFrom, starttime);
    return SFTP_OK;
}

// ---- raw binary upload: exec "cat > file" or "cat >> file" ----

static int ShellDdUploadRaw(
    pConnectSettings cs,
    const std::string& remotePath,
    LPCWSTR remoteNameW,
    HANDLE localfile,
    LPCWSTR localNameW,
    int64_t fileSize,
    int64_t resumeFrom,
    bool textMode,
    int64_t* outSizeLoaded)
{
    *outSizeLoaded = resumeFrom;

    if (resumeFrom > 0) {
        LARGE_INTEGER li;
        li.QuadPart = resumeFrom;
        if (!SetFilePointerEx(localfile, li, nullptr, FILE_BEGIN))
            return SFTP_READFAILED;
    }

    // ">>" appends to existing file (resume); ">" creates/truncates.
    const std::string normalizedPath = ShellNormalizeScpPath(remotePath);
    const std::string quotedPath = string_util::ShellQuoteSingle(normalizedPath);
    std::string cmd = (resumeFrom > 0)
        ? "cat >> '" + quotedPath + "'"
        : "cat > '"  + quotedPath + "'";

    std::unique_ptr<ISshChannel> ch = OpenShellDdChannel(cs, "ShellDdUploadRaw");
    if (!ch)
        return SFTP_FAILED;

    // Do not send EOF yet; data must be written first.
    if (!SendExecCommand(cs, ch, cmd.c_str(), false)) {
        DisconnectShell(ch.get());
        return SFTP_WRITEFAILED;
    }

    std::vector<char> buf(SHELL_DD_DOWNLOAD_BLOCK);
    text_conversion::CrLfToLf toLf;
    std::vector<char> converted;
    const SYSTICKS starttime = get_sys_ticks();

    // In text mode a CR ending one chunk waits for the next to show whether
    // an LF follows; end of file releases it.
    for (;;) {
        DWORD bytesRead = 0;
        if (!ReadFile(localfile, buf.data(), (DWORD)buf.size(), &bytesRead, nullptr))
            break;  // a short read, caught by the size check of the caller
        const bool atEof = (bytesRead == 0);
        const char* out = buf.data();
        size_t outLen = bytesRead;
        if (textMode) {
            converted.clear();
            outLen = atEof ? toLf.Finish(converted) : toLf.Convert(buf.data(), bytesRead, converted);
            out = converted.data();
        }
        if (outLen > 0 && !ScpWriteAll(ch.get(), cs, out, outLen, SFTP_SCP_WRITE_IDLE_TIMEOUT_MS)) {
            DisconnectShell(ch.get());
            return SFTP_WRITEFAILED;
        }
        if (atEof)
            break;
        *outSizeLoaded += bytesRead;
        if (UpdatePercentBar(cs, GetPercent(*outSizeLoaded, fileSize), localNameW, remoteNameW)) {
            DisconnectShell(ch.get());
            return SFTP_ABORT;
        }
        if (EscapePressed()) {
            DisconnectShell(ch.get());
            return SFTP_ABORT;
        }
    }

    // Signal EOF so the remote "cat" process exits and flushes its output.
    const SYSTICKS eofStart = get_sys_ticks();
    while (ch->sendEof() == LIBSSH2_ERROR_EAGAIN) {
        if (get_ticks_between(eofStart) > (int)SFTP_SCP_WRITE_IDLE_TIMEOUT_MS)
            break;
        WaitForSshIo(cs);
    }
    // Wait for remote cat to finish writing.
    const SYSTICKS waitStart = get_sys_ticks();
    while (!ch->eof()) {
        if (get_ticks_between(waitStart) > (int)SFTP_SCP_WRITE_IDLE_TIMEOUT_MS)
            break;
        if (EscapePressed()) {
            DisconnectShell(ch.get());
            return SFTP_ABORT;
        }
        WaitForSshIo(cs);
    }

    // The server refusing the file (no permission, disk full) shows only in
    // the exit status of `cat`; taken for success, a move would delete the
    // local file.
    int status = -1;
    DisconnectShell(ch.get(), &status);
    if (status != 0) {
        SHELL_DD_LOG("raw upload: remote command exit status %d", status);
        return SFTP_WRITEFAILED;
    }
    ShowTransferSpeedIfLarge("Shell-raw UL", *outSizeLoaded - resumeFrom, starttime);
    return SFTP_OK;
}

// Whether the shell decodes base64 spread over lines inside one quoted word,
// asked with six bytes before an upload rather than learned from a damaged one.
static bool ShellTakesMultiLineBase64(pConnectSettings cs)
{
    std::vector<std::string> out;
    int status = -1;
    if (!ShellExecPersistentCollectLines(cs, "printf '%s' 'QUJD\nREVG' | base64 -d | wc -c", out, &status) ||
        status != 0)
        return false;
    for (const auto& line : out) {
        const char* p = ShellTrimLeft(line.c_str());
        if (p[0] == '6' && (p[1] == '\0' || static_cast<unsigned char>(p[1]) <= ' '))
            return true;
    }
    return false;
}

// ---- base64 upload: one command per chunk via printf | base64 -d ----

static int ShellDdUploadBase64(
    pConnectSettings cs,
    const std::string& remotePath,
    LPCWSTR remoteNameW,
    HANDLE localfile,
    LPCWSTR localNameW,
    int64_t fileSize,
    int64_t resumeFrom,
    bool textMode,
    int64_t expectedRemoteSize,
    int64_t* outSizeLoaded)
{
    // Every chunk is encoded and decoded on its own, padding included, so a
    // resume may start at any byte; rounding it down to a multiple of three
    // would append bytes the server already holds a second time.
    *outSizeLoaded = resumeFrom;

    if (resumeFrom > 0) {
        LARGE_INTEGER li;
        li.QuadPart = resumeFrom;
        if (!SetFilePointerEx(localfile, li, nullptr, FILE_BEGIN))
            return SFTP_READFAILED;
    }

    bool firstChunk = (resumeFrom == 0);
    text_conversion::CrLfToLf toLf;
    std::vector<char> converted;
    const SYSTICKS starttime = get_sys_ticks();

    if (!EnsureScpShell(cs) || !cs->scpShellChannel) {
        SHELL_DD_LOG("b64 UL: no persistent shell");
        return SFTP_FAILED;
    }

    const bool multiLine = fileSize - resumeFrom > static_cast<int64_t>(SHELL_DD_UPLOAD_CHUNK_BYTES) &&
                           ShellTakesMultiLineBase64(cs);
    const size_t chunkBytes = multiLine ? SHELL_DD_UPLOAD_LARGE_CHUNK : SHELL_DD_UPLOAD_CHUNK_BYTES;
    SHELL_DD_LOG("b64 UL: %zu bytes per command", chunkBytes);
    std::vector<uint8_t> readBuf(chunkBytes);

    // In text mode a CR ending one chunk waits for the next to show whether
    // an LF follows; end of file releases it. A chunk that converts to
    // nothing sends no command.
    for (;;) {
        DWORD bytesRead = 0;
        if (!ReadFile(localfile, readBuf.data(), static_cast<DWORD>(chunkBytes), &bytesRead, nullptr))
            break;  // a short read, reported below
        const bool atEof = (bytesRead == 0);
        const uint8_t* data = readBuf.data();
        size_t dataLen = bytesRead;
        if (textMode) {
            converted.clear();
            const char* in = reinterpret_cast<const char*>(readBuf.data());
            dataLen = atEof ? toLf.Finish(converted) : toLf.Convert(in, bytesRead, converted);
            data = reinterpret_cast<const uint8_t*>(converted.data());
        }
        if (dataLen == 0) {
            if (atEof)
                break;
            *outSizeLoaded += (int64_t)bytesRead;
            continue;
        }
        std::string b64 = ShellB64Encode(std::span<const uint8_t>(data, dataLen));
        if (multiLine)
            b64 = ShellB64WrapLines(b64);

        // ">" truncates/creates on the first chunk; ">>" appends on all subsequent ones.
        const char* redirect = firstChunk ? ">" : ">>";
        firstChunk = false;

        // printf '%s' avoids echo interpreting backslash escapes or special chars.
        std::string cmd = "printf '%s' '" + b64 + "' | base64 -d ";
        cmd += redirect;
        cmd += " '";
        cmd += string_util::ShellQuoteSingle(ShellNormalizeScpPath(remotePath));
        cmd += "'";

        std::vector<std::string> cmdOut;
        int chunkStatus = -1;
        // A chunk counts as written only when the shell says so. Reading just
        // the markers reports success for a missing `base64`, a read-only
        // destination or a full disk — and an upload that is really a move
        // deletes the local original on the strength of that answer.
        bool cmdOk = ShellExecPersistentCollectLines(cs, cmd, cmdOut, &chunkStatus)
                     && chunkStatus == 0;
        if (!cmdOk) {
            SHELL_DD_LOG("b64 upload chunk: shell answered %d", chunkStatus);
            SHELL_DD_LOG("b64 upload chunk failed at offset %lld", (long long)*outSizeLoaded);
            return SFTP_WRITEFAILED;
        }

        if (atEof)
            break;
        *outSizeLoaded += (int64_t)bytesRead;

        if (UpdatePercentBar(cs, GetPercent(*outSizeLoaded, fileSize), localNameW, remoteNameW)) {
            return SFTP_ABORT;
        }
        if (EscapePressed()) {
            return SFTP_ABORT;
        }
    }

    // The loop above also ends when reading the local file fails, which is
    // not the end of it.
    if (*outSizeLoaded != fileSize) {
        SHELL_DD_LOG("b64 upload: local read stopped at %lld of %lld",
                     (long long)*outSizeLoaded, (long long)fileSize);
        return SFTP_READFAILED;
    }

    // An empty file sends no chunk, so nothing above created it.
    if (firstChunk) {
        const std::string cmd = ": > '" + string_util::ShellQuoteSingle(ShellNormalizeScpPath(remotePath)) + "'";
        std::vector<std::string> cmdOut;
        int status = -1;
        if (!ShellExecPersistentCollectLines(cs, cmd, cmdOut, &status) || status != 0) {
            SHELL_DD_LOG("b64 upload: creating the empty file failed (%d)", status);
            return SFTP_WRITEFAILED;
        }
    }

    // What the server ended up with has the last word. Every chunk answering
    // zero still leaves room for a truncated write, and this upload's caller
    // may delete the local original on the strength of the answer. A server
    // that cannot report the size is taken at the chunks' word, which every
    // one of them gave.
    {
        const int64_t remoteSize = ShellGetRemoteFileSize(cs, remotePath);
        if (remoteSize < 0)
            SHELL_DD_LOG("b64 upload: server did not report the size; chunks all confirmed");
        if (remoteSize >= 0 && remoteSize != expectedRemoteSize) {
            SHELL_DD_LOG("b64 upload size mismatch: expected %lld, server holds %lld",
                         (long long)expectedRemoteSize, (long long)remoteSize);
            return SFTP_WRITEFAILED;
        }
    }

    ShowTransferSpeedIfLarge("Shell-b64 UL", *outSizeLoaded - resumeFrom, starttime);
    return SFTP_OK;
}

// ---- public entry points (called from SftpDownloadFileW / SftpUploadFileW) ----

int ShellDdDownloadFile(
    pConnectSettings cs,
    const std::string& remotePath,
    LPCWSTR remoteNameW,
    HANDLE localfile,
    LPCWSTR localNameW,
    int64_t hintedSize,
    int64_t resumeFrom,
    bool textMode,
    int64_t* outSizeLoaded)
{
    if (!cs || !cs->session || !IsValidFileHandle(localfile) || !outSizeLoaded)
        return SFTP_FAILED;

    // Forced mode uses the persistent interactive shell channel only.
    if (cs->shell_transfer_force) {
        cs->shell_dd_b64only = true;
        SHELL_DD_LOG("DL forced mode: using persistent shell base64 path");
    } else if (cs->scpShellChannel) {
        // Non-forced mode may use exec channels for raw transfer.
        // Release persistent shell first on hosts with single-channel limits.
        SHELL_DD_LOG("DL closing persistent scpShellChannel before fallback transfer");
        CloseScpShell(cs);
    }

    ShowStatusId(IDS_LOG_SHELL_DL_START, nullptr, true);

    // A failed raw attempt is undone back to where this download started:
    // what the raw read appended goes, the part a resume began with stays.
    const int64_t startedAt = resumeFrom;
    const auto rewind = [&] {
        LARGE_INTEGER at{};
        at.QuadPart = startedAt;
        SetFilePointerEx(localfile, at, nullptr, FILE_BEGIN);
        SetEndOfFile(localfile);
        *outSizeLoaded = startedAt;
    };

    // A raw failure is retried over base64 for this file. The session stays
    // on base64 only once base64 has worked where raw did not: a file that
    // cannot be read, or one still growing, says nothing about the channel.
    bool rawFailed = false;
    if (!cs->shell_dd_b64only) {
        int rc = ShellDdDownloadRaw(cs, remotePath, remoteNameW,
                                    localfile, localNameW, hintedSize, resumeFrom, textMode, outSizeLoaded);
        if (rc == SFTP_OK) {
            // Sanity-check size: if the raw channel mangled bytes the count will
            // mismatch. A resumed file cannot be redone from scratch here, so a
            // mismatch on it is a failure rather than a retry.
            if (hintedSize > 0 && *outSizeLoaded != hintedSize && resumeFrom > 0) {
                SHELL_DD_LOG("raw DL size mismatch after resume: got %lld expected %lld",
                             (long long)*outSizeLoaded, (long long)hintedSize);
                return SFTP_READFAILED;
            }
            if (hintedSize > 0 && *outSizeLoaded != hintedSize && resumeFrom == 0) {
                SHELL_DD_LOG("raw DL size mismatch: got %lld expected %lld, retrying over base64",
                             (long long)*outSizeLoaded, (long long)hintedSize);
                rawFailed = true;
                rewind();
                // fall through
            } else {
                return SFTP_OK;
            }
        } else if (rc != SFTP_ABORT) {
            SHELL_DD_LOG("raw DL failed (rc=%d), retrying over base64 from %lld",
                         rc, (long long)startedAt);
            rawFailed = true;
            rewind();
            // fall through
        } else {
            return rc;
        }
    }

    ShowStatusId(IDS_LOG_SHELL_BASE64, nullptr, true);
    const int rc = ShellDdDownloadBase64(cs, remotePath, remoteNameW,
                                         localfile, localNameW, hintedSize, resumeFrom, textMode, outSizeLoaded);
    if (rawFailed && rc == SFTP_OK) {
        SHELL_DD_LOG("base64 worked where raw did not: base64 for the rest of the session");
        cs->shell_dd_b64only = true;
    }
    return rc;
}

int ShellDdUploadFile(
    pConnectSettings cs,
    const std::string& remotePath,
    LPCWSTR remoteNameW,
    HANDLE localfile,
    LPCWSTR localNameW,
    int64_t fileSize,
    int64_t resumeFrom,
    bool textMode,
    int64_t* outSizeLoaded)
{
    if (!cs || !cs->session || !IsValidFileHandle(localfile) || !outSizeLoaded)
        return SFTP_FAILED;

    // What the server must hold afterwards: the converted size in text mode,
    // measured with the converter the upload uses. A NUL byte makes the file
    // binary, sent as it is.
    int64_t expectedRemoteSize = fileSize;
    if (textMode) {
        int64_t converted = 0;
        if (MeasureTextUpload(localfile, converted))
            expectedRemoteSize = converted;
        else
            textMode = false;
    }

    // Forced mode uses the persistent interactive shell channel only.
    if (cs->shell_transfer_force) {
        cs->shell_dd_b64only = true;
        SHELL_DD_LOG("UL forced mode: using persistent shell base64 path");
    } else if (cs->scpShellChannel) {
        // Non-forced mode may use exec channels for raw transfer.
        // Release persistent shell first on hosts with single-channel limits.
        SHELL_DD_LOG("UL closing persistent scpShellChannel before fallback transfer");
        CloseScpShell(cs);
    }

    ShowStatusId(IDS_LOG_SHELL_UL_START, nullptr, true);

    // For resume: query the actual remote byte count so we skip the right
    // amount. Resuming continues a remote file that is a prefix of this one;
    // a size that cannot be read, or one larger than the local file, means it
    // is not, and starting over would replace a different file the user meant
    // to continue. Refused, as the SFTP path refuses it.
    if (resumeFrom > 0) {
        int64_t remoteSize = ShellGetRemoteFileSize(cs, remotePath);
        if (remoteSize < 0 || remoteSize > fileSize) {
            SHELL_DD_LOG("UL resume refused: remote=%lld local=%lld",
                         (long long)remoteSize, (long long)fileSize);
            return SFTP_WRITEFAILED;
        }
        resumeFrom = remoteSize;
    }

    // As for downloads: a raw failure is retried over base64 for this file,
    // and the session stays on base64 only once that has worked.
    bool rawFailed = false;
    if (!cs->shell_dd_b64only) {
        int rc = ShellDdUploadRaw(cs, remotePath, remoteNameW,
                                  localfile, localNameW, fileSize, resumeFrom, textMode, outSizeLoaded);
        if (rc == SFTP_OK) {
            // Verify the remote size. A size that cannot be read is unknown,
            // not wrong, and accepted as base64 accepts it: redoing the
            // upload starts by truncating the file just written.
            int64_t remoteSize = ShellGetRemoteFileSize(cs, remotePath);
            if (remoteSize < 0) {
                SHELL_DD_LOG("raw UL: remote size unknown, upload accepted");
                return SFTP_OK;
            }
            if (expectedRemoteSize > 0 && remoteSize != expectedRemoteSize) {
                SHELL_DD_LOG("raw UL size mismatch: remote=%lld expected=%lld, retrying over base64",
                             (long long)remoteSize, (long long)expectedRemoteSize);
                rawFailed = true;
                SetFilePointer(localfile, 0, nullptr, FILE_BEGIN);
                *outSizeLoaded = 0;
                resumeFrom = 0;
                // fall through
            } else {
                return SFTP_OK;
            }
        } else if (rc != SFTP_ABORT) {
            SHELL_DD_LOG("raw UL failed (rc=%d), retrying over base64", rc);
            rawFailed = true;
            SetFilePointer(localfile, 0, nullptr, FILE_BEGIN);
            *outSizeLoaded = 0;
            resumeFrom = 0;
            // fall through
        } else {
            return rc;
        }
    }

    ShowStatusId(IDS_LOG_SHELL_BASE64, nullptr, true);
    const int rc = ShellDdUploadBase64(cs, remotePath, remoteNameW,
                                       localfile, localNameW, fileSize, resumeFrom,
                                       textMode, expectedRemoteSize, outSizeLoaded);
    if (rawFailed && rc == SFTP_OK) {
        SHELL_DD_LOG("base64 worked where raw did not: base64 for the rest of the session");
        cs->shell_dd_b64only = true;
    }
    return rc;
}

int ShellScpUploadFile(
    pConnectSettings cs,
    const std::string& remotePathArg,
    LPCWSTR remoteNameW,
    HANDLE localfile,
    LPCWSTR localNameW,
    int64_t fileSize,
    bool textMode,
    int64_t* outSizeLoaded,
    long mtime)
{
    if (!cs || !cs->session || !IsValidFileHandle(localfile) || !outSizeLoaded)
        return SFTP_FAILED;

    *outSizeLoaded = 0;

    auto channel = ConnectChannel(cs->session.get(), cs->sock);
    if (!channel)
        return SFTP_FAILED;

    // With a time to keep, -p makes scp take the T line below.
    std::string cmd = mtime ? "scp -pt " : "scp -t ";
    cmd += remotePathArg;
    SFTP_LOG("SCP", "upload: sending scp -t");
    if (!SendExecCommand(cs, channel, cmd.c_str(), false)) {
        SFTP_LOG("SCP", "upload: sending the command failed");
        DisconnectShell(channel.get());
        return SFTP_WRITEFAILED;
    }

    std::string ackErr;
    if (!ScpReadFirstAck(channel.get(), cs, ackErr)) {
        SFTP_LOG("SCP", "upload handshake failed: err='%s'", ackErr.c_str());
        if (!ackErr.empty())
            ShowStatus(ackErr.c_str());
        DisconnectShell(channel.get());
        return SFTP_WRITEFAILED;
    }

    // The header is one line: a name that breaks it cannot be sent.
    const std::string baseName = BaseNameFromPath(remotePathArg);
    if (baseName.find_first_of("\r\n") != std::string::npos) {
        DisconnectShell(channel.get());
        return SFTP_WRITEFAILED;
    }
    if (mtime) {
        const std::string times = std::format("T{} 0 {} 0\n", mtime, mtime);
        if (!ScpWriteAll(channel.get(), cs, times.data(), times.size(), SFTP_SCP_WRITE_IDLE_TIMEOUT_MS) ||
            !ScpReadAck(channel.get(), cs, ackErr)) {
            if (!ackErr.empty())
                ShowStatus(ackErr.c_str());
            DisconnectShell(channel.get());
            return SFTP_WRITEFAILED;
        }
    }
    std::array<char, 1024> header{};
    _snprintf_s(header.data(), header.size(), _TRUNCATE, "C%04o %lld %s\n", cs->filemod & 0777, (long long)fileSize, baseName.c_str());
    if (!ScpWriteAll(channel.get(), cs, header.data(), strlen(header.data()), SFTP_SCP_WRITE_IDLE_TIMEOUT_MS) ||
        !ScpReadAck(channel.get(), cs, ackErr)) {
        if (!ackErr.empty())
            ShowStatus(ackErr.c_str());
        DisconnectShell(channel.get());
        return SFTP_WRITEFAILED;
    }

    std::vector<char> dataBuf(SFTP_MAX_WRITE_SIZE * 8);
    std::vector<char> converted;
    text_conversion::CrLfToLf toLf;
    int64_t emitted = 0;
    const SYSTICKS starttime = get_sys_ticks();
    for (;;) {
        DWORD len = 0;
        if (!ReadFile(localfile, dataBuf.data(), static_cast<DWORD>(dataBuf.size()), &len, nullptr)) {
            DisconnectShell(channel.get());
            return SFTP_READFAILED;
        }
        // In text mode a CR ending one chunk waits for the next to show
        // whether an LF follows; end of file releases it.
        const bool atEof = (len == 0);
        const char* out = dataBuf.data();
        size_t outLen = len;
        if (textMode) {
            converted.clear();
            outLen = atEof ? toLf.Finish(converted) : toLf.Convert(dataBuf.data(), len, converted);
            out = converted.data();
        }
        if (outLen > 0 && !ScpWriteAll(channel.get(), cs, out, outLen, SFTP_SCP_WRITE_IDLE_TIMEOUT_MS)) {
            DisconnectShell(channel.get());
            return SFTP_WRITEFAILED;
        }
        emitted += static_cast<int64_t>(outLen);
        if (atEof)
            break;
        *outSizeLoaded += len;
        if (UpdatePercentBar(cs, GetPercent(*outSizeLoaded, fileSize), localNameW, remoteNameW)) {
            DisconnectShell(channel.get());
            return SFTP_ABORT;
        }
    }

    // scp -t reads exactly the size the header announced; any other count
    // would leave it waiting for data or read our status byte as content.
    if (emitted != fileSize) {
        SFTP_LOG("SCP", "upload: emitted %lld bytes, header announced %lld",
                 static_cast<long long>(emitted), static_cast<long long>(fileSize));
        DisconnectShell(channel.get());
        return SFTP_READFAILED;
    }

    const char zero = 0;
    if (!ScpWriteAll(channel.get(), cs, &zero, 1, SFTP_SCP_WRITE_IDLE_TIMEOUT_MS) ||
        !ScpReadAck(channel.get(), cs, ackErr)) {
        if (!ackErr.empty())
            ShowStatus(ackErr.c_str());
        DisconnectShell(channel.get());
        return SFTP_WRITEFAILED;
    }

    DisconnectShell(channel.get());
    ShowTransferSpeedIfLarge("Upload speed", *outSizeLoaded, starttime);
    return SFTP_OK;
}