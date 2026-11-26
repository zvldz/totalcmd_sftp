#pragma once

#include "IExternalSessionSource.h"

namespace sftp {

// KiTTY session source — https://www.9bis.net/kitty/
//
// KiTTY keeps its sessions in the registry by default, under
// HKCU\Software\9bis.com\KiTTY\Sessions with PuTTY's keys (read through
// PuttyAdapter), or, with `savemode=dir` in kitty.ini, as plain-text
// `Key\Value\` files under `<install-dir>\Sessions\<url-encoded name>`,
// top level only (KiTTY's `-folder` subfolders are not read). The install
// directory is wherever the user unpacked the ZIP — there is no canonical
// Program Files layout.
//
// The standard channel lists both stores; a name in both is the file's.
//
// Standard channel: probe a handful of common install locations
//   %APPDATA%\KiTTY\Sessions\
//   %LOCALAPPDATA%\KiTTY\Sessions\
//   %USERPROFILE%\KiTTY\Sessions\
// If none of them holds sessions, fall back to HKCR\.kitty — KiTTY
// installers usually register a file association for `.kitty`
// scripts, whose handler command line points at the KiTTY exe.
// Portable ZIP extracts skip the registration; those users reach the
// source via the custom-path channel.
//
// Custom channel: user picks a folder. If it is already a `Sessions`
// directory we use it verbatim; if it is the KiTTY install root
// (contains `kitty.exe` and a `Sessions\` sibling) we descend one
// level automatically. Both flows are documented so users do not
// have to know which folder to point at.
//
// Field mapping (KiTTY → tConnectSettings):
//   HostName / PortNumber / UserName        → server / server-suffix / user
//   Protocol=ssh                             → accepted (others skipped)
//   PublicKeyFile                            → private / public key (shared
//                                              AssignImportedKeyFile — routes
//                                              `.pub` to pubkeyfile, all
//                                              other paths to privkeyfile)
//   TryAgent (default 1)                     → useagent
//   LineCodePage                             → utf8 / codepage (shared
//                                              ParseLineCodePage)
//   EnterSendsCrLf                           → unixlinebreaks
//   Password + TerminalType                  → password (KiTTY's own
//                                              reversible obfuscation is
//                                              decoded by our built-in
//                                              KittyDecrypt, then re-wrapped
//                                              with EncryptString, the DPAPI
//                                              format sftpplug.ini uses)
//
// Password import is on for KiTTY — the KiTTY `Save password` box is an
// explicit user gesture, so carrying the value forward matches user intent.
// A listing scan only notes that a password is there ("*"); it is decoded
// when the session itself is opened or copied.
class KittyAdapter final : public IExternalSessionSource {
public:
    const char* SourceId()   const noexcept override { return "kitty";  }
    const char* FolderName() const noexcept override { return "[KiTTY]"; }

    bool DetectStandard() const noexcept override;
    // Every file in the standard Sessions folder.
    std::string ChangeStamp() const override;
    std::string CustomPathStamp(const std::string& path) const override;

    EnumerationResult EnumerateStandard() override;
    EnumerationResult EnumerateCustomPath(const std::string& path) override;

    bool LoadSettings(const ExternalSessionEntry& entry,
                      pConnectSettings out,
                      SessionDependency* dependency) override;

    // KiTTY sessions live in a directory of per-session files.
    CustomPathPickerKind CustomPathPicker() const noexcept override
    { return CustomPathPickerKind::Folder; }

    // The fields of the session `name` in the file store `sessionsDir`, or
    // in the registry when it is empty, for a program that starts KiTTY
    // with `-load <name>` and a host of its own (SuperPuTTY). A session
    // without a host or of another protocol qualifies here: it is a
    // template, and `out->server` is then left for the caller. A saved
    // password is carried as LoadSettings does. False when there is no
    // such session.
    static bool LoadTemplate(const std::string& sessionsDir, const std::string& name,
                             bool passwordPresenceOnly, pConnectSettings out,
                             SessionDependency* dependency);

private:
    // A registry session, its password included; `requireHost` refuses
    // one without a host.
    static bool LoadRegistrySession(const std::string& name, bool requireHost,
                                    bool passwordPresenceOnly, pConnectSettings out,
                                    SessionDependency* dependency);

    // LoadSettings and LoadTemplate: `requireHost` refuses a session
    // without a host or of a protocol other than SSH.
    static bool LoadSessionFile(const std::string& dir, const ExternalSessionEntry& entry,
                                bool requireHost, pConnectSettings out,
                                SessionDependency* dependency);
};

}  // namespace sftp
