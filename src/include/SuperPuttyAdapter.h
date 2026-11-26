#pragma once

#include "IExternalSessionSource.h"

namespace sftp {

// SuperPuTTY session source — https://github.com/jimradford/superputty
//
// SuperPuTTY is a tabbed front end that starts PuTTY with
//   -ssh -P <Port> -l <Username> -load "<PuttySession>" <defaults> <ExtraArgs> <Host>
// so a session is its own record plus the PuTTY session it loads.
//
// Standard channel: `Sessions.XML` in SuperPuTTY's settings folder, which
// `%USERPROFILE%\SuperPuTTY.settings` names in <SettingsFolder>; without it
// `<Documents>\SuperPuTTY\`. The settings file also gives
// <PuttyDefaultParameters>, added to every session's command line.
//
// Custom channel: a `Sessions.XML` the user picks (a portable install).
// SuperPuTTY reads the settings file from the profile first, then beside
// its exe; for a picked file, the folder holding it and the one above
// stand in for the exe's.
//
// The PuTTY sessions come from KiTTY instead when <PuttyExe> is named
// "kitty…": the Sessions folder beside that exe if there is one,
// HKCU\Software\9bis.com\KiTTY\Sessions otherwise (KittyAdapter, which
// reads both, saved password included).
//
// Sessions.XML is an `<ArrayOfSessionData>` of `<SessionData>` elements,
// every field an attribute:
//   SessionId          → displayName ('/' separates folders)
//   Proto              → only "SSH" is listed
//   Host / Port        → server, over the PuTTY session's
//   Username           → user, over the PuTTY session's when not empty
//   PuttySession       → the PuTTY session read for the rest: key, agent,
//                        codepage, proxy, jump host; a missing one is
//                        "Default Settings"
//   ExtraArgs          → -i, -P, -l, -pw, -agent / -noagent are taken over;
//                        -J, -proxycmd, -nc, -load and another protocol are
//                        a route the plugin does not reproduce: refused
//   CollectionLocation → the entry stands for the sessions of another file,
//                        their ids under its CollectionID; a local path or
//                        file:// (relative to the file naming it), not a
//                        web address
// The file keeps no password; one given with `-pw` in ExtraArgs, or saved
// in the KiTTY session it loads, is read when the session is connected,
// the cache only marks that there is one.
class SuperPuttyAdapter final : public IExternalSessionSource {
public:
    const char* SourceId()    const noexcept override { return "superputty";   }
    const char* FolderName()  const noexcept override { return "[SuperPuTTY]"; }

    bool DetectStandard() const noexcept override;
    // The settings file, Sessions.XML and the PuTTY sessions it loads.
    std::string ChangeStamp() const override;
    std::string CustomPathStamp(const std::string& path) const override;

    EnumerationResult EnumerateStandard() override;
    EnumerationResult EnumerateCustomPath(const std::string& path) override;

    bool LoadSettings(const ExternalSessionEntry& entry,
                      pConnectSettings out,
                      SessionDependency* dependency) override;

    CustomPathPickerKind CustomPathPicker() const noexcept override
    { return CustomPathPickerKind::File; }

    const char* CustomPathFileFilter() const noexcept override
    {
        return "SuperPuTTY sessions (Sessions.XML)\0Sessions*.xml\0"
               "XML files (*.xml)\0*.xml\0All files (*.*)\0*.*\0";
    }
};

// What the PuTTY command-line arguments SuperPuTTY adds to a session (its
// default parameters, then the session's ExtraArgs) change. Parsed in
// order, so a later argument wins.
struct SuperPuttyArgs {
    unsigned long port = 0;       // -P; 0 when not given
    std::string   user;           // -l
    std::string   keyFile;        // -i
    int           agent = -1;     // -agent 1, -noagent 0; -1 when not given
    bool          hasPassword = false;
    std::string   password;       // -pw, as given
    std::string   refusedArg;     // the first argument that sends the connection another way
};

// Adds `args` to `into`. False once an argument names a route the plugin
// does not reproduce (`into.refusedArg`). Exposed for the unit tests.
bool ParseSuperPuttyArgs(const std::string& args, SuperPuttyArgs& into);

}  // namespace sftp
