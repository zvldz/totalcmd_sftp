# Secure FTP Plugin for Total Commander

SFTP/SCP plugin for Total Commander x64 and x86, in C++20. Based on the
original SFTP plugin by Christian Ghisler and on the C++ rewrite by Marek
Wesolowski ([kvc.pl](https://kvc.pl)) that this fork continues.

The plugin picks the transfer path the server allows: SFTP, SCP, or a shell
transfer through `cat` / `base64`; the extra build adds PHP Agent over HTTP
and LAN Pair between two Windows computers.

- What changed in each version: [CHANGELOG.md](CHANGELOG.md)
- How to use it: the help page in the package (`SFTPplug-help.html`, the
  dialog's Help button)
- How PHP Agent and LAN Pair work: [docs/PHP-AGENT.md](docs/PHP-AGENT.md),
  [docs/LAN-PAIR.md](docs/LAN-PAIR.md)

---

## Contents

- [Transfer modes](#transfer-modes)
- [Authentication](#authentication)
- [Passwords and security](#passwords-and-security)
- [Sessions](#sessions)
- [Localization](#localization)
- [Packages and installation](#packages-and-installation)
- [System requirements](#system-requirements)
- [Building and tests](#building-and-tests)

---

## Transfer modes

| Mode | Build | Description |
|------|-------|-------------|
| **SFTP** | both | The default. Resume on interrupted downloads and uploads. |
| **SCP** | both | Without the SFTP subsystem; faster on many servers. |
| **Shell transfer** | both | `cat` / `base64` over a hidden shell channel, for servers that block both SFTP and `scp`. |
| **Jump host** | both | Through a bastion over `direct-tcpip`, no external `ssh.exe`. |
| **PHP Agent / PHP Shell** | extra | One `sftp.php` on a web server, every request signed. See [docs/PHP-AGENT.md](docs/PHP-AGENT.md). |
| **LAN Pair** | extra | Windows to Windows on the local network: SPAKE2 handshake, AES-256-GCM. See [docs/LAN-PAIR.md](docs/LAN-PAIR.md). |

### SFTP

libssh2's SFTP subsystem. A download resumes from the size of the local
partial file; an upload reads the remote size with `fstat` and continues
from there, and is refused when the size is not reported or is larger than
the local file. A text-mode transfer is never resumed; it starts over.

### SCP

The SCP wire protocol without the SFTP subsystem. Files over 2 GB: the
plugin checks `file $(which scp)` for a 64-bit binary and falls back to a
shell transfer when SCP cannot carry the size.

### Shell transfer (cat / base64)

A hidden interactive shell: a PTY with echo off, then `exec /bin/sh` and
`stty -echo`. Every command is wrapped in begin/end markers with a random
part, and its exit status decides success.

- **Upload:** 1024-byte chunks, each base64-encoded and sent as
  `printf '%s' '<chunk>' | base64 -d >> 'file'` (the first with `>`); 48 KB
  per command when a six-byte test shows the shell decodes multi-line base64.
  The final size is checked with `wc -c`.
- **Download:** `base64 'file' | fold -w 76`, decoded as it streams.
- **Resume:** byte-exact — `tail -c +N` for downloads, append from the remote
  `wc -c` size for uploads. On an SCP-only session a resume uses raw `cat` /
  `tail -c +N` / `cat >>` over an exec channel and switches to base64 when
  the raw stream fails.

Names are single-quoted; a command that would carry a control character is
not sent. Listings use `ls -la` with `LC_ALL=C`, `TZ=UTC0` and, for GNU
`ls`, `QUOTING_STYLE=escape`.

### Jump host

The plugin connects and authenticates to the bastion (PPK, Pageant,
keyboard-interactive included), then opens a `direct-tcpip` channel to the
target. A saved session can serve as the jump host (`jumpsessionref=<name>`):
it is resolved at connect time, so editing it reaches every session that
points at it. Chained or cyclic references are refused. The jump host is
reached directly, so a session that has both a proxy and a jump host is
refused rather than connected past the proxy.

### Checksums on the server

Total Commander's Synchronize directories "by content" gets SHA-256 hashes
from the server instead of downloading the files: `sha256sum`, or
`openssl dgst -sha256` where it is missing. Not in the shell-only mode, PHP
Agent or LAN Pair.

### Also

- IPv4 and IPv6.
- UTF-8 names detected through the remote `locale`; codepages otherwise.
- CRLF/LF conversion in text mode.
- Background transfers (TC `BG_DOWNLOAD` / `BG_UPLOAD`).

---

## Authentication

| Method | Notes |
|--------|-------|
| **Password** | |
| **Keyboard-interactive** | Handles a password-change request. A one-time-code prompt (`PASSCODE`, OTP, token) is never answered with the stored password. |
| **PEM / OpenSSH keys** | Passed to libssh2 as they are. The public key is derived from the private one when none is given. |
| **PuTTY PPK v2 / v3** | Converted in memory, no `puttygen`. |
| **Pageant** | Started from a `pageant.lnk` beside the plugin when it is not running. |

Order: Pageant → key file → keyboard-interactive → password. Password goes
before keyboard-interactive when the server offers it and a password is
known. A key file that is missing or a PPK that does not decode fails at
once, before any network attempt.

A password and a key passphrase can share the field as
`"password","passphrase"`; the passphrase never goes to the server.

### PPK v2 / v3

A PuTTY key becomes an unencrypted PKCS#8 PEM in wiped-on-free memory for
`libssh2_userauth_publickey_frommemory`; nothing decrypted is written to
disk.

| Part | Implementation |
|------|---------------|
| KDF (v3) | Argon2d / Argon2i / Argon2id through OpenSSL `EVP_KDF`; memory, passes and lanes capped |
| Encryption | AES-256-CBC |
| MAC (v3) | HMAC-SHA-256 over algorithm, encryption, comment, public blob and plain private blob; checked for unencrypted keys too |
| v2 | SHA-1 key derivation, HMAC-SHA-1 |
| Key check | Rebuilt through OpenSSL, pairwise check, must match the public blob |

RSA, ECDSA (P-256, P-384, P-521) and Ed25519 keys.

---

## Passwords and security

| Mode | INI value | Description |
|------|-----------|-------------|
| TC master password | `password=!` | Kept by TC's password manager (`CryptProc`); the default for new passwords |
| DPAPI | `password=dpapi:<base64>` | `CryptProtectData`, Windows user scope |
| Plain text | `password=plain:<text>` | Never written by the plugin; read when typed in by hand. Session files copied out of the plugin carry passwords this way |
| Legacy XOR | `<decimal triplets>` | Read only, from old versions |

The jump host's (`jumppassword`) and a proxy's (`proxypassword`) passwords
are stored the same ways; in TC's password manager they are
`<session>$$jump` and `proxy$$pass` / `proxyN$$pass`. A session file dropped
onto the plugin puts its passwords into the password manager; a `!` in a
foreign file brings no password.

Decrypted passwords and a connection's passwords and passphrases are wiped
with `SecureZeroMemory` after use.

Host keys: the SHA256 fingerprint (as OpenSSH prints it) is stored per
server; a stored MD5 still matches and is rewritten as SHA256. The first
connection asks, a changed key warns.

Every call Total Commander makes into the plugin is wrapped, so a fault
inside it does not take TC down: you get a message and TC keeps running.

---

## Sessions

- **Folders.** A `/` in the session name puts it in a folder
  (`[home/raspi]`). F7 inside a folder creates a session there; F6 renames
  or moves a session or a whole folder; jump-host references follow.
- **`[Active Sessions]`** appears while something is connected: F8 on a
  session disconnects it, `[Disconnect All]` closes all.
- **F3 / F4 / F5 on a saved session** give its settings as an INI snippet;
  Alt+Enter edits them.
- **Proxy:** HTTP CONNECT (basic auth), SOCKS4, SOCKS4a, SOCKS5 (with or
  without credentials).

### Import

Sessions from other programs appear in `[Imports]` in the plugin root, one
subfolder per source. `Enter` connects with the source's settings and writes
nothing; `F5` copies a session into `sftpplug.ini` (`Ctrl+A` first for a
whole source). `[Refresh]` re-reads a source; `[Add custom location...]` and
`[Manage custom locations]` handle portable installs.

| Source | Found at | Custom location |
|--------|----------|-----------------|
| SecureCRT | `%APPDATA%\VanDyke\Config\Sessions\` | Any SecureCRT session tree |
| PuTTY | `HKCU\Software\SimonTatham\PuTTY\Sessions` | A `putty.reg` export |
| WinSCP | `HKCU\Software\Martin Prikryl\WinSCP 2\Sessions` | A portable `WinSCP.ini` |
| FileZilla | `%APPDATA%\FileZilla\sitemanager.xml` | Any `sitemanager.xml` |
| KiTTY | The registry (`HKCU\Software\9bis.com\KiTTY\Sessions`), and session files in `%APPDATA%`, `%LOCALAPPDATA%`, `%USERPROFILE%` under `KiTTY\Sessions\`, or behind the `.kitty` file association | The `Sessions\` folder or the install root |
| OpenSSH | `%USERPROFILE%\.ssh\config` | Any OpenSSH client config |
| SuperPuTTY | `Sessions.XML` in the folder `%USERPROFILE%\SuperPuTTY.settings` names, else `Documents\SuperPuTTY\`; the rest of a session from the PuTTY (or KiTTY) session it loads | A `Sessions.XML` |

- Only what the plugin can serve is listed: non-SSH protocols, WinSCP
  workspaces and `Default Settings` are left out. Folder trees are kept.
- Passwords come from KiTTY, from FileZilla sites with base64 storage and
  from a SuperPuTTY `-pw`; PuTTY keeps none, WinSCP and SecureCRT are left to
  the prompt. An imported password is read at connect time and kept in
  memory only; `F5` puts it into TC's password manager.
- Pageant use follows `TryAgent` (PuTTY, KiTTY, WinSCP). Key files carry over
  with environment variables resolved.
- An HTTP/SOCKS proxy comes along; a jump host or tunnel becomes the jump
  host. A route the plugin cannot reproduce (a proxy command, a chained jump,
  an OpenSSH `ProxyJump` / `ProxyCommand` inside a `Match` it cannot
  evaluate) is refused rather than connected directly. OpenSSH `Match all` /
  `Match host` apply like `Host`.

---

## Localization

15 languages besides the built-in English: Polish, Russian, German, French,
Spanish, Italian, Czech, Hungarian, Dutch, Brazilian Portuguese, Romanian,
Slovak, Ukrainian, Japanese, Simplified Chinese. The plugin follows TC's
`LanguageIni` in `wincmd.ini`; the translations are UTF-8 files in
`language\`, applied to the dialogs at runtime.

To override, in `sftpplug.ini`:

```ini
[Configuration]
Language=English
```

Accepted: `English`, `Polish`/`pol`/`pl`, `German`/`deu`/`de`,
`French`/`fra`/`fr`, `Spanish`/`esp`/`es`, `Italian`/`ita`/`it`,
`Russian`/`rus`/`ru`, `Czech`/`cs`, `Hungarian`/`hu`, `Japanese`/`ja`,
`Dutch`/`nl`, `Portuguese`/`pt-br`, `Romanian`/`ro`, `Slovak`/`sk`,
`Ukrainian`/`uk`, `Chinese`/`zh-cn`. A custom `language\fin.lng` is picked
with `Language=fin`; a string it lacks falls back to English. The format is
`ID=text`, `#` comments and RC-style `\n \t \\` escapes.

---

## Packages and installation

| Archive | Transfer modes |
|---------|----------------|
| `SFTPplug-<version>.zip` (classic, recommended) | SFTP, SCP, shell transfer |
| `SFTPplug-<version>-extra.zip` | the above + PHP Agent, PHP Shell, LAN Pair |

PHP Agent and LAN Pair open the machine to the network in ways SSH does not
(a file server on the LAN, a script with a shell on a web server), so the
classic build leaves their code out. Both builds use the same file names and
the same `sftpplug.ini`; one installs over the other. A PHP Agent or LAN
Pair session met by the classic build is refused with a message naming the
extra build, and its settings open read-only.

Each archive holds `SFTPplug.wfx64` (x64), `SFTPplug.wfx` (x86),
`pluginst.inf`, the help page, `language\*.lng`, and in the extra build
`sftp.php`. OpenSSL and libssh2 are linked in statically with the static
CRT: no DLLs and no VC++ Redistributable.

Open the ZIP in Total Commander and press Enter to install.

---

## System requirements

| Component | Requirement |
|-----------|-------------|
| Windows | Windows 7 or later |
| Total Commander | 9.0 or later, x64 or x86 |
| libssh2 | 1.11.1, linked in |
| OpenSSL | 3.5.10, linked in (libssh2's crypto backend) |
| Build | Visual Studio 2026, MSVC v145 toolset |

---

## Building and tests

```powershell
.\build-deps.ps1   # once: OpenSSL + libssh2 from the submodules, static /MT
.\build.ps1        # classic + extra, x64 + x86
```

`build-deps.ps1` takes `-SkipOpenSSL`, `-SkipLibssh2`, `-X64Only`; the
libraries go to `src\lib\`, the headers to `src\include\libssh2\` and
`src\lib\include-x64\` / `include-x86\`.

`build.ps1` takes `-classiconly`, `-x64only`, `-nohelp`, `-nozip`,
`-nodeploy`, `-deployextra`. It leaves `bin\SFTPplug.zip`,
`bin\SFTPplug-extra.zip` and `bin\SFTPplug-pdb.zip` (the PDBs, for crash
addresses of that build); the classic build is deployed to the TC plugin
directory unless `-nodeploy`. The MSBuild property `SftpExtra=1` selects the
extra build.

Debug log: `[Configuration] DebugLog=1` in `sftpplug.ini` (read at load)
writes `%TEMP%\sftpplug.log` (another host: `sftpplug-<exe name>.log`,
Double Commander `sftpplug-dc.log`). Passwords, passphrases and quoted
commands are not logged.

Tests, in `tests\`:

| Script | Checks |
|--------|--------|
| `run-unit-tests.ps1` | PPK conversion, text-mode line endings, terminal filter, wildcards, password encryption, the LAN Pair key and more, x64 and x86 (`-Arch`, `-Filter`) |
| `run-integration-tests.ps1` | The built plugin against a real SSH server in every transfer mode (Docker) |
| `run-ui-tests.ps1` | Every dialog in every language rendered and its layout checked |
| `check-languages.ps1` | Every language file translates every string |
| `check-mnemonics.ps1` | Keyboard shortcuts of every dialog in every language |
| `check-package.ps1` | What the built packages hold |
| `check-warnings.ps1` | Builds with every warning an error (by hand, not in CI) |

The release workflow runs the unit tests, the language and mnemonic checks
and the package check.

---

Issues and pull requests:
[github.com/zvldz/totalcmd_sftp](https://github.com/zvldz/totalcmd_sftp)
