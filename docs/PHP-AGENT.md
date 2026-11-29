# PHP Agent and PHP Shell

*Extra build only.* The plugin help (`php-agent.html`, `php-shell.html`)
covers the use; this page covers how it works and how to deploy the script.

## PHP Agent (HTTP)

A single `sftp.php` on the web server, for hosts with no SSH account. The
plugin talks to it over WinHTTP: an upload goes as `application/octet-stream`
chunks, a download comes back as raw bytes.

Operations: `PROBE`, `LIST`, `STAT`, `GET`, `PUT`, `FINALIZE`, `DELETE`,
`MKDIR`, `RMDIR`, `RENAME`, `HASH`, `SHELL_EXEC`, `TAR_STREAM`,
`TAR_EXTRACT`, `TAR_PACK`.

### Signed requests (TCSFTP-HMAC-V2)

The password never leaves the computer. `PROBE`, the only unsigned request,
gives the salt and the server's clock; every other request carries an
HMAC-SHA256 signature over its method, operation, every parameter, the hash
of its body, the time and a single-use nonce. A body is staged and checked
against its signed hash before the agent uses any of it.

```mermaid
sequenceDiagram
    autonumber
    participant P as Plugin
    participant A as sftp.php
    P->>A: GET ?op=PROBE (unsigned)
    A-->>P: agent version · auth scheme · salt · Date header
    Note over P: key = SHA-256(salt + ":" + password)<br/>clock offset taken from Date
    rect rgba(31, 111, 235, 0.12)
    Note over P,A: every other request
    P->>A: method · op · parameters · body<br/>X-SFTP-TS · X-SFTP-NONCE · X-SFTP-CONTENT-SHA256<br/>X-SFTP-SIGNATURE-V2 = HMAC-SHA256(key, canonical request)
    Note over A: time inside the window?<br/>nonce not seen before?<br/>signature matches?<br/>staged body matches its hash?
    alt every check passes
        A-->>P: the result: listing, file bytes, status
    else any check fails
        A-->>P: 401 · AUTH_REQUIRED · BAD_SIGNATURE · NONCE_REPLAY · TIMESTAMP_EXPIRED · BAD_CONTENT_HASH
    end
    end
```

The agent keeps only the salted hash (`AGENT_PSK_SALT`, `AGENT_PSK_SHA256`)
or reads the password from the `TC_SFTP_AGENT_PSK` environment variable;
either way it derives the same key. Plugins before 10.3.1 sent the password
itself or signed only part of a request; `AGENT_ACCEPT_LEGACY_AUTH = true`
lets them in while they are still around.

### TAR streaming: upload (TAR_EXTRACT) and batch download (TAR_PACK)

With `php_tar` on in the session, a directory copy or a batch of files goes
as one TAR over one HTTP request instead of a request per file — on shared
hosting each request costs a full round trip.

**Upload.** TC's `PUT_MULTI` / `PUT_MULTI_THREAD` status brackets the batch.
The plugin computes the total size first, then streams a POSIX ustar TAR in
one POST to `?op=TAR_EXTRACT`; the script extracts it as it arrives, with no
temporary files. `Content-Length` is 64-bit. A plain `.tar` upload without
`php_tar` is an ordinary file.

**Download.** On `GET_MULTI` / `GET_MULTI_THREAD` each `FsGetFileW` is
queued; when the batch ends, one POST to `?op=TAR_PACK` carries the paths and
the script streams the TAR straight to `php://output`, so a large archive
does not hit a gateway timeout. The plugin writes each file as its entry
arrives.

Both directions handle GNU LongLink (`././@LongLink`, typeflag `L`) for paths
over 99 characters. A file over 8 589 934 591 bytes (the ustar limit) is
skipped without breaking the rest of the archive.

## PHP Shell (HTTP)

The same `sftp.php`, commands through `SHELL_EXEC`. The working directory is
kept across requests. Commands run as the web server user, outside
`AGENT_ROOT` too; set `AGENT_ALLOW_SHELL = false` in `sftp.php` when the
shell is not needed. Full-screen programs (vi, top, mc) do not work.

**History.** Up / Down walk it. Up to 128 commands are kept in
`%APPDATA%\GHISLER\shell_history.txt` (UTF-8, one per line), a command
repeated right after itself is kept once, and the file is rewritten through
a `.tmp` and a rename, so a crash leaves the old one whole. `history -c` or
`clear history` empties it and deletes the file; `exit` keeps it.

## Deploying sftp.php

> **`sftp.php` and the plugin are a matched pair** — after updating the
> plugin, upload the `sftp.php` that came with it.
>
> The `sftp.php` in the package has **no password configured**: uploaded as
> it is, it answers HTTP 503. Follow the order below.

**1. Configure and save the session in Total Commander.** In the connection
dialog:

| Field | Value |
|-------|-------|
| **Connect to** | Full URL of `sftp.php`, e.g. `https://example.com/sftp.php` |
| **Transfer mode** | `PHP Agent (HTTP)` or `PHP Shell (HTTP)` |
| **Password** | The shared secret |

On **Save** the plugin writes the salted SHA-256 (`AGENT_PSK_SALT` +
`AGENT_PSK_SHA256`) into its local copy of `sftp.php`. The password itself is
not written there.

**2. Upload that local copy** — not the one from the download package:

```
...\Total Commander\plugins\wfx\SFTPplug\sftp.php  →  https://example.com/sftp.php
```

**3. Check it.** Open `https://example.com/sftp.php?op=LIST` in a browser
(`?op=PROBE` answers 200 whether a password is configured or not):

| Response | Meaning |
|----------|---------|
| HTTP 401 `AUTH_REQUIRED` | Ready: the script runs and wants a signed request |
| HTTP 503 `AGENT_NOT_CONFIGURED` | No password configured — the wrong file was uploaded; repeat from step 1 |
| HTTP 404 | Wrong URL or not uploaded |

**4. Connect** with the saved session.

### Security model

| Location | Stored | Password exposed? |
|----------|--------|-------------------|
| `sftpplug.ini` (your PC) | The password, as any session password (TC master password or DPAPI) | No |
| `sftp.php` (server) | `AGENT_PSK_SALT` + SHA-256(salt + password) | No — one-way, but it is the signing key: keep the file private |
| Network | A signature per request | No — the password never travels |

Reading `sftp.php` on the server gives the hash, which signs requests but
does not reveal the password; a long random password keeps it from being
guessed offline. Requests cannot be altered or replayed even over plain HTTP,
but the files themselves can be read there: use HTTPS beyond local testing.
