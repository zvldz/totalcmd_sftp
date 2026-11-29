# LAN Pair

*Extra build only.* How to set it up is in the plugin help (`lan-pair.html`);
this page describes how it works.

Direct Windows-to-Windows file transfer without SSH: UDP discovery, a
password-authenticated handshake (PAIR3) and an encrypted line-based command
protocol (LAN2) on one TCP connection.

## Discovery (UDP broadcast)

A background thread broadcasts peer announcements and collects incoming ones.

| Parameter | Default |
|-----------|---------|
| UDP broadcast port | 45845 |
| TCP pairing port | 45846 |
| Broadcast interval | 2000 ms |
| App tag | `KVCPAIR/1` |

An announcement carries `peerId`, `hostName`, `displayName`, `ip`, `tcpPort`
and `role` (`Donor` / `Receiver` / `Dual`).

## PAIR3 handshake and encrypted channel

Both computers are given the same pairing password. Each turns it into the
pair key, `PBKDF2-HMAC-SHA256(password, salt, 120 000 iterations, 32 bytes)`
with the salt derived from the two peer ids, and neither ever sends it:

```mermaid
sequenceDiagram
    autonumber
    participant C as Receiver (client)
    participant S as Donor (LAN Pair server)
    Note over C,S: UDP 45845: both announce themselves every 2 s, the client learns the server's address
    Note over C,S: each side holds the pair key: from the password, or from DPAPI after an earlier session
    C->>S: TCP 45846 · PAIR3 HELLO clientId role
    S->>C: PAIR3 SHARE serverId name role pB
    Note over C: pA = x·G + w·M<br/>K = x·(pB − w·N), keys from the transcript
    C->>S: PAIR3 CONFIRM pA cA
    Note over S: cA checked in constant time<br/>wrong: 1 s delay, PAIR3 FAIL bad-auth
    S->>C: PAIR3 OK cB
    Note over C,S: cB checked · the proven pair key is stored with DPAPI on both sides
    rect rgba(46, 160, 67, 0.15)
    Note over C,S: AES-256-GCM from here on · own key and IV prefix per direction · numbered frames
    C->>S: LAN2 HELLO
    S->>C: LAN2 READY
    C->>S: ROOTS · LIST · GET · PUT · MKDIR · DEL · REN
    S->>C: OK + listing lines or file bytes
    end
```

On the wire, before the encryption starts:

```
Client → Server:  PAIR3 HELLO   <clientId> <role>
Server → Client:  PAIR3 SHARE   <serverId> <displayName> <role> <pB>
Client → Server:  PAIR3 CONFIRM <pA> <cA>
Server → Client:  PAIR3 OK      <cB>            or  PAIR3 FAIL <reason>
```

`pA`, `pB`, `cA` and `cB` are SPAKE2 (RFC 9382, suite
SPAKE2-P256-SHA256-HKDF-HMAC; the client is A, the server B), with the pair
key, through HKDF and reduced modulo the group order, as the password scalar.
Someone who records the exchange learns nothing to test passwords against
offline; someone who joins it gets one guess per connection, and a wrong
proof costs a second. The implementation is checked against the RFC's test
vector.

From then on every byte goes in AES-256-GCM frames: a 4-byte length (in the
additional data), the ciphertext, a 16-byte tag. Each direction has its own key
and IV prefix from `HKDF(Ke, salt = Hash(TT))`, and the IV carries a frame
counter, so a frame that is altered, replayed, dropped or reordered ends the
connection. A plugin older than 10.3.1 speaks PAIR1 and gets
`PAIR1 FAIL upgrade-required`: both computers need 10.3.1 or later.

Pairing requires the password. After a successful handshake each side stores
the pair key, and later sessions may leave the password empty.

## LAN2 commands

After `LAN2 HELLO` / `LAN2 READY` the client sends one command per line and
the server answers `OK ...` or `ERR <reason>`. Paths and names are UTF-8,
base64-encoded.

| Command | Answer |
|---------|--------|
| `ROOTS` | `OK <n>`, then one drive per line |
| `LIST <path>` | `OK <n>`, then `<F\|D> <size> <mtime> <attrs_hex> <name>` per entry (`mtime` is a FILETIME as one 64-bit number) |
| `GET <path> <offset>` | `OK <size>`, then that many raw bytes from the offset |
| `PUT <path> <size>` | `OK`, then the client sends the bytes; `DONE` or `ERR write-failed` at the end |
| `MKDIR <path>` | `OK` |
| `DEL <path>` | `OK` |
| `REN <old> <new> <0\|1>` | `OK`, or `ERR exists` when the target is taken and the flag is `0` |
| `QUIT` | `BYE` |

A session can be given a lifetime in minutes (`lanpairtimeout=` in the
session's INI section): the first command after it runs out closes the
connection.

## Roles

| Role | INI value | Behavior |
|------|-----------|----------|
| **Donor** | `lanpairrole=2` | Starts the local LAN Pair file server; waits for incoming Receiver connections; refuses to initiate outgoing connections. Use on the machine whose files will be accessed remotely. |
| **Receiver** | `lanpairrole=1` | Does not start a local file server; connects as client to the Donor. Use on the machine that will browse and transfer files. |
| **Auto** | `lanpairrole=0` | Starts the local file server and shows a guided 60-second pairing wizard. |

In the **Auto** wizard: **Yes** = connect immediately to the discovered peer
(this machine acts as Receiver/client); **No** = stay as server/Donor;
**Cancel** = stop server.

## TrustedInstaller access

When the **Trusted Installer** checkbox (`lanparti=1`) is enabled:

- **As Donor (server):** incoming connections are served under
  TrustedInstaller impersonation — the remote Receiver can read, write,
  delete and rename files owned by TrustedInstaller on this machine (e.g.
  files in `C:\Windows\`, Windows Update caches, `WindowsApps`).
- **As Receiver (client):** file transfers on this machine run under TI
  impersonation — downloading to TI-protected local directories and
  uploading from TI-protected local paths.

Impersonation is per connection (server) or per transfer (client) and is
always reverted after use. Requires `SeDebugPrivilege` (elevated TC). The
TrustedInstaller service is started if it is not already running.

## Pair key storage

Pair keys are held as DPAPI blobs in `%APPDATA%\GHISLER\sftpplug.secrets`,
named `lanpair_trust_srv_<serverPeerId>__<clientPeerId>` and
`lanpair_trust_cli_...`, one per peer pair and direction. They are saved for
the Windows user account: other accounts on the machine cannot read them. The
handshake runs as the user, so the TrustedInstaller context never needs them.
A key is stored only after the peer has proved it holds the same one; a blob
that no longer decrypts is deleted, and the next connection made with the
password stores the key again.
