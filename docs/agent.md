# The EasyCert agent

The agent is a single executable (`easycert-agent`, `easycert-agent.exe`) that runs as a Windows service or a
systemd unit. It connects **out** to the EasyCert core over mutual TLS; nothing connects to it.

## The security rule

Everything that runs or is written on the server is defined **only in the agent's local configuration**
(`agentsettings.json`):

- the **actions** (where and how a certificate is installed),
- the **commands** run before/after installation (no shell; fixed program and arguments),
- the **folders** files may be written to (`AllowedPaths`),
- which certificate names an action accepts (`AllowedNames`).

The core only knows each action's *name and type*. It can say "install certificate C with action `web`" and
nothing else, so a compromised EasyCert server cannot run arbitrary commands on your servers or write outside
the allowed folders. The file must be writable only by administrators: on Linux the agent refuses to start if
it is writable by group or others; on Windows the installer restricts the folder to SYSTEM and Administrators.

## Install

1. In the portal: **Servers → Add a server → Create token**. Copy the server URL, CA fingerprint and command.
2. Download the agent for the platform from the release (`easycert-agent-win-x64.exe`,
   `easycert-agent-linux-x64`, arm64 builds too) and check it against `SHA256SUMS`.

**Windows** (PowerShell as Administrator):

```powershell
.\install-windows.ps1 -Package .\easycert-agent-win-x64.exe `
    -ServerUrl https://easycert.example.internal:8443 -CaFingerprint sha256:... -Token ect_...
```

Installs to `C:\Program Files\EasyCert Agent`, state in `C:\ProgramData\EasyCert\Agent` (keys protected with
DPAPI), service `EasyCertAgent`.

**Linux** (root):

```bash
sudo ./install-linux.sh --package ./easycert-agent-linux-x64 \
     --server-url https://easycert.example.internal:8443 --ca-fingerprint sha256:... --token ect_...
```

Installs to `/opt/easycert-agent`, configuration `/etc/easycert-agent/agentsettings.json`, state
`/var/lib/easycert-agent`, unit `easycert-agent.service`.

3. Edit the configuration (below), run `easycert-agent check-config`, restart the service.
4. In the portal, check the server's details and **Approve** it. Then assign certificates to its actions from
   each certificate's page.

The enrollment command checks the EasyCert CA fingerprint before sending anything: a wrong fingerprint stops
it. Tokens work once and expire.

## Configuration

```json
{
  "Agent": {
    "ServerUrl": "https://easycert.example.internal:8443",
    "CaFingerprint": "sha256:…",
    "AllowedPaths": [ "C:\\certs", "/etc/ssl/easycert", "/opt/tomcat/conf/tls" ],
    "AllowUpdates": true,
    "Actions": {
      "iis":    { "Type": "Iis", "SniBindings": [ "www.example.com:443" ], "IpBindings": [ "0.0.0.0:443" ] },
      "store":  { "Type": "WindowsCertStore", "StoreName": "My" },
      "nginx":  { "Type": "Folder", "Directory": "/etc/ssl/easycert/web", "Format": "Pem",
                  "AllowedNames": [ "www.example.com", "*.example.com" ],
                  "PostCommand": { "Program": "/usr/bin/systemctl", "Arguments": [ "reload", "nginx" ] } },
      "tomcat": { "Type": "Tomcat", "Directory": "/opt/tomcat/conf/tls", "Format": "Pkcs12",
                  "PasswordFile": "/opt/tomcat/conf/tls/keystore.pass",
                  "PostCommand": { "Program": "/usr/bin/systemctl", "Arguments": [ "restart", "tomcat" ] } }
    }
  }
}
```

### Action types

| Type | What it does | Options |
|---|---|---|
| `Folder` | Writes files into `Directory`. `Pem` (default): `cert.pem`, `chain.pem`, `fullchain.pem`, `privkey.pem`. `Pfx`: `<FileName>.pfx`. `Der`: `<FileName>.der`. `All`: everything. | `Format`, `FileName` (default `certificate`), `PasswordFile` (required for `Pfx`/`All`), `LegacyPkcs12`, `KeyFileMode` (default `600`) |
| `Tomcat` | `Pkcs12` (default): `<FileName>.p12` (default `keystore.p12`), password in `PasswordFile` (use it as `certificateKeystorePassword`); `Pem`: `cert.pem`, `chain.pem`, `privkey.pem` for the PEM connector attributes. | `Format`, `FileName`, `PasswordFile` (required for `Pkcs12`), `LegacyPkcs12`, `KeyFileMode` |
| `WindowsCertStore` | Imports into `LocalMachine\<StoreName>` with a non-exportable key; removes older versions installed by EasyCert. | `StoreName` (default `My`), `RemovePrevious` |
| `Iis` | As WindowsCertStore, then points the HTTP.sys bindings at the new certificate (used by IIS). | `SniBindings` (`host:port`), `IpBindings` (`ip:port`) |

All types accept:

- `AllowedNames`: refuse certificates whose names are not all covered (wildcards allowed),
- `PreCommand` / `PostCommand`: `{ "Program": "<absolute path>", "Arguments": [...], "TimeoutSeconds": 120 }`.
  Programs run directly, never through a shell. The only placeholders are `{thumbprint}` and `{directory}`,
  both computed locally. A failing pre-command stops the installation; the result is reported in the portal.

Password files that do not exist are created with a random password (readable only by the agent's account).
Use `LegacyPkcs12: true` for old consumers (Windows Server 2016, Java 8 before 8u301).

## Commands

| | |
|---|---|
| `easycert-agent run` | Default; what the service runs. |
| `easycert-agent enroll --token <token>` | One-time enrollment. |
| `easycert-agent check-config` | Validates the configuration (types, absolute commands, paths inside `AllowedPaths`). |
| `easycert-agent version` | Version and runtime. |

`--config <path>` (or `EASYCERT_AGENT_CONFIG`) selects another configuration file.

## Updates

With `AllowUpdates: true` the agent installs newer versions offered by the core, only if the manifest is
signed by a key built into the agent and the package hash matches. It never downgrades. Set it to `false` to
update by hand (re-run the installer with the new package).
