# The EasyCert agent

The agent is a single executable (`easycert-agent-win-x64.exe`, `easycert-agent-linux-x64`, arm64 builds
too) that runs as a Windows service or a systemd unit. It connects **out** to the EasyCert core over mutual
TLS; nothing connects to it.

## Who decides what

- **The portal authorizes.** For each server you choose which certificates it may receive. Nothing else
  goes from EasyCert to the server: no paths, no commands, no settings.
- **The server decides.** On the server itself you choose where each certificate goes: IIS websites, the
  Windows certificate store, a folder (PEM, PFX or DER), Tomcat, Entra application proxy apps (beta), and
  optionally a command to run before or after (e.g. reload nginx). One certificate can go to several places, and a server can receive several
  certificates.

So a compromised EasyCert server cannot run commands on your servers or write where you did not choose.
The local configuration (`agentsettings.json`) is writable only by administrators: on Linux the agent refuses
to start if it is writable by group or others.

A certificate that the portal allows but that is not configured on the server is not installed anywhere;
the portal shows it as **To configure on the server**. Once configured, the portal shows where it is
installed (e.g. "IIS: Default Web Site") and whether it is up to date.

## When new versions are installed

By default a new version is installed as soon as the agent receives it. A server can instead install new
versions only in an **installation window**, in its local time:

| Window | Meaning |
|---|---|
| `immediate` (or nothing) | As soon as received (default). |
| `daily 03:00-05:00` | Every day between 03:00 and 05:00. |
| `Mon-Fri 22:00-23:30` | Working days, in the evening. |
| `Sat,Sun 01:00-06:00` | At the weekend. |
| `Sun 23:00-02:00` | Crossing midnight: it starts on Sunday and ends on Monday at 02:00. |

The window is set for the whole server and, if needed, differently for one certificate (`setup`, option
`w`; on Windows the **Installation window…** buttons). These are always installed at once, whatever the
window:

- the first installation of a certificate, and any change of where it goes (made on the server);
- **Install now** in the portal (on the certificate, for every server, or on one server): for urgent
  changes, such as a revoked certificate or a change of CA;
- a version that would otherwise expire before the window opens.

While a new version waits, the portal shows it as **Scheduled** with the time the window opens. An invalid
window holds new versions (except on the last day before expiry) and is reported by `check-config` and in
the portal.

## Install on Windows

1. In the portal: **Servers → Add a server**, tab **Windows**. Download the agent and keep the page open: it
   shows the **EasyCert address** and the **association code** (valid for the time you chose, single use).
2. On the server, double-click `easycert-agent-win-x64.exe` (it asks for administrator rights). Type the
   address and paste the code (a code already in the clipboard is filled in), then click **Install**.

   The agent checks that it is talking to *your* EasyCert (the code contains the fingerprint of the EasyCert
   agent CA) before sending anything, associates the server, installs itself in
   `C:\Program Files\EasyCert Agent` and starts the **EasyCert Agent** service. Its identity is kept in
   `C:\ProgramData\EasyCert\Agent`, readable only by SYSTEM and administrators, with the private key also
   protected by DPAPI.
3. In the portal, **Approve** the server and allow it the certificates it needs (**Certificates** button).
4. Back on the server, click **Choose where certificates go…** (later: Start menu → **EasyCert Agent**). For
   each certificate click **Add…** and choose:
   - **IIS website(s)**: tick the sites; their https bindings are pointed at the certificate (SNI and IP
     bindings). A site without an https binding needs one first (IIS Manager → Bindings, any certificate).
   - **Windows certificate store only** (`My` or `WebHosting`), for other software that reads the store.
   - **Folder**: PEM, PFX, DER or all of them, with the file holding the PFX password.
   - **Tomcat**: PKCS#12 keystore or PEM files.
   - **Entra application proxy (beta)**: application proxy apps with a custom domain, once the agent is
     connected with **Entra ID (beta)…** (see [below](#entra-id-application-proxy-beta)).
   - **Run before / Run after**: a program with its arguments, e.g. `C:\Windows\System32\net.exe stop Tomcat9`;
     .bat/.cmd files through `cmd.exe /c`, PowerShell scripts through `powershell.exe -File`
     (**More information and examples** in the window, and [below](#commands-before-and-after)).

   Changes are saved at once and applied by the service within seconds; the list shows the result of each
   installation.

**Silent installation** (scripts, software distribution), from an elevated prompt:

```powershell
easycert-agent-win-x64.exe install --server easycert.example.internal --code EC1.… --quiet
```

The exit code is 0 on success. `--no-start` registers the service without starting it. Running a newer
`easycert-agent-win-x64.exe` on a server where the agent is installed offers to update it, keeping the
association and the configuration. The agent appears in **Apps / Programs and Features**, where it can be
uninstalled (`easycert-agent uninstall --quiet` from a script; `--purge` also removes configuration and
identity).

## Install on Linux

1. In the portal: **Servers → Add a server**, tab **Linux**, and copy the command. It looks like:

   ```bash
   echo 'url="https://easycert.example.internal:8443/api/agent/v1/install/…"' | curl -fsSk --pinnedpubkey 'sha256//…' -K - | sudo sh
   ```

   The command is single use and expires with the code. `--pinnedpubkey` makes curl accept only your
   EasyCert server (its key is pinned in the command), so `-k` does not weaken it. The address, which holds
   the code, goes to curl through its standard input to keep it out of the list of processes.

   This command trusts your EasyCert server for the program that runs as root. The portal also shows a second
   one that takes the script and the agent from the GitHub release and asks for the association code; the server
   then needs Internet access for the installation (see
   [security](security.md#the-agent-cannot-be-ordered-to-run-anything)).
2. Run it on the server. The script downloads the agent from EasyCert, checks its SHA-256, and runs
   `easycert-agent install`, which verifies the EasyCert CA fingerprint, associates the server and installs:
   program `/opt/easycert-agent/easycert-agent` (also as `easycert-agent` in `/usr/local/bin`), configuration
   `/etc/easycert-agent/agentsettings.json` (mode 600), identity `/var/lib/easycert-agent` (mode 700), unit
   `easycert-agent.service` (enabled and started).
3. In the portal, **Approve** the server and allow it the certificates it needs.
4. On the server, choose where each certificate goes:

   ```text
   $ sudo easycert-agent setup
   EasyCert agent setup: choose where each certificate is installed on this server.
     1) www.example.com: allowed, NOT configured on this server
     n) another certificate, by name
     q) quit
   Choose: 1
   ...
   ```

   `sudo easycert-agent status` shows what the portal allows, where each certificate goes and the result of
   the last installation. You can also edit `agentsettings.json` directly (see below); the agent picks up
   changes without a restart.

Without the one-line command (no `curl`, air-gapped servers): download `easycert-agent-linux-x64` from the
portal or the release, check it against `SHA256SUMS`, then
`sudo ./easycert-agent-linux-x64 install --server easycert.example.internal --code EC1.…`. The code can be in the
environment variable `EASYCERT_CODE` instead of `--code`, which the other users of the machine can see.

The address can be a host name, an IP address, `host:port` or a full `https://` URL; without a port, 8443 is
used. If EasyCert publishes the agent API on another port (`AGENT_PORT`), add it: the portal shows the full
address under **Servers → Add a server**. The address does not have to match the EasyCert certificate: trust comes from the pinned EasyCert CA.

## Configuration file

`setup` and the Windows window write this file; editing it by hand is equally fine.

```json
{
  "Agent": {
    "ServerUrl": "https://easycert.example.internal:8443",
    "CaFingerprint": "sha256:…",
    "AllowUpdates": true,
    "InstallWindow": "Mon-Fri 22:00-23:30",
    "InstallWindows": { "app.example.com": "immediate" },
    "Certificates": {
      "www.example.com": [
        { "Type": "Iis", "Sites": [ "Default Web Site", "Shop" ] },
        { "Type": "WindowsCertStore", "StoreName": "WebHosting" }
      ],
      "app.example.com": [
        { "Type": "Folder", "Directory": "/etc/ssl/easycert/app", "Format": "Pem",
          "PostCommand": { "Program": "/usr/bin/systemctl", "Arguments": [ "reload", "nginx" ] } }
      ],
      "tomcat.example.com": [
        { "Type": "Tomcat", "Directory": "/opt/tomcat/conf/tls", "Format": "Pkcs12",
          "PasswordFile": "/opt/tomcat/conf/tls/keystore.pass",
          "PostCommand": { "Program": "/usr/bin/systemctl", "Arguments": [ "restart", "tomcat" ] } }
      ]
    }
  }
}
```

`Certificates` maps the certificate's name **as shown in the portal** (case does not matter) to the list of
places it goes. `InstallWindow` is the server's installation window and `InstallWindows` gives single
certificates their own (see [When new versions are installed](#when-new-versions-are-installed)).

### Destination types

| Type | What it does | Options |
|---|---|---|
| `Iis` | Imports into the store, then points the https bindings of the chosen sites (read from IIS's `applicationHost.config`) at the new certificate. | `Sites`, `StoreName` (default `My`), `RemovePrevious`; advanced: extra HTTP.sys `SniBindings` (`host:port`) and `IpBindings` (`ip:port`) |
| `WindowsCertStore` | Imports into `LocalMachine\<StoreName>`; removes older versions installed by EasyCert for the same certificate. | `StoreName` (`My` or `WebHosting`), `RemovePrevious` |
| `Folder` | Writes files into `Directory`. `Pem` (default): `cert.pem`, `chain.pem`, `fullchain.pem`, `privkey.pem`. `Pfx`: `<FileName>.pfx`. `Der`: `<FileName>.der`. `All`: everything. | `Format`, `FileName` (default `certificate`), `PasswordFile` (required for `Pfx`/`All`), `LegacyPkcs12`, `KeyFileMode` (default `600`) |
| `Tomcat` | `Pkcs12` (default): `<FileName>.p12` (default `keystore.p12`), password in `PasswordFile` (use it as `certificateKeystorePassword`); `Pem`: `cert.pem`, `chain.pem`, `privkey.pem` for the PEM connector attributes. | `Format`, `FileName`, `PasswordFile` (required for `Pkcs12`), `LegacyPkcs12`, `KeyFileMode` |
| `EntraAppProxy` (beta) | Replaces the custom domain certificate of Microsoft Entra application proxy apps through Microsoft Graph. Needs the [Entra ID connection](#entra-id-application-proxy-beta). | `Applications`: Object IDs or Application (client) IDs of their app registrations; `LegacyPkcs12` |

All types accept:

- `PreCommand` / `PostCommand`: `{ "Program": "<absolute path>", "Arguments": [...], "TimeoutSeconds": 120 }`,
  see [Commands before and after](#commands-before-and-after).
- `AllowedNames`: refuse certificates whose names are not all covered (wildcards allowed), as a safety net.

A destination writes only inside its own folder and the folder of its password file, and never through
symbolic links. On Linux it also refuses folders any user can write to and everything below them: `/tmp/certs`
does not work, use for example `/etc/ssl/easycert`. For an extra restriction, list folders in `Agent:AllowedPaths`: every destination must then
be inside one of them.

Password files that do not exist are created with a random password (readable only by the agent's account).
Use `LegacyPkcs12: true` for old consumers (Windows Server 2016, Java 8 before 8u301).

### Commands before and after

A destination can run a program before and after the installation, for example to restart a service. The
program is started directly, **without a shell**, with the agent's account (LocalSystem on Windows, root on
Linux), so it must be a full path. `{thumbprint}` (SHA-1 thumbprint of the new certificate) and
`{directory}` (the destination's folder) are replaced in the arguments; nothing else is. The command must
end within `TimeoutSeconds` (default 120, at most 3600) with exit code 0: if the command **before** fails,
nothing is installed to that destination; every failure is reported in the portal.

Any program works; scripts go through their interpreter:

| What | Program | Arguments |
|---|---|---|
| Program (.exe) | `C:\Windows\System32\net.exe` | `stop Tomcat9` |
| Batch file (.bat, .cmd) | `C:\Windows\System32\cmd.exe` | `/c C:\Scripts\after.cmd {thumbprint}` |
| PowerShell 5.1 (.ps1) | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `-NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:\Scripts\after.ps1 {thumbprint}` |
| PowerShell 7 (.ps1) | `C:\Program Files\PowerShell\7\pwsh.exe` | `-NoProfile -NonInteractive -File C:\Scripts\after.ps1 {thumbprint}` |
| Linux program | `/usr/bin/systemctl` | `reload nginx` |
| Shell script | `/bin/bash` | `/opt/scripts/after.sh {directory}` |
| Executable script (`chmod +x`, `#!/bin/sh`) | `/opt/scripts/after.sh` | `{thumbprint}` |

Pipes, redirections and `&&` work only inside a script (or through `cmd.exe /c` / `/bin/sh -c`). Scripts run
with full rights: keep them where only administrators (root) can change them. The window and `setup` (type
`?`) show the same examples.

When a destination changes, the certificate is installed again there. A failed installation is retried
after `RetryFailedAfterMinutes` (default 30), or at once after a configuration change.

## Entra ID application proxy (beta)

Application proxy apps published with a **custom domain** need their TLS certificate uploaded by hand: Entra
does not renew it. The agent can upload each new version, app by app, through Microsoft Graph.

**Who holds what.** The agent signs in to Entra ID as an app registration of its own, with a certificate
(no secret). Its private key is created on the server and never leaves it: on Windows it is a non-exportable
machine key (CNG) with its certificate in `LocalMachine\My`; on Linux a key file in the state folder readable
only by root. The EasyCert server never gets any access to Entra ID: if it were compromised, it still could
not touch your tenant. The sign-in certificate is valid five years; 60 days before it expires the agent adds
a new one to its own app registration by itself (`addKey` with a proof of possession, which needs no extra
permission) and then removes the old one.

**Set it up** (also in the window: **Entra ID (beta)…** → *How to set it up*; on Linux `setup` → `e`):

1. Entra admin center → **App registrations** → **New registration**, e.g. "EasyCert agent – SERVER"
   (single tenant, no redirect URI).
2. From its **Overview** copy the **Application (client) ID**, the **Object ID** and the **Directory (tenant)
   ID** into the agent.
3. **Create the sign-in certificate** in the agent and upload the `.cer` it saves (public part only) to the
   app registration: **Certificates & secrets** → **Certificates** → **Upload certificate**.
4. **API permissions** → **Add a permission** → **Microsoft Graph** → **Application permissions** →
   `Application.ReadWrite.OwnedBy` → **Grant admin consent**.
5. Make the agent's app an **owner** of the app registration of each application proxy app it manages. The
   admin center lists only users as owners, so use Microsoft Graph PowerShell as an Application Administrator:

   ```powershell
   Connect-MgGraph -Scopes Application.ReadWrite.All
   $agent = Get-MgServicePrincipal -Filter "appId eq '<agent Application (client) ID>'"
   New-MgApplicationOwnerByRef -ApplicationId '<Object ID of the proxy app registration>' `
     -BodyParameter @{ '@odata.id' = "https://graph.microsoft.com/v1.0/directoryObjects/$($agent.Id)" }
   ```

   Simpler but much broader: `Application.ReadWrite.All` instead of `OwnedBy`, with no owners to add; the
   agent could then change every application of the tenant.
6. **Test connection** in the agent, then give the certificate the destination **Entra application proxy
   (beta)** and list its apps, by the Object ID or the Application (client) ID of their app registration
   (App registrations, not Enterprise applications). **Check in Entra ID** shows each app's external URL and
   current certificate.

In the configuration file:

```json
"Agent": {
  "Entra": { "TenantId": "…", "ClientId": "…", "ObjectId": "…" },
  "Certificates": {
    "apps.example.com": [ { "Type": "EntraAppProxy", "Applications": [ "<object or client ID>", "…" ] } ]
  }
}
```

For each app the agent reads its external URL and current certificate, skips it if it already has this
certificate, refuses a certificate that does not cover the external URL (and apps on the default
`msappproxy.net` domain), uploads a PFX that exists only in memory with a random one-time password
(`PATCH /beta/applications/{id}`, `onPremisesPublishing.verifiedCustomDomainKeyCredential`), then reads the
certificate back. The server needs HTTPS access to `login.microsoftonline.com` and `graph.microsoft.com`
(the system proxy settings are used).

> **Beta.** Application proxy is managed through the Microsoft Graph **beta** endpoint, which Microsoft may
> change. Try it on a test app first.

| Message | What to do |
|---|---|
| `AADSTS700027` / `AADSTS700024` | The sign-in certificate is not on the app registration (upload the `.cer`), or the server clock is wrong. |
| `AADSTS700016`, `AADSTS90002` | Wrong client ID or tenant ID. |
| `Authorization_RequestDenied` (403) | Admin consent for `Application.ReadWrite.OwnedBy` is missing, or the agent's app is not an owner of that app registration. |
| No app registration has the ID … | Use the IDs from **App registrations**, not the Object ID of the Enterprise application. |

`uninstall --purge` (and **Disconnect** in the window) deletes the sign-in certificate from the server; remove
it from the app registration too.

## Commands

| | |
|---|---|
| `easycert-agent install --server <address> --code <code> [--quiet] [--no-start]` | Associates the server and installs or updates the service. Without `--code` on an installed server: updates the program only. |
| `easycert-agent setup` | Interactive: where each certificate goes, and the installation windows. |
| `easycert-agent status` | Association, approval, last contact, certificates and their last result. |
| `easycert-agent check-config` | Validates the configuration. |
| `easycert-agent uninstall [--purge]` | Removes the service and the program; `--purge` also configuration and identity. |
| `easycert-agent run` | What the service runs; also usable in the foreground. |
| `easycert-agent version` | Version and runtime. |

On Windows, started without arguments from Explorer, the program opens the installation window (or the
management window once installed). `--config <path>` (or `EASYCERT_AGENT_CONFIG`) selects another
configuration file. `install --prefix <folder>` installs under a folder without a service, for tests and
packaging.

## Updates

With `AllowUpdates: true` the agent installs newer versions offered by the core, only if the manifest is
signed by a key built into the agent and the package hash matches. It never downgrades. Set it to `false` to
update by hand: run the new package's `install` (or double-click it on Windows).
