# The EasyCert agent

The agent is a single executable (`easycert-agent-win-x64.exe`, `easycert-agent-linux-x64`, arm64 builds
too) that runs as a Windows service or a systemd unit. It connects **out** to the EasyCert core over mutual
TLS; nothing connects to it.

## Who decides what

- **The portal authorizes.** For each server you choose which certificates it may receive. Nothing else
  goes from EasyCert to the server: no paths, no commands, no settings.
- **The server decides.** On the server itself you choose where each certificate goes: IIS websites, the
  Windows certificate store, a folder (PEM, PFX or DER), Tomcat, and optionally a command to run before or
  after (e.g. reload nginx). One certificate can go to several places, and a server can receive several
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
   - **Run before / Run after**: a program with its arguments, e.g. `C:\Windows\System32\net.exe stop Tomcat9`.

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
   curl -fsSk --pinnedpubkey 'sha256//…' https://easycert.example.internal:8443/api/agent/v1/install/… | sudo sh
   ```

   The command is single use and expires with the code. `--pinnedpubkey` makes curl accept only your
   EasyCert server (its key is pinned in the command), so `-k` does not weaken it.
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
`sudo ./easycert-agent-linux-x64 install --server easycert.example.internal --code EC1.…`.

The address can be a host name, an IP address, `host:port` or a full `https://` URL; without a port, 8443 is
used. The address does not have to match the EasyCert certificate: trust comes from the pinned EasyCert CA.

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

All types accept:

- `PreCommand` / `PostCommand`: `{ "Program": "<absolute path>", "Arguments": [...], "TimeoutSeconds": 120 }`.
  Programs run directly, never through a shell. The only placeholders are `{thumbprint}` and `{directory}`,
  both computed locally. A failing pre-command stops that destination; the result is reported in the portal.
- `AllowedNames`: refuse certificates whose names are not all covered (wildcards allowed), as a safety net.

A destination writes only inside its own folder and the folder of its password file, and never through
symbolic links. For an extra restriction, list folders in `Agent:AllowedPaths`: every destination must then
be inside one of them.

Password files that do not exist are created with a random password (readable only by the agent's account).
Use `LegacyPkcs12: true` for old consumers (Windows Server 2016, Java 8 before 8u301).

When a destination changes, the certificate is installed again there. A failed installation is retried
after `RetryFailedAfterMinutes` (default 30), or at once after a configuration change.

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
