using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

namespace EasyCert.Agent;

/// <summary>
/// Makes the agent's own folders belong to the system before the agent writes its program, configuration or
/// identity there. A folder that someone else created first (ProgramData lets ordinary users create folders on
/// Windows) would otherwise keep its owner, who could change its permissions back at any time.
/// </summary>
internal static class InstallPermissions
{
    /// <summary>
    /// Windows: owner Administrators, only SYSTEM and Administrators, nothing inherited, and everything already
    /// inside reset to inherit just that. Linux: created if needed, never a symbolic link, owned by root when
    /// running as root, with <paramref name="linuxMode"/>.
    /// </summary>
    public static void Secure(string directory, UnixFileMode linuxMode, bool resetContents)
    {
        if (new DirectoryInfo(directory).LinkTarget is not null)
        {
            throw new SetupException($"{directory} is a symbolic link: remove it and run the installation again.");
        }

        if (OperatingSystem.IsWindows())
        {
            Directory.CreateDirectory(directory);
            SecureWindows(directory, resetContents);
            return;
        }

        Directory.CreateDirectory(directory, linuxMode);
        if (Environment.IsPrivilegedProcess)
        {
            ChownRoot(directory);
        }

        File.SetUnixFileMode(directory, linuxMode);
    }

    [SupportedOSPlatform("windows")]
    private static void SecureWindows(string directory, bool resetContents)
    {
        var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
        var administrators = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
        var security = new DirectorySecurity();
        security.SetOwner(administrators);
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in new[] { system, administrators })
        {
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Allow));
        }

        var info = new DirectoryInfo(directory);
        info.SetAccessControl(security);
        if (!resetContents)
        {
            return;
        }

        // Files and folders already there: owner Administrators, no rules of their own, only what they inherit.
        foreach (var entry in info.EnumerateFileSystemInfos("*", SearchOption.AllDirectories))
        {
            if (entry is DirectoryInfo dir)
            {
                var child = new DirectorySecurity();
                child.SetOwner(administrators);
                child.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                dir.SetAccessControl(child);
            }
            else if (entry is FileInfo file)
            {
                var child = new FileSecurity();
                child.SetOwner(administrators);
                child.SetAccessRuleProtection(isProtected: false, preserveInheritance: false);
                file.SetAccessControl(child);
            }
        }
    }

    private static void ChownRoot(string path)
    {
        var chown = File.Exists("/usr/bin/chown") ? "/usr/bin/chown" : "/bin/chown";
        using var process = System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(chown)
        {
            ArgumentList = { "-h", "0:0", path },
            UseShellExecute = false,
            RedirectStandardError = true,
        }) ?? throw new SetupException($"Could not run {chown}.");
        var error = process.StandardError.ReadToEnd();
        process.WaitForExit();
        if (process.ExitCode != 0)
        {
            throw new SetupException($"Could not make {path} belong to root: {error.Trim()}");
        }
    }
}
