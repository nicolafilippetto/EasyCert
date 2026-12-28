using System.Runtime.CompilerServices;

namespace EasyCert.Tests;

/// <summary>
/// The agent refuses to write below a folder any user can write to, and /tmp is one: on Unix the temporary
/// folders of the tests go under the build output instead.
/// </summary>
internal static class TestTempFolder
{
    [ModuleInitializer]
    internal static void Use()
    {
        if (!OperatingSystem.IsWindows())
        {
            Environment.SetEnvironmentVariable("TMPDIR", Directory.CreateDirectory(Path.Combine(AppContext.BaseDirectory, "tmp")).FullName);
        }
    }
}
