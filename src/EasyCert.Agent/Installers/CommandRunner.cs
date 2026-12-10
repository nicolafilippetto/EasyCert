using System.Diagnostics;
using System.Text;

namespace EasyCert.Agent.Installers;

public sealed record CommandResult(int ExitCode, string Output);

/// <summary>Runs locally configured programs, without a shell, with a timeout.</summary>
public sealed class CommandRunner(ILogger<CommandRunner> logger)
{
    public async Task<CommandResult> RunAsync(string program, IEnumerable<string> arguments, TimeSpan timeout, CancellationToken ct)
    {
        var psi = new ProcessStartInfo(program)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            CreateNoWindow = true,
        };
        foreach (var a in arguments)
        {
            psi.ArgumentList.Add(a);
        }

        logger.LogInformation("Running {Program} {Arguments}", program, string.Join(' ', psi.ArgumentList));
        using var process = Process.Start(psi) ?? throw new InvalidOperationException($"Could not start {program}.");
        var output = new StringBuilder();
        process.OutputDataReceived += (_, e) => { if (e.Data is not null) { lock (output) { output.AppendLine(e.Data); } } };
        process.ErrorDataReceived += (_, e) => { if (e.Data is not null) { lock (output) { output.AppendLine(e.Data); } } };
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        try
        {
            await process.WaitForExitAsync(cts.Token);
        }
        catch (OperationCanceledException)
        {
            process.Kill(entireProcessTree: true);
            throw new TimeoutException($"{Path.GetFileName(program)} did not finish within {timeout.TotalSeconds:0} s.");
        }

        string text;
        lock (output)
        {
            text = output.ToString().Trim();
        }

        return new CommandResult(process.ExitCode, text.Length > 4000 ? text[..4000] : text);
    }

    /// <summary>Runs a pre/post command from the local configuration; only local placeholders are substituted.</summary>
    public async Task RunHookAsync(string hook, CommandOptions command, IReadOnlyDictionary<string, string> placeholders, CancellationToken ct)
    {
        var args = command.Arguments.Select(a => placeholders.Aggregate(a, (s, p) => s.Replace("{" + p.Key + "}", p.Value, StringComparison.Ordinal)));
        var result = await RunAsync(command.Program, args, TimeSpan.FromSeconds(Math.Clamp(command.TimeoutSeconds, 1, 3600)), ct);
        if (result.ExitCode != 0)
        {
            throw new InvalidOperationException($"{hook} command {Path.GetFileName(command.Program)} failed with exit code {result.ExitCode}: {result.Output}");
        }
    }
}
