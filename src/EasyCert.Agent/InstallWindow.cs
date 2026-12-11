using System.Globalization;

namespace EasyCert.Agent;

/// <summary>
/// When this server installs new versions of a certificate, in the server's local time, e.g.
/// "daily 03:00-05:00", "Mon-Fri 22:00-23:30" or "Sat,Sun 01:00-06:00". A window may cross midnight
/// ("Sun 23:00-02:00" starts on Sunday). No window (or "immediate") means: as soon as received.
/// </summary>
public sealed class InstallWindow
{
    public const string Immediate = "immediate";

    private static readonly string[] DayNames = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    private static readonly DayOfWeek[] WeekFromMonday =
        [DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday];

    public InstallWindow(IEnumerable<DayOfWeek> days, TimeOnly from, TimeOnly to)
    {
        Days = [.. days.Distinct().OrderBy(d => Array.IndexOf(WeekFromMonday, d))];
        if (Days.Count == 0)
        {
            throw new ArgumentException("Choose at least one day.");
        }

        if (from == to)
        {
            throw new ArgumentException("The window must not start and end at the same time.");
        }

        From = from;
        To = to;
    }

    /// <summary>Days on which the window opens (for a window crossing midnight: the day it starts).</summary>
    public IReadOnlyList<DayOfWeek> Days { get; }

    public TimeOnly From { get; }

    public TimeOnly To { get; }

    public bool EveryDay => Days.Count == 7;

    /// <summary>Parses a window; empty text or "immediate" gives null (no window).</summary>
    public static InstallWindow? Parse(string? text)
    {
        var s = text?.Trim() ?? "";
        if (s.Length == 0 || s.Equals(Immediate, StringComparison.OrdinalIgnoreCase))
        {
            return null;
        }

        var parts = s.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length is < 1 or > 2)
        {
            throw new FormatException($"\"{s}\" is not an installation window: write for example \"daily 03:00-05:00\" or \"Mon-Fri 22:00-23:30\".");
        }

        var days = parts.Length == 1 || parts[0].Equals("daily", StringComparison.OrdinalIgnoreCase)
            ? [.. WeekFromMonday]
            : ParseDays(parts[0]);
        var times = parts[^1].Split('-');
        if (times.Length != 2 || !TryTime(times[0], out var from) || !TryTime(times[1], out var to))
        {
            throw new FormatException($"\"{parts[^1]}\" is not a time range: write it as 03:00-05:00.");
        }

        try
        {
            return new InstallWindow(days, from, to);
        }
        catch (ArgumentException ex)
        {
            throw new FormatException(ex.Message, ex);
        }
    }

    private static List<DayOfWeek> ParseDays(string text)
    {
        var days = new List<DayOfWeek>();
        foreach (var item in text.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var range = item.Split('-');
            var first = Day(range[0]);
            var last = range.Length == 2 ? Day(range[1]) : first;
            if (range.Length > 2)
            {
                throw new FormatException($"\"{item}\" is not a day or a range of days.");
            }

            var i = Array.IndexOf(WeekFromMonday, first);
            while (true)
            {
                days.Add(WeekFromMonday[i]);
                if (WeekFromMonday[i] == last)
                {
                    break;
                }

                i = (i + 1) % 7;
            }
        }

        return days;
    }

    private static DayOfWeek Day(string text)
    {
        var i = Array.FindIndex(DayNames, d => text.Trim().StartsWith(d, StringComparison.OrdinalIgnoreCase) && text.Trim().Length >= 3);
        return i >= 0 ? (DayOfWeek)i : throw new FormatException($"\"{text}\" is not a day: use Mon, Tue, Wed, Thu, Fri, Sat, Sun.");
    }

    private static bool TryTime(string text, out TimeOnly time)
        => TimeOnly.TryParseExact(text.Trim(), ["H:mm", "HH:mm"], CultureInfo.InvariantCulture, DateTimeStyles.None, out time);

    /// <summary>Whether the window is open at a local time.</summary>
    public bool IsOpen(DateTime local) => CurrentStart(local) is not null;

    /// <summary>The start of the window that is open at <paramref name="local"/>, if any.</summary>
    private DateTime? CurrentStart(DateTime local)
    {
        // The window open now started today or, crossing midnight, yesterday.
        for (var back = 0; back <= 1; back++)
        {
            var day = local.Date.AddDays(-back);
            if (!Days.Contains(day.DayOfWeek))
            {
                continue;
            }

            var start = day + From.ToTimeSpan();
            var end = (From < To ? day : day.AddDays(1)) + To.ToTimeSpan();
            if (local >= start && local < end)
            {
                return start;
            }
        }

        return null;
    }

    /// <summary>When the window is next open: <paramref name="local"/> itself when it is open now.</summary>
    public DateTime NextOpen(DateTime local)
    {
        if (IsOpen(local))
        {
            return local;
        }

        for (var ahead = 0; ahead <= 7; ahead++)
        {
            var day = local.Date.AddDays(ahead);
            var start = day + From.ToTimeSpan();
            if (start > local && Days.Contains(day.DayOfWeek))
            {
                return start;
            }
        }

        throw new InvalidOperationException("Unreachable: a window opens at least once a week.");
    }

    public override string ToString()
    {
        var times = $"{From:HH\\:mm}-{To:HH\\:mm}";
        return EveryDay ? $"daily {times}" : $"{DaysText()} {times}";
    }

    /// <summary>Days as text, with runs collapsed: "Mon-Fri", "Sat,Sun", "Mon,Wed,Fri".</summary>
    private string DaysText()
    {
        var idx = Days.Select(d => Array.IndexOf(WeekFromMonday, d)).ToList();
        var parts = new List<string>();
        for (var i = 0; i < idx.Count;)
        {
            var j = i;
            while (j + 1 < idx.Count && idx[j + 1] == idx[j] + 1)
            {
                j++;
            }

            var first = DayNames[(int)WeekFromMonday[idx[i]]];
            var last = DayNames[(int)WeekFromMonday[idx[j]]];
            parts.Add(j - i >= 2 ? $"{first}-{last}" : j > i ? $"{first},{last}" : first);
            i = j + 1;
        }

        return string.Join(',', parts);
    }
}
