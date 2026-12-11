using System.Globalization;

namespace EasyCert.Agent.Gui;

/// <summary>
/// When new versions are installed: as soon as they arrive, or only in a time window. For the whole
/// server, or for one certificate (which may also follow the server's setting).
/// </summary>
internal sealed class WindowForm : Form
{
    private static readonly DayOfWeek[] Week =
        [DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday, DayOfWeek.Friday, DayOfWeek.Saturday, DayOfWeek.Sunday];

    private readonly RadioButton _server = new() { AutoSize = true };
    private readonly RadioButton _immediate = new() { Text = "Immediately, as soon as a new version arrives", AutoSize = true };
    private readonly RadioButton _window = new() { Text = "Only in a time window:", AutoSize = true };
    private readonly CheckBox[] _days = [.. Week.Select(d => new CheckBox { Text = CultureInfo.InvariantCulture.DateTimeFormat.GetAbbreviatedDayName(d), Tag = d, AutoSize = true, Margin = new Padding(0, 3, 10, 3) })];
    private readonly DateTimePicker _from = Time();
    private readonly DateTimePicker _to = Time();
    private readonly FlowLayoutPanel _windowRows;

    /// <summary>True: the certificate follows the server's window (only for a certificate).</summary>
    public bool UseServerWindow { get; private set; }

    /// <summary>The chosen window; null = immediately.</summary>
    public InstallWindow? Result { get; private set; }

    /// <param name="certificateName">The certificate, or null for the server's window.</param>
    /// <param name="options">The current configuration.</param>
    public WindowForm(string? certificateName, AgentOptions options)
    {
        Ui.SetUp(this, certificateName is null ? "Installation window – this server" : $"Installation window – {certificateName}", new Size(560, 400));
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.CenterParent;

        var intro = Ui.Text(certificateName is null
            ? "When this server installs new versions of its certificates. Certificates can have their own setting."
            : $"When this server installs new versions of \"{certificateName}\".", 520);

        var serverText = options.InstallWindow is { Length: > 0 } w ? w : "immediately";
        _server.Text = $"Same as this server ({serverText})";
        _server.Visible = certificateName is not null;

        var days = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        days.Controls.AddRange(_days);
        var quick = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        quick.Controls.Add(Link("Every day", Week));
        quick.Controls.Add(Link("Mon–Fri", Week[..5]));
        quick.Controls.Add(Link("Weekend", Week[5..]));
        var times = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0, 6, 0, 0) };
        times.Controls.AddRange([Ui.FieldLabel("From"), _from, Ui.FieldLabel("to"), _to]);

        _windowRows = new FlowLayoutPanel { FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoSize = true, Padding = new Padding(22, 0, 0, 0), Margin = new Padding(0) };
        _windowRows.Controls.AddRange([days, quick, times]);

        var note = Ui.Note(
            "Times are this server's local time; a window may cross midnight (e.g. 23:00–02:00). "
            + "The first installation, a change made here, \"Install now\" in the portal and a certificate close to expiry are installed at once.",
            520);

        var body = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false };
        body.Controls.AddRange([intro, _server, _immediate, _window, _windowRows, note]);
        foreach (var r in new[] { _server, _immediate, _window })
        {
            r.Margin = new Padding(0, 6, 0, 0);
            r.CheckedChanged += (_, _) => _windowRows.Enabled = _window.Checked;
        }

        var ok = Ui.Button("Save", (_, _) => Accept(), primary: true);
        var cancel = Ui.Button("Cancel", (_, _) => DialogResult = DialogResult.Cancel);
        AcceptButton = ok;
        CancelButton = cancel;
        Controls.Add(body);
        Controls.Add(Ui.ButtonBar(cancel, ok));

        LoadValues(certificateName, options);
    }

    private static DateTimePicker Time() => new()
    {
        Format = DateTimePickerFormat.Custom,
        CustomFormat = "HH:mm",
        ShowUpDown = true,
        Width = 80,
        Margin = new Padding(0, 3, 10, 3),
    };

    private LinkLabel Link(string text, DayOfWeek[] days)
    {
        var link = new LinkLabel { Text = text, AutoSize = true, LinkColor = Ui.Accent, Margin = new Padding(0, 0, 12, 0) };
        link.LinkClicked += (_, _) =>
        {
            foreach (var box in _days)
            {
                box.Checked = days.Contains((DayOfWeek)box.Tag!);
            }
        };
        return link;
    }

    private void LoadValues(string? certificateName, AgentOptions options)
    {
        var own = certificateName is null ? null
            : options.InstallWindows.FirstOrDefault(w => string.Equals(w.Key, certificateName, StringComparison.OrdinalIgnoreCase)).Value;
        var text = certificateName is null ? options.InstallWindow : own;
        InstallWindow? window = null;
        var valid = true;
        try
        {
            window = InstallWindow.Parse(text);
        }
        catch (FormatException)
        {
            valid = false;
        }

        if (certificateName is not null && own is null)
        {
            _server.Checked = true;
        }
        else if (window is null && valid)
        {
            _immediate.Checked = true;
        }
        else
        {
            _window.Checked = true;
        }

        // A sensible default for a new window: every night, 03:00–05:00.
        var days = window?.Days ?? Week;
        foreach (var box in _days)
        {
            box.Checked = days.Contains((DayOfWeek)box.Tag!);
        }

        _from.Value = DateTime.Today + (window?.From ?? new TimeOnly(3, 0)).ToTimeSpan();
        _to.Value = DateTime.Today + (window?.To ?? new TimeOnly(5, 0)).ToTimeSpan();
        _windowRows.Enabled = _window.Checked;
    }

    private void Accept()
    {
        UseServerWindow = _server.Checked;
        Result = null;
        if (_window.Checked)
        {
            try
            {
                Result = new InstallWindow(
                    _days.Where(b => b.Checked).Select(b => (DayOfWeek)b.Tag!),
                    new TimeOnly(_from.Value.Hour, _from.Value.Minute),
                    new TimeOnly(_to.Value.Hour, _to.Value.Minute));
            }
            catch (ArgumentException ex)
            {
                Ui.Error(this, ex.Message);
                return;
            }
        }

        DialogResult = DialogResult.OK;
    }
}
