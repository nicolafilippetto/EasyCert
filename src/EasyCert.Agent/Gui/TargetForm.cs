using EasyCert.Agent.Entra;
using EasyCert.Agent.Installers;

namespace EasyCert.Agent.Gui;

/// <summary>Where one certificate goes: IIS sites, the certificate store, a folder or Tomcat, plus optional commands.</summary>
internal sealed class TargetForm : Form
{
    private static readonly (string Type, string Text)[] Types =
    [
        (TargetTypes.Iis, "IIS website(s)"),
        (TargetTypes.WindowsCertStore, "Windows certificate store only"),
        (TargetTypes.Folder, "Folder (PEM, PFX or DER files)"),
        (TargetTypes.Tomcat, "Tomcat (PKCS#12 keystore or PEM)"),
        (TargetTypes.EntraAppProxy, "Entra application proxy (beta)"),
    ];

    private readonly string _certificateName;
    private readonly InstallerRegistry _registry;
    private readonly IReadOnlyCollection<string> _allowedPaths;
    private readonly TargetOptions _original;
    private readonly AgentOptions? _options;

    private readonly ComboBox _type = new() { DropDownStyle = ComboBoxStyle.DropDownList, MinimumSize = new Size(320, 0) };
    private readonly CheckedListBox _sites = new() { CheckOnClick = true, Height = 130, IntegralHeight = false };
    private readonly Label _sitesNote = Ui.Text("", 480);
    private readonly ComboBox _store = new() { DropDownStyle = ComboBoxStyle.DropDownList, MinimumSize = new Size(200, 0) };
    private readonly TextBox _directory = new();
    private readonly ComboBox _format = new() { DropDownStyle = ComboBoxStyle.DropDownList };
    private readonly TextBox _passwordFile = new();
    private readonly CheckBox _legacy = new() { Text = "Compatible with old systems (Windows Server 2016, Java 8)", AutoSize = true };
    private readonly TextBox _before = new() { PlaceholderText = "optional" };
    private readonly TextBox _after = new() { PlaceholderText = @"optional, e.g. C:\Windows\System32\net.exe stop Tomcat9" };

    private readonly TableLayoutPanel _iisRows = Ui.Grid();
    private readonly TableLayoutPanel _storeRows = Ui.Grid();
    private readonly TableLayoutPanel _fileRows = Ui.Grid();
    private readonly TableLayoutPanel _entraRows = Ui.Grid();
    private readonly TextBox _applications = new() { Multiline = true, Height = 84, ScrollBars = ScrollBars.Vertical, AcceptsReturn = true };
    private readonly Label _entraNote = Ui.Text("", 440);
    private readonly Button _check;

    public TargetOptions? Result { get; private set; }

    /// <param name="options">The agent configuration, to check Entra application proxy apps; optional.</param>
    public TargetForm(string certificateName, TargetOptions? existing, InstallerRegistry registry, IReadOnlyCollection<string> allowedPaths, AgentOptions? options = null)
    {
        _options = options;
        _certificateName = certificateName;
        _registry = registry;
        _allowedPaths = allowedPaths;
        _original = existing ?? new TargetOptions { Type = IisSites.IsInstalled() ? TargetTypes.Iis : TargetTypes.WindowsCertStore };

        Ui.SetUp(this, $"{(existing is null ? "Add" : "Change")} destination – {certificateName}", new Size(620, 520));
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.CenterParent;

        var typeRow = Ui.Grid();
        Ui.AddRow(typeRow, "Install to", _type);
        _type.Items.AddRange(Types.Select(t => (object)t.Text).ToArray());
        _type.SelectedIndexChanged += (_, _) => ShowRowsForType();

        Ui.AddRow(_iisRows, "Websites", _sites);
        _iisRows.Controls.Add(new Label());
        _iisRows.Controls.Add(_sitesNote);

        Ui.AddRow(_storeRows, "Certificate store", _store);
        _store.Items.AddRange(["My", "WebHosting"]);

        var browseFolder = Ui.Button("Browse…", (_, _) => BrowseFolder());
        Ui.AddRow(_fileRows, "Folder", WithButton(_directory, browseFolder));
        Ui.AddRow(_fileRows, "Format", _format);
        var browsePassword = Ui.Button("Browse…", (_, _) => BrowsePasswordFile());
        Ui.AddRow(_fileRows, "Password file", WithButton(_passwordFile, browsePassword));
        _fileRows.Controls.Add(new Label());
        _fileRows.Controls.Add(Ui.Text("The password of PFX / keystore files is kept in this file; it is created with a random password if missing.", 440));
        _fileRows.Controls.Add(new Label());
        _fileRows.Controls.Add(_legacy);
        _format.SelectedIndexChanged += (_, _) => _passwordFile.Enabled = NeedsPassword();

        _check = Ui.Button("Check in Entra ID", async (_, _) => await CheckApplicationsAsync());
        Ui.AddRow(_entraRows, "Applications", _applications);
        _entraRows.Controls.Add(new Label());
        _entraRows.Controls.Add(Ui.Text("One per line: the Object ID or the Application (client) ID of each app's registration (App registrations, not Enterprise applications). "
            + "The certificate is uploaded only to apps whose external URL it covers.", 440));
        _entraRows.Controls.Add(new Label());
        _entraRows.Controls.Add(_entraNote);
        _entraRows.Controls.Add(new Label());
        var entraLinks = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        _check.Margin = new Padding(0, 2, 12, 0);
        var setupLink = Ui.HelpLink("Microsoft Entra ID", EntraText.SetupHelp, "How to set it up in Entra ID");
        setupLink.Margin = new Padding(0, 9, 0, 0);
        entraLinks.Controls.AddRange([_check, setupLink]);
        _entraRows.Controls.Add(entraLinks);

        var commandRows = Ui.Grid();
        Ui.AddRow(commandRows, "Run before", _before);
        Ui.AddRow(commandRows, "Run after", _after);
        commandRows.Controls.Add(new Label());
        commandRows.Controls.Add(Ui.Text("Full path of the program, then its arguments: an .exe directly, .bat/.cmd through cmd.exe /c, .ps1 through powershell.exe -File. {thumbprint} and {directory} are replaced. No shell is used.", 440));
        commandRows.Controls.Add(new Label());
        commandRows.Controls.Add(Ui.HelpLink("Commands before and after", TargetText.CommandHelp, "More information and examples"));

        var ok = Ui.Button("OK", (_, _) => Accept(), primary: true);
        var cancel = Ui.Button("Cancel", (_, _) => DialogResult = DialogResult.Cancel);
        AcceptButton = ok;
        CancelButton = cancel;

        var body = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        foreach (var part in new Control[] { typeRow, _iisRows, _storeRows, _fileRows, _entraRows, new Label { Height = 8 }, commandRows })
        {
            part.Dock = DockStyle.None;
            part.Width = 580;
            body.Controls.Add(part);
        }

        Controls.Add(body);
        Controls.Add(Ui.ButtonBar(cancel, ok));

        LoadValues();
    }

    private static TableLayoutPanel WithButton(Control field, Button button)
    {
        var row = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, Margin = new Padding(0) };
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        field.Dock = DockStyle.Fill;
        field.Margin = new Padding(0, 4, 0, 0);
        button.Margin = new Padding(6, 2, 0, 0);
        row.Controls.Add(field);
        row.Controls.Add(button);
        return row;
    }

    private string SelectedType => Types[Math.Max(0, _type.SelectedIndex)].Type;

    private void LoadValues()
    {
        var t = _original;
        _type.SelectedIndex = Math.Max(0, Array.FindIndex(Types, x => x.Type.Equals(t.Type, StringComparison.OrdinalIgnoreCase)));

        var sites = IisSites.Read();
        foreach (var site in sites)
        {
            var usable = site.HttpsBindings.Where(b => b.Problem is null).Select(b => b.Endpoint).ToList();
            var label = usable.Count > 0 ? $"{site.Name}   ({string.Join(", ", usable)})" : $"{site.Name}   (no https binding)";
            _sites.Items.Add(new SiteItem(site.Name, label), t.Sites.Contains(site.Name, StringComparer.OrdinalIgnoreCase));
        }

        foreach (var missing in t.Sites.Where(s => sites.All(x => !x.Name.Equals(s, StringComparison.OrdinalIgnoreCase))))
        {
            _sites.Items.Add(new SiteItem(missing, $"{missing}   (not found in IIS)"), true);
        }

        _sitesNote.Text = sites.Count == 0
            ? "IIS is not installed or has no websites."
            : "The https bindings of the chosen websites are pointed at the certificate. A website without an https binding needs one first (IIS Manager → Bindings, any certificate).";

        _store.SelectedItem = WindowsStoreInstaller.Stores.Contains(t.StoreName) ? t.StoreName : "My";
        _directory.Text = t.Directory ?? "";
        _passwordFile.Text = t.PasswordFile ?? "";
        _legacy.Checked = t.LegacyPkcs12;
        _applications.Text = string.Join(Environment.NewLine, t.Applications);
        var connected = _options?.Entra is { IsConfigured: true };
        _entraNote.Text = connected
            ? "This agent is connected to Microsoft Entra ID."
            : "This agent is not connected to Microsoft Entra ID yet: close this window and use \"Entra ID (beta)…\" first.";
        _entraNote.ForeColor = connected ? Ui.Muted : Ui.PillStyle(ConsoleSetup.Kind.Failed).Fore;
        _check.Enabled = connected;
        _before.Text = TargetText.FormatCommand(t.PreCommand);
        _after.Text = TargetText.FormatCommand(t.PostCommand);
        ShowRowsForType();
        var format = t.Format;
        if (format is not null)
        {
            _format.SelectedItem = _format.Items.Cast<string>().FirstOrDefault(f => f.Equals(format, StringComparison.OrdinalIgnoreCase)) ?? _format.Items[0];
        }
    }

    private void ShowRowsForType()
    {
        var type = SelectedType;
        _iisRows.Visible = type == TargetTypes.Iis;
        _storeRows.Visible = type is TargetTypes.Iis or TargetTypes.WindowsCertStore;
        _fileRows.Visible = type is TargetTypes.Folder or TargetTypes.Tomcat;
        _entraRows.Visible = type == TargetTypes.EntraAppProxy;

        var formats = type == TargetTypes.Tomcat ? TomcatInstaller.Formats : FolderInstaller.Formats;
        if (!_format.Items.Cast<string>().SequenceEqual(formats))
        {
            _format.Items.Clear();
            _format.Items.AddRange(formats);
            _format.SelectedIndex = type == TargetTypes.Folder ? Array.IndexOf(formats, "Pfx") : 0;
        }

        _passwordFile.Enabled = NeedsPassword();
    }

    private bool NeedsPassword() => (_format.SelectedItem as string) is "Pfx" or "All" or "Pkcs12";

    private void BrowseFolder()
    {
        using var dialog = new FolderBrowserDialog { ShowNewFolderButton = true, SelectedPath = _directory.Text };
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            _directory.Text = dialog.SelectedPath;
            if (_passwordFile.Text.Length == 0 && NeedsPassword())
            {
                _passwordFile.Text = Path.Combine(dialog.SelectedPath, SelectedType == TargetTypes.Tomcat ? "keystore.pass" : "certificate.pass");
            }
        }
    }

    private void BrowsePasswordFile()
    {
        using var dialog = new SaveFileDialog { OverwritePrompt = false, CheckFileExists = false, FileName = _passwordFile.Text, Filter = "Password file|*.pass;*.txt|All files|*.*" };
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            _passwordFile.Text = dialog.FileName;
        }
    }

    private void Accept()
    {
        var type = SelectedType;
        var t = new TargetOptions
        {
            Type = type,
            AllowedNames = _original.AllowedNames,
            FileName = _original.FileName,
            KeyFileMode = _original.KeyFileMode,
            RemovePrevious = _original.RemovePrevious,
            SniBindings = type == TargetTypes.Iis ? _original.SniBindings : [],
            IpBindings = type == TargetTypes.Iis ? _original.IpBindings : [],
        };

        if (type is TargetTypes.Iis or TargetTypes.WindowsCertStore)
        {
            t.StoreName = _store.SelectedItem as string ?? "My";
        }

        if (type == TargetTypes.Iis)
        {
            t.Sites = _sites.CheckedItems.Cast<SiteItem>().Select(s => s.Name).ToList();
        }

        if (type is TargetTypes.Folder or TargetTypes.Tomcat)
        {
            t.Directory = _directory.Text.Trim();
            t.Format = _format.SelectedItem as string;
            t.PasswordFile = NeedsPassword() && _passwordFile.Text.Trim().Length > 0 ? _passwordFile.Text.Trim() : null;
            t.LegacyPkcs12 = _legacy.Checked;
        }

        if (type == TargetTypes.EntraAppProxy)
        {
            t.Applications = ApplicationIds();
        }

        try
        {
            t.PreCommand = TargetText.ParseCommand(_before.Text, _original.PreCommand?.TimeoutSeconds ?? 120);
            t.PostCommand = TargetText.ParseCommand(_after.Text, _original.PostCommand?.TimeoutSeconds ?? 120);
        }
        catch (FormatException ex)
        {
            Ui.Error(this, ex.Message);
            return;
        }

        var problems = _registry.ValidateTarget(_certificateName, t, _allowedPaths).ToList();
        if (problems.Count > 0)
        {
            Ui.Error(this, string.Join(Environment.NewLine, problems.Select(p => p.Replace(_certificateName + ": ", "", StringComparison.Ordinal))));
            return;
        }

        Result = t;
        DialogResult = DialogResult.OK;
    }

    private List<string> ApplicationIds()
        => _applications.Text.Split(['\r', '\n', ',', ';', ' ', '\t'], StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    /// <summary>Reads each listed app from Entra ID: name, external URL and current certificate.</summary>
    private async Task CheckApplicationsAsync()
    {
        if (_options?.Entra is not { IsConfigured: true } entra)
        {
            return;
        }

        var ids = ApplicationIds();
        if (ids.Count == 0)
        {
            Ui.Error(this, "List at least one application first.");
            return;
        }

        var lines = new List<string>();
        try
        {
            UseWaitCursor = true;
            _check.Enabled = false;
            using var client = await EntraConnection.ForThisSystem(_options).ConnectAsync(entra, CancellationToken.None);
            foreach (var id in ids)
            {
                try
                {
                    var app = await client.GetAppProxyApplicationAsync(id, CancellationToken.None);
                    var certificate = app.Thumbprint is null ? "no certificate" : $"certificate {app.Thumbprint}{(app.Expires is { } e ? $", expires {e:yyyy-MM-dd}" : "")}";
                    lines.Add($"{app.DisplayName}\r\n    {app.ExternalUrl ?? "not published with application proxy"}\r\n    {certificate}");
                }
                catch (EntraException ex)
                {
                    lines.Add($"{id}\r\n    {ex.Message}");
                }
            }
        }
        catch (Exception ex) when (ex is EntraException or HttpRequestException or TaskCanceledException or System.Security.Cryptography.CryptographicException)
        {
            lines.Add(ex.Message);
        }
        finally
        {
            UseWaitCursor = false;
            _check.Enabled = true;
        }

        Ui.ShowHelp(this, "Applications in Entra ID", string.Join("\r\n\r\n", lines));
    }

    private sealed record SiteItem(string Name, string Label)
    {
        public override string ToString() => Label;
    }
}
