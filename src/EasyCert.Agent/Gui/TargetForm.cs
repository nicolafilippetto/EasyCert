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
    ];

    private readonly string _certificateName;
    private readonly InstallerRegistry _registry;
    private readonly IReadOnlyCollection<string> _allowedPaths;
    private readonly TargetOptions _original;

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

    public TargetOptions? Result { get; private set; }

    public TargetForm(string certificateName, TargetOptions? existing, InstallerRegistry registry, IReadOnlyCollection<string> allowedPaths)
    {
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

        var commandRows = Ui.Grid();
        Ui.AddRow(commandRows, "Run before", _before);
        Ui.AddRow(commandRows, "Run after", _after);
        commandRows.Controls.Add(new Label());
        commandRows.Controls.Add(Ui.Text("Full path of the program, then its arguments. {thumbprint} and {directory} are replaced. No shell is used.", 440));

        var ok = Ui.Button("OK", (_, _) => Accept(), primary: true);
        var cancel = Ui.Button("Cancel", (_, _) => DialogResult = DialogResult.Cancel);
        AcceptButton = ok;
        CancelButton = cancel;

        var body = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        foreach (var part in new Control[] { typeRow, _iisRows, _storeRows, _fileRows, new Label { Height = 8 }, commandRows })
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

    private sealed record SiteItem(string Name, string Label)
    {
        public override string ToString() => Label;
    }
}
