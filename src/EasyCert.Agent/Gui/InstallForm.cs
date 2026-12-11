using EasyCert.Contracts;

namespace EasyCert.Agent.Gui;

/// <summary>First window: the EasyCert address and the association code, then install.</summary>
internal sealed class InstallForm : Form
{
    private readonly TextBox _server = new() { PlaceholderText = "easycert.example.internal" };
    private readonly TextBox _code = new() { PlaceholderText = "EC1.…" };
    private readonly TextBox _log = new() { Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Dock = DockStyle.Fill, Visible = false };
    private readonly ProgressBar _progress = new() { Style = ProgressBarStyle.Marquee, Dock = DockStyle.Top, Height = 8, Visible = false };
    private readonly Label _intro;
    private readonly Button _install;
    private readonly Button _close;
    private readonly Button _configure;

    public bool Installed { get; private set; }

    public bool OpenManagement { get; private set; }

    public InstallForm()
    {
        Ui.SetUp(this, "Install EasyCert Agent", new Size(580, 460));
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        Padding = Padding.Empty;

        _intro = Ui.Text(
            "EasyCert installs and renews the TLS certificates of this server.\n\n"
            + "In the EasyCert portal open Servers → Add a server → Windows, then copy here the EasyCert address and the association code.",
            520);

        var grid = Ui.Grid();
        Ui.AddRow(grid, "EasyCert address", _server);
        Ui.AddRow(grid, "Association code", _code);

        _install = Ui.Button("Install", async (_, _) => await InstallAsync(), primary: true);
        _close = Ui.Button("Close", (_, _) => Close());
        _configure = Ui.Button("Choose where certificates go…", (_, _) =>
        {
            OpenManagement = true;
            Close();
        }, primary: true);
        _configure.Visible = false;
        AcceptButton = _install;
        CancelButton = _close;

        var top = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
        top.Controls.Add(_intro);
        _log.BackColor = Color.White;
        _log.BorderStyle = BorderStyle.FixedSingle;
        _log.Font = new Font(FontFamily.GenericMonospace, Font.Size);

        // Docked controls are laid out from the last added: fill first, then the edges.
        Controls.Add(Ui.Body(_log, _progress, grid, top, Ui.ButtonBar(_close, _install, _configure)));
        Controls.Add(new Ui.Banner(Ui.Title, $"Certificates installed and renewed automatically  ·  version {AgentInfo.Version}"));

        Load += (_, _) => PrefillFromClipboard();
    }

    /// <summary>A code copied from the portal is picked up automatically.</summary>
    private void PrefillFromClipboard()
    {
        try
        {
            var text = Clipboard.ContainsText() ? Clipboard.GetText().Trim() : "";
            if (AssociationCode.TryParse(text, out _, out _))
            {
                _code.Text = text;
            }
        }
        catch (System.Runtime.InteropServices.ExternalException)
        {
            // Clipboard busy: never mind.
        }
    }

    private async Task InstallAsync()
    {
        if (ServerConnection.NormalizeServerUrl(_server.Text) is null)
        {
            Ui.Error(this, "Type the name or IP address of the EasyCert server, e.g. easycert.example.internal (port 8443 is used unless you add another).");
            _server.Focus();
            return;
        }

        if (!AssociationCode.TryParse(_code.Text, out _, out _))
        {
            Ui.Error(this, "The association code is not valid: copy it again from the portal (it starts with EC1.).");
            _code.Focus();
            return;
        }

        SetBusy(true);
        _log.Clear();
        _log.Visible = true;
        var request = new InstallRequest(_server.Text, _code.Text);
        try
        {
            await Task.Run(() => ServiceSetup.InstallAsync(request, line => BeginInvoke(() => _log.AppendText(line + Environment.NewLine)), CancellationToken.None));
            Installed = true;
            _log.AppendText(Environment.NewLine
                + $"Installed. Now, in the EasyCert portal, approve the server \"{Environment.MachineName}\" and allow it the certificates it needs; "
                + "then choose here where each certificate goes (IIS sites, certificate store, folders)." + Environment.NewLine);
            _install.Visible = false;
            _configure.Visible = true;
            AcceptButton = _configure;
            _server.Enabled = _code.Enabled = false;
        }
        catch (Exception ex) when (ex is SetupException or IOException or UnauthorizedAccessException or InvalidOperationException)
        {
            _log.AppendText(Environment.NewLine + "Installation failed: " + ex.Message + Environment.NewLine);
            Ui.Error(this, ex.Message);
        }
        finally
        {
            SetBusy(false);
        }
    }

    private void SetBusy(bool busy)
    {
        _progress.Visible = busy;
        _install.Enabled = _close.Enabled = !busy;
        _server.ReadOnly = _code.ReadOnly = busy;
        UseWaitCursor = busy;
    }
}
