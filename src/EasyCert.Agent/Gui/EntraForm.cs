using EasyCert.Agent.Entra;

namespace EasyCert.Agent.Gui;

/// <summary>
/// The connection to Microsoft Entra ID (beta): the app registration the agent signs in as, and its
/// sign-in certificate (created here; only its public part is saved to a file for the app registration).
/// </summary>
internal sealed class EntraForm : Form
{
    private readonly AgentPaths _paths;
    private readonly TextBox _tenant = new() { PlaceholderText = "Directory (tenant) ID" };
    private readonly TextBox _client = new() { PlaceholderText = "Application (client) ID" };
    private readonly TextBox _object = new() { PlaceholderText = "Object ID" };
    private readonly Label _certificate = Ui.Text("", 560);
    private readonly Button _create;
    private readonly Button _export;
    private readonly Button _test;
    private readonly Button _disconnect;

    public EntraForm(AgentPaths paths)
    {
        _paths = paths;
        Ui.SetUp(this, "Microsoft Entra ID (beta)", new Size(640, 470));
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = MinimizeBox = false;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.CenterParent;

        var intro = Ui.Text(
            "The agent can replace the certificate of Entra application proxy apps that use a custom domain. "
            + "It signs in as an app registration of its own, with a certificate whose private key never leaves this server.", 590);
        var help = Ui.HelpLink("Microsoft Entra ID", EntraText.SetupHelp, "How to set it up in Entra ID (step by step)");

        var ids = Ui.Grid();
        Ui.AddRow(ids, "Directory (tenant) ID", _tenant);
        Ui.AddRow(ids, "Application (client) ID", _client);
        Ui.AddRow(ids, "Object ID", _object);
        ids.Controls.Add(new Label());
        ids.Controls.Add(Ui.Note("All three are on the Overview page of the agent's app registration.", 440));

        _create = Ui.Button("Create sign-in certificate", (_, _) => CreateCertificate());
        _export = Ui.Button("Save certificate (.cer)…", (_, _) => ExportCertificate());
        _test = Ui.Button("Test connection", async (_, _) => await TestAsync());
        _disconnect = Ui.Button("Disconnect…", (_, _) => Disconnect());
        var certificateButtons = new FlowLayoutPanel { AutoSize = true, WrapContents = false, Margin = new Padding(0) };
        certificateButtons.Controls.AddRange([_create, _export, _test]);

        var title = new Label { Text = "Sign-in certificate", AutoSize = true, ForeColor = Ui.Navy, Font = new Font(Font, FontStyle.Bold), Margin = new Padding(0, 12, 0, 0) };
        var body = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.TopDown, WrapContents = false, AutoScroll = true };
        foreach (var c in new Control[] { intro, help, ids, title, _certificate, certificateButtons })
        {
            if (c is TableLayoutPanel grid)
            {
                grid.Dock = DockStyle.None;
                grid.Width = 590;
            }

            body.Controls.Add(c);
        }

        var save = Ui.Button("Save", (_, _) => SaveAndClose(), primary: true);
        var cancel = Ui.Button("Cancel", (_, _) => DialogResult = DialogResult.Cancel);
        AcceptButton = save;
        CancelButton = cancel;
        var bar = Ui.ButtonBar(cancel, save);
        _disconnect.Margin = new Padding(0, 6, 0, 0);
        bar.Controls.Add(_disconnect);

        Controls.Add(body);
        Controls.Add(bar);

        var current = ConfigFile.Load(_paths.ConfigFile).Options.Entra;
        _tenant.Text = current?.TenantId ?? "";
        _client.Text = current?.ClientId ?? "";
        _object.Text = current?.ObjectId ?? "";
        ShowCertificate();
    }

    private EntraCredentialStore Store() => EntraCredentialStore.ForThisSystem(ConfigFile.Load(_paths.ConfigFile).Options.ResolveStateDirectory());

    private EntraOptions Entered() => new() { TenantId = _tenant.Text.Trim(), ClientId = _client.Text.Trim(), ObjectId = _object.Text.Trim() };

    private void ShowCertificate()
    {
        var store = Store();
        _certificate.Text = EntraText.SignInStatus(store) + ".";
        var has = store.LoadState().Current is not null;
        _create.Text = has ? "Create a new one…" : "Create sign-in certificate";
        _export.Enabled = _test.Enabled = has;
        _disconnect.Enabled = has || ConfigFile.Load(_paths.ConfigFile).Options.Entra is not null;
    }

    private void CreateCertificate()
    {
        var store = Store();
        var state = store.LoadState();
        if (state.Current is not null && MessageBox.Show(this,
            "Create a new sign-in certificate? The current one is deleted from this server: the agent cannot sign in until the new one is uploaded to the app registration.",
            Ui.Title, MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
        {
            return;
        }

        try
        {
            UseWaitCursor = true;
            var thumbprint = store.Create(DateTimeOffset.UtcNow);
            foreach (var old in new[] { state.Current, state.Previous }.OfType<string>())
            {
                store.Delete(old);
            }

            store.SaveState(new EntraCredentialState { Current = thumbprint });
            ShowCertificate();
        }
        catch (Exception ex) when (ex is System.Security.Cryptography.CryptographicException or IOException or UnauthorizedAccessException)
        {
            Ui.Error(this, "Could not create the certificate: " + ex.Message);
            return;
        }
        finally
        {
            UseWaitCursor = false;
        }

        ExportCertificate();
    }

    private void ExportCertificate()
    {
        using var cert = Store().LoadCurrent();
        if (cert is null)
        {
            return;
        }

        using var dialog = new SaveFileDialog
        {
            FileName = $"easycert-agent-{Environment.MachineName.ToLowerInvariant()}.cer",
            Filter = "Certificate (*.cer)|*.cer",
            Title = "Save the certificate to upload to the app registration",
        };
        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        try
        {
            File.WriteAllBytes(dialog.FileName, EntraCredentialStore.PublicCertificate(cert));
            MessageBox.Show(this,
                $"Saved {dialog.FileName}.\n\nUpload it to the app registration: Certificates & secrets → Certificates → Upload certificate. It contains no private key.",
                Ui.Title, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Ui.Error(this, "Could not save the file: " + ex.Message);
        }
    }

    private async Task TestAsync()
    {
        if (!Entered().IsConfigured)
        {
            Ui.Error(this, "Enter the three IDs of the app registration first (they look like 00000000-0000-0000-0000-000000000000).");
            return;
        }

        try
        {
            UseWaitCursor = true;
            _test.Enabled = false;
            using var client = await new EntraConnection(Store()).ConnectAsync(Entered(), CancellationToken.None);
            MessageBox.Show(this, "The agent signed in to Microsoft Entra ID.\n\nRemember to save.", Ui.Title, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Exception ex) when (ex is EntraException or HttpRequestException or TaskCanceledException or System.Security.Cryptography.CryptographicException)
        {
            Ui.Error(this, ex.Message);
        }
        finally
        {
            UseWaitCursor = false;
            _test.Enabled = true;
        }
    }

    private void Disconnect()
    {
        if (MessageBox.Show(this,
            "Disconnect this agent from Microsoft Entra ID? Its sign-in certificate is deleted from this server, and Entra application proxy destinations stop working. "
            + "Remove the certificate from the app registration too.",
            Ui.Title, MessageBoxButtons.OKCancel, MessageBoxIcon.Warning) != DialogResult.OK)
        {
            return;
        }

        try
        {
            Store().DeleteAll();
            var config = ConfigFile.Load(_paths.ConfigFile);
            config.SetEntra(null);
            config.Save();
            DialogResult = DialogResult.OK;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.Security.Cryptography.CryptographicException)
        {
            Ui.Error(this, "Could not disconnect: " + ex.Message);
        }
    }

    private void SaveAndClose()
    {
        var entered = Entered();
        if (!entered.IsConfigured)
        {
            Ui.Error(this, "Enter the three IDs of the app registration (they look like 00000000-0000-0000-0000-000000000000).");
            return;
        }

        try
        {
            var config = ConfigFile.Load(_paths.ConfigFile);
            config.SetEntra(entered);
            config.Save();
            DialogResult = DialogResult.OK;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Ui.Error(this, "Could not save the configuration: " + ex.Message);
        }
    }
}
