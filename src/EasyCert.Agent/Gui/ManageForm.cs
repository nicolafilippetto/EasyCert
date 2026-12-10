using EasyCert.Agent.Installers;
using EasyCert.Contracts;
using Microsoft.Extensions.Logging.Abstractions;

namespace EasyCert.Agent.Gui;

/// <summary>
/// Management window: the certificates the portal allows this server to receive (left) and, for the
/// selected one, where it is installed (right). Every change is saved at once; the service applies it.
/// </summary>
internal sealed class ManageForm : Form
{
    private readonly AgentPaths _paths;
    private readonly InstallerRegistry _registry = InstallerRegistry.CreateDefault(new CommandRunner(NullLogger<CommandRunner>.Instance));
    private readonly Label _status = Ui.Text("", 900);
    private readonly ListView _certificates = NewList(("Certificate", 220), ("Expires", 90), ("Status", 260));
    private readonly ListView _targets = NewList(("Installed to", 360));
    private readonly Label _targetsTitle = new() { Text = "Select a certificate.", AutoSize = false, Height = 40, Dock = DockStyle.Top, TextAlign = ContentAlignment.BottomLeft };
    private readonly Button _add;
    private readonly Button _edit;
    private readonly Button _remove;
    private readonly System.Windows.Forms.Timer _timer = new() { Interval = 10_000 };

    /// <param name="paths">The installation to manage; the standard one when null.</param>
    public ManageForm(AgentPaths? paths = null)
    {
        _paths = paths ?? AgentPaths.ForThisSystem();
        Ui.SetUp(this, Ui.Title, new Size(900, 560));
        MinimumSize = new Size(760, 460);

        _add = Ui.Button("Add…", (_, _) => AddTarget());
        _edit = Ui.Button("Change…", (_, _) => EditTarget());
        _remove = Ui.Button("Remove", (_, _) => RemoveTarget());
        _certificates.SelectedIndexChanged += (_, _) => ShowTargets();
        _targets.SelectedIndexChanged += (_, _) => UpdateButtons();
        _targets.DoubleClick += (_, _) => EditTarget();

        var left = new Panel { Dock = DockStyle.Fill, Padding = new Padding(0, 0, 6, 0) };
        left.Controls.Add(_certificates);
        left.Controls.Add(new Label { Text = "Certificates this server may receive (allowed in the portal):", AutoSize = false, Height = 40, Dock = DockStyle.Top, TextAlign = ContentAlignment.BottomLeft });

        var targetButtons = new FlowLayoutPanel { Dock = DockStyle.Bottom, AutoSize = true, FlowDirection = FlowDirection.LeftToRight };
        targetButtons.Controls.AddRange([_add, _edit, _remove]);
        var right = new Panel { Dock = DockStyle.Fill, Padding = new Padding(6, 0, 0, 0) };
        right.Controls.Add(_targets);
        right.Controls.Add(targetButtons);
        right.Controls.Add(_targetsTitle);

        var split = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 2, RowCount = 1 };
        split.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 55));
        split.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 45));
        split.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        split.Controls.Add(left, 0, 0);
        split.Controls.Add(right, 1, 0);

        var header = new FlowLayoutPanel { Dock = DockStyle.Top, FlowDirection = FlowDirection.TopDown, AutoSize = true, WrapContents = false };
        header.Controls.Add(Ui.Header($"{Ui.Title} – {Environment.MachineName}", Font));
        header.Controls.Add(_status);

        var bottom = Ui.ButtonBar(
            Ui.Button("Close", (_, _) => Close()),
            Ui.Button("Refresh", (_, _) => Reload()),
            Ui.Button("Restart service", (_, _) => RestartService()));

        Controls.Add(split);
        Controls.Add(header);
        Controls.Add(bottom);

        _timer.Tick += (_, _) => Reload();
        Load += (_, _) =>
        {
            Reload();
            _timer.Start();
        };
    }

    private static ListView NewList(params (string Title, int Width)[] columns)
    {
        var list = new ListView { View = View.Details, FullRowSelect = true, MultiSelect = false, HideSelection = false, Dock = DockStyle.Fill };
        foreach (var (title, width) in columns)
        {
            list.Columns.Add(title, width);
        }

        return list;
    }

    private ConfigFile Config() => ConfigFile.Load(_paths.ConfigFile);

    private string? SelectedCertificate => _certificates.SelectedItems.Count == 1 ? (string)_certificates.SelectedItems[0].Tag! : null;

    /// <summary>Reads the configuration and the state the service keeps, keeping the selection.</summary>
    private void Reload()
    {
        var config = Config();
        var options = config.Options;
        var state = new StateStore(options.ResolveStateDirectory()).Load();
        _status.Text = StatusText(options, state);

        var selected = SelectedCertificate;
        _certificates.BeginUpdate();
        _certificates.Items.Clear();
        foreach (var e in ConsoleSetup.Entries(config))
        {
            var item = new ListViewItem([e.Name, e.Grant is null ? "" : e.Grant.NotAfter.ToLocalTime().ToString("yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture), ConsoleSetup.Status(e)])
            {
                Tag = e.Name,
                ForeColor = e.Grant is null ? SystemColors.GrayText
                    : e.Targets.Count == 0 || e.Grant.LastSuccess || e.Grant.LastAttemptAt is null ? SystemColors.WindowText : Color.Firebrick,
            };
            _certificates.Items.Add(item);
            item.Selected = string.Equals(e.Name, selected, StringComparison.OrdinalIgnoreCase);
        }

        if (_certificates.SelectedItems.Count == 0 && _certificates.Items.Count > 0)
        {
            _certificates.Items[0].Selected = true;
        }

        _certificates.EndUpdate();
        ShowTargets();
    }

    private static string StatusText(AgentOptions options, AgentStateData state)
    {
        var contact = state.LastContactAt is { } at ? $"last contact {at.ToLocalTime():yyyy-MM-dd HH:mm}" : "not in contact yet";
        var approval = state.ServerState switch
        {
            AgentState.Approved => "approved",
            AgentState.Pending => $"WAITING FOR APPROVAL: approve \"{Environment.MachineName}\" in the portal (Servers)",
            AgentState.Disabled => "DISABLED in the portal",
            _ => "unknown",
        };
        var text = $"EasyCert: {options.ServerUrl}  ·  {approval}  ·  {contact}";
        if (state.LastError is { Length: > 0 } error)
        {
            text += $"\nLast error: {error}";
        }

        return text;
    }

    private void ShowTargets()
    {
        var name = SelectedCertificate;
        _targets.BeginUpdate();
        var keep = _targets.SelectedIndices.Count == 1 ? _targets.SelectedIndices[0] : -1;
        _targets.Items.Clear();
        if (name is null)
        {
            _targetsTitle.Text = "Select a certificate.";
        }
        else
        {
            var targets = Config().Targets(name);
            _targetsTitle.Text = targets.Count == 0
                ? $"\"{name}\" is not installed anywhere on this server yet: click Add."
                : $"Where \"{name}\" is installed on this server:";
            foreach (var t in targets)
            {
                _targets.Items.Add(TargetText.Describe(t));
            }

            if (keep >= 0 && keep < _targets.Items.Count)
            {
                _targets.Items[keep].Selected = true;
            }
        }

        _targets.EndUpdate();
        UpdateButtons();
    }

    private void UpdateButtons()
    {
        _add.Enabled = SelectedCertificate is not null;
        _edit.Enabled = _remove.Enabled = _targets.SelectedIndices.Count == 1;
    }

    private void AddTarget()
    {
        if (SelectedCertificate is not { } name)
        {
            return;
        }

        using var dialog = new TargetForm(name, null, _registry, Config().Options.AllowedPaths);
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            Change(name, targets => targets.Add(dialog.Result!));
        }
    }

    private void EditTarget()
    {
        if (SelectedCertificate is not { } name || _targets.SelectedIndices.Count != 1)
        {
            return;
        }

        var index = _targets.SelectedIndices[0];
        var config = Config();
        var targets = config.Targets(name);
        if (index >= targets.Count)
        {
            return;
        }

        using var dialog = new TargetForm(name, targets[index], _registry, config.Options.AllowedPaths);
        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            Change(name, t => t[index] = dialog.Result!);
        }
    }

    private void RemoveTarget()
    {
        if (SelectedCertificate is not { } name || _targets.SelectedIndices.Count != 1)
        {
            return;
        }

        var index = _targets.SelectedIndices[0];
        var question = $"Stop installing \"{name}\" here?\n\n{_targets.Items[index].Text}\n\nWhat is already installed stays where it is.";
        if (MessageBox.Show(this, question, Ui.Title, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) == DialogResult.OK)
        {
            Change(name, t =>
            {
                if (index < t.Count)
                {
                    t.RemoveAt(index);
                }
            });
        }
    }

    /// <summary>Applies a change to the latest file on disk and saves it; the service notices the change.</summary>
    private void Change(string name, Action<List<TargetOptions>> change)
    {
        try
        {
            var config = Config();
            var targets = config.Targets(name);
            change(targets);
            config.SetTargets(name, targets);
            config.Save();
            Reload();
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            Ui.Error(this, "Could not save the configuration: " + ex.Message);
        }
    }

    private void RestartService()
    {
        try
        {
            UseWaitCursor = true;
            using var service = new System.ServiceProcess.ServiceController(AgentPaths.ServiceName);
            if (service.Status != System.ServiceProcess.ServiceControllerStatus.Stopped)
            {
                service.Stop();
                service.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(60));
            }

            service.Start();
            service.WaitForStatus(System.ServiceProcess.ServiceControllerStatus.Running, TimeSpan.FromSeconds(60));
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ServiceProcess.TimeoutException)
        {
            Ui.Error(this, "Could not restart the EasyCert Agent service: " + ex.Message);
        }
        finally
        {
            UseWaitCursor = false;
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            _timer.Dispose();
        }

        base.Dispose(disposing);
    }
}
