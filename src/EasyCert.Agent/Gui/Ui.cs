namespace EasyCert.Agent.Gui;

/// <summary>Small helpers so that the windows are laid out by panels (DPI-safe) instead of fixed coordinates.</summary>
internal static class Ui
{
    public const string Title = "EasyCert Agent";

    public static void SetUp(Form form, string title, Size clientSize)
    {
        form.Text = title;
        form.Font = SystemFonts.MessageBoxFont ?? form.Font;
        form.AutoScaleMode = AutoScaleMode.Dpi;
        form.StartPosition = FormStartPosition.CenterScreen;
        form.ClientSize = clientSize;
        form.Padding = new Padding(12);
        try
        {
            if (Environment.ProcessPath is { } exe && Icon.ExtractAssociatedIcon(exe) is { } icon)
            {
                form.Icon = icon;
            }
        }
        catch (ArgumentException)
        {
            // Keep the default icon.
        }
    }

    public static Label Header(string text, Font baseFont) => new()
    {
        Text = text,
        AutoSize = true,
        Font = GuiApp.HeaderFont(baseFont),
        Margin = new Padding(0, 0, 0, 8),
    };

    public static Label Text(string text, int maxWidth = 0) => new()
    {
        Text = text,
        AutoSize = true,
        MaximumSize = new Size(maxWidth, 0),
        Margin = new Padding(0, 4, 0, 4),
    };

    public static Label FieldLabel(string text) => new()
    {
        Text = text,
        AutoSize = true,
        Anchor = AnchorStyles.Left,
        Margin = new Padding(0, 6, 8, 6),
    };

    public static Button Button(string text, EventHandler onClick)
    {
        var b = new Button { Text = text, AutoSize = true, MinimumSize = new Size(90, 0), Margin = new Padding(6, 6, 0, 0) };
        b.Click += onClick;
        return b;
    }

    /// <summary>A two-column grid: labels on the left, controls stretched on the right.</summary>
    public static TableLayoutPanel Grid()
    {
        var grid = new TableLayoutPanel { ColumnCount = 2, AutoSize = true, Dock = DockStyle.Top, Margin = new Padding(0) };
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        return grid;
    }

    public static void AddRow(TableLayoutPanel grid, string label, Control control)
    {
        control.Dock = DockStyle.Fill;
        control.Margin = new Padding(0, 3, 0, 3);
        grid.Controls.Add(FieldLabel(label));
        grid.Controls.Add(control);
    }

    /// <summary>Buttons aligned to the right, at the bottom of the window.</summary>
    public static FlowLayoutPanel ButtonBar(params Control[] buttons)
    {
        var bar = new FlowLayoutPanel { Dock = DockStyle.Bottom, FlowDirection = FlowDirection.RightToLeft, AutoSize = true, Padding = new Padding(0, 8, 0, 0) };
        bar.Controls.AddRange(buttons);
        return bar;
    }

    public static void Error(IWin32Window owner, string message)
        => MessageBox.Show(owner, message, Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
}
