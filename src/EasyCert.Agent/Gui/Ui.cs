using System.Drawing.Drawing2D;

namespace EasyCert.Agent.Gui;

/// <summary>
/// Look and layout of the windows: the EasyCert colours, a header band with the logo, flat buttons and
/// coloured status pills. Windows are laid out by panels (DPI-safe) instead of fixed coordinates.
/// </summary>
internal static class Ui
{
    public const string Title = "EasyCert Agent";

    public static readonly Color Accent = Color.FromArgb(0x2f, 0x5b, 0xea);
    public static readonly Color AccentDark = Color.FromArgb(0x24, 0x47, 0xbd);
    public static readonly Color Teal = Color.FromArgb(0x16, 0xb8, 0xa0);
    public static readonly Color Navy = Color.FromArgb(0x14, 0x21, 0x3d);
    public static readonly Color Surface = Color.FromArgb(0xf4, 0xf6, 0xfb);
    public static readonly Color Ink = Color.FromArgb(0x1f, 0x29, 0x37);
    public static readonly Color Muted = Color.FromArgb(0x6b, 0x72, 0x80);
    public static readonly Color Border = Color.FromArgb(0xd0, 0xd5, 0xdd);
    public static readonly Color Selection = Color.FromArgb(0xe0, 0xe7, 0xff);

    private static Icon? _icon;
    private static Image? _logo;

    /// <summary>The application icon, from the resources (the same as the .exe).</summary>
    public static Icon? AppIcon => _icon ??= Load("easycert.ico", s => new Icon(s));

    /// <summary>The logo, 128 px (drawn smaller where needed).</summary>
    public static Image? Logo => _logo ??= Load("logo-128.png", s => (Image)new Bitmap(s));

    private static T? Load<T>(string name, Func<Stream, T> read)
        where T : class
    {
        using var stream = typeof(Ui).Assembly.GetManifestResourceStream(name);
        return stream is null ? null : read(stream);
    }

    public static void SetUp(Form form, string title, Size clientSize)
    {
        form.Text = title;
        form.Font = SystemFonts.MessageBoxFont ?? form.Font;
        form.AutoScaleMode = AutoScaleMode.Dpi;
        form.StartPosition = FormStartPosition.CenterScreen;
        form.ClientSize = clientSize;
        form.Padding = new Padding(12);
        form.BackColor = Surface;
        form.ForeColor = Ink;
        if (AppIcon is { } icon)
        {
            form.Icon = icon;
        }
    }

    /// <summary>
    /// The header band: logo, title and a subtitle on the EasyCert gradient. Add it to the form last
    /// (docked controls are laid out from the last added), with the form's padding set to none and
    /// the content in a <see cref="Body"/>.
    /// </summary>
    public sealed class Banner : Panel
    {
        private string _subtitle;

        public Banner(string title, string subtitle)
        {
            BannerTitle = title;
            _subtitle = subtitle;
            Dock = DockStyle.Top;
            Height = 72;
            DoubleBuffered = true;
            ResizeRedraw = true;
        }

        public string BannerTitle { get; }

        [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
        public string Subtitle
        {
            get => _subtitle;
            set
            {
                _subtitle = value;
                Invalidate();
            }
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            base.OnPaint(e);
            var g = e.Graphics;
            g.SmoothingMode = SmoothingMode.AntiAlias;
            g.InterpolationMode = InterpolationMode.HighQualityBicubic;
            var area = ClientRectangle;
            if (area.Width <= 0 || area.Height <= 0)
            {
                return;
            }

            using (var band = new LinearGradientBrush(area, Navy, Accent, LinearGradientMode.Horizontal))
            {
                g.FillRectangle(band, area);
            }

            // A thin teal line under the band, as in the portal.
            var line = Math.Max(2, area.Height / 24);
            using (var teal = new LinearGradientBrush(new Rectangle(0, area.Bottom - line, area.Width, line), Teal, Accent, LinearGradientMode.Horizontal))
            {
                g.FillRectangle(teal, 0, area.Bottom - line, area.Width, line);
            }

            var margin = area.Height / 6;
            var size = area.Height - (2 * margin) - line;
            if (Logo is { } logo)
            {
                g.DrawImage(logo, new Rectangle(margin + 4, margin, size, size));
            }

            var x = margin + 4 + size + margin;
            using var titleFont = new Font(Font.FontFamily, Font.Size * 1.55f, FontStyle.Bold);
            var titleHeight = TextRenderer.MeasureText(g, BannerTitle, titleFont).Height;
            var subtitleHeight = TextRenderer.MeasureText(g, "Ag", Font).Height;
            var y = margin + ((size - titleHeight - subtitleHeight) / 2);
            TextRenderer.DrawText(g, BannerTitle, titleFont, new Point(x, y), Color.White, TextFormatFlags.NoPrefix);
            TextRenderer.DrawText(g, _subtitle, Font, new Rectangle(x, y + titleHeight, area.Width - x - margin, subtitleHeight),
                Color.FromArgb(0xdb, 0xe4, 0xff), TextFormatFlags.NoPrefix | TextFormatFlags.EndEllipsis);
        }
    }

    /// <summary>The content of a window with a banner: the padding the form gives up for the band.</summary>
    public static Panel Body(params Control[] controls)
    {
        var body = new Panel { Dock = DockStyle.Fill, Padding = new Padding(12, 10, 12, 12) };
        body.Controls.AddRange(controls);
        return body;
    }

    public static Label Text(string text, int maxWidth = 0) => new()
    {
        Text = text,
        AutoSize = true,
        MaximumSize = new Size(maxWidth, 0),
        Margin = new Padding(0, 4, 0, 4),
    };

    /// <summary>A small grey note.</summary>
    public static Label Note(string text, int maxWidth = 0)
    {
        var label = Text(text, maxWidth);
        label.ForeColor = Muted;
        return label;
    }

    public static Label FieldLabel(string text) => new()
    {
        Text = text,
        AutoSize = true,
        Anchor = AnchorStyles.Left,
        Margin = new Padding(0, 6, 8, 6),
    };

    /// <summary>A flat button; <paramref name="primary"/> ones are filled with the accent colour.</summary>
    public static Button Button(string text, EventHandler onClick, bool primary = false)
    {
        var b = new Button
        {
            Text = text,
            AutoSize = true,
            MinimumSize = new Size(90, 30),
            Margin = new Padding(6, 6, 0, 0),
            Padding = new Padding(8, 2, 8, 2),
            FlatStyle = FlatStyle.Flat,
            UseVisualStyleBackColor = false,
            Cursor = Cursors.Hand,
        };
        Paint(b, primary);
        b.EnabledChanged += (_, _) => Paint(b, primary);
        b.Click += onClick;
        return b;
    }

    private static void Paint(Button b, bool primary)
    {
        if (primary)
        {
            b.BackColor = b.Enabled ? Accent : Color.FromArgb(0xa5, 0xb7, 0xf5);
            b.ForeColor = Color.White;
            b.FlatAppearance.BorderSize = 0;
            b.FlatAppearance.MouseOverBackColor = AccentDark;
            b.FlatAppearance.MouseDownBackColor = Navy;
        }
        else
        {
            b.BackColor = Color.White;
            b.ForeColor = Ink;
            b.FlatAppearance.BorderSize = 1;
            b.FlatAppearance.BorderColor = Border;
            b.FlatAppearance.MouseOverBackColor = Selection;
            b.FlatAppearance.MouseDownBackColor = Color.FromArgb(0xc7, 0xd2, 0xfe);
        }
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

    /// <summary>A "More information" link that opens <paramref name="text"/> in a window.</summary>
    public static LinkLabel HelpLink(string title, string text, string linkText = "More information")
    {
        var link = new LinkLabel { Text = linkText, AutoSize = true, LinkColor = Accent, Margin = new Padding(0, 0, 0, 4) };
        link.LinkClicked += (_, _) => ShowHelp(link.FindForm(), title, text);
        return link;
    }

    /// <summary>A text in a resizable window, selectable so that examples can be copied.</summary>
    public static void ShowHelp(IWin32Window? owner, string title, string text)
    {
        using var form = new Form();
        SetUp(form, $"{title} – {Title}", new Size(760, 560));
        form.MinimizeBox = false;
        form.ShowInTaskbar = false;
        form.StartPosition = FormStartPosition.CenterParent;
        var box = new TextBox
        {
            Multiline = true,
            ReadOnly = true,
            ScrollBars = ScrollBars.Both,
            WordWrap = false,
            Dock = DockStyle.Fill,
            BackColor = Color.White,
            Font = new Font(FontFamily.GenericMonospace, form.Font.Size),
            Text = text.ReplaceLineEndings("\r\n"),
        };
        var close = Button("Close", (_, _) => form.Close(), primary: true);
        form.AcceptButton = close;
        form.CancelButton = close;
        form.Controls.Add(box);
        form.Controls.Add(ButtonBar(close));
        form.Shown += (_, _) => box.Select(0, 0);
        form.ShowDialog(owner);
    }

    public static void Error(IWin32Window owner, string message)
        => MessageBox.Show(owner, message, Title, MessageBoxButtons.OK, MessageBoxIcon.Warning);

    /// <summary>Colours (background, text) and short label of a status.</summary>
    public static (Color Back, Color Fore, string Label) PillStyle(ConsoleSetup.Kind kind) => kind switch
    {
        ConsoleSetup.Kind.Ok => (Color.FromArgb(0xdc, 0xfc, 0xe7), Color.FromArgb(0x16, 0x65, 0x34), "Installed"),
        ConsoleSetup.Kind.Waiting => (Color.FromArgb(0xfe, 0xf3, 0xc7), Color.FromArgb(0x92, 0x40, 0x0e), "Waiting"),
        ConsoleSetup.Kind.Scheduled => (Color.FromArgb(0xcf, 0xfa, 0xfe), Color.FromArgb(0x15, 0x5e, 0x75), "Scheduled"),
        ConsoleSetup.Kind.Failed => (Color.FromArgb(0xfe, 0xe2, 0xe2), Color.FromArgb(0x99, 0x1b, 0x1b), "Failed"),
        ConsoleSetup.Kind.NotConfigured => (Color.FromArgb(0xfa, 0xe8, 0xff), Color.FromArgb(0x86, 0x19, 0x8f), "To configure"),
        _ => (Color.FromArgb(0xf1, 0xf5, 0xf9), Color.FromArgb(0x47, 0x55, 0x69), "Not allowed"),
    };

    /// <summary>Draws a rounded pill with the status label; returns its width.</summary>
    public static int DrawPill(Graphics g, Font font, Rectangle cell, ConsoleSetup.Kind kind)
    {
        var (back, fore, label) = PillStyle(kind);
        using var bold = new Font(font, FontStyle.Bold);
        var text = TextRenderer.MeasureText(g, label, bold, Size.Empty, TextFormatFlags.NoPadding);
        var height = Math.Min(cell.Height - 4, text.Height + 6);
        var pill = new Rectangle(cell.X + 4, cell.Y + ((cell.Height - height) / 2), text.Width + 16, height);
        var smoothing = g.SmoothingMode;
        g.SmoothingMode = SmoothingMode.AntiAlias;
        using (var path = RoundedRectangle(pill, height / 2))
        using (var brush = new SolidBrush(back))
        {
            g.FillPath(brush, path);
        }

        g.SmoothingMode = smoothing;
        TextRenderer.DrawText(g, label, bold, pill, fore, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPadding | TextFormatFlags.NoPrefix);
        return pill.Width + 4;
    }

    private static GraphicsPath RoundedRectangle(Rectangle r, int radius)
    {
        var d = Math.Max(1, radius * 2);
        var path = new GraphicsPath();
        path.AddArc(r.X, r.Y, d, d, 180, 90);
        path.AddArc(r.Right - d, r.Y, d, d, 270, 90);
        path.AddArc(r.Right - d, r.Bottom - d, d, d, 0, 90);
        path.AddArc(r.X, r.Bottom - d, d, d, 90, 90);
        path.CloseFigure();
        return path;
    }

    /// <summary>A list in "details" view with a flat look and taller rows.</summary>
    public static ListView List(params (string Title, int Width)[] columns)
    {
        var list = new ListView
        {
            View = View.Details,
            FullRowSelect = true,
            MultiSelect = false,
            HideSelection = false,
            Dock = DockStyle.Fill,
            BorderStyle = BorderStyle.FixedSingle,
            BackColor = Color.White,
            ForeColor = Ink,
        };
        foreach (var (title, width) in columns)
        {
            list.Columns.Add(title, width);
        }

        // The last column takes the width left, so that the status text is not cut.
        list.Resize += (_, _) => FillLastColumn(list);
        list.HandleCreated += (_, _) => FillLastColumn(list);

        // An image list is the way to make ListView rows taller; scaled with the DPI when the handle exists.
        list.HandleCreated += (_, _) => list.SmallImageList = new ImageList { ImageSize = new Size(1, Math.Max(24, 28 * list.DeviceDpi / 96)) };
        return list;
    }

    private static void FillLastColumn(ListView list)
    {
        if (list.Columns.Count == 0)
        {
            return;
        }

        var others = list.Columns.Cast<ColumnHeader>().Take(list.Columns.Count - 1).Sum(c => c.Width);
        var scrollBar = SystemInformation.VerticalScrollBarWidth;
        list.Columns[^1].Width = Math.Max(120, list.ClientSize.Width - others - scrollBar);
    }

    /// <summary>
    /// Draws the rows of a list: a light selection, and in <paramref name="pillColumn"/> a coloured pill
    /// (for the status kind <paramref name="kindOf"/> gives) before the text.
    /// </summary>
    public static void OwnerDraw(ListView list, int pillColumn, Func<ListViewItem, ConsoleSetup.Kind?> kindOf)
    {
        list.OwnerDraw = true;
        list.DrawColumnHeader += (_, e) => e.DrawDefault = true;
        list.DrawItem += (_, _) => { };
        list.DrawSubItem += (_, e) =>
        {
            if (e.Item is null || e.SubItem is null)
            {
                return;
            }

            var selected = e.Item.Selected;
            using (var back = new SolidBrush(selected ? Selection : e.ItemIndex % 2 == 1 ? Color.FromArgb(0xfa, 0xfb, 0xfd) : Color.White))
            {
                e.Graphics.FillRectangle(back, e.Bounds);
            }

            var bounds = e.Bounds;
            var color = e.Item.ForeColor;
            if (e.ColumnIndex == pillColumn && kindOf(e.Item) is { } kind)
            {
                var width = DrawPill(e.Graphics, list.Font, bounds, kind);
                bounds = new Rectangle(bounds.X + width, bounds.Y, Math.Max(0, bounds.Width - width), bounds.Height);
                color = kind == ConsoleSetup.Kind.Failed ? PillStyle(kind).Fore : Muted;
            }

            TextRenderer.DrawText(e.Graphics, e.SubItem.Text, list.Font, Rectangle.Inflate(bounds, -4, 0), color,
                TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.NoPrefix | TextFormatFlags.SingleLine);
        };
    }
}
