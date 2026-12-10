using System.Globalization;
using System.Net;
using Microsoft.AspNetCore.Components;

namespace EasyCert.Web.Components.Shared;

/// <summary>
/// Emits SVG &lt;text&gt; elements. Razor reserves the "text" tag inside code blocks, so chart labels
/// are produced as (encoded) markup instead.
/// </summary>
public static class Svg
{
    public static MarkupString Text(double x, double y, string content, string anchor = "middle", string? cssClass = null, string? extra = null)
        => new(string.Create(CultureInfo.InvariantCulture,
            $"<text x=\"{x:0.##}\" y=\"{y:0.##}\" text-anchor=\"{anchor}\"{(cssClass is null ? "" : $" class=\"{cssClass}\"")}{(extra is null ? "" : " " + extra)}>{WebUtility.HtmlEncode(content)}</text>"));
}
