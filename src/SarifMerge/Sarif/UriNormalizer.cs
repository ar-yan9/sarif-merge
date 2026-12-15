namespace SarifMerge.Sarif;

/// <summary>
/// Turns the artifact URIs scanners emit (file:// URLs, Windows paths, "./" prefixed
/// relative paths) into one comparable form so the same file matches across tools.
/// </summary>
public static class UriNormalizer
{
    public static string Normalize(string? uri)
    {
        if (string.IsNullOrWhiteSpace(uri))
        {
            return string.Empty;
        }

        var value = uri.Trim();

        if (value.StartsWith("file:", StringComparison.OrdinalIgnoreCase)
            && Uri.TryCreate(value, UriKind.Absolute, out var parsed)
            && parsed.IsFile)
        {
            value = parsed.LocalPath;
        }

        value = value.Replace('\\', '/');

        while (value.StartsWith("./", StringComparison.Ordinal))
        {
            value = value[2..];
        }

        return value;
    }

    /// <summary>Drops a checkout root so CI paths and laptop paths compare equal.</summary>
    public static string StripRoot(string uri, string? root)
    {
        if (string.IsNullOrEmpty(root) || uri.Length == 0)
        {
            return uri;
        }

        var prefix = Normalize(root).TrimEnd('/') + "/";
        return uri.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? uri[prefix.Length..]
            : uri;
    }
}
