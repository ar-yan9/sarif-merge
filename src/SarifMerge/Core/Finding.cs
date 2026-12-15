using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace SarifMerge.Core;

/// <summary>SARIF severity, ordered so that comparisons mean "at least this severe".</summary>
public enum SeverityLevel
{
    None = 0,
    Note = 1,
    Warning = 2,
    Error = 3,
}

/// <summary>Where a finding stands relative to the baseline log, when one was given.</summary>
public enum FindingState
{
    Unclassified,
    New,
    Unchanged,
}

/// <summary>
/// One finding, flattened out of a scanner's SARIF result into the fields that decide
/// whether two results are the same problem.
/// </summary>
public sealed class Finding
{
    public required string RuleId { get; init; }

    /// <summary>
    /// What counts as "the same problem". Normally the rule id. When a rule declares CWE tags
    /// it is the CWE set instead, so two scanners that name one weakness differently still collapse.
    /// </summary>
    public string? Identity { get; init; }

    public required string Message { get; init; }

    /// <summary>Normalised artifact path. Empty when the result carried no physical location.</summary>
    public required string Uri { get; init; }

    public int StartLine { get; init; }

    public int StartColumn { get; init; }

    public SeverityLevel Level { get; set; }

    public string? HelpUri { get; init; }

    public bool Suppressed { get; init; }

    public FindingState State { get; set; } = FindingState.Unclassified;

    /// <summary>Every scanner that reported this finding. More than one means corroboration.</summary>
    public List<string> Tools { get; } = new List<string>();

    /// <summary>Identity used for de-duplication and baseline matching.</summary>
    public string Key => string.Join(
        "\u0001",
        Identity ?? RuleId,
        Uri,
        StartLine.ToString(CultureInfo.InvariantCulture),
        StartColumn.ToString(CultureInfo.InvariantCulture),
        Message);

    public string Fingerprint =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Key))).ToLowerInvariant()[..16];

    public string Location =>
        StartLine > 0
            ? string.Create(CultureInfo.InvariantCulture, $"{Uri}:{StartLine}:{StartColumn}")
            : Uri.Length > 0 ? Uri : "(no location)";

    public static SeverityLevel ParseLevel(string? value) => value?.Trim().ToLowerInvariant() switch
    {
        "error" => SeverityLevel.Error,
        "warning" => SeverityLevel.Warning,
        "note" => SeverityLevel.Note,
        "none" => SeverityLevel.None,
        // SARIF says a result with no level is a warning, and so does an unknown level.
        _ => SeverityLevel.Warning,
    };

    public static string LevelName(SeverityLevel level) => level switch
    {
        SeverityLevel.Error => "error",
        SeverityLevel.Warning => "warning",
        SeverityLevel.Note => "note",
        _ => "none",
    };
}
