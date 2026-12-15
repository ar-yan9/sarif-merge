namespace SarifMerge.Core;

public sealed class InputSummary
{
    public required string Path { get; init; }
    public required string Tool { get; init; }
    public string? ToolVersion { get; init; }
    public int ResultCount { get; init; }
}

public sealed class BaselineSummary
{
    public required string Path { get; init; }
    public int FindingCount { get; init; }
}

/// <summary>Everything one run of the tool found, ready for a report or a SARIF writer.</summary>
public sealed class MergeOutcome
{
    public List<InputSummary> Inputs { get; } = new List<InputSummary>();

    public List<Finding> Findings { get; } = new List<Finding>();

    /// <summary>Results as they appeared across all inputs, before de-duplication.</summary>
    public int RawResultCount { get; set; }

    public int DuplicatesCollapsed { get; set; }

    public BaselineSummary? Baseline { get; set; }

    public List<Finding> FixedFindings { get; } = new List<Finding>();

    public SeverityLevel GateLevel { get; set; } = SeverityLevel.Error;

    public int GateCount { get; set; }

    public bool GateTripped => GateCount > 0;

    public int CountAt(SeverityLevel level) => Findings.Count(f => f.Level == level);

    public int CountInState(FindingState state) => Findings.Count(f => f.State == state);

    public IReadOnlyList<string> Tools =>
        Findings.SelectMany(f => f.Tools)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(t => t, StringComparer.OrdinalIgnoreCase)
            .ToList();
}
