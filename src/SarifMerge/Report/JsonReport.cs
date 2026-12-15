using System.Text.Json;
using SarifMerge.Cli;
using SarifMerge.Core;

namespace SarifMerge.Report;

/// <summary>Machine summary for pipelines that would rather not parse prose.</summary>
public static class JsonReport
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
    };

    public static void Write(MergeOutcome outcome, TextWriter writer)
    {
        var payload = new
        {
            tool = CliRunner.ToolName,
            version = CliRunner.ToolVersion,
            inputs = outcome.Inputs.Select(input => new
            {
                path = input.Path,
                tool = input.Tool,
                toolVersion = input.ToolVersion,
                results = input.ResultCount,
            }),
            findings = new
            {
                rawResults = outcome.RawResultCount,
                duplicatesCollapsed = outcome.DuplicatesCollapsed,
                total = outcome.Findings.Count,
                bySeverity = new Dictionary<string, int>
                {
                    ["error"] = outcome.CountAt(SeverityLevel.Error),
                    ["warning"] = outcome.CountAt(SeverityLevel.Warning),
                    ["note"] = outcome.CountAt(SeverityLevel.Note),
                    ["none"] = outcome.CountAt(SeverityLevel.None),
                },
                byRule = outcome.Findings
                    .GroupBy(f => f.RuleId, StringComparer.Ordinal)
                    .OrderByDescending(group => group.Max(f => f.Level))
                    .ThenByDescending(group => group.Count())
                    .Select(group => new
                    {
                        ruleId = group.Key,
                        count = group.Count(),
                        level = Finding.LevelName(group.Max(f => f.Level)),
                        tools = group.SelectMany(f => f.Tools).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
                    }),
                items = outcome.Findings.Select(finding => new
                {
                    ruleId = finding.RuleId,
                    level = Finding.LevelName(finding.Level),
                    message = finding.Message,
                    uri = finding.Uri,
                    startLine = finding.StartLine,
                    startColumn = finding.StartColumn,
                    fingerprint = finding.Fingerprint,
                    state = finding.State.ToString().ToLowerInvariant(),
                    tools = finding.Tools,
                    suppressed = finding.Suppressed,
                }),
            },
            baseline = outcome.Baseline is null
                ? null
                : new
                {
                    path = outcome.Baseline.Path,
                    findings = outcome.Baseline.FindingCount,
                    @new = outcome.CountInState(FindingState.New),
                    unchanged = outcome.CountInState(FindingState.Unchanged),
                    fixedCount = outcome.FixedFindings.Count,
                },
            gate = new
            {
                failOn = Finding.LevelName(outcome.GateLevel),
                scope = outcome.Baseline is null ? "all" : "new",
                count = outcome.GateCount,
                tripped = outcome.GateTripped,
            },
        };

        writer.WriteLine(JsonSerializer.Serialize(payload, SerializerOptions));
    }
}
