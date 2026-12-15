using System.Globalization;
using SarifMerge.Cli;
using SarifMerge.Core;

namespace SarifMerge.Report;

/// <summary>The human summary: what came in, what survived de-duplication, and why the gate did or did not trip.</summary>
public static class TextReport
{
    private const int LabelWidth = 24;

    public static void Write(MergeOutcome outcome, TextWriter writer)
    {
        writer.WriteLine($"{CliRunner.ToolName} {CliRunner.ToolVersion}");
        writer.WriteLine();

        writer.WriteLine("inputs");
        foreach (var input in outcome.Inputs)
        {
            var tool = string.IsNullOrWhiteSpace(input.ToolVersion)
                ? input.Tool
                : $"{input.Tool} {input.ToolVersion}";

            writer.WriteLine(
                $"  {Pad(input.Path, 34)}{Pad(tool, 26)}{input.ResultCount.ToString(CultureInfo.InvariantCulture)} result(s)");
        }

        writer.WriteLine();
        writer.WriteLine("findings");
        writer.WriteLine(Stat("raw results", outcome.RawResultCount.ToString(CultureInfo.InvariantCulture)));
        writer.WriteLine(Stat("duplicates collapsed", outcome.DuplicatesCollapsed.ToString(CultureInfo.InvariantCulture)));
        writer.WriteLine(Stat("after merge", outcome.Findings.Count.ToString(CultureInfo.InvariantCulture)));
        writer.WriteLine();

        writer.WriteLine("by severity");
        foreach (var level in new[] { SeverityLevel.Error, SeverityLevel.Warning, SeverityLevel.Note, SeverityLevel.None })
        {
            writer.WriteLine(Stat(Finding.LevelName(level), outcome.CountAt(level).ToString(CultureInfo.InvariantCulture)));
        }

        writer.WriteLine();
        WriteRules(outcome, writer);
        WriteBaseline(outcome, writer);
        WriteGate(outcome, writer);
    }

    private static void WriteRules(MergeOutcome outcome, TextWriter writer)
    {
        var byRule = outcome.Findings
            .GroupBy(f => f.RuleId, StringComparer.Ordinal)
            .Select(group => new
            {
                Rule = group.Key,
                Count = group.Count(),
                Level = group.Max(f => f.Level),
                Tools = group.SelectMany(f => f.Tools).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
            })
            .OrderByDescending(rule => rule.Level)
            .ThenByDescending(rule => rule.Count)
            .ThenBy(rule => rule.Rule, StringComparer.Ordinal)
            .Take(10)
            .ToList();

        if (byRule.Count == 0)
        {
            writer.WriteLine("no findings");
            writer.WriteLine();
            return;
        }

        writer.WriteLine("top rules");
        foreach (var rule in byRule)
        {
            writer.WriteLine(
                $"  {rule.Count.ToString(CultureInfo.InvariantCulture).PadLeft(4)}  "
                + $"{Pad(Finding.LevelName(rule.Level), 9)}"
                + $"{Pad(rule.Rule, 30)}"
                + string.Join(", ", rule.Tools));
        }

        var ruleCount = outcome.Findings.Select(f => f.RuleId).Distinct(StringComparer.Ordinal).Count();
        if (ruleCount > byRule.Count)
        {
            writer.WriteLine($"  ... {ruleCount - byRule.Count} more rule(s) not shown");
        }

        writer.WriteLine();
    }

    private static void WriteBaseline(MergeOutcome outcome, TextWriter writer)
    {
        if (outcome.Baseline is null)
        {
            return;
        }

        writer.WriteLine($"baseline ({outcome.Baseline.Path})");
        writer.WriteLine(Stat("new", outcome.CountInState(FindingState.New).ToString(CultureInfo.InvariantCulture)));
        writer.WriteLine(Stat("unchanged", outcome.CountInState(FindingState.Unchanged).ToString(CultureInfo.InvariantCulture)));
        writer.WriteLine(Stat("fixed", outcome.FixedFindings.Count.ToString(CultureInfo.InvariantCulture)));

        foreach (var fixedFinding in outcome.FixedFindings.Take(10))
        {
            writer.WriteLine($"  fixed  {fixedFinding.RuleId}  {fixedFinding.Location}");
        }

        if (outcome.FixedFindings.Count > 10)
        {
            writer.WriteLine($"  ... {outcome.FixedFindings.Count - 10} more fixed");
        }

        writer.WriteLine();
    }

    private static void WriteGate(MergeOutcome outcome, TextWriter writer)
    {
        var scope = outcome.Baseline is null ? "all findings" : "new findings only";
        writer.WriteLine($"gate: fail-on {Finding.LevelName(outcome.GateLevel)}, {scope}");

        if (outcome.GateTripped)
        {
            writer.WriteLine($"result: FAIL, {outcome.GateCount} finding(s) trip the gate (exit 1)");
        }
        else
        {
            writer.WriteLine($"result: PASS, nothing trips the gate (exit 0)");
        }
    }

    private static string Stat(string label, string value) => $"  {Pad(label, LabelWidth)}{value}";

    private static string Pad(string value, int width) =>
        value.Length >= width ? value + " " : value.PadRight(width);
}
