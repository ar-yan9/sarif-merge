using SarifMerge.Cli;
using SarifMerge.Sarif;

namespace SarifMerge.Core;

/// <summary>Read, extract, merge, compare, gate. No console or file side effects.</summary>
public static class Pipeline
{
    public static MergeOutcome Execute(CommandLineOptions options)
    {
        var outcome = new MergeOutcome { GateLevel = options.FailOn };
        var collected = new List<Finding>();

        foreach (var path in options.Inputs)
        {
            var log = SarifReader.Read(path);
            var findings = FindingExtractor.Extract(log, options.StripRoot);

            if (!options.IncludeSuppressed)
            {
                findings = findings.Where(f => !f.Suppressed).ToList();
            }

            outcome.RawResultCount += findings.Count;

            foreach (var run in log.Runs ?? new List<SarifRun>())
            {
                outcome.Inputs.Add(new InputSummary
                {
                    Path = path,
                    Tool = run.Tool?.Driver?.Name ?? "unknown-tool",
                    ToolVersion = run.Tool?.Driver?.Version,
                    ResultCount = run.Results?.Count ?? 0,
                });
            }

            collected.AddRange(findings);
        }

        var (merged, duplicates) = Merger.Merge(collected);
        outcome.DuplicatesCollapsed = duplicates;
        outcome.Findings.AddRange(merged);

        if (options.BaselinePath is { } baselinePath)
        {
            var baselineLog = SarifReader.Read(baselinePath);
            var baselineFindings = FindingExtractor.Extract(baselineLog, options.StripRoot);
            var (baselineMerged, _) = Merger.Merge(baselineFindings);

            var (_, _, fixedFindings) = BaselineComparer.Compare(outcome.Findings, baselineMerged);
            outcome.FixedFindings.AddRange(fixedFindings);
            outcome.Baseline = new BaselineSummary
            {
                Path = baselinePath,
                FindingCount = baselineMerged.Count,
            };
        }

        // --fail-on none means the gate is off, not that every finding counts.
        // With a baseline, only findings that were not already known can break the build.
        outcome.GateCount = options.FailOn == SeverityLevel.None
            ? 0
            : outcome.Findings.Count(f =>
                f.Level >= outcome.GateLevel
                && !f.Suppressed
                && (outcome.Baseline is null || f.State == FindingState.New));

        return outcome;
    }
}
