using System.Text.Json;
using SarifMerge.Core;

namespace SarifMerge.Sarif;

/// <summary>Turns SARIF results into findings, resolving rule references and normalising locations.</summary>
public static class FindingExtractor
{
    public static List<Finding> Extract(SarifLog log, string? stripRoot = null)
    {
        var findings = new List<Finding>();

        foreach (var run in log.Runs ?? new List<SarifRun>())
        {
            var toolName = run.Tool?.Driver?.Name;
            if (string.IsNullOrWhiteSpace(toolName))
            {
                toolName = "unknown-tool";
            }

            var rules = run.Tool?.Driver?.Rules ?? new List<SarifRule>();

            foreach (var result in run.Results ?? new List<SarifResult>())
            {
                if (!IsFinding(result))
                {
                    continue;
                }

                var (ruleId, rule) = ResolveRule(result, rules);
                var location = ResolveLocation(result, stripRoot);

                var finding = new Finding
                {
                    RuleId = ruleId,
                    Identity = RuleIdentity(ruleId, rule, result),
                    Message = CollapseWhitespace(result.Message?.Text ?? result.Message?.Markdown ?? string.Empty),
                    Uri = location.Uri,
                    StartLine = location.Line,
                    StartColumn = location.Column,
                    Level = ResolveLevel(result, rule),
                    HelpUri = rule?.HelpUri,
                    Suppressed = IsSuppressed(result),
                };

                finding.Tools.Add(toolName);
                findings.Add(finding);
            }
        }

        return findings;
    }

    // A SARIF result can be a pass or a not-applicable note; those are not findings.
    private static bool IsFinding(SarifResult result) =>
        result.Kind is null || string.Equals(result.Kind, "fail", StringComparison.OrdinalIgnoreCase);

    private static (string RuleId, SarifRule? Rule) ResolveRule(SarifResult result, List<SarifRule> rules)
    {
        SarifRule? rule = null;
        if (result.RuleIndex is int index && index >= 0 && index < rules.Count)
        {
            rule = rules[index];
        }

        if (!string.IsNullOrWhiteSpace(result.RuleId))
        {
            var declared = result.RuleId.Trim();

            // Plenty of scanners write ruleId and skip ruleIndex; the rule table still has the tags.
            rule ??= rules.FirstOrDefault(r => string.Equals(r.Id, declared, StringComparison.Ordinal));
            return (declared, rule);
        }

        if (rule?.Id is { Length: > 0 } id)
        {
            return (id, rule);
        }

        if (rule?.Name is { Length: > 0 } name)
        {
            return (name, rule);
        }

        return ("(unnamed-rule)", rule);
    }

    /// <summary>
    /// Two scanners rarely agree on rule ids, but they usually agree on CWE. When a rule, the
    /// result or the rule id itself carries a CWE, that set identifies the weakness across tools.
    /// </summary>
    private static string RuleIdentity(string ruleId, SarifRule? rule, SarifResult result)
    {
        var cwes = CollectCwes(rule?.Properties, result.Properties);

        if (cwes.Count == 0)
        {
            TryAddCwe(ruleId, cwes);
        }

        return cwes.Count > 0 ? "cwe:" + string.Join(",", cwes) : ruleId;
    }

    private static SortedSet<string> CollectCwes(
        Dictionary<string, JsonElement>? ruleProperties,
        Dictionary<string, JsonElement>? resultProperties)
    {
        var cwes = new SortedSet<string>(StringComparer.Ordinal);

        foreach (var properties in new[] { ruleProperties, resultProperties })
        {
            if (properties is null
                || !properties.TryGetValue("tags", out var tags)
                || tags.ValueKind != JsonValueKind.Array)
            {
                continue;
            }

            foreach (var tag in tags.EnumerateArray())
            {
                if (tag.ValueKind != JsonValueKind.String)
                {
                    continue;
                }

                var text = tag.GetString();
                if (text is not null)
                {
                    TryAddCwe(text, cwes);
                }
            }
        }

        return cwes;
    }

    private static void TryAddCwe(string text, SortedSet<string> cwes)
    {
        var index = text.IndexOf("cwe-", StringComparison.OrdinalIgnoreCase);
        if (index < 0)
        {
            return;
        }

        var digits = new string(text[(index + 4)..].TakeWhile(char.IsDigit).ToArray());
        if (digits.Length > 0)
        {
            cwes.Add("cwe-" + digits);
        }
    }

    private static (string Uri, int Line, int Column) ResolveLocation(SarifResult result, string? stripRoot)
    {
        var physical = result.Locations?.FirstOrDefault()?.PhysicalLocation;
        if (physical is null)
        {
            return (string.Empty, 0, 0);
        }

        var uri = UriNormalizer.Normalize(physical.ArtifactLocation?.Uri);
        if (stripRoot is not null)
        {
            uri = UriNormalizer.StripRoot(uri, stripRoot);
        }

        return (uri, physical.Region?.StartLine ?? 1, physical.Region?.StartColumn ?? 1);
    }

    private static SeverityLevel ResolveLevel(SarifResult result, SarifRule? rule)
    {
        if (!string.IsNullOrWhiteSpace(result.Level))
        {
            return Finding.ParseLevel(result.Level);
        }

        if (!string.IsNullOrWhiteSpace(rule?.DefaultConfiguration?.Level))
        {
            return Finding.ParseLevel(rule!.DefaultConfiguration!.Level);
        }

        return SeverityLevel.Warning;
    }

    private static bool IsSuppressed(SarifResult result)
    {
        if (result.Suppressions is null || result.Suppressions.Count == 0)
        {
            return false;
        }

        // A rejection means the team decided the finding is real; anything else is a suppression.
        return result.Suppressions.Any(s =>
            s.Status is null || !string.Equals(s.Status, "rejected", StringComparison.OrdinalIgnoreCase));
    }

    private static string CollapseWhitespace(string value)
    {
        if (value.Length == 0)
        {
            return value;
        }

        var builder = new System.Text.StringBuilder(value.Length);
        var lastWasSpace = false;

        foreach (var c in value)
        {
            if (char.IsWhiteSpace(c))
            {
                if (!lastWasSpace)
                {
                    builder.Append(' ');
                    lastWasSpace = true;
                }

                continue;
            }

            builder.Append(c);
            lastWasSpace = false;
        }

        return builder.ToString().Trim();
    }
}
