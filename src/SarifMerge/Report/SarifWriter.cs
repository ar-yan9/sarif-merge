using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.Json.Serialization.Metadata;
using SarifMerge.Cli;
using SarifMerge.Core;

namespace SarifMerge.Report;

/// <summary>
/// Writes one merged SARIF 2.1.0 log: a single run with a combined, de-duplicated rule
/// table, one result per surviving finding, and provenance in each result's properties.
/// </summary>
public static class SarifWriter
{
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        WriteIndented = true,
        // JsonNode serialisation in .NET 8 refuses an options instance with no resolver.
        TypeInfoResolver = new DefaultJsonTypeInfoResolver(),
    };

    public static void Write(MergeOutcome outcome, string path)
    {
        var json = BuildJson(outcome).ToJsonString(SerializerOptions);

        var directory = Path.GetDirectoryName(Path.GetFullPath(path));
        if (!string.IsNullOrEmpty(directory))
        {
            Directory.CreateDirectory(directory);
        }

        File.WriteAllText(path, json + Environment.NewLine);
    }

    public static JsonObject BuildJson(MergeOutcome outcome)
    {
        var ruleIds = outcome.Findings
            .Select(f => f.RuleId)
            .Distinct(StringComparer.Ordinal)
            .OrderBy(id => id, StringComparer.Ordinal)
            .ToList();

        var ruleIndex = new Dictionary<string, int>(StringComparer.Ordinal);
        var rules = new JsonArray();
        foreach (var ruleId in ruleIds)
        {
            ruleIndex[ruleId] = rules.Count;
            rules.Add(new JsonObject { ["id"] = ruleId });
        }

        var results = new JsonArray();
        foreach (var finding in outcome.Findings)
        {
            var result = new JsonObject
            {
                ["ruleId"] = finding.RuleId,
                ["ruleIndex"] = ruleIndex[finding.RuleId],
                ["level"] = Finding.LevelName(finding.Level),
                ["message"] = new JsonObject { ["text"] = finding.Message },
            };

            if (finding.Uri.Length > 0)
            {
                result["locations"] = new JsonArray(new JsonObject
                {
                    ["physicalLocation"] = new JsonObject
                    {
                        ["artifactLocation"] = new JsonObject { ["uri"] = finding.Uri },
                        ["region"] = new JsonObject
                        {
                            ["startLine"] = finding.StartLine,
                            ["startColumn"] = finding.StartColumn,
                        },
                    },
                });
            }

            var tools = new JsonArray();
            foreach (var tool in finding.Tools)
            {
                tools.Add(tool);
            }

            var properties = new JsonObject
            {
                ["sarifMerge/tools"] = tools,
                ["sarifMerge/fingerprint"] = finding.Fingerprint,
            };

            if (finding.State != FindingState.Unclassified)
            {
                properties["sarifMerge/state"] = finding.State.ToString().ToLowerInvariant();
            }

            result["properties"] = properties;
            results.Add(result);
        }

        var inputs = new JsonArray();
        foreach (var input in outcome.Inputs)
        {
            inputs.Add(new JsonObject
            {
                ["path"] = input.Path,
                ["tool"] = input.Tool,
                ["toolVersion"] = input.ToolVersion,
                ["results"] = input.ResultCount,
            });
        }

        var run = new JsonObject
        {
            ["tool"] = new JsonObject
            {
                ["driver"] = new JsonObject
                {
                    ["name"] = CliRunner.ToolName,
                    ["version"] = CliRunner.ToolVersion,
                    ["informationUri"] = "https://github.com/ar-yan9/sarif-merge",
                    ["rules"] = rules,
                },
            },
            ["results"] = results,
            ["properties"] = new JsonObject
            {
                ["sarifMerge/inputs"] = inputs,
                ["sarifMerge/rawResults"] = outcome.RawResultCount,
                ["sarifMerge/duplicatesCollapsed"] = outcome.DuplicatesCollapsed,
            },
        };

        return new JsonObject
        {
            ["$schema"] = "https://json.schemastore.org/sarif-2.1.0.json",
            ["version"] = Sarif.SarifReader.SupportedVersion,
            ["runs"] = new JsonArray(run),
        };
    }
}
