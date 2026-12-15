using SarifMerge.Core;
using SarifMerge.Sarif;

namespace SarifMerge.Tests;

public class MergerTests
{
    private static Finding Make(string tool, string rule, string uri, int line, SeverityLevel level, string message = "boom")
    {
        var finding = new Finding
        {
            RuleId = rule,
            Message = message,
            Uri = uri,
            StartLine = line,
            StartColumn = 1,
            Level = level,
        };
        finding.Tools.Add(tool);
        return finding;
    }

    [Fact]
    public void Collapses_the_same_finding_from_two_scanners_and_keeps_both_tool_names()
    {
        var findings = new[]
        {
            Make("codeql", "CWE-798", "src/a.py", 7, SeverityLevel.Error),
            Make("secret-scanner", "CWE-798", "src/a.py", 7, SeverityLevel.Warning),
        };

        var (merged, duplicates) = Merger.Merge(findings);

        var finding = Assert.Single(merged);
        Assert.Equal(1, duplicates);
        Assert.Equal(new[] { "codeql", "secret-scanner" }, finding.Tools);
    }

    [Fact]
    public void Keeps_the_most_severe_level_of_the_corroborating_findings()
    {
        var findings = new[]
        {
            Make("a", "R1", "src/a.py", 1, SeverityLevel.Note),
            Make("b", "R1", "src/a.py", 1, SeverityLevel.Error),
        };

        var (merged, _) = Merger.Merge(findings);

        Assert.Equal(SeverityLevel.Error, Assert.Single(merged).Level);
    }

    [Fact]
    public void Different_lines_stay_separate_findings()
    {
        var findings = new[]
        {
            Make("a", "R1", "src/a.py", 1, SeverityLevel.Error),
            Make("a", "R1", "src/a.py", 2, SeverityLevel.Error),
        };

        var (merged, duplicates) = Merger.Merge(findings);

        Assert.Equal(2, merged.Count);
        Assert.Equal(0, duplicates);
    }

    [Fact]
    public void Different_rules_on_the_same_line_stay_separate()
    {
        var findings = new[]
        {
            Make("a", "R1", "src/a.py", 1, SeverityLevel.Error),
            Make("a", "R2", "src/a.py", 1, SeverityLevel.Error),
        };

        Assert.Equal(2, Merger.Merge(findings).Findings.Count);
    }

    [Fact]
    public void Sorts_by_severity_then_path_then_line()
    {
        var findings = new[]
        {
            Make("a", "R1", "z.py", 1, SeverityLevel.Warning),
            Make("a", "R2", "a.py", 9, SeverityLevel.Error),
            Make("a", "R3", "a.py", 2, SeverityLevel.Error),
        };

        var (merged, _) = Merger.Merge(findings);

        Assert.Equal(new[] { "R3", "R2", "R1" }, merged.Select(f => f.RuleId));
    }

    [Fact]
    public void Findings_with_different_rule_ids_but_the_same_cwe_collapse()
    {
        var rulesA = "[{\"id\":\"js/hardcoded-credentials\",\"properties\":{\"tags\":[\"security\",\"external/cwe/cwe-798\"]}}]";
        var resultA = "{\"ruleIndex\":0,\"level\":\"warning\",\"message\":{\"text\":\"Hard-coded credential.\"}," +
                      "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"src/config.js\"}," +
                      "\"region\":{\"startLine\":7,\"startColumn\":18}}}]}";
        var rulesB = "[{\"id\":\"CWE-798\",\"properties\":{\"tags\":[\"external/cwe/cwe-798\"]}}]";
        var resultB = "{\"ruleIndex\":0,\"level\":\"error\",\"message\":{\"text\":\"Hard-coded credential.\"}," +
                      "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"src/config.js\"}," +
                      "\"region\":{\"startLine\":7,\"startColumn\":18}}}]}";

        var fromCodeql = FindingExtractor.Extract(Fixture.Parse(Fixture.LogWithRules("codeql", rulesA, resultA)));
        var fromSecrets = FindingExtractor.Extract(Fixture.Parse(Fixture.LogWithRules("secret-scanner", rulesB, resultB)));

        var (merged, duplicates) = Merger.Merge(fromCodeql.Concat(fromSecrets));

        var finding = Assert.Single(merged);
        Assert.Equal(1, duplicates);
        Assert.Equal(SeverityLevel.Error, finding.Level);
        Assert.Equal(2, finding.Tools.Count);
    }

    [Fact]
    public void A_rule_id_only_result_still_finds_its_rule_tags()
    {
        // Some scanners write ruleId and skip ruleIndex; the rule table still holds the tags.
        var rules = "[{\"id\":\"js/hardcoded-credentials\",\"properties\":{\"tags\":[\"external/cwe/cwe-798\"]}}]";
        var byIndex = "{\"ruleIndex\":0,\"level\":\"warning\",\"message\":{\"text\":\"cred\"}," +
                      "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"a.js\"}," +
                      "\"region\":{\"startLine\":1,\"startColumn\":1}}}]}";
        var byId = "{\"ruleId\":\"js/hardcoded-credentials\",\"level\":\"error\",\"message\":{\"text\":\"cred\"}," +
                   "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"a.js\"}," +
                   "\"region\":{\"startLine\":1,\"startColumn\":1}}}]}";

        var findings = FindingExtractor.Extract(Fixture.Parse(Fixture.LogWithRules("codeql", rules, byIndex, byId)));

        Assert.Equal("cwe:cwe-798", findings[0].Identity);
        Assert.Equal("cwe:cwe-798", findings[1].Identity);
        Assert.Single(Merger.Merge(findings).Findings);
    }

    [Fact]
    public void Fingerprint_is_stable_for_the_same_finding()
    {
        var first = Make("a", "R1", "src/a.py", 1, SeverityLevel.Error);
        var second = Make("b", "R1", "src/a.py", 1, SeverityLevel.Warning);

        Assert.Equal(first.Fingerprint, second.Fingerprint);
        Assert.Equal(16, first.Fingerprint.Length);
    }
}
