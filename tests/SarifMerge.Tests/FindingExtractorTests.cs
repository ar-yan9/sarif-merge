using SarifMerge.Core;
using SarifMerge.Sarif;

namespace SarifMerge.Tests;

public class FindingExtractorTests
{
    [Fact]
    public void Extracts_rule_location_level_and_message()
    {
        var log = Fixture.Parse(Fixture.Log("codeql", Fixture.Result("CWE-79", "src/a.cs", 12, "error", "Reflected XSS")));

        var findings = FindingExtractor.Extract(log);

        var finding = Assert.Single(findings);
        Assert.Equal("CWE-79", finding.RuleId);
        Assert.Equal("src/a.cs", finding.Uri);
        Assert.Equal(12, finding.StartLine);
        Assert.Equal(SeverityLevel.Error, finding.Level);
        Assert.Equal("Reflected XSS", finding.Message);
        Assert.Equal(new[] { "codeql" }, finding.Tools);
    }

    [Fact]
    public void Resolves_rule_id_from_rule_index_when_rule_id_is_missing()
    {
        var rules = "[{\"id\":\"CWE-798\",\"helpUri\":\"https://cwe.mitre.org/data/definitions/798.html\"}]";
        var result = "{\"ruleIndex\":0,\"level\":\"error\",\"message\":{\"text\":\"hard-coded secret\"}," +
                     "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"src/a.py\"}," +
                     "\"region\":{\"startLine\":3}}}]}";
        var log = Fixture.Parse(Fixture.LogWithRules("secrets", rules, result));

        var finding = Assert.Single(FindingExtractor.Extract(log));

        Assert.Equal("CWE-798", finding.RuleId);
        Assert.Equal("https://cwe.mitre.org/data/definitions/798.html", finding.HelpUri);
        Assert.Equal(1, finding.StartColumn);
    }

    [Fact]
    public void Falls_back_to_the_rule_default_level()
    {
        var rules = "[{\"id\":\"R1\",\"defaultConfiguration\":{\"level\":\"note\"}}]";
        var result = "{\"ruleIndex\":0,\"message\":{\"text\":\"m\"},\"locations\":[]}";
        var log = Fixture.Parse(Fixture.LogWithRules("t", rules, result));

        Assert.Equal(SeverityLevel.Note, Assert.Single(FindingExtractor.Extract(log)).Level);
    }

    [Fact]
    public void Defaults_to_warning_when_no_level_is_given()
    {
        var result = "{\"ruleId\":\"R1\",\"message\":{\"text\":\"m\"},\"locations\":[]}";
        var log = Fixture.Parse(Fixture.Log("t", result));

        Assert.Equal(SeverityLevel.Warning, Assert.Single(FindingExtractor.Extract(log)).Level);
    }

    [Fact]
    public void Skips_results_that_are_not_failures()
    {
        var pass = "{\"ruleId\":\"R1\",\"kind\":\"pass\",\"message\":{\"text\":\"ok\"}}";
        var fail = "{\"ruleId\":\"R2\",\"kind\":\"fail\",\"message\":{\"text\":\"bad\"}}";
        var log = Fixture.Parse(Fixture.Log("t", pass, fail));

        var finding = Assert.Single(FindingExtractor.Extract(log));
        Assert.Equal("R2", finding.RuleId);
    }

    [Fact]
    public void Marks_accepted_suppressions_but_not_rejected_ones()
    {
        var accepted = "{\"ruleId\":\"R1\",\"message\":{\"text\":\"a\"},\"suppressions\":[{\"kind\":\"external\"}]}";
        var rejected = "{\"ruleId\":\"R2\",\"message\":{\"text\":\"b\"},\"suppressions\":[{\"kind\":\"inSource\",\"status\":\"rejected\"}]}";
        var log = Fixture.Parse(Fixture.Log("t", accepted, rejected));

        var findings = FindingExtractor.Extract(log);

        Assert.True(findings.Single(f => f.RuleId == "R1").Suppressed);
        Assert.False(findings.Single(f => f.RuleId == "R2").Suppressed);
    }

    [Fact]
    public void Collapses_whitespace_in_messages()
    {
        var result = "{\"ruleId\":\"R1\",\"message\":{\"text\":\"line one\\n\\n   line two\"}}";
        var log = Fixture.Parse(Fixture.Log("t", result));

        Assert.Equal("line one line two", Assert.Single(FindingExtractor.Extract(log)).Message);
    }

    [Fact]
    public void Result_without_location_keeps_an_empty_uri()
    {
        var result = "{\"ruleId\":\"R1\",\"message\":{\"text\":\"no place\"}}";
        var log = Fixture.Parse(Fixture.Log("t", result));

        var finding = Assert.Single(FindingExtractor.Extract(log));
        Assert.Equal(string.Empty, finding.Uri);
        Assert.Equal(0, finding.StartLine);
        Assert.Equal("(no location)", finding.Location);
    }

    [Fact]
    public void Strips_the_configured_root_from_locations()
    {
        var log = Fixture.Parse(Fixture.Log("t", Fixture.Result("R1", "/home/runner/work/app/src/a.cs", 5, "error", "m")));

        var finding = Assert.Single(FindingExtractor.Extract(log, "/home/runner/work/app"));
        Assert.Equal("src/a.cs", finding.Uri);
    }
}
