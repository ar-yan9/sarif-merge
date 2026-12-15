using System.Text.Json;
using SarifMerge.Cli;
using SarifMerge.Core;
using SarifMerge.Report;
using SarifMerge.Sarif;

namespace SarifMerge.Tests;

public class SarifWriterTests
{
    private static MergeOutcome OutcomeFrom(params string[] paths)
    {
        var options = new CommandLineOptions();
        foreach (var path in paths)
        {
            options.Inputs.Add(path);
        }

        return Pipeline.Execute(options);
    }

    [Fact]
    public void Writes_one_run_with_a_deduplicated_rule_table()
    {
        var first = TempFiles.Write(Fixture.Log("codeql", Fixture.Result("CWE-79", "src/a.cs", 4, "error", "xss")));
        var second = TempFiles.Write(Fixture.Log("secrets", Fixture.Result("CWE-79", "src/a.cs", 4, "error", "xss")));

        var json = SarifWriter.BuildJson(OutcomeFrom(first, second));
        var text = json.ToJsonString();

        using var document = JsonDocument.Parse(text);
        var runs = document.RootElement.GetProperty("runs");
        Assert.Equal(1, runs.GetArrayLength());

        var driver = runs[0].GetProperty("tool").GetProperty("driver");
        Assert.Equal("sarif-merge", driver.GetProperty("name").GetString());
        Assert.Equal(1, driver.GetProperty("rules").GetArrayLength());

        var results = runs[0].GetProperty("results");
        Assert.Equal(1, results.GetArrayLength());
        Assert.Equal(0, results[0].GetProperty("ruleIndex").GetInt32());

        var tools = results[0].GetProperty("properties").GetProperty("sarifMerge/tools");
        Assert.Equal(2, tools.GetArrayLength());
    }

    [Fact]
    public void Merged_output_can_be_read_back_as_sarif()
    {
        var first = TempFiles.Write(Fixture.Log("codeql",
            Fixture.Result("CWE-79", "src/a.cs", 4, "error", "xss"),
            Fixture.Result("CWE-89", "src/b.cs", 9, "warning", "sqli")));
        var second = TempFiles.Write(Fixture.Log("other",
            Fixture.Result("CWE-798", "src/c.py", 2, "note", "secret")));

        var path = TempFiles.NewPath("merged.sarif");
        SarifWriter.Write(OutcomeFrom(first, second), path);

        var reread = SarifReader.Read(path);
        var findings = FindingExtractor.Extract(reread);

        Assert.Equal(3, findings.Count);
        Assert.Contains(findings, f => f.RuleId == "CWE-798" && f.Uri == "src/c.py" && f.StartLine == 2);
        Assert.Contains(findings, f => f.RuleId == "CWE-89" && f.Level == SeverityLevel.Warning);
    }

    [Fact]
    public void Writes_the_schema_and_version()
    {
        var path = TempFiles.Write(Fixture.Log("t", Fixture.Result("R1", "a.py", 1, "note", "m")));

        var text = SarifWriter.BuildJson(OutcomeFrom(path)).ToJsonString();

        using var document = JsonDocument.Parse(text);
        Assert.Equal("2.1.0", document.RootElement.GetProperty("version").GetString());
        Assert.Equal(
            "https://json.schemastore.org/sarif-2.1.0.json",
            document.RootElement.GetProperty("$schema").GetString());
    }

    [Fact]
    public void Records_the_baseline_state_in_result_properties()
    {
        var baselinePath = TempFiles.Write(Fixture.Log("t", Fixture.Result("R1", "a.py", 1, "error", "old")));
        var currentPath = TempFiles.Write(Fixture.Log("t", Fixture.Result("R2", "b.py", 2, "error", "new")));

        var options = new CommandLineOptions { BaselinePath = baselinePath };
        options.Inputs.Add(currentPath);
        var outcome = Pipeline.Execute(options);

        var text = SarifWriter.BuildJson(outcome).ToJsonString();

        using var document = JsonDocument.Parse(text);
        var state = document.RootElement.GetProperty("runs")[0].GetProperty("results")[0]
            .GetProperty("properties").GetProperty("sarifMerge/state").GetString();
        Assert.Equal("new", state);
    }
}
