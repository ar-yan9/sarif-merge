using System.Text.Json;
using SarifMerge.Cli;

namespace SarifMerge.Tests;

public class CliRunnerTests
{
    private static (int Code, string Out, string Err) Run(params string[] args)
    {
        var stdout = new StringWriter();
        var stderr = new StringWriter();
        var code = CliRunner.Run(args, stdout, stderr);
        return (code, stdout.ToString(), stderr.ToString());
    }

    [Fact]
    public void Exits_1_when_an_error_remains()
    {
        var path = TempFiles.Write(Fixture.Log("codeql", Fixture.Result("CWE-79", "src/a.cs", 1, "error", "xss")));

        var (code, stdout, _) = Run(path);

        Assert.Equal(ExitCodes.Gate, code);
        Assert.Contains("result: FAIL", stdout);
    }

    [Fact]
    public void Exits_0_when_only_warnings_remain_and_the_gate_is_error()
    {
        var path = TempFiles.Write(Fixture.Log("codeql", Fixture.Result("CWE-79", "src/a.cs", 1, "warning", "xss")));

        var (code, stdout, _) = Run(path, "--fail-on", "error");

        Assert.Equal(ExitCodes.Success, code);
        Assert.Contains("result: PASS", stdout);
    }

    [Fact]
    public void Exits_1_when_the_gate_is_warning_and_a_warning_remains()
    {
        var path = TempFiles.Write(Fixture.Log("codeql", Fixture.Result("CWE-79", "src/a.cs", 1, "warning", "xss")));

        Assert.Equal(ExitCodes.Gate, Run(path, "--fail-on", "warning").Code);
    }

    [Fact]
    public void Fail_on_none_never_trips_the_gate()
    {
        var path = TempFiles.Write(Fixture.Log("codeql", Fixture.Result("CWE-79", "src/a.cs", 1, "error", "xss")));

        var (code, stdout, _) = Run(path, "--fail-on", "none");

        Assert.Equal(ExitCodes.Success, code);
        Assert.Contains("gate: fail-on none", stdout);
    }

    [Fact]
    public void With_a_baseline_only_new_findings_trip_the_gate()
    {
        var baseline = TempFiles.Write(Fixture.Log("codeql",
            Fixture.Result("CWE-79", "src/a.cs", 1, "error", "xss"),
            Fixture.Result("CWE-89", "src/b.cs", 5, "error", "sqli")));
        var current = TempFiles.Write(Fixture.Log("codeql",
            Fixture.Result("CWE-79", "src/a.cs", 1, "error", "xss")));

        var (code, stdout, _) = Run(current, "--baseline", baseline);

        Assert.Equal(ExitCodes.Success, code);
        Assert.Contains("new", stdout);
        Assert.Contains("fixed", stdout);
    }

    [Fact]
    public void A_new_error_against_a_baseline_trips_the_gate()
    {
        var baseline = TempFiles.Write(Fixture.Log("codeql", Fixture.Result("CWE-79", "src/a.cs", 1, "error", "xss")));
        var current = TempFiles.Write(Fixture.Log("codeql",
            Fixture.Result("CWE-79", "src/a.cs", 1, "error", "xss"),
            Fixture.Result("CWE-89", "src/b.cs", 5, "error", "sqli")));

        var (code, _, _) = Run(current, "--baseline", baseline);

        Assert.Equal(ExitCodes.Gate, code);
    }

    [Fact]
    public void Suppressed_findings_are_hidden_unless_asked_for_and_never_trip_the_gate()
    {
        var suppressed = "{\"ruleId\":\"R1\",\"level\":\"error\",\"message\":{\"text\":\"m\"}," +
                         "\"suppressions\":[{\"kind\":\"external\"}]}";
        var path = TempFiles.Write(Fixture.Log("t", suppressed));

        var (hiddenCode, hiddenOut, _) = Run(path);
        Assert.Equal(ExitCodes.Success, hiddenCode);
        Assert.Contains("no findings", hiddenOut);

        var (shownCode, shownOut, _) = Run(path, "--include-suppressed");
        Assert.Equal(ExitCodes.Success, shownCode);
        Assert.Contains("R1", shownOut);
    }

    [Fact]
    public void Writes_the_merged_log_when_asked()
    {
        var path = TempFiles.Write(Fixture.Log("t", Fixture.Result("R1", "a.py", 1, "note", "m")));
        var output = TempFiles.NewPath("out/merged.sarif");

        var (code, stdout, _) = Run(path, "-o", output);

        Assert.Equal(ExitCodes.Success, code);
        Assert.True(File.Exists(output));
        Assert.Contains("merged SARIF written to", stdout);
    }

    [Fact]
    public void Json_format_emits_parseable_json()
    {
        var path = TempFiles.Write(Fixture.Log("codeql", Fixture.Result("CWE-79", "src/a.cs", 1, "error", "xss")));

        var (_, stdout, _) = Run(path, "--format", "json");

        using var document = JsonDocument.Parse(stdout);
        Assert.Equal("sarif-merge", document.RootElement.GetProperty("tool").GetString());
        Assert.True(document.RootElement.GetProperty("gate").GetProperty("tripped").GetBoolean());
        Assert.Equal(1, document.RootElement.GetProperty("findings").GetProperty("total").GetInt32());
    }

    [Fact]
    public void Two_inputs_are_merged_and_deduplicated()
    {
        var first = TempFiles.Write(Fixture.Log("codeql", Fixture.Result("CWE-79", "src/a.cs", 1, "error", "xss")));
        var second = TempFiles.Write(Fixture.Log("secrets", Fixture.Result("CWE-79", "src/a.cs", 1, "error", "xss")));

        var (_, stdout, _) = Run(first, second);

        Assert.Contains("duplicates collapsed", stdout);
        Assert.Contains("codeql, secrets", stdout);
    }

    [Fact]
    public void A_missing_file_exits_3()
    {
        var (code, _, stderr) = Run(TempFiles.NewPath("does-not-exist.sarif"));

        Assert.Equal(ExitCodes.InputError, code);
        Assert.Contains("not found", stderr);
    }

    [Fact]
    public void A_non_sarif_json_exits_3()
    {
        var path = TempFiles.Write("{\"hello\":\"world\"}");

        var (code, _, stderr) = Run(path);

        Assert.Equal(ExitCodes.InputError, code);
        Assert.Contains("runs", stderr);
    }

    [Fact]
    public void An_old_sarif_version_exits_3()
    {
        var path = TempFiles.Write(Fixture.LogWithVersion("1.0.0", "t", Fixture.Result("R1", "a.py", 1, "error", "m")));

        var (code, _, stderr) = Run(path);

        Assert.Equal(ExitCodes.InputError, code);
        Assert.Contains("2.1.0", stderr);
    }

    [Fact]
    public void Bad_arguments_exit_2()
    {
        var (code, _, stderr) = Run("--nope");

        Assert.Equal(ExitCodes.Usage, code);
        Assert.Contains("unknown option", stderr);
    }

    [Fact]
    public void Help_exits_0_and_prints_usage()
    {
        var (code, stdout, _) = Run("--help");

        Assert.Equal(ExitCodes.Success, code);
        Assert.Contains("usage:", stdout);
    }

    [Fact]
    public void Version_exits_0()
    {
        var (code, stdout, _) = Run("--version");

        Assert.Equal(ExitCodes.Success, code);
        Assert.Contains(CliRunner.ToolVersion, stdout);
    }
}
