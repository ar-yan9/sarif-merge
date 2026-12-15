using SarifMerge.Cli;
using SarifMerge.Core;

namespace SarifMerge.Tests;

public class CommandLineTests
{
    [Fact]
    public void Collects_positional_inputs_and_flags()
    {
        var options = CommandLine.Parse(new[]
        {
            "a.sarif", "b.sarif", "-o", "out.sarif", "--baseline", "base.sarif",
            "--fail-on", "warning", "--format", "json", "--strip-root", "/src", "--include-suppressed",
        });

        Assert.Equal(new[] { "a.sarif", "b.sarif" }, options.Inputs);
        Assert.Equal("out.sarif", options.OutputPath);
        Assert.Equal("base.sarif", options.BaselinePath);
        Assert.Equal(SeverityLevel.Warning, options.FailOn);
        Assert.Equal(OutputFormat.Json, options.Format);
        Assert.Equal("/src", options.StripRoot);
        Assert.True(options.IncludeSuppressed);
    }

    [Fact]
    public void Defaults_are_text_format_and_fail_on_error()
    {
        var options = CommandLine.Parse(new[] { "a.sarif" });

        Assert.Equal(OutputFormat.Text, options.Format);
        Assert.Equal(SeverityLevel.Error, options.FailOn);
        Assert.False(options.IncludeSuppressed);
    }

    [Fact]
    public void Everything_after_a_double_dash_is_an_input()
    {
        var options = CommandLine.Parse(new[] { "--", "--weird-name.sarif" });

        Assert.Equal(new[] { "--weird-name.sarif" }, options.Inputs);
    }

    [Fact]
    public void Help_and_version_need_no_inputs()
    {
        Assert.True(CommandLine.Parse(new[] { "--help" }).ShowHelp);
        Assert.True(CommandLine.Parse(new[] { "--version" }).ShowVersion);
    }

    [Fact]
    public void Unknown_option_is_a_usage_error()
    {
        var ex = Assert.Throws<UsageException>(() => CommandLine.Parse(new[] { "a.sarif", "--nope" }));
        Assert.Contains("--nope", ex.Message);
    }

    [Fact]
    public void Missing_option_value_is_a_usage_error()
    {
        Assert.Throws<UsageException>(() => CommandLine.Parse(new[] { "a.sarif", "--output" }));
    }

    [Fact]
    public void No_inputs_is_a_usage_error()
    {
        Assert.Throws<UsageException>(() => CommandLine.Parse(Array.Empty<string>()));
    }

    [Fact]
    public void Unknown_fail_on_value_is_a_usage_error()
    {
        Assert.Throws<UsageException>(() => CommandLine.Parse(new[] { "a.sarif", "--fail-on", "loud" }));
    }
}
