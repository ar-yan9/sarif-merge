using SarifMerge.Core;
using SarifMerge.Report;

namespace SarifMerge.Cli;

public static class ExitCodes
{
    public const int Success = 0;
    public const int Gate = 1;
    public const int Usage = 2;
    public const int InputError = 3;
}

public static class CliRunner
{
    public const string ToolName = "sarif-merge";
    public const string ToolVersion = "1.0.0";

    public static int Run(string[] args, TextWriter stdout, TextWriter stderr)
    {
        CommandLineOptions options;
        try
        {
            options = CommandLine.Parse(args);
        }
        catch (UsageException ex)
        {
            stderr.WriteLine($"{ToolName}: {ex.Message}");
            stderr.WriteLine();
            stderr.WriteLine(CommandLine.Usage);
            return ExitCodes.Usage;
        }

        if (options.ShowHelp)
        {
            stdout.WriteLine(CommandLine.Usage);
            return ExitCodes.Success;
        }

        if (options.ShowVersion)
        {
            stdout.WriteLine($"{ToolName} {ToolVersion}");
            return ExitCodes.Success;
        }

        MergeOutcome outcome;
        try
        {
            outcome = Pipeline.Execute(options);
        }
        catch (InputException ex)
        {
            stderr.WriteLine($"{ToolName}: {ex.Message}");
            return ExitCodes.InputError;
        }

        if (options.Format == OutputFormat.Json)
        {
            JsonReport.Write(outcome, stdout);
        }
        else
        {
            TextReport.Write(outcome, stdout);
        }

        if (!string.IsNullOrEmpty(options.OutputPath))
        {
            try
            {
                SarifWriter.Write(outcome, options.OutputPath);
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                stderr.WriteLine($"{ToolName}: cannot write {options.OutputPath}: {ex.Message}");
                return ExitCodes.InputError;
            }

            stdout.WriteLine();
            stdout.WriteLine($"merged SARIF written to {options.OutputPath}");
        }

        return outcome.GateTripped ? ExitCodes.Gate : ExitCodes.Success;
    }
}
