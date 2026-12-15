using System.Globalization;
using SarifMerge.Core;

namespace SarifMerge.Cli;

public enum OutputFormat
{
    Text,
    Json,
}

public sealed class CommandLineOptions
{
    public List<string> Inputs { get; } = new List<string>();
    public string? OutputPath { get; set; }
    public string? BaselinePath { get; set; }
    public OutputFormat Format { get; set; } = OutputFormat.Text;
    public SeverityLevel FailOn { get; set; } = SeverityLevel.Error;
    public string? StripRoot { get; set; }
    public bool IncludeSuppressed { get; set; }
    public bool ShowHelp { get; set; }
    public bool ShowVersion { get; set; }
}

public static class CommandLine
{
    public const string Usage = """
        sarif-merge - merge SARIF logs, collapse duplicate findings, gate on new ones

        usage:
          sarif-merge <input.sarif> [<input.sarif> ...] [options]

        options:
          -o, --output <path>      write the merged SARIF 2.1.0 log to <path>
              --baseline <path>    compare against an earlier SARIF log: report new and fixed
              --fail-on <level>    exit 1 when findings at or above this level remain
                                   (none | note | warning | error, default: error)
              --format <format>    console summary: text | json (default: text)
              --strip-root <path>  drop this path prefix from every result location
              --include-suppressed keep results the scanners suppressed
          -h, --help               show this help
              --version            show the version

        exit codes:
          0  clean, or nothing at or above the --fail-on level
          1  the gate tripped
          2  bad command line
          3  an input could not be read or is not SARIF 2.1.0

        examples:
          sarif-merge codeql.sarif secrets.sarif -o merged.sarif --fail-on warning
          sarif-merge today/*.sarif --baseline yesterday.sarif --format json
          sarif-merge report.sarif --strip-root /home/runner/work/app --fail-on note
        """;

    public static CommandLineOptions Parse(IReadOnlyList<string> args)
    {
        var options = new CommandLineOptions();

        for (var i = 0; i < args.Count; i++)
        {
            var arg = args[i];
            switch (arg)
            {
                case "-h":
                case "--help":
                    options.ShowHelp = true;
                    break;
                case "--version":
                    options.ShowVersion = true;
                    break;
                case "-o":
                case "--output":
                    options.OutputPath = NextValue(args, ref i, arg);
                    break;
                case "--baseline":
                    options.BaselinePath = NextValue(args, ref i, arg);
                    break;
                case "--format":
                    options.Format = ParseFormat(NextValue(args, ref i, arg));
                    break;
                case "--fail-on":
                    options.FailOn = ParseFailOn(NextValue(args, ref i, arg));
                    break;
                case "--strip-root":
                    options.StripRoot = NextValue(args, ref i, arg);
                    break;
                case "--include-suppressed":
                    options.IncludeSuppressed = true;
                    break;
                case "--":
                    for (var j = i + 1; j < args.Count; j++)
                    {
                        options.Inputs.Add(args[j]);
                    }

                    i = args.Count;
                    break;
                default:
                    if (arg.Length > 1 && arg[0] == '-')
                    {
                        throw new UsageException($"unknown option '{arg}'");
                    }

                    options.Inputs.Add(arg);
                    break;
            }
        }

        if (options.ShowHelp || options.ShowVersion)
        {
            return options;
        }

        if (options.Inputs.Count == 0)
        {
            throw new UsageException("at least one SARIF input file is required");
        }

        return options;
    }

    private static string NextValue(IReadOnlyList<string> args, ref int index, string option)
    {
        if (index + 1 >= args.Count)
        {
            throw new UsageException($"option '{option}' needs a value");
        }

        index++;
        return args[index];
    }

    private static OutputFormat ParseFormat(string value) => value.ToLowerInvariant() switch
    {
        "text" => OutputFormat.Text,
        "json" => OutputFormat.Json,
        _ => throw new UsageException($"unknown --format '{value}'; expected text or json"),
    };

    private static SeverityLevel ParseFailOn(string value)
    {
        switch (value.ToLowerInvariant())
        {
            case "none":
                return SeverityLevel.None;
            case "note":
                return SeverityLevel.Note;
            case "warning":
                return SeverityLevel.Warning;
            case "error":
                return SeverityLevel.Error;
            default:
                throw new UsageException(
                    string.Format(
                        CultureInfo.InvariantCulture,
                        "unknown --fail-on '{0}'; expected none, note, warning or error",
                        value));
        }
    }
}
