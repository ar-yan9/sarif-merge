namespace SarifMerge.Cli;

/// <summary>The command line itself was wrong: bad flag, missing value, no inputs.</summary>
public sealed class UsageException : Exception
{
    public UsageException(string message) : base(message)
    {
    }
}

/// <summary>An input could not be read or is not a SARIF 2.1.0 log.</summary>
public sealed class InputException : Exception
{
    public InputException(string message) : base(message)
    {
    }
}
