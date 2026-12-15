using System.Text.Json;
using SarifMerge.Cli;

namespace SarifMerge.Sarif;

public static class SarifReader
{
    public const string SupportedVersion = "2.1.0";

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        AllowTrailingCommas = true,
        ReadCommentHandling = JsonCommentHandling.Skip,
    };

    public static SarifLog Read(string path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            throw new InputException("an input path is empty");
        }

        if (!File.Exists(path))
        {
            throw new InputException($"input file not found: {path}");
        }

        string json;
        try
        {
            json = File.ReadAllText(path);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            throw new InputException($"cannot read {path}: {ex.Message}");
        }

        SarifLog? log;
        try
        {
            log = JsonSerializer.Deserialize<SarifLog>(json, SerializerOptions);
        }
        catch (JsonException ex)
        {
            throw new InputException($"{path} is not valid JSON: {ex.Message}");
        }

        if (log is null)
        {
            throw new InputException($"{path} is empty");
        }

        if (log.Runs is null)
        {
            throw new InputException($"{path} has no \"runs\" array, so it is not a SARIF log");
        }

        if (!string.Equals(log.Version, SupportedVersion, StringComparison.Ordinal))
        {
            throw new InputException(
                $"{path} declares SARIF version \"{log.Version ?? "(none)"}\"; this tool reads {SupportedVersion} only");
        }

        return log;
    }
}
