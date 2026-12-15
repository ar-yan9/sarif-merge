using System.Text.Json;
using SarifMerge.Sarif;

namespace SarifMerge.Tests;

/// <summary>Builds the small SARIF logs the tests feed the tool.</summary>
internal static class Fixture
{
    public static string Log(string tool, params string[] results) =>
        "{\"$schema\":\"https://json.schemastore.org/sarif-2.1.0.json\",\"version\":\"2.1.0\",\"runs\":[{" +
        "\"tool\":{\"driver\":{\"name\":\"" + tool + "\"}}," +
        "\"results\":[" + string.Join(",", results) + "]}]}";

    public static string LogWithRules(string tool, string rulesJson, params string[] results) =>
        "{\"version\":\"2.1.0\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"" + tool + "\",\"rules\":" +
        rulesJson + "}},\"results\":[" + string.Join(",", results) + "]}]}";

    public static string LogWithVersion(string version, string tool, params string[] results) =>
        "{\"version\":\"" + version + "\",\"runs\":[{\"tool\":{\"driver\":{\"name\":\"" + tool +
        "\"}},\"results\":[" + string.Join(",", results) + "]}]}";

    public static string Result(string ruleId, string uri, int line, string level, string text) =>
        "{\"ruleId\":\"" + ruleId + "\",\"level\":\"" + level + "\",\"message\":{\"text\":\"" + text + "\"}," +
        "\"locations\":[{\"physicalLocation\":{\"artifactLocation\":{\"uri\":\"" + uri + "\"}," +
        "\"region\":{\"startLine\":" + line + ",\"startColumn\":1}}}]}";

    public static SarifLog Parse(string json) =>
        JsonSerializer.Deserialize<SarifLog>(json)
        ?? throw new InvalidOperationException("test fixture is not valid SARIF");
}

internal static class TempFiles
{
    private static readonly string Root =
        System.IO.Path.Combine(System.IO.Path.GetTempPath(), "sarif-merge-tests-" + Guid.NewGuid().ToString("n"));

    public static string Write(string content, string extension = ".sarif")
    {
        Directory.CreateDirectory(Root);
        var path = System.IO.Path.Combine(Root, Guid.NewGuid().ToString("n") + extension);
        File.WriteAllText(path, content);
        return path;
    }

    public static string NewPath(string name)
    {
        Directory.CreateDirectory(Root);
        return System.IO.Path.Combine(Root, name);
    }
}
