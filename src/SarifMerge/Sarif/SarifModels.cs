using System.Text.Json;
using System.Text.Json.Serialization;

namespace SarifMerge.Sarif;

// Only the SARIF 2.1.0 shape this tool actually reads. Everything else in a log
// is dropped on read rather than round-tripped, which the README says out loud.

public sealed class SarifLog
{
    [JsonPropertyName("$schema")]
    public string? Schema { get; set; }

    [JsonPropertyName("version")]
    public string? Version { get; set; }

    [JsonPropertyName("runs")]
    public List<SarifRun>? Runs { get; set; }
}

public sealed class SarifRun
{
    [JsonPropertyName("tool")]
    public SarifTool? Tool { get; set; }

    [JsonPropertyName("results")]
    public List<SarifResult>? Results { get; set; }
}

public sealed class SarifTool
{
    [JsonPropertyName("driver")]
    public SarifToolComponent? Driver { get; set; }
}

public sealed class SarifToolComponent
{
    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("version")]
    public string? Version { get; set; }

    [JsonPropertyName("informationUri")]
    public string? InformationUri { get; set; }

    [JsonPropertyName("rules")]
    public List<SarifRule>? Rules { get; set; }
}

public sealed class SarifRule
{
    [JsonPropertyName("id")]
    public string? Id { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("shortDescription")]
    public SarifMessage? ShortDescription { get; set; }

    [JsonPropertyName("helpUri")]
    public string? HelpUri { get; set; }

    [JsonPropertyName("defaultConfiguration")]
    public SarifRuleConfiguration? DefaultConfiguration { get; set; }

    [JsonPropertyName("properties")]
    public Dictionary<string, JsonElement>? Properties { get; set; }
}

public sealed class SarifRuleConfiguration
{
    [JsonPropertyName("level")]
    public string? Level { get; set; }
}

public sealed class SarifResult
{
    [JsonPropertyName("ruleId")]
    public string? RuleId { get; set; }

    [JsonPropertyName("ruleIndex")]
    public int? RuleIndex { get; set; }

    [JsonPropertyName("kind")]
    public string? Kind { get; set; }

    [JsonPropertyName("level")]
    public string? Level { get; set; }

    [JsonPropertyName("message")]
    public SarifMessage? Message { get; set; }

    [JsonPropertyName("locations")]
    public List<SarifLocation>? Locations { get; set; }

    [JsonPropertyName("partialFingerprints")]
    public Dictionary<string, string>? PartialFingerprints { get; set; }

    [JsonPropertyName("suppressions")]
    public List<SarifSuppression>? Suppressions { get; set; }

    [JsonPropertyName("properties")]
    public Dictionary<string, JsonElement>? Properties { get; set; }
}

public sealed class SarifMessage
{
    [JsonPropertyName("text")]
    public string? Text { get; set; }

    [JsonPropertyName("markdown")]
    public string? Markdown { get; set; }
}

public sealed class SarifLocation
{
    [JsonPropertyName("physicalLocation")]
    public SarifPhysicalLocation? PhysicalLocation { get; set; }
}

public sealed class SarifPhysicalLocation
{
    [JsonPropertyName("artifactLocation")]
    public SarifArtifactLocation? ArtifactLocation { get; set; }

    [JsonPropertyName("region")]
    public SarifRegion? Region { get; set; }
}

public sealed class SarifArtifactLocation
{
    [JsonPropertyName("uri")]
    public string? Uri { get; set; }

    [JsonPropertyName("uriBaseId")]
    public string? UriBaseId { get; set; }
}

public sealed class SarifRegion
{
    [JsonPropertyName("startLine")]
    public int? StartLine { get; set; }

    [JsonPropertyName("startColumn")]
    public int? StartColumn { get; set; }
}

public sealed class SarifSuppression
{
    [JsonPropertyName("kind")]
    public string? Kind { get; set; }

    [JsonPropertyName("status")]
    public string? Status { get; set; }
}
