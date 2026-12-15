using SarifMerge.Core;

namespace SarifMerge.Tests;

public class BaselineComparerTests
{
    private static Finding Make(string rule, string uri, int line, string message = "m")
    {
        var finding = new Finding
        {
            RuleId = rule,
            Message = message,
            Uri = uri,
            StartLine = line,
            StartColumn = 1,
            Level = SeverityLevel.Warning,
        };
        finding.Tools.Add("scanner");
        return finding;
    }

    [Fact]
    public void Classifies_new_unchanged_and_fixed()
    {
        var current = new List<Finding> { Make("R1", "a.py", 1), Make("R2", "b.py", 2) };
        var baseline = new List<Finding> { Make("R1", "a.py", 1), Make("R3", "c.py", 3) };

        var (newCount, unchangedCount, fixedFindings) = BaselineComparer.Compare(current, baseline);

        Assert.Equal(1, newCount);
        Assert.Equal(1, unchangedCount);
        Assert.Equal(FindingState.New, current.Single(f => f.RuleId == "R2").State);
        Assert.Equal(FindingState.Unchanged, current.Single(f => f.RuleId == "R1").State);
        Assert.Equal("R3", Assert.Single(fixedFindings).RuleId);
    }

    [Fact]
    public void A_changed_message_at_the_same_place_counts_as_a_new_finding()
    {
        var current = new List<Finding> { Make("R1", "a.py", 1, "different text") };
        var baseline = new List<Finding> { Make("R1", "a.py", 1, "original text") };

        var (newCount, unchangedCount, fixedFindings) = BaselineComparer.Compare(current, baseline);

        Assert.Equal(1, newCount);
        Assert.Equal(0, unchangedCount);
        Assert.Single(fixedFindings);
    }

    [Fact]
    public void An_empty_baseline_makes_everything_new()
    {
        var current = new List<Finding> { Make("R1", "a.py", 1), Make("R2", "b.py", 2) };

        var (newCount, unchangedCount, fixedFindings) = BaselineComparer.Compare(current, new List<Finding>());

        Assert.Equal(2, newCount);
        Assert.Equal(0, unchangedCount);
        Assert.Empty(fixedFindings);
    }
}
