namespace SarifMerge.Core;

/// <summary>Classifies the current findings as new or already known, and lists what the baseline had and this run does not.</summary>
public static class BaselineComparer
{
    public static (int New, int Unchanged, List<Finding> Fixed) Compare(
        IReadOnlyList<Finding> current,
        IReadOnlyList<Finding> baseline)
    {
        var baselineKeys = new HashSet<string>(baseline.Select(f => f.Key), StringComparer.Ordinal);
        var currentKeys = new HashSet<string>(current.Select(f => f.Key), StringComparer.Ordinal);

        var unchanged = 0;
        foreach (var finding in current)
        {
            if (baselineKeys.Contains(finding.Key))
            {
                finding.State = FindingState.Unchanged;
                unchanged++;
            }
            else
            {
                finding.State = FindingState.New;
            }
        }

        var fixedFindings = baseline.Where(f => !currentKeys.Contains(f.Key)).ToList();
        return (current.Count - unchanged, unchanged, fixedFindings);
    }
}
