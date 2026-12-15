namespace SarifMerge.Core;

/// <summary>
/// Collapses findings that describe the same problem at the same place, keeping every
/// scanner that saw it so a reviewer can tell corroborated findings from single-tool ones.
/// </summary>
public static class Merger
{
    public static (List<Finding> Findings, int DuplicatesCollapsed) Merge(IEnumerable<Finding> findings)
    {
        var byKey = new Dictionary<string, Finding>(StringComparer.Ordinal);
        var order = new List<string>();
        var duplicates = 0;

        foreach (var finding in findings)
        {
            if (byKey.TryGetValue(finding.Key, out var existing))
            {
                duplicates++;

                foreach (var tool in finding.Tools)
                {
                    if (!existing.Tools.Contains(tool, StringComparer.OrdinalIgnoreCase))
                    {
                        existing.Tools.Add(tool);
                    }
                }

                // Two scanners can disagree on severity; keep the louder one.
                if (finding.Level > existing.Level)
                {
                    existing.Level = finding.Level;
                }

                continue;
            }

            byKey.Add(finding.Key, finding);
            order.Add(finding.Key);
        }

        var merged = order.Select(key => byKey[key]).ToList();
        merged.Sort(Compare);
        return (merged, duplicates);
    }

    public static int Compare(Finding left, Finding right)
    {
        var bySeverity = right.Level.CompareTo(left.Level);
        if (bySeverity != 0)
        {
            return bySeverity;
        }

        var byPath = string.CompareOrdinal(left.Uri, right.Uri);
        if (byPath != 0)
        {
            return byPath;
        }

        var byLine = left.StartLine.CompareTo(right.StartLine);
        if (byLine != 0)
        {
            return byLine;
        }

        return string.CompareOrdinal(left.RuleId, right.RuleId);
    }
}
