using VulcansTrace.Linux.Agent.Query;
using VulcansTrace.Linux.Core;

namespace VulcansTrace.Linux.Agent.Baselines;

/// <summary>
/// Represents a user-designated "known good" configuration snapshot.
/// </summary>
public sealed record BaselineEntry
{
    /// <summary>Unique identifier for this baseline.</summary>
    public required string BaselineId { get; init; }

    /// <summary>User-friendly name for this baseline.</summary>
    public required string Name { get; init; }

    /// <summary>Optional description of what this baseline represents.</summary>
    public string? Description { get; init; }

    /// <summary>UTC timestamp when the baseline was created.</summary>
    public DateTime CreatedUtc { get; init; } = DateTime.UtcNow;

    /// <summary>The audit intent/scope this baseline covers.</summary>
    public required AgentIntent Intent { get; init; }

    /// <summary>Total number of findings in the baseline snapshot.</summary>
    public int TotalFindings { get; init; }

    /// <summary>Number of critical findings in the baseline.</summary>
    public int CriticalCount { get; init; }

    /// <summary>Number of high findings in the baseline.</summary>
    public int HighCount { get; init; }

    /// <summary>Number of medium findings in the baseline.</summary>
    public int MediumCount { get; init; }

    /// <summary>Number of low findings in the baseline.</summary>
    public int LowCount { get; init; }

    /// <summary>Number of info findings in the baseline.</summary>
    public int InfoCount { get; init; }

    /// <summary>Whether this baseline is the active one for its intent.</summary>
    public bool IsActive { get; init; }

    /// <summary>Lightweight snapshot of findings for diff comparisons.</summary>
    public IReadOnlyList<Reports.AuditSnapshotFinding> SnapshotFindings { get; init; } = Array.Empty<Reports.AuditSnapshotFinding>();

    /// <summary>Original findings preserved for lossless display in ShowBaseline.</summary>
    public IReadOnlyList<Finding> OriginalFindings { get; init; } = Array.Empty<Finding>();

    /// <summary>Returns the saved records in order, reconstructing older snapshot-only baselines when needed.</summary>
    public IReadOnlyList<Finding> GetSavedFindings(string missingSourceHost = "Not recorded")
    {
        if (OriginalFindings.Count != 0 || SnapshotFindings.Count == 0)
            return OriginalFindings;

        var provenance = $"Part of baseline '{Name}' created {CreatedUtc:yyyy-MM-dd HH:mm} UTC.";
        return SnapshotFindings.Select(sf => new Finding
        {
            Origin = FindingOrigin.AgentRule,
            RuleId = sf.RuleId,
            Category = string.IsNullOrEmpty(sf.Category) ? "Baseline" : sf.Category,
            Severity = ParseSeverity(sf.Severity),
            Confidence = ParseConfidence(sf.Confidence),
            EvidenceSignals = sf.EvidenceSignals,
            SourceHost = string.IsNullOrWhiteSpace(sf.SourceHost) ? missingSourceHost : sf.SourceHost,
            Target = sf.Target,
            ShortDescription = sf.ShortDescription,
            Details = provenance,
            TimeRangeStart = CreatedUtc,
            TimeRangeEnd = CreatedUtc,
            GroupedCount = sf.GroupedCount,
            RepresentativeTargets = sf.RepresentativeTargets,
            RiskDrivers = sf.RiskDrivers
        }).ToArray();
    }

    internal static Severity ParseSeverity(string value) =>
        Enum.TryParse<Severity>(value, true, out var severity) && string.Equals(value, Enum.GetName(severity), StringComparison.OrdinalIgnoreCase)
            ? severity : Severity.Info;

    internal static DetectionConfidence ParseConfidence(string? value) =>
        Enum.TryParse<DetectionConfidence>(value, true, out var confidence) && string.Equals(value, Enum.GetName(confidence), StringComparison.OrdinalIgnoreCase)
            ? confidence : DetectionConfidence.Unknown;
}
