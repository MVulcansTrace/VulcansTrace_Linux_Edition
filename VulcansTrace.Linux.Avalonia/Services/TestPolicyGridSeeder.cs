using System;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using VulcansTrace.Linux.Agent.Reports;
using VulcansTrace.Linux.Avalonia.ViewModels;
using VulcansTrace.Linux.Core;
using VulcansTrace.Linux.Core.Compliance;

namespace VulcansTrace.Linux.Avalonia.Services;

/// <summary>
/// Materializes one row per audit-derived Policy &amp; Intelligence grid
/// (<see cref="RuleCoverageViewModel"/>, <see cref="ComplianceScorecardViewModel"/>,
/// <see cref="RiskScorecardViewModel"/>) from a JSON fixture file when those
/// grids are empty. Used by VTCU's canonical scenarios to make the
/// CoverageDataGrid / ComplianceFamilyScoresDataGrid / RiskByCategoryDataGrid
/// controls render as DataGrids on first launch (no analysis run).
/// </summary>
/// <remarks>
/// Reads from <c>$XDG_DATA_HOME/VulcansTrace/test-policy-grid-seed.json</c>
/// (falls back to <c>$HOME/.local/share/VulcansTrace/test-policy-grid-seed.json</c>).
/// No-op when the file is missing or each viewmodel already has data.
/// Production users are unaffected: the fixture file is only present when
/// VTCU's campaign runner materializes it.
/// </remarks>
public static class TestPolicyGridSeeder
{
    private const string FixtureFileName = "test-policy-grid-seed.json";
    private const string ProjectSubdirectory = "VulcansTrace";

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>
    /// Loads the fixture into <paramref name="coverage"/>,
    /// <paramref name="compliance"/>, and <paramref name="risk"/> when the
    /// fixture file is present and each viewmodel's grid collection is empty.
    /// Each grid is populated independently — a missing/empty section in the
    /// fixture skips that target. The fixture schema is the public surface of
    /// <see cref="AgentResult"/>, <see cref="ComplianceScorecard"/>, and
    /// <see cref="RiskScorecard"/>; see the per-section contract docs on the
    /// fixture shape below.
    /// </summary>
    public static void EnsureSeeded(
        RuleCoverageViewModel coverage,
        ComplianceScorecardViewModel compliance,
        RiskScorecardViewModel risk)
    {
        ArgumentNullException.ThrowIfNull(coverage);
        ArgumentNullException.ThrowIfNull(compliance);
        ArgumentNullException.ThrowIfNull(risk);

        var fixturePath = ResolveFixturePath();
        if (!File.Exists(fixturePath))
        {
            // Production users have no fixture file — exit cleanly.
            return;
        }

        PolicyGridSeed? seed;
        try
        {
            var json = File.ReadAllText(fixturePath);
            seed = JsonSerializer.Deserialize<PolicyGridSeed>(json, SerializerOptions);
        }
        catch (JsonException ex)
        {
            Console.Error.WriteLine(
                $"TestPolicyGridSeeder: failed to parse '{fixturePath}': {ex.Message}");
            return;
        }

        if (seed is null)
        {
            Console.Error.WriteLine(
                $"TestPolicyGridSeeder: fixture at '{fixturePath}' deserialized to null.");
            return;
        }

        // Coverage: build AgentResult with RuleResults → RuleCoverage.LoadResults.
        if (coverage.Categories.Count == 0 && seed.AgentResult is { RuleResults.Count: > 0 } coverageAgent)
        {
            coverage.LoadResults(coverageAgent);
        }

        // Compliance: ComplianceScorecard.FamilyScores → ComplianceScorecard.LoadScorecard.
        if (compliance.FamilyScores.Count == 0 && seed.ComplianceScorecard is { FamilyScores.Count: > 0 } complianceCard)
        {
            compliance.LoadScorecard(complianceCard);
        }

        // Risk: RiskScorecard.ByCategory → RiskScorecard.LoadScorecard.
        if (risk.ByCategory.Count == 0 && seed.RiskScorecard is { ByCategory.Count: > 0 } riskCard)
        {
            risk.LoadScorecard(riskCard);
        }
    }

    private static string ResolveFixturePath()
    {
        var baseDir = Environment.GetEnvironmentVariable("XDG_DATA_HOME")
                      ?? Path.Combine(
                          Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                          ".local",
                          "share");
        return Path.Combine(baseDir, ProjectSubdirectory, FixtureFileName);
    }

    /// <summary>
    /// Fixture envelope. Each section is optional and independently applied;
    /// missing/empty sections skip that target. Field names match the public
    /// property names on <see cref="AgentResult"/>, <see cref="ComplianceScorecard"/>,
    /// and <see cref="RiskScorecard"/> — JSON serialization is case-insensitive
    /// with enum string conversion, so any casing works.
    /// </summary>
    private sealed record PolicyGridSeed
    {
        /// <summary>
        /// Agent audit result whose <c>RuleResults</c> populate the rule
        /// coverage grid. Each entry needs at least
        /// <c>RuleId</c>/<c>Category</c>/<c>ExplanationKey</c>/<c>Description</c>;
        /// <c>Status</c> is optional (one of Passed/Failed/Suppressed/Crashed/NotApplicable)
        /// and defaults from <c>Passed</c>.
        /// </summary>
        public AgentResult? AgentResult { get; init; }

        /// <summary>
        /// Compliance scorecard whose <c>FamilyScores</c> populate the compliance
        /// grid. <c>OverallScore</c>/<c>SummaryStatus</c> drive the header
        /// (Pass/Warn/Fail).
        /// </summary>
        public ComplianceScorecard? ComplianceScorecard { get; init; }

        /// <summary>
        /// Risk scorecard whose <c>ByCategory</c> entries populate the risk
        /// grid. <c>NumericScore</c>/<c>LetterGrade</c>/<c>SummaryStatus</c>
        /// drive the grade badge.
        /// </summary>
        public RiskScorecard? RiskScorecard { get; init; }
    }
}
