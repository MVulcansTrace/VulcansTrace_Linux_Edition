using System;
using System.IO;
using VulcansTrace.Linux.Agent.Reports;
using VulcansTrace.Linux.Agent.Rules;
using VulcansTrace.Linux.Avalonia.Services;
using VulcansTrace.Linux.Avalonia.ViewModels;
using VulcansTrace.Linux.Core;
using VulcansTrace.Linux.Core.Compliance;
using Xunit;

namespace VulcansTrace.Linux.Tests.Avalonia;

/// <summary>
/// Tests the Phase 10 fixture-seed seeder for the three audit-derived Policy
/// &amp; Intelligence grids (Rule Coverage, Compliance Family Scores, Risk
/// By-Category). The seeder reads
/// <c>$XDG_DATA_HOME/VulcansTrace/test-policy-grid-seed.json</c> and populates
/// otherwise-empty viewmodels so the DataGrid controls render on first launch.
/// </summary>
public sealed class TestPolicyGridSeederTests : IDisposable
{
    private readonly string? _previousXdgDataHome;
    private readonly string _tempXdgDataHome;

    public TestPolicyGridSeederTests()
    {
        _previousXdgDataHome = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        _tempXdgDataHome = Path.Combine(Path.GetTempPath(), "vt-pgrid-seed-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(_tempXdgDataHome, "VulcansTrace"));
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", _tempXdgDataHome);
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", _previousXdgDataHome);
        TryDelete(_tempXdgDataHome);
    }

    private static string FixturePath(string xdgDataHome) =>
        Path.Combine(xdgDataHome, "VulcansTrace", "test-policy-grid-seed.json");

    // Fixture JSON contract for test-policy-grid-seed.json. Top-level keys are
    // optional and independently applied (missing/empty section → that target
    // is skipped). Field names match the public property names of AgentResult,
    // ComplianceScorecard, and RiskScorecard; enum values are strings
    // (e.g. "Failed", "High", "Warn", "Pass"). RuleResult.Passed is required
    // (RuleResult declares it as `required`); Status is optional and defaults
    // from Passed when omitted.
    private const string FullSeedJson = """
    {
      "AgentResult": {
        "RuleResults": [
          {
            "RuleId": "PG-FW-001",
            "Category": "Firewall",
            "Passed": false,
            "Status": "Failed",
            "Severity": "High",
            "ExplanationKey": "FW-001",
            "Description": "Phase 10 seed rule",
            "Target": "22/tcp"
          },
          {
            "RuleId": "PG-PORT-002",
            "Category": "Port",
            "Passed": true,
            "Status": "Passed",
            "ExplanationKey": "PORT-002",
            "Description": "Phase 10 seed rule (passing)"
          }
        ]
      },
      "ComplianceScorecard": {
        "OverallScore": 85.0,
        "SummaryStatus": "Warn",
        "FamilyScores": [
          {
            "FamilyId": "4",
            "FamilyName": "Logging and Auditing",
            "TotalControls": 5,
            "PassedControls": 4,
            "ScorePercentage": 80.0,
            "Status": "Warn"
          }
        ]
      },
      "RiskScorecard": {
        "NumericScore": 92.0,
        "TotalDeduction": 8.0,
        "LetterGrade": "A",
        "SummaryStatus": "Low",
        "TotalFindings": 1,
        "ByCategory": [
          {
            "Category": "Firewall",
            "FindingCount": 1,
            "TotalDeduction": 8.0,
            "AverageSeverity": 4.0
          }
        ]
      }
    }
    """;

    [Fact]
    public void EnsureSeeded_NoFixtureFile_NoOp()
    {
        // Fixture path is XDG_DATA_HOME/VulcansTrace/test-policy-grid-seed.json; not written.
        var coverage = new RuleCoverageViewModel();
        var compliance = new ComplianceScorecardViewModel();
        var risk = new RiskScorecardViewModel();

        TestPolicyGridSeeder.EnsureSeeded(coverage, compliance, risk);

        Assert.Empty(coverage.Categories);
        Assert.False(coverage.HasData);
        Assert.Empty(compliance.FamilyScores);
        Assert.False(compliance.HasData);
        Assert.Empty(risk.ByCategory);
        Assert.False(risk.HasData);
    }

    [Fact]
    public void EnsureSeeded_FullFixture_PopulatesAllThreeGrids()
    {
        File.WriteAllText(FixturePath(_tempXdgDataHome), FullSeedJson);
        var coverage = new RuleCoverageViewModel();
        var compliance = new ComplianceScorecardViewModel();
        var risk = new RiskScorecardViewModel();

        TestPolicyGridSeeder.EnsureSeeded(coverage, compliance, risk);

        // Coverage — 2 rule results across 2 categories.
        Assert.True(coverage.HasData);
        Assert.Equal(2, coverage.TotalRules);
        Assert.Equal(1, coverage.TotalFailed);
        Assert.Equal(1, coverage.TotalPassed);
        Assert.Equal(2, coverage.Categories.Count);

        // Compliance — 1 family score with mapped colors.
        Assert.True(compliance.HasData);
        Assert.Equal(85.0, compliance.OverallScore);
        Assert.Equal("Warn", compliance.SummaryStatus);
        Assert.Single(compliance.FamilyScores);
        Assert.Equal("Logging and Auditing", compliance.FamilyScores[0].FamilyName);

        // Risk — 1 by-category entry plus mapped grade colors.
        Assert.True(risk.HasData);
        Assert.Equal(92.0, risk.NumericScore);
        Assert.Equal("A", risk.LetterGrade);
        Assert.Single(risk.ByCategory);
        Assert.Equal("Firewall", risk.ByCategory[0].Category);
    }

    [Fact]
    public void EnsureSeeded_AlreadyPopulatedCoverage_SkipsCoverageOnly()
    {
        File.WriteAllText(FixturePath(_tempXdgDataHome), FullSeedJson);

        var coverage = new RuleCoverageViewModel();
        // Pre-populate coverage with a single Pass so Categories is non-empty;
        // the seeder must NOT overwrite it.
        coverage.LoadResults(new AgentResult
        {
            RuleResults = new[]
            {
                RuleResult.Pass("PRE-EXISTING", "Network", "NET-001", "Pre-existing coverage")
            }
        });
        var originalCoverageCount = coverage.Categories.Count;
        var originalCoverageRules = coverage.TotalRules;

        var compliance = new ComplianceScorecardViewModel();
        var risk = new RiskScorecardViewModel();

        TestPolicyGridSeeder.EnsureSeeded(coverage, compliance, risk);

        Assert.Equal(originalCoverageCount, coverage.Categories.Count);
        Assert.Equal(originalCoverageRules, coverage.TotalRules);
        // Compliance and risk were empty — they ARE populated.
        Assert.True(compliance.HasData);
        Assert.True(risk.HasData);
    }

    [Fact]
    public void EnsureSeeded_AlreadyPopulatedComplianceAndRisk_SkipsThoseOnly()
    {
        File.WriteAllText(FixturePath(_tempXdgDataHome), FullSeedJson);

        var coverage = new RuleCoverageViewModel();

        var compliance = new ComplianceScorecardViewModel();
        compliance.LoadScorecard(new ComplianceScorecard
        {
            OverallScore = 50.0,
            SummaryStatus = "Fail",
            FamilyScores = new[]
            {
                new ControlFamilyScore { FamilyId = "X", FamilyName = "Pre-existing", Status = "Fail" }
            }
        });

        var risk = new RiskScorecardViewModel();
        risk.LoadScorecard(new RiskScorecard
        {
            NumericScore = 30.0,
            LetterGrade = "F",
            SummaryStatus = "Severe",
            ByCategory = new[]
            {
                new CategoryRisk { Category = "Pre-existing", FindingCount = 7, TotalDeduction = 70.0, AverageSeverity = 4.0 }
            }
        });

        TestPolicyGridSeeder.EnsureSeeded(coverage, compliance, risk);

        // Coverage was empty — populated by the seed.
        Assert.True(coverage.HasData);
        Assert.Equal(2, coverage.TotalRules);

        // Compliance + risk preserved (pre-existing state).
        Assert.Equal(50.0, compliance.OverallScore);
        Assert.Single(compliance.FamilyScores);
        Assert.Equal("Pre-existing", compliance.FamilyScores[0].FamilyName);
        Assert.Equal(30.0, risk.NumericScore);
        Assert.Single(risk.ByCategory);
        Assert.Equal("Pre-existing", risk.ByCategory[0].Category);
    }

    [Fact]
    public void EnsureSeeded_CorruptJson_NoThrow()
    {
        File.WriteAllText(FixturePath(_tempXdgDataHome), "{ this is not json");
        var coverage = new RuleCoverageViewModel();
        var compliance = new ComplianceScorecardViewModel();
        var risk = new RiskScorecardViewModel();

        var ex = Record.Exception(() => TestPolicyGridSeeder.EnsureSeeded(coverage, compliance, risk));

        Assert.Null(ex);
        Assert.Empty(coverage.Categories);
        Assert.Empty(compliance.FamilyScores);
        Assert.Empty(risk.ByCategory);
    }

    [Fact]
    public void EnsureSeeded_PartialFixture_PopulatesOnlyCoveredGrids()
    {
        // Only the compliance section is provided; coverage and risk stay empty.
        var partialJson = """
        {
          "ComplianceScorecard": {
            "OverallScore": 95.0,
            "SummaryStatus": "Pass",
            "FamilyScores": [
              {
                "FamilyId": "1",
                "FamilyName": "Inventory",
                "TotalControls": 3,
                "PassedControls": 3,
                "ScorePercentage": 100.0,
                "Status": "Pass"
              }
            ]
          }
        }
        """;
        File.WriteAllText(FixturePath(_tempXdgDataHome), partialJson);

        var coverage = new RuleCoverageViewModel();
        var compliance = new ComplianceScorecardViewModel();
        var risk = new RiskScorecardViewModel();

        TestPolicyGridSeeder.EnsureSeeded(coverage, compliance, risk);

        Assert.False(coverage.HasData);
        Assert.Empty(coverage.Categories);
        Assert.True(compliance.HasData);
        Assert.Single(compliance.FamilyScores);
        Assert.False(risk.HasData);
        Assert.Empty(risk.ByCategory);
    }

    [Fact]
    public void EnsureSeeded_EmptyRuleResults_SkipsCoverageButKeepsOthers()
    {
        // AgentResult section is present but its RuleResults list is empty;
        // the seeder should leave coverage empty and still populate the others.
        var partialJson = """
        {
          "AgentResult": {
            "RuleResults": []
          },
          "ComplianceScorecard": {
            "OverallScore": 90.0,
            "SummaryStatus": "Pass",
            "FamilyScores": [
              { "FamilyId": "5", "FamilyName": "Access Control", "Status": "Pass", "TotalControls": 1, "PassedControls": 1, "ScorePercentage": 100.0 }
            ]
          },
          "RiskScorecard": {
            "NumericScore": 88.0,
            "LetterGrade": "B",
            "SummaryStatus": "Low",
            "ByCategory": [
              { "Category": "Access", "FindingCount": 0, "TotalDeduction": 0.0, "AverageSeverity": 0.0 }
            ]
          }
        }
        """;
        File.WriteAllText(FixturePath(_tempXdgDataHome), partialJson);

        var coverage = new RuleCoverageViewModel();
        var compliance = new ComplianceScorecardViewModel();
        var risk = new RiskScorecardViewModel();

        TestPolicyGridSeeder.EnsureSeeded(coverage, compliance, risk);

        Assert.False(coverage.HasData);
        Assert.Empty(coverage.Categories);
        Assert.True(compliance.HasData);
        Assert.True(risk.HasData);
    }

    private static void TryDelete(string path)
    {
        try
        {
            if (Directory.Exists(path))
            {
                Directory.Delete(path, recursive: true);
            }
        }
        catch
        {
            // Best-effort cleanup; do not fail tests on teardown errors.
        }
    }
}
