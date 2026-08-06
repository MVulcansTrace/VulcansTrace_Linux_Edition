using System;
using System.IO;
using VulcansTrace.Linux.Avalonia.Services;
using VulcansTrace.Linux.Avalonia.ViewModels;
using VulcansTrace.Linux.Core;
using Xunit;

namespace VulcansTrace.Linux.Tests.Avalonia;

/// <summary>
/// Tests the D9 fixture-seed seeder. The seeder reads
/// <c>$XDG_DATA_HOME/VulcansTrace/test-findings-seed.json</c> and populates an
/// otherwise-empty <see cref="FindingsViewModel"/> with a single finding so the
/// four action buttons (Investigate / Suppress / Resolve / Verify) become
/// visible in the AT-SPI tree on first launch.
/// </summary>
public sealed class TestFindingsSeederTests : IDisposable
{
    private readonly string? _previousXdgDataHome;
    private readonly string? _previousXdgConfigHome;
    private readonly string _tempXdgDataHome;
    private readonly string _tempXdgConfigHome;

    public TestFindingsSeederTests()
    {
        _previousXdgDataHome = Environment.GetEnvironmentVariable("XDG_DATA_HOME");
        _previousXdgConfigHome = Environment.GetEnvironmentVariable("XDG_CONFIG_HOME");
        _tempXdgDataHome = Path.Combine(Path.GetTempPath(), "vt-seed-data-" + Guid.NewGuid().ToString("N"));
        _tempXdgConfigHome = Path.Combine(Path.GetTempPath(), "vt-seed-config-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Path.Combine(_tempXdgDataHome, "VulcansTrace"));
        Directory.CreateDirectory(Path.Combine(_tempXdgConfigHome, "VulcansTrace"));
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", _tempXdgDataHome);
        Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", _tempXdgConfigHome);
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("XDG_DATA_HOME", _previousXdgDataHome);
        Environment.SetEnvironmentVariable("XDG_CONFIG_HOME", _previousXdgConfigHome);
        TryDelete(_tempXdgDataHome);
        TryDelete(_tempXdgConfigHome);
    }

    private static string FixturePath(string xdgDataHome) =>
        Path.Combine(xdgDataHome, "VulcansTrace", "test-findings-seed.json");

    private const string ValidFixtureJson = """
    {
      "RuleId": "D9-TEST-FINDING",
      "Category": "PortScan",
      "Severity": "High",
      "Confidence": "High",
      "SourceHost": "192.168.1.10",
      "Target": "10.0.0.5:443",
      "TimeRangeStart": "2026-08-06T12:00:00Z",
      "TimeRangeEnd": "2026-08-06T12:00:30Z",
      "ShortDescription": "Phase 9 D9 test seed finding",
      "Details": "Synthetic finding materialized by VTCU's campaign runner so the action buttons are reachable on a fresh install."
    }
    """;

    [Fact]
    public void EnsureSeeded_NoFixtureFile_NoOp()
    {
        // Fixture path is XDG_DATA_HOME/VulcansTrace/test-findings-seed.json; not written.
        var vm = new FindingsViewModel();
        TestFindingsSeeder.EnsureSeeded(vm);

        Assert.Empty(vm.Items);
        Assert.Null(vm.SelectedItem);
        Assert.False(vm.HasSelectedItem);
    }

    [Fact]
    public void EnsureSeeded_ValidFixture_LoadsAndSelects()
    {
        File.WriteAllText(FixturePath(_tempXdgDataHome), ValidFixtureJson);
        var vm = new FindingsViewModel();
        TestFindingsSeeder.EnsureSeeded(vm);

        Assert.Single(vm.Items);
        Assert.NotNull(vm.SelectedItem);
        Assert.True(vm.HasSelectedItem);
        Assert.Equal(1, vm.FindingsCount);
        Assert.Equal(1, vm.HighCriticalCount);
        Assert.Equal("D9-TEST-FINDING", vm.SelectedItem!.Finding.RuleId);
    }

    [Fact]
    public void EnsureSeeded_AlreadyPopulated_Skips()
    {
        File.WriteAllText(FixturePath(_tempXdgDataHome), ValidFixtureJson);
        var vm = new FindingsViewModel();
        vm.LoadResults(new AnalysisResult
        {
            Findings = new[]
            {
                new Finding
                {
                    Category = FindingCategories.Beaconing,
                    Severity = Severity.Low,
                    SourceHost = "10.0.0.1",
                    Target = "10.0.0.2",
                    TimeRangeStart = DateTime.UnixEpoch,
                    TimeRangeEnd = DateTime.UnixEpoch.AddMinutes(1),
                    ShortDescription = "Pre-existing",
                    Details = "Pre-existing details",
                },
            },
        });
        var originalCount = vm.Items.Count;

        TestFindingsSeeder.EnsureSeeded(vm);

        Assert.Equal(originalCount, vm.Items.Count);
        // SelectedItem was cleared by LoadResults; seeder must NOT re-set it
        // because findings.Items.Count > 0 at the seeder's skip check.
        Assert.Null(vm.SelectedItem);
    }

    [Fact]
    public void EnsureSeeded_CorruptJson_NoThrow()
    {
        File.WriteAllText(FixturePath(_tempXdgDataHome), "{ this is not json");
        var vm = new FindingsViewModel();
        var ex = Record.Exception(() => TestFindingsSeeder.EnsureSeeded(vm));

        Assert.Null(ex);
        Assert.Empty(vm.Items);
        Assert.False(vm.HasSelectedItem);
    }

    [Fact]
    public void EnsureSeeded_MissingRequiredField_NoThrow()
    {
        // ShortDescription is required (NormalizeNonEmpty throws on null/whitespace).
        // The init setter only fires when the property is set in the initializer;
        // setting it to an empty string here triggers the validation.
        var invalidJson = """
        {
          "RuleId": "D9-TEST-FINDING",
          "Category": "PortScan",
          "Severity": "High",
          "SourceHost": "192.168.1.10",
          "Target": "10.0.0.5:443",
          "TimeRangeStart": "2026-08-06T12:00:00Z",
          "TimeRangeEnd": "2026-08-06T12:00:30Z",
          "ShortDescription": "",
          "Details": "Empty ShortDescription"
        }
        """;
        File.WriteAllText(FixturePath(_tempXdgDataHome), invalidJson);
        var vm = new FindingsViewModel();
        var ex = Record.Exception(() => TestFindingsSeeder.EnsureSeeded(vm));

        Assert.Null(ex);
        Assert.Empty(vm.Items);
        Assert.False(vm.HasSelectedItem);
    }

    [Fact]
    public void EnsureSeeded_AccessesXdgDataHomeNotConfigHome()
    {
        // Fixture exists ONLY under XDG_DATA_HOME; XDG_CONFIG_HOME is set to
        // a different temp dir without the fixture. If the seeder ever
        // resolved XDG_CONFIG_HOME by mistake, this test would not load.
        File.WriteAllText(FixturePath(_tempXdgDataHome), ValidFixtureJson);
        // Sanity: confirm XDG_CONFIG_HOME does NOT have the fixture.
        Assert.False(File.Exists(FixturePath(_tempXdgConfigHome)));

        var vm = new FindingsViewModel();
        TestFindingsSeeder.EnsureSeeded(vm);

        Assert.Single(vm.Items);
        Assert.True(vm.HasSelectedItem);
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