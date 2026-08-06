using System;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using VulcansTrace.Linux.Avalonia.ViewModels;
using VulcansTrace.Linux.Core;

namespace VulcansTrace.Linux.Avalonia.Services;

/// <summary>
/// Materializes a single synthetic finding from a JSON fixture file when the
/// findings store is empty. Used by VTCU's canonical scenarios to make the
/// FindingsInvestigateButton / FindingsSuppressButton / FindingsResolveButton /
/// FindingsVerifyButton reachable on first launch (no analysis run).
/// </summary>
/// <remarks>
/// Reads from <c>$XDG_DATA_HOME/VulcansTrace/test-findings-seed.json</c> (falls
/// back to <c>$HOME/.local/share/VulcansTrace/test-findings-seed.json</c>).
/// No-op when the file is missing or the findings viewmodel is already populated.
/// Production users are unaffected: the fixture file is only present when
/// VTCU's campaign runner materializes it.
/// </remarks>
public static class TestFindingsSeeder
{
    private const string FixtureFileName = "test-findings-seed.json";
    private const string ProjectSubdirectory = "VulcansTrace";

    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    /// <summary>
    /// Loads the fixture into <paramref name="findings"/> if the fixture file
    /// is present and the viewmodel has no findings yet. The first loaded item
    /// is selected so the FindingsInvestigateButton / FindingsSuppressButton /
    /// FindingsResolveButton / FindingsVerifyButton controls become visible
    /// (FindingsView.axaml:233-234 — gated on HasSelectedItem).
    /// </summary>
    /// <param name="findings">The findings viewmodel to populate.</param>
    public static void EnsureSeeded(FindingsViewModel findings)
    {
        ArgumentNullException.ThrowIfNull(findings);

        var fixturePath = ResolveFixturePath();
        if (!File.Exists(fixturePath))
        {
            // Production users have no fixture file — exit cleanly.
            return;
        }

        // Skip if the viewmodel already has findings (analysis-run state preserved).
        if (findings.Items.Count > 0)
        {
            return;
        }

        Finding? finding;
        try
        {
            var json = File.ReadAllText(fixturePath);
            finding = JsonSerializer.Deserialize<Finding>(json, SerializerOptions);
        }
        catch (JsonException ex)
        {
            Console.Error.WriteLine(
                $"TestFindingsSeeder: failed to parse '{fixturePath}': {ex.Message}");
            return;
        }
        catch (ArgumentException ex)
        {
            // Finding self-validation (NormalizeNonEmpty / ValidateTimeRange).
            Console.Error.WriteLine(
                $"TestFindingsSeeder: fixture at '{fixturePath}' failed validation: {ex.Message}");
            return;
        }

        if (finding is null)
        {
            Console.Error.WriteLine(
                $"TestFindingsSeeder: fixture at '{fixturePath}' deserialized to null.");
            return;
        }

        findings.LoadResults(new AnalysisResult { Findings = new[] { finding } });
        if (findings.Items.Count > 0)
        {
            findings.SelectedItem = findings.Items[0];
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
}