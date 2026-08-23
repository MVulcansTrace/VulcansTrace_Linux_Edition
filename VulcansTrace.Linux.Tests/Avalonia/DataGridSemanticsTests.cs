using System.Collections.ObjectModel;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Data;
using Avalonia.Headless.XUnit;
using Avalonia.VisualTree;
using VulcansTrace.Linux.Avalonia.Controls;
using Xunit;

namespace VulcansTrace.Linux.Tests.Avalonia;

/// <summary>
/// C3 contract: DataGrid cell and row text must be exposed through automation names.
/// Before this behavior, a populated grid presented cells whose accessible name was
/// literally "DataGridRow" — the text was recoverable only through OCR.
/// </summary>
public class DataGridSemanticsTests
{
    private sealed class FindingRow
    {
        public string RuleId { get; set; } = string.Empty;

        public string Severity { get; set; } = string.Empty;

        public string Category { get; set; } = string.Empty;
    }

    private static DataGrid CreateGrid()
    {
        var grid = new DataGrid
        {
            AutoGenerateColumns = false,
            IsReadOnly = true,
            Width = 900,
            Height = 400
        };
        grid.Columns.Add(new DataGridTextColumn { Header = "Rule ID", Binding = new Binding("RuleId") });
        grid.Columns.Add(new DataGridTextColumn { Header = "Severity", Binding = new Binding("Severity") });
        grid.Columns.Add(new DataGridTextColumn { Header = "Category", Binding = new Binding("Category") });
        // Production wiring is the shared style setter (pinned by the XAML test below);
        // the headless TestApp does not include the app theme, so enable it directly.
        DataGridSemantics.SetExposeCellText(grid, true);
        return grid;
    }

    private static DataGrid ShowGridWithData()
    {
        var grid = CreateGrid();
        var window = new Window { Content = grid, Width = 950, Height = 450 };
        window.Show();
        grid.ItemsSource = new ObservableCollection<FindingRow>
        {
            new() { RuleId = "D9-TEST-FINDING", Severity = "High", Category = "Port Scan" },
            new() { RuleId = "FSYS-002", Severity = "Medium", Category = "Filesystem" }
        };

        // Flush layout and any deferred row/cell realization work.
        window.UpdateLayout();
        global::Avalonia.Threading.Dispatcher.UIThread.RunJobs();
        window.UpdateLayout();
        return grid;
    }

    [AvaloniaFact]
    public void DataGrid_Cells_ExposeHeaderTextThroughAutomationName()
    {
        var grid = ShowGridWithData();

        var cells = grid.GetVisualDescendants().OfType<DataGridCell>().ToList();
        Assert.True(cells.Count >= 6, $"expected realized cells, found {cells.Count}");

        var ruleCell = cells.FirstOrDefault(c => DataGridSemantics.ExtractCellText(c) == "D9-TEST-FINDING");
        Assert.NotNull(ruleCell);
        Assert.Equal("Rule ID: D9-TEST-FINDING", AutomationProperties.GetName(ruleCell!));

        var severityCell = cells.FirstOrDefault(c => DataGridSemantics.ExtractCellText(c) == "High");
        Assert.NotNull(severityCell);
        Assert.Equal("Severity: High", AutomationProperties.GetName(severityCell!));
    }

    [AvaloniaFact]
    public void DataGrid_Rows_ExposeJoinedCellText()
    {
        var grid = ShowGridWithData();

        var rows = grid.GetVisualDescendants().OfType<DataGridRow>().ToList();
        Assert.True(rows.Count >= 2, $"expected realized rows, found {rows.Count}");

        var first = rows.FirstOrDefault(r =>
            (AutomationProperties.GetName(r) ?? string.Empty).Contains("D9-TEST-FINDING", StringComparison.Ordinal));
        Assert.NotNull(first);
        var name = AutomationProperties.GetName(first!);
        Assert.Contains("High", name);
        Assert.Contains("Port Scan", name);
    }

    [AvaloniaFact]
    public void DataGrid_Exposure_IsEnabledBySharedStyleSetter()
    {
        // The production wiring is the DataGrid style in VtDesignTokens.axaml; pin it so the
        // exposure cannot be silently dropped from the theme.
        var xaml = File.ReadAllText(
            Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..",
                "VulcansTrace.Linux.Avalonia", "Themes", "VtDesignTokens.axaml"));
        Assert.Contains("DataGridSemantics.ExposeCellText", xaml);
    }
}
