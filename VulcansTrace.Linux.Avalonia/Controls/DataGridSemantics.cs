using System;
using System.Collections.Generic;
using System.Linq;
using Avalonia;
using Avalonia.Automation;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Media;
using Avalonia.VisualTree;

namespace VulcansTrace.Linux.Avalonia.Controls;

/// <summary>
/// Exposes DataGrid cell and row text through the automation tree (AT-SPI on Linux).
///
/// Avalonia 12's DataGrid automation peers do not surface cell content text: a populated
/// Findings grid presents rows/cells whose accessible name is literally "DataGridRow", so
/// screen readers and computer-use agents have to recover the text via OCR. This behavior,
/// applied to every DataGrid through the shared style, sets
/// <see cref="AutomationProperties.Name"/> on each realized cell ("<c>Header: value</c>")
/// and on the row (the cell texts joined), which the existing cell/row peers then expose.
///
/// Cells are located by walking the row's visual descendants after the row loads; text
/// updates (live data, recycling rebinding) are tracked by observing each cell's first
/// TextBlock, so names stay current without re-walking.
public sealed class DataGridSemantics
{
    /// <summary>Enables cell/row text exposure for a DataGrid. Set by the shared DataGrid style.</summary>
    public static readonly AttachedProperty<bool> ExposeCellTextProperty =
        AvaloniaProperty.RegisterAttached<DataGridSemantics, DataGrid, bool>("ExposeCellText", false);

    private static readonly AttachedProperty<IDisposable?> RowSubscriptionProperty =
        AvaloniaProperty.RegisterAttached<DataGridSemantics, DataGridRow, IDisposable?>("RowSubscription");

    private static readonly AttachedProperty<bool> CellWiredProperty =
        AvaloniaProperty.RegisterAttached<DataGridSemantics, DataGridCell, bool>("CellWired");

    static DataGridSemantics()
    {
        ExposeCellTextProperty.Changed.AddClassHandler<DataGrid>((grid, args) =>
            OnExposeCellTextChanged(grid, args.NewValue is true));
    }

    /// <summary>Gets the exposure flag.</summary>
    public static bool GetExposeCellText(DataGrid grid) => grid.GetValue(ExposeCellTextProperty);

    /// <summary>Sets the exposure flag.</summary>
    public static void SetExposeCellText(DataGrid grid, bool value) => grid.SetValue(ExposeCellTextProperty, value);

    private static void OnExposeCellTextChanged(DataGrid grid, bool expose)
    {
        if (expose)
        {
            grid.LoadingRow += OnLoadingRow;
            grid.UnloadingRow += OnUnloadingRow;
        }
        else
        {
            grid.LoadingRow -= OnLoadingRow;
            grid.UnloadingRow -= OnUnloadingRow;
        }
    }

    private static void OnLoadingRow(object? sender, DataGridRowEventArgs e)
        => ExposeRow((DataGrid)sender!, e.Row);

    private static void OnUnloadingRow(object? sender, DataGridRowEventArgs e)
    {
        e.Row.GetValue(RowSubscriptionProperty)?.Dispose();
        e.Row.SetValue(RowSubscriptionProperty, null);
    }

    /// <summary>
    /// Wires name exposure for one row. Safe to call repeatedly; already-wired cells are
    /// skipped, so recycled containers that re-raise LoadingRow do not double-subscribe.
    /// </summary>
    internal static void ExposeRow(DataGrid grid, DataGridRow row)
    {
        if (WireCells(grid, row))
        {
            return;
        }

        // Cells realize after the row's data binds; walk again on the next layout pass.
        void OnLayoutUpdated(object? sender, EventArgs e)
        {
            if (WireCells(grid, row))
            {
                row.LayoutUpdated -= OnLayoutUpdated;
            }
        }

        row.LayoutUpdated += OnLayoutUpdated;
    }

    private static bool WireCells(DataGrid grid, DataGridRow row)
    {
        var cells = row.GetVisualDescendants().OfType<DataGridCell>().ToList();
        if (cells.Count == 0)
        {
            return false;
        }

        foreach (var cell in cells)
        {
            WireCell(grid, cell);
        }

        UpdateRowName(row);
        return true;
    }

    private static void WireCell(DataGrid grid, DataGridCell cell)
    {
        if (cell.GetValue(CellWiredProperty))
        {
            return;
        }

        cell.SetValue(CellWiredProperty, true);

        var header = HeaderForCell(grid, cell);
        ApplyCellName(cell, header);

        var textBlock = FirstTextBlock(cell);
        if (textBlock is not null)
        {
            textBlock.GetObservable(TextBlock.TextProperty)
                .Subscribe(new ActionObserver<string?>(_ =>
                {
                    ApplyCellName(cell, header);
                    var row = cell.FindAncestorOfType<DataGridRow>();
                    if (row is not null)
                    {
                        UpdateRowName(row);
                    }
                }));
        }
    }

    private static void ApplyCellName(DataGridCell cell, string? header)
    {
        var text = ExtractCellText(cell);
        if (string.IsNullOrWhiteSpace(text))
        {
            return; // template columns without text (badges, buttons) keep their existing exposure
        }

        AutomationProperties.SetName(
            cell,
            string.IsNullOrWhiteSpace(header) ? text : $"{header}: {text}");
    }

    /// <summary>First TextBlock descendant's text (the DataGridTextColumn element).</summary>
    internal static string? ExtractCellText(DataGridCell cell)
    {
        var textBlock = FirstTextBlock(cell);
        return textBlock?.Text;
    }

    private static TextBlock? FirstTextBlock(DataGridCell cell)
        => cell.GetVisualDescendants().OfType<TextBlock>().FirstOrDefault();

    private static string? HeaderForCell(DataGrid grid, DataGridCell cell)
    {
        try
        {
            // Cells realize in column display order; DataGridCell exposes its owning column
            // only internally, so index the display-ordered columns by cell position.
            var presenter = cell.FindAncestorOfType<DataGridCellsPresenter>();
            var siblings = presenter?.GetVisualDescendants().OfType<DataGridCell>().ToList();
            var index = siblings?.IndexOf(cell) ?? -1;
            var column = index >= 0 && index < grid.Columns.Count ? grid.Columns[index] : null;
            return column?.Header?.ToString();
        }
        catch
        {
            return null;
        }
    }

    private static void UpdateRowName(DataGridRow row)
    {
        var texts = row.GetVisualDescendants()
            .OfType<DataGridCell>()
            .Select(ExtractCellText)
            .Where(t => !string.IsNullOrWhiteSpace(t))
            .ToList();
        if (texts.Count > 0)
        {
            AutomationProperties.SetName(row, string.Join("; ", texts));
        }
    }

    private sealed class ActionObserver<T> : IObserver<T>
    {
        private readonly Action<T> _onNext;

        public ActionObserver(Action<T> onNext) => _onNext = onNext;

        public void OnNext(T value) => _onNext(value);
        public void OnError(Exception error)
        {
        }

        public void OnCompleted()
        {
        }
    }
}
