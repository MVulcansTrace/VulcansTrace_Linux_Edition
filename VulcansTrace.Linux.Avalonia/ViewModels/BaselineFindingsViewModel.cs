using System;
using System.Collections.Generic;
using System.Windows.Input;
using VulcansTrace.Linux.Core;

namespace VulcansTrace.Linux.Avalonia.ViewModels;

/// <summary>
/// Read-only review of a saved baseline result set, hosted inside Findings.
/// Shows the saved findings under a <c>Saved baseline: {Name}</c> label; opening a
/// title reveals that finding's details. Purely historical: the provided list is
/// reused as-is (no stores are touched), and nothing can be pinned, verified,
/// resolved, discarded, or re-scanned from here.
/// </summary>
public sealed class BaselineFindingsViewModel : ViewModelBase
{
    private readonly Action _close;
    private Finding? _selectedFinding;

    /// <summary>
    /// Initializes a new instance of the <see cref="BaselineFindingsViewModel"/> class.
    /// </summary>
    /// <param name="name">Saved name shown in the review's header label.</param>
    /// <param name="findings">The saved findings; the provided list is reused, never mutated.</param>
    /// <param name="close">Invoked by <see cref="CloseCommand"/> to exit the review.</param>
    public BaselineFindingsViewModel(string name, IReadOnlyList<Finding> findings, Action close)
    {
        if (string.IsNullOrWhiteSpace(name))
        {
            throw new ArgumentException("Name must be set.", nameof(name));
        }

        Name = name;
        Findings = findings ?? throw new ArgumentNullException(nameof(findings));
        _close = close ?? throw new ArgumentNullException(nameof(close));

        SelectFindingCommand = new RelayCommand<Finding>(finding =>
        {
            if (finding is not null)
            {
                SelectedFinding = finding;
            }
        });
        CloseCommand = new RelayCommand(_ => _close());
    }

    /// <summary>Gets the saved name this baseline was stored under.</summary>
    public string Name { get; }

    /// <summary>Gets the saved findings, exactly as provided.</summary>
    public IReadOnlyList<Finding> Findings { get; }

    /// <summary>Gets the header label for the review, e.g. "Saved baseline: Nightly FW".</summary>
    public string Header => $"Saved baseline: {Name}";

    /// <summary>Gets whether the saved baseline contains any findings.</summary>
    public bool HasFindings => Findings.Count > 0;

    /// <summary>Gets the message shown when the saved baseline contains no findings.</summary>
    public string EmptyMessage => $"Saved baseline \"{Name}\" contains no findings.";

    /// <summary>Gets or sets the finding whose details are shown. Starts unselected.</summary>
    public Finding? SelectedFinding
    {
        get => _selectedFinding;
        set
        {
            if (SetField(ref _selectedFinding, value))
            {
                OnPropertyChanged(nameof(HasSelectedFinding));
                OnPropertyChanged(nameof(SelectedTitleDisplay));
                OnPropertyChanged(nameof(SelectedRuleIdDisplay));
                OnPropertyChanged(nameof(SelectedCategoryDisplay));
                OnPropertyChanged(nameof(SelectedSeverity));
                OnPropertyChanged(nameof(SelectedMetaDisplay));
                OnPropertyChanged(nameof(SelectedDetails));
            }
        }
    }

    /// <summary>Gets whether a finding is selected and its details are shown.</summary>
    public bool HasSelectedFinding => SelectedFinding is not null;

    /// <summary>Gets the selected finding's title line, e.g. "Selected finding: ...".</summary>
    public string SelectedTitleDisplay => SelectedFinding is null
        ? string.Empty
        : $"Selected finding: {SelectedFinding.ShortDescription}";

    /// <summary>
    /// Gets the selected finding's rule ID line. Findings without a rule say so
    /// explicitly instead of showing an invented identifier.
    /// </summary>
    public string SelectedRuleIdDisplay => SelectedFinding?.RuleId is { } ruleId
        ? $"Rule ID: {ruleId}"
        : "Rule ID: unavailable (this finding has no rule ID)";

    /// <summary>Gets the selected finding's category line, e.g. "Category: PortScan".</summary>
    public string SelectedCategoryDisplay => SelectedFinding is null
        ? string.Empty
        : $"Category: {SelectedFinding.Category}";

    /// <summary>Gets the selected finding's severity label for the badge.</summary>
    public string SelectedSeverity => SelectedFinding?.Severity.ToString() ?? string.Empty;

    /// <summary>Gets a compact context line (source, target, time range, grouping).</summary>
    public string SelectedMetaDisplay
    {
        get
        {
            var finding = SelectedFinding;
            if (finding is null)
            {
                return string.Empty;
            }

            var meta = $"{finding.SourceHost} → {finding.Target}";
            if (finding.TimeRangeStart != DateTime.MinValue && finding.TimeRangeEnd != DateTime.MinValue)
            {
                meta += $" · {FormatTimeRange(finding.TimeRangeStart, finding.TimeRangeEnd)}";
            }

            if (finding.GroupedCount > 1)
            {
                meta += $" · ×{finding.GroupedCount} grouped";
            }

            return meta;
        }
    }

    /// <summary>Gets the selected finding's detailed description.</summary>
    public string SelectedDetails => SelectedFinding?.Details ?? string.Empty;

    /// <summary>Gets the command that opens the details of the passed finding.</summary>
    public RelayCommand<Finding> SelectFindingCommand { get; }

    /// <summary>Gets the command that exits the review via the provided close action.</summary>
    public RelayCommand CloseCommand { get; }

    private static string FormatTimeRange(DateTime start, DateTime end)
    {
        return start.Date == end.Date
            ? $"{start:yyyy-MM-dd HH:mm} - {end:HH:mm}"
            : $"{start:yyyy-MM-dd HH:mm} - {end:yyyy-MM-dd HH:mm}";
    }
}
