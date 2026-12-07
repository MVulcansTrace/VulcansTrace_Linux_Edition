using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Linq;
using System.Windows.Input;
using VulcansTrace.Linux.Core;
using VulcansTrace.Linux.Engine;

namespace VulcansTrace.Linux.Avalonia.ViewModels;

/// <summary>
/// ViewModel for timeline visualization of security events, extended to support
/// Trace Map correlation edges and host-based grouping.
/// </summary>
public class TimelineViewModel : ViewModelBase
{
    private const double DefaultRowHeight = 22;
    private const double DefaultRowGap = 8;
    private const double DefaultTopPadding = 6;
    private const double DefaultAxisHeight = 34;
    private const double DefaultMinimumInteractiveCanvasHeight = 220;

    /// <summary>
    /// Window used when every finding shares a single instant (typical for
    /// point-in-time agent audits), so the axis still has a span to label and the
    /// markers sit mid-canvas instead of on an edge.
    /// </summary>
    private static readonly TimeSpan SingleInstantWindow = TimeSpan.FromSeconds(1);

    private AnalysisResult? _analysisResult;
    private double _canvasHeight;
    private string _timeRangeLabel = "No timeline data.";
    private TimelineGroupMode _groupMode = TimelineGroupMode.Category;
    private bool _isTraceMapEnabled;
    private Guid _selectedFindingId;
    private TimelineEntry? _selectedEntry;
    private string _selectedChainNarrative = string.Empty;
    private IReadOnlyList<CorrelationEdge> _correlationEdges = Array.Empty<CorrelationEdge>();
    private bool _hasLoadedAnalysis;

    public ObservableCollection<TimelineEntry> TimelineEntries { get; set; } = new();
    public ObservableCollection<TimelineEdge> TimelineEdges { get; set; } = new();

    /// <summary>
    /// True when the timeline has entries to display.
    /// </summary>
    public bool HasTimelineData => TimelineEntries.Count > 0;

    /// <summary>
    /// True when an analysis or audit result has been loaded into the timeline.
    /// </summary>
    public bool HasLoadedAnalysis
    {
        get => _hasLoadedAnalysis;
        private set
        {
            if (SetField(ref _hasLoadedAnalysis, value))
            {
                RaiseEmptyStateText();
            }
        }
    }

    /// <summary>Gets the headline shown when the timeline has no entries.</summary>
    public string EmptyStateHeadline => HasLoadedAnalysis ? "No timeline events in this result" : "No timeline yet";

    /// <summary>Gets the description shown when the timeline has no entries.</summary>
    public string EmptyStateDescription => HasLoadedAnalysis
        ? "The last run completed, but no findings had usable time ranges to place on the trace map."
        : "Paste a firewall log into the Agent page and run it to build a trace map.";

    /// <summary>Gets or sets the command invoked by the empty-state action button.</summary>
    public ICommand? EmptyStateActionCommand { get; set; }

    /// <summary>Gets or sets the text of the empty-state action button.</summary>
    public string EmptyStateActionText { get; set; } = "Analyze";

    /// <summary>
    /// Selects a timeline finding from the accessible companion list — the same selection a
    /// canvas marker click makes, so keyboard / assistive-tech users can drive the detail
    /// card and canvas highlight too.
    /// </summary>
    public ICommand SelectEntryCommand { get; }

    public DateTime? MinTime { get; set; }
    public DateTime? MaxTime { get; set; }

    /// <summary>
    /// Start of the time window used for marker placement and axis ticks. Equals
    /// <see cref="MinTime"/> unless every finding shares one instant, in which case
    /// the window is symmetrically padded. Null when there is no data.
    /// </summary>
    public DateTime? AxisMinTime { get; private set; }

    /// <summary>
    /// End of the time window used for marker placement and axis ticks. See
    /// <see cref="AxisMinTime"/> for the padding rule.
    /// </summary>
    public DateTime? AxisMaxTime { get; private set; }

    /// <summary>
    /// IDs of findings connected to <see cref="SelectedFindingId"/> via correlation edges.
    /// Includes the selected finding itself.
    /// </summary>
    public HashSet<Guid> ConnectedFindingIds { get; } = new();

    /// <summary>
    /// Row labels for the Y-axis. When <see cref="GroupMode"/> is <see cref="TimelineGroupMode.Category"/>,
    /// these are finding categories. When <see cref="GroupMode"/> is <see cref="TimelineGroupMode.Host"/>,
    /// these are distinct source hosts.
    /// </summary>
    public ObservableCollection<string> Categories { get; set; } = new();

    /// <summary>
    /// Display labels for the Y-axis rows, in the same order as <see cref="Categories"/>.
    /// Category-mode labels are humanized via <see cref="CategoryDisplay.ToDisplayName"/>;
    /// host-mode labels pass through unchanged. <see cref="Categories"/> itself stays raw
    /// because it doubles as the row-position lookup key.
    /// </summary>
    public ObservableCollection<string> RowLabels { get; set; } = new();

    public double RowHeight => DefaultRowHeight;
    public double RowGap => DefaultRowGap;
    public double TopPadding => DefaultTopPadding;
    public double AxisHeight => DefaultAxisHeight;
    public double MinimumInteractiveCanvasHeight => DefaultMinimumInteractiveCanvasHeight;

    public double CanvasHeight
    {
        get => _canvasHeight;
        private set => SetField(ref _canvasHeight, value);
    }

    public string TimeRangeLabel
    {
        get => _timeRangeLabel;
        private set => SetField(ref _timeRangeLabel, value);
    }

    /// <summary>
    /// Determines how the Y-axis is grouped.
    /// </summary>
    public TimelineGroupMode GroupMode
    {
        get => _groupMode;
        set
        {
            if (SetField(ref _groupMode, value))
            {
                OnPropertyChanged(nameof(RowHeaderLabel));
                if (_analysisResult != null)
                {
                    GenerateTimelineVisualization(_analysisResult);
                }
            }
        }
    }

    /// <summary>
    /// When true, correlation edges are rendered on the timeline canvas (Trace Map mode).
    /// </summary>
    public bool IsTraceMapEnabled
    {
        get => _isTraceMapEnabled;
        set
        {
            if (SetField(ref _isTraceMapEnabled, value))
            {
                OnPropertyChanged(nameof(RowHeaderLabel));
                OnPropertyChanged(nameof(IsNarrativeVisible));
            }
        }
    }

    /// <summary>
    /// True when a selected finding with a matching timeline entry is available for the detail card.
    /// Guards against a stale <see cref="SelectedFindingId"/> that no longer maps to an entry.
    /// </summary>
    public bool IsFindingSelected => _selectedEntry != null;

    /// <summary>
    /// True when the narrative panel should be shown (Trace Map is on and a real entry is selected).
    /// Uses the same entry-based criterion as <see cref="IsFindingSelected"/> so the two
    /// selection flags can never disagree.
    /// </summary>
    public bool IsNarrativeVisible => _isTraceMapEnabled && _selectedEntry != null;

    /// <summary>
    /// Header text for the Y-axis label column.
    /// </summary>
    public string RowHeaderLabel => _groupMode == TimelineGroupMode.Host ? "Hosts" : "Categories";

    /// <summary>
    /// The finding currently selected by the user (clicked on the timeline canvas).
    /// </summary>
    public Guid SelectedFindingId
    {
        get => _selectedFindingId;
        set
        {
            if (_selectedFindingId == value)
            {
                return;
            }

            _selectedFindingId = value;
            // Refresh derived state BEFORE raising SelectedFindingId so the view's
            // filtered re-render observes the updated ConnectedFindingIds/SelectedEntry
            // (otherwise dimming/highlighting renders one selection stale).
            UpdateSelectedEntry();
            UpdateConnectedFindings();
            OnPropertyChanged(nameof(SelectedFindingId));
            OnPropertyChanged(nameof(IsNarrativeVisible));
            OnPropertyChanged(nameof(IsFindingSelected));
        }
    }

    /// <summary>
    /// The full timeline entry for the currently selected finding, exposed for the detail card.
    /// </summary>
    public TimelineEntry? SelectedEntry
    {
        get => _selectedEntry;
        private set => SetField(ref _selectedEntry, value);
    }

    /// <summary>
    /// Narrative text describing the attack chain for the selected finding.
    /// </summary>
    public string SelectedChainNarrative
    {
        get => _selectedChainNarrative;
        private set => SetField(ref _selectedChainNarrative, value);
    }

    /// <summary>
    /// True when there are too many edges to render interactively.
    /// </summary>
    public bool IsEdgeRenderingSuppressed => _correlationEdges.Count > 100;

    /// <summary>
    /// Message shown when edge rendering is suppressed for performance.
    /// </summary>
    public string SuppressionMessage =>
        IsEdgeRenderingSuppressed
            ? $"{_correlationEdges.Count} correlations detected — too many to display interactively. Export the evidence bundle for the full Trace Map."
            : string.Empty;

    public TimelineViewModel()
    {
        TimelineEntries.CollectionChanged += (_, _) => OnPropertyChanged(nameof(HasTimelineData));
        SelectEntryCommand = new RelayCommand(p =>
        {
            if (p is TimelineEntry entry)
            {
                SelectedFindingId = entry.FindingId;
            }
        });
    }

    /// <summary>
    /// Loads an analysis result without correlation edges (legacy timeline mode).
    /// </summary>
    public void LoadAnalysisResult(AnalysisResult? result)
    {
        LoadAnalysisResult(result, Array.Empty<CorrelationEdge>());
    }

    /// <summary>
    /// Loads an analysis result with optional correlation edges (Trace Map mode).
    /// </summary>
    public void LoadAnalysisResult(AnalysisResult? result, IReadOnlyList<CorrelationEdge> edges)
    {
        _analysisResult = result;
        HasLoadedAnalysis = result != null;
        _correlationEdges = edges ?? Array.Empty<CorrelationEdge>();
        OnPropertyChanged(nameof(IsEdgeRenderingSuppressed));
        OnPropertyChanged(nameof(SuppressionMessage));

        TimelineEntries.Clear();
        TimelineEdges.Clear();
        Categories.Clear();
        RowLabels.Clear();
        ClearSelection();

        if (result == null || !result.Findings.Any())
        {
            MinTime = null;
            MaxTime = null;
            AxisMinTime = null;
            AxisMaxTime = null;
            CanvasHeight = 0;
            TimeRangeLabel = "No timeline data.";
            return;
        }

        GenerateTimelineVisualization(result);
    }

    private void GenerateTimelineVisualization(AnalysisResult result)
    {
        TimelineEntries.Clear();
        TimelineEdges.Clear();
        Categories.Clear();
        RowLabels.Clear();
        ClearSelection();

        // Determine the overall time range
        var allTimes = result.Findings
            .SelectMany(f => new[] { f.TimeRangeStart, f.TimeRangeEnd })
            .Where(t => t != DateTime.MinValue);

        if (!allTimes.Any())
        {
            MinTime = null;
            MaxTime = null;
            AxisMinTime = null;
            AxisMaxTime = null;
            CanvasHeight = 0;
            TimeRangeLabel = "No timeline data.";
            return;
        }

        MinTime = allTimes.Min();
        MaxTime = allTimes.Max();
        TimeRangeLabel = FormatTimeRange(MinTime.Value, MaxTime.Value);
        (AxisMinTime, AxisMaxTime) = ComputeAxisWindow(MinTime.Value, MaxTime.Value);

        // Build row labels based on grouping mode
        if (_groupMode == TimelineGroupMode.Host)
        {
            var hosts = result.Findings
                .Select(f => f.SourceHost)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .OrderBy(h => h);
            foreach (var host in hosts)
            {
                Categories.Add(host);
            }
        }
        else
        {
            var categories = result.Findings
                .GroupBy(f => f.Category)
                .Select(g => g.Key)
                .OrderBy(c => c);
            foreach (var category in categories)
            {
                Categories.Add(category);
            }
        }

        // Display labels: humanized in Category mode, untouched hostnames in Host mode.
        // Categories stays raw — it is the row-position lookup key (see below).
        foreach (var label in Categories)
        {
            RowLabels.Add(_groupMode == TimelineGroupMode.Category
                ? CategoryDisplay.ToDisplayName(label)
                : label);
        }

        // Create timeline entries for each finding (CalculateEntryPositions handles DateTime.MinValue)
        foreach (var finding in result.Findings)
        {
            TimelineEntries.Add(new TimelineEntry
            {
                Category = finding.Category,
                SourceHost = finding.SourceHost,
                Target = finding.Target,
                StartTime = finding.TimeRangeStart,
                EndTime = finding.TimeRangeEnd,
                Description = finding.ShortDescription,
                Severity = finding.Severity,
                FindingId = finding.Id
            });
        }

        CalculateEntryPositions();
        CalculateEdgePositions();
    }

    private void CalculateEntryPositions()
    {
        if (!AxisMinTime.HasValue || !AxisMaxTime.HasValue)
        {
            CanvasHeight = 0;
            return;
        }

        var axisMin = AxisMinTime.Value;
        var totalSeconds = (AxisMaxTime.Value - axisMin).TotalSeconds;
        if (totalSeconds <= 0)
        {
            totalSeconds = 1;
        }

        var rowIndex = Categories
            .Select((label, index) => new { label, index })
            .ToDictionary(x => x.label, x => x.index, StringComparer.OrdinalIgnoreCase);

        foreach (var entry in TimelineEntries)
        {
            var start = entry.StartTime == DateTime.MinValue ? MinTime!.Value : entry.StartTime;
            var end = entry.EndTime == DateTime.MinValue ? start : entry.EndTime;
            if (end < start)
            {
                end = start;
            }

            var startOffset = (start - axisMin).TotalSeconds / totalSeconds;
            var endOffset = (end - axisMin).TotalSeconds / totalSeconds;

            entry.StartPosition = Clamp01(startOffset);
            entry.EndPosition = Math.Max(entry.StartPosition, Clamp01(endOffset));

            var rowKey = _groupMode == TimelineGroupMode.Host ? entry.SourceHost : entry.Category;
            if (rowIndex.TryGetValue(rowKey, out var row))
            {
                entry.TopPosition = TopPadding + row * (RowHeight + RowGap);
            }
        }

        var naturalHeight = AxisHeight + TopPadding + (Categories.Count * RowHeight) + ((Categories.Count - 1) * RowGap) + TopPadding;
        CanvasHeight = Categories.Count == 0
            ? 0
            : Math.Max(MinimumInteractiveCanvasHeight, naturalHeight);
    }

    private void CalculateEdgePositions()
    {
        TimelineEdges.Clear();

        if (_correlationEdges.Count == 0 || TimelineEntries.Count == 0)
        {
            return;
        }

        // Build a lookup from FindingId -> TimelineEntry (deduplicated — first wins)
        var entryById = TimelineEntries
            .Where(e => e.FindingId != Guid.Empty)
            .DistinctBy(e => e.FindingId)
            .ToDictionary(e => e.FindingId);

        foreach (var edge in _correlationEdges)
        {
            if (!entryById.TryGetValue(edge.FromFindingId, out var fromEntry))
                continue;
            if (!entryById.TryGetValue(edge.ToFindingId, out var toEntry))
                continue;

            TimelineEdges.Add(new TimelineEdge
            {
                FromFindingId = edge.FromFindingId,
                ToFindingId = edge.ToFindingId,
                FromStartPosition = fromEntry.StartPosition,
                FromEndPosition = fromEntry.EndPosition,
                FromTopPosition = fromEntry.TopPosition,
                ToStartPosition = toEntry.StartPosition,
                ToEndPosition = toEntry.EndPosition,
                ToTopPosition = toEntry.TopPosition,
                CorrelationType = edge.CorrelationType,
                Narrative = edge.Narrative
            });
        }
    }

    private void UpdateSelectedEntry()
    {
        if (_selectedFindingId == Guid.Empty)
        {
            SelectedEntry = null;
            return;
        }

        SelectedEntry = TimelineEntries.FirstOrDefault(e => e.FindingId == _selectedFindingId);
    }

    private void UpdateConnectedFindings()
    {
        ConnectedFindingIds.Clear();
        SelectedChainNarrative = string.Empty;

        if (_selectedFindingId == Guid.Empty)
        {
            return;
        }

        ConnectedFindingIds.Add(_selectedFindingId);

        if (_correlationEdges.Count == 0)
        {
            SelectedChainNarrative = "Selected finding has no correlations.";
            return;
        }

        // Build adjacency list
        var adjacency = new Dictionary<Guid, List<CorrelationEdge>>();
        foreach (var edge in _correlationEdges)
        {
            if (!adjacency.ContainsKey(edge.FromFindingId))
                adjacency[edge.FromFindingId] = new List<CorrelationEdge>();
            if (!adjacency.ContainsKey(edge.ToFindingId))
                adjacency[edge.ToFindingId] = new List<CorrelationEdge>();
            adjacency[edge.FromFindingId].Add(edge);
            adjacency[edge.ToFindingId].Add(edge);
        }

        // Walk the graph (undirected for highlighting)
        var queue = new Queue<Guid>();
        queue.Enqueue(_selectedFindingId);
        var visited = new HashSet<Guid> { _selectedFindingId };
        var narratives = new List<string>();

        while (queue.Count > 0)
        {
            var current = queue.Dequeue();
            if (!adjacency.TryGetValue(current, out var edges))
                continue;

            foreach (var edge in edges)
            {
                var neighbor = edge.FromFindingId == current ? edge.ToFindingId : edge.FromFindingId;
                if (!visited.Contains(neighbor))
                {
                    visited.Add(neighbor);
                    ConnectedFindingIds.Add(neighbor);
                    queue.Enqueue(neighbor);
                }

                // Collect unique narratives (only once per edge)
                if (current == edge.FromFindingId && !narratives.Contains(edge.Narrative))
                {
                    narratives.Add(edge.Narrative);
                }
            }
        }

        SelectedChainNarrative = narratives.Count > 0
            ? string.Join("\n", narratives)
            : "Selected finding has no correlations.";
    }

    private void ClearSelection()
    {
        SelectedFindingId = Guid.Empty;
        ConnectedFindingIds.Clear();
        SelectedChainNarrative = string.Empty;
        OnPropertyChanged(nameof(IsNarrativeVisible));
    }

    private void RaiseEmptyStateText()
    {
        OnPropertyChanged(nameof(EmptyStateHeadline));
        OnPropertyChanged(nameof(EmptyStateDescription));
    }

    /// <summary>
    /// Returns the axis window for the given real range. A non-zero span is used
    /// as-is so markers keep their full 0–1 spread (a ~10 ms agent audit would
    /// otherwise be squeezed into a tiny band). Only a zero span — every finding at
    /// the same instant — is symmetrically padded to <see cref="SingleInstantWindow"/>
    /// so the axis has something to label and markers don't sit on the edge.
    /// </summary>
    private static (DateTime Min, DateTime Max) ComputeAxisWindow(DateTime min, DateTime max)
    {
        var span = max - min;
        if (span > TimeSpan.Zero)
        {
            return (min, max);
        }

        var halfWindow = TimeSpan.FromTicks(SingleInstantWindow.Ticks / 2);
        return (min - halfWindow, max + (SingleInstantWindow - halfWindow));
    }

    /// <summary>
    /// Formats a time range for human display: time-only when both endpoints
    /// fall on the same calendar day, date+time when they span multiple days.
    /// </summary>
    private static string FormatTimeRange(DateTime min, DateTime max)
    {
        var sameDay = min.Date == max.Date;
        if (sameDay)
        {
            return $"Time range: {min:HH:mm} – {max:HH:mm}";
        }

        return $"Time range: {min:MMM d HH:mm} – {max:MMM d HH:mm}";
    }

    private static double Clamp01(double value)
    {
        if (value < 0) return 0;
        if (value > 1) return 1;
        return value;
    }
}

/// <summary>
/// Represents a single entry in the timeline
/// </summary>
public class TimelineEntry
{
    public string Category { get; set; } = string.Empty;
    public string SourceHost { get; set; } = string.Empty;
    public string Target { get; set; } = string.Empty;
    public Guid FindingId { get; set; }

    /// <summary>
    /// Stable per-finding automation id for the companion-list row, so the row satisfies the
    /// actionable-control automation-id ratchet and is addressable by id when the harness can
    /// see it (the row's accessible name comes from <c>TimelineEntryLabelConverter</c>).
    /// </summary>
    public string EventAutomationId => FindingId == Guid.Empty ? string.Empty : $"TimelineEvent{FindingId:N}";

    public DateTime StartTime { get; set; }
    public DateTime EndTime { get; set; }
    public string Description { get; set; } = string.Empty;
    public Severity Severity { get; set; }

    /// <summary>
    /// Human-readable time range, formatted for the detail card.
    /// </summary>
    public string FormattedTimeRange
    {
        get
        {
            if (StartTime == DateTime.MinValue)
            {
                return "No time data";
            }

            // Normalize to UTC before comparing so mixed-Kind DateTimes (e.g. a Local
            // start and a Utc end) don't misclassify the single-timestamp vs range branch.
            var start = StartTime.ToUniversalTime();
            if (EndTime == DateTime.MinValue)
            {
                return $"{start:yyyy-MM-dd HH:mm:ss} UTC";
            }

            var end = EndTime.ToUniversalTime();
            if (end <= start)
            {
                return $"{start:yyyy-MM-dd HH:mm:ss} UTC";
            }

            if (start.Date == end.Date)
            {
                return $"{start:yyyy-MM-dd HH:mm:ss} – {end:HH:mm:ss} UTC";
            }

            return $"{start:yyyy-MM-dd HH:mm:ss} UTC – {end:yyyy-MM-dd HH:mm:ss} UTC";
        }
    }

    public double StartPosition { get; set; } // Position in the timeline (0-1)
    public double EndPosition { get; set; }   // Position in the timeline (0-1)
    public double TopPosition { get; set; }   // Vertical position for the category row
}
