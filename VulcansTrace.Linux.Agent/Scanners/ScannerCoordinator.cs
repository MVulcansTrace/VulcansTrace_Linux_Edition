using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;

namespace VulcansTrace.Linux.Agent.Scanners;

/// <summary>
/// Coordinates concurrent scanner execution and consolidates scanner warnings.
/// </summary>
internal sealed class ScannerCoordinator
{
    private readonly IReadOnlyList<IScanner> _scanners;
    private readonly Func<IReadOnlyList<string>, IFilesystemTraversalProcess>? _traversalProcessFactory;

    public ScannerCoordinator(IEnumerable<IScanner> scanners)
        : this(scanners, traversalProcessFactory: null)
    {
    }

    /// <summary>Testable coordinator: injects the traversal process factory.</summary>
    internal ScannerCoordinator(
        IEnumerable<IScanner> scanners,
        Func<IReadOnlyList<string>, IFilesystemTraversalProcess>? traversalProcessFactory)
    {
        _scanners = scanners?.ToList() ?? throw new ArgumentNullException(nameof(scanners));
        _traversalProcessFactory = traversalProcessFactory;
    }

    /// <summary>
    /// Runs scanners in parallel. Pass <paramref name="relevantScannerNames"/> to run only that
    /// subset (matched by <see cref="IScanner.Name"/>); pass null to run every scanner.
    /// </summary>
    public async Task<ScannerRunResult> RunAsync(CancellationToken ct, IReadOnlyCollection<string>? relevantScannerNames = null)
    {
        ct.ThrowIfCancellationRequested();

        var builder = new ScanDataBuilder();
        var warnings = new List<string>();

        var scanners = relevantScannerNames is null
            ? _scanners
            : _scanners.Where(s => relevantScannerNames.Contains(s.Name, StringComparer.OrdinalIgnoreCase)).ToArray();

        // One shared bounded rootfs traversal per coordinated scan: register every scoped
        // scanner's sinks first, then start a single find process that fans records into all
        // of them. This replaces five concurrent full-rootfs sweeps (FilesystemAudit's four
        // finds plus YARA SUID discovery) that each carried their own silent 60 s clip.
        var scopedScanners = scanners.OfType<ITraversalScopedScanner>().ToArray();
        FilesystemTraversalScope? traversalScope = null;
        if (scopedScanners.Length > 0)
        {
            traversalScope = _traversalProcessFactory is null
                ? new FilesystemTraversalScope(scopedScanners[0].TraversalOptions, ct)
                : new FilesystemTraversalScope(scopedScanners[0].TraversalOptions, _traversalProcessFactory, ct);
            foreach (var scopedScanner in scopedScanners)
            {
                scopedScanner.RegisterTraversalSinks(traversalScope);
            }

            traversalScope.Start();
        }

        var scanTasks = scanners.Select(s => RunScannerSafelyAsync(s, builder, ct)).ToArray();
        await Task.WhenAll(scanTasks);

        // The traversal receipt is recorded once, authoritatively, after every scanner has
        // settled. A non-completed receipt keeps FSYS-001..004 NotApplicable and surfaces a
        // warning so partial traversals are never presented as a completed audit.
        if (traversalScope is not null)
        {
            var receipt = await traversalScope.Completion;
            builder.SetFilesystemTraversal(receipt, receipt.IsComplete);
        }

        foreach (var task in scanTasks)
        {
            if (task.Result is { Length: > 0 } scannerWarnings)
            {
                warnings.AddRange(scannerWarnings);
            }
        }

        var scanData = builder.Build();
        warnings.AddRange(scanData.Warnings);

        return new ScannerRunResult(scanData, warnings);
    }

    private static async Task<string[]> RunScannerSafelyAsync(
        IScanner scanner,
        ScanDataBuilder builder,
        CancellationToken ct)
    {
        try
        {
            await scanner.ScanAsync(builder, ct);
            return Array.Empty<string>();
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            return new[] { $"Scanner '{scanner.Name}' failed: {ex.Message}" };
        }
    }
}
