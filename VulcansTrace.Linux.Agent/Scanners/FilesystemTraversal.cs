using System.Diagnostics;
using VulcansTrace.Linux.Agent.Reports;

namespace VulcansTrace.Linux.Agent.Scanners;

/// <summary>
/// Terminal state of a shared filesystem traversal. Anything other than
/// <see cref="Completed"/> means the emitted records cover an unknown fraction
/// of the traversed tree and downstream consumers must not present their
/// category results as exhaustive.
/// </summary>
public enum FilesystemTraversalStatus
{
    /// <summary>The traversal process exited cleanly; every non-excluded entry was examined.</summary>
    Completed,

    /// <summary>The record budget was reached and the traversal was deliberately stopped early.</summary>
    Bounded,

    /// <summary>The traversal deadline elapsed before the process finished on its own.</summary>
    TimedOut,

    /// <summary>The audit was cancelled while the traversal was still running.</summary>
    Cancelled,

    /// <summary>The traversal ended abnormally after emitting records (non-zero exit, or unparseable output); coverage is unknown.</summary>
    Partial,

    /// <summary>The traversal could not be started or produced no usable records at all.</summary>
    Failed
}

/// <summary>
/// Parameters for the shared bounded filesystem traversal: one deadline, one record
/// budget, and the operator-managed exclusion prefixes (see <see cref="FilesystemTraversalPolicy"/>).
/// </summary>
public sealed record FilesystemTraversalOptions
{
    /// <summary>Default traversal deadline. Generous for warm caches; cold full-rootfs runs that
    /// exceed it stop and are reported as <see cref="FilesystemTraversalStatus.TimedOut"/>.</summary>
    public static readonly TimeSpan DefaultDeadline = TimeSpan.FromSeconds(120);

    /// <summary>Default cap on examined records per traversal.</summary>
    public const long DefaultRecordBudget = 2_000_000;

    /// <summary>Traversal parameters with no exclusions and default deadline/budget.</summary>
    public static FilesystemTraversalOptions Default { get; } = new(DefaultDeadline, DefaultRecordBudget, Array.Empty<string>());

    /// <summary>Maximum time the single shared traversal may run.</summary>
    public TimeSpan Deadline { get; init; }

    /// <summary>Maximum number of records examined before the traversal stops early.</summary>
    public long RecordBudget { get; init; }

    /// <summary>Absolute path prefixes pruned from the traversal. Must be rooted, slash-trimmed, deduplicated.</summary>
    public IReadOnlyList<string> ExcludedPrefixes { get; init; } = Array.Empty<string>();

    public FilesystemTraversalOptions(TimeSpan? deadline = null, long? recordBudget = null, IReadOnlyList<string>? excludedPrefixes = null)
    {
        Deadline = deadline ?? DefaultDeadline;
        RecordBudget = recordBudget ?? DefaultRecordBudget;
        ExcludedPrefixes = excludedPrefixes ?? Array.Empty<string>();
    }

    /// <summary>Arguments for GNU find: one rootfs traversal, excluded subtrees pruned, one record per entry.</summary>
    internal IReadOnlyList<string> BuildFindArguments()
    {
        var args = new List<string> { "/", "-xdev" };
        foreach (var prefix in ExcludedPrefixes)
        {
            args.Add("(");
            args.Add("-path");
            args.Add(prefix);
            args.Add("-prune");
            args.Add(")");
            args.Add("-o");
        }

        args.Add("(");
        args.Add("-printf");
        // %y type, %M symbolic mode (carries setuid/setgid/sticky — %m does NOT),
        // %U/%G owner/group names with numeric fallback, %u/%g numeric ids, %p path.
        args.Add("%y|%M|%U|%u|%G|%g|%p\\n");
        args.Add(")");
        return args;
    }

    /// <summary>Human-readable reconstruction of the traversal command (receipts/capabilities).</summary>
    public string BuildCommandDescription() =>
        "find " + string.Join(' ', BuildFindArguments().Select(a => a.Contains(' ') ? $"\"{a}\"" : a));
}

/// <summary>
/// One traversed filesystem entry parsed from <c>find -printf '%y|%M|%U|%u|%G|%g|%p'</c> output.
/// Immutable value; predicate helpers mirror the filters previously expressed as separate find sweeps.
/// </summary>
public readonly record struct FilesystemRecord(
    char EntryType,
    string SymbolicMode,
    string OwnerName,
    string OwnerId,
    string GroupName,
    string GroupId,
    string Path)
{
    /// <summary>Regular file (find %y == 'f').</summary>
    public bool IsRegularFile => EntryType == 'f';

    /// <summary>Directory (find %y == 'd').</summary>
    public bool IsDirectory => EntryType == 'd';

    /// <summary>Other-writable (permission bit 002).</summary>
    public bool IsWorldWritable => SymbolicMode.Length >= 10 && SymbolicMode[8] == 'w';

    /// <summary>Sticky bit set ('t'/'T' in the other triple).</summary>
    public bool HasStickyBit => SymbolicMode.Length >= 10 && (SymbolicMode[9] is 't' or 'T');

    /// <summary>Setuid bit set ('s'/'S' in the user triple).</summary>
    public bool IsSuid => SymbolicMode.Length >= 10 && (SymbolicMode[3] is 's' or 'S');

    /// <summary>Setgid bit set ('s'/'S' in the group triple).</summary>
    public bool IsSgid => SymbolicMode.Length >= 10 && (SymbolicMode[6] is 's' or 'S');

    /// <summary>
    /// Owner or group does not map to a name: find prints the numeric id in the name field
    /// when no passwd/group entry resolves it, so name == id means unresolvable.
    /// </summary>
    public bool IsUnowned =>
        string.Equals(OwnerName, OwnerId, StringComparison.Ordinal) ||
        string.Equals(GroupName, GroupId, StringComparison.Ordinal);

    /// <summary>Numeric octal mode matching <c>stat -c %a</c> output ("644", "4755", "1777").</summary>
    public string NumericMode
    {
        get
        {
            var user = TripleValue(1);
            var group = TripleValue(4);
            var other = TripleValue(7);
            var special =
                (IsSuid ? 4 : 0) +
                (IsSgid ? 2 : 0) +
                (HasStickyBit ? 1 : 0);
            return special > 0
                ? $"{special}{user}{group}{other}"
                : $"{user}{group}{other}";
        }
    }

    private int TripleValue(int start)
    {
        var value = 0;
        if (SymbolicMode.Length >= start + 3)
        {
            if (SymbolicMode[start] == 'r') value += 4;
            if (SymbolicMode[start + 1] == 'w') value += 2;
            if (SymbolicMode[start + 2] is 'x' or 's' or 't') value += 1;
        }

        return value;
    }

    /// <summary>
    /// Parses one traversal line. Paths containing '|' survive because the path field takes
    /// the remainder of the line; paths containing newlines remain a documented limitation
    /// (as with the previous per-category find output).
    /// </summary>
    public static FilesystemRecord? TryParse(string line)
    {
        if (string.IsNullOrEmpty(line))
            return null;

        // Seven fields (y|M|U|u|G|g|path); splitting with a count of 7 keeps any '|'
        // characters inside the path in the final field.
        var parts = line.Split('|', 7);
        if (parts.Length < 7)
            return null;

        var type = parts[0].Length == 1 ? parts[0][0] : '\0';
        if (type == '\0' || parts[1].Length < 10 || parts[6].Length == 0)
            return null;

        return new FilesystemRecord(
            type,
            parts[1],
            parts[2],
            parts[3],
            parts[4],
            parts[5],
            parts[6]);
    }
}

/// <summary>
/// Completeness receipt for one shared traversal. The audit result must carry this so a
/// bounded, timed-out, cancelled, or partial traversal is never presented as a completed audit.
/// </summary>
public sealed record FilesystemTraversalReceipt
{
    public FilesystemTraversalStatus Status { get; init; }

    /// <summary>UTC instant the traversal process started.</summary>
    public DateTimeOffset StartedUtc { get; init; }

    /// <summary>Wall-clock duration of the traversal in seconds.</summary>
    public double DurationSeconds { get; init; }

    /// <summary>Number of records parsed and dispatched to sinks.</summary>
    public long RecordsExamined { get; init; }

    /// <summary>Configured record budget.</summary>
    public long RecordBudget { get; init; }

    /// <summary>Configured deadline in seconds.</summary>
    public double DeadlineSeconds { get; init; }

    /// <summary>Exclusion prefixes pruned from this traversal.</summary>
    public IReadOnlyList<string> ExcludedPrefixes { get; init; } = Array.Empty<string>();

    /// <summary>True when the traversal hit unreadable directories (non-root reality); status can still be Completed.</summary>
    public bool PermissionLimited { get; init; }

    /// <summary>Lines that could not be parsed (non-zero downgrades Completed to Partial).</summary>
    public long MalformedLines { get; init; }

    /// <summary>The traversal command (for capability display).</summary>
    public string Command { get; init; } = string.Empty;

    /// <summary>Short human-readable explanation of the terminal state.</summary>
    public string Detail { get; init; } = string.Empty;

    /// <summary>True only for a fully completed traversal.</summary>
    public bool IsComplete => Status == FilesystemTraversalStatus.Completed;
}

/// <summary>
/// A traversal process abstraction so the scope can be unit-tested with canned output.
/// Production spawns GNU find; implementations must release blocked readers when killed.
/// </summary>
internal interface IFilesystemTraversalProcess : IDisposable
{
    /// <summary>Standard output, one record per line.</summary>
    TextReader Stdout { get; }

    /// <summary>Standard error (permission-denied noise).</summary>
    TextReader Stderr { get; }

    /// <summary>Exit code once the process has been reaped, or null while/if unavailable.</summary>
    int? ExitCode { get; }

    /// <summary>Waits for process exit and returns the exit code.</summary>
    Task<int> WaitForExitAsync(CancellationToken ct);

    /// <summary>Kills the process tree; must unblock pending reads on both streams.</summary>
    bool Kill();
}

/// <summary>Spawns GNU find with redirected output.</summary>
internal sealed class FindTraversalProcess : IFilesystemTraversalProcess
{
    private readonly Process _process;

    private FindTraversalProcess(Process process) => _process = process;

    public TextReader Stdout => _process.StandardOutput;
    public TextReader Stderr => _process.StandardError;

    /// <inheritdoc />
    public int? ExitCode => _process.HasExited ? _process.ExitCode : null;

    public static FindTraversalProcess Start(IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo
        {
            FileName = "find",
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };

        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start 'find'.");
        return new FindTraversalProcess(process);
    }

    public async Task<int> WaitForExitAsync(CancellationToken ct)
    {
        await _process.WaitForExitAsync(ct).ConfigureAwait(false);
        return _process.ExitCode;
    }

    public bool Kill()
    {
        try
        {
            _process.Kill(entireProcessTree: true);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose() => _process.Dispose();
}

/// <summary>
/// One shared bounded rootfs traversal per coordinated scan. Sinks are registered before
/// <see cref="Start"/>; every parsed record is fanned out to every sink while the single
/// find process streams. Replaces the previous five concurrent full-rootfs sweeps
/// (four FilesystemAudit finds plus YARA SUID discovery), each with its own 60 s timeout
/// that silently clipped to partial results.
/// </summary>
public sealed class FilesystemTraversalScope
{
    private readonly FilesystemTraversalOptions _options;
    private readonly Func<IReadOnlyList<string>, IFilesystemTraversalProcess> _processFactory;
    private readonly CancellationToken _cancellationToken;
    private readonly List<Action<FilesystemRecord>> _sinks = new();
    private readonly object _gate = new();
    private Task<FilesystemTraversalReceipt>? _completion;
    private bool _started;

    /// <summary>Production scope: spawns GNU find.</summary>
    public FilesystemTraversalScope(FilesystemTraversalOptions options, CancellationToken cancellationToken = default)
        : this(options, static args => FindTraversalProcess.Start(args), cancellationToken)
    {
    }

    /// <summary>Testable scope: the process factory is injectable.</summary>
    internal FilesystemTraversalScope(
        FilesystemTraversalOptions options,
        Func<IReadOnlyList<string>, IFilesystemTraversalProcess> processFactory,
        CancellationToken cancellationToken = default)
    {
        _options = options ?? throw new ArgumentNullException(nameof(options));
        _processFactory = processFactory ?? throw new ArgumentNullException(nameof(processFactory));
        _cancellationToken = cancellationToken;
        if (_options.Deadline <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(options), "Traversal deadline must be positive.");
        if (_options.RecordBudget <= 0)
            throw new ArgumentOutOfRangeException(nameof(options), "Record budget must be positive.");
    }

    /// <summary>The traversal parameters in force for this scope.</summary>
    public FilesystemTraversalOptions Options => _options;

    /// <summary>
    /// Registers a record sink. Must be called before <see cref="Start"/>; the coordinator
    /// registers every scoped scanner's sink before starting the traversal so all sinks see
    /// every record.
    /// </summary>
    public void AddSink(Action<FilesystemRecord> sink)
    {
        ArgumentNullException.ThrowIfNull(sink);
        lock (_gate)
        {
            if (_started)
                throw new InvalidOperationException("Sinks cannot be registered after the traversal started.");
            _sinks.Add(sink);
        }
    }

    /// <summary>Starts the traversal process. Exactly once per scope.</summary>
    public void Start()
    {
        IFilesystemTraversalProcess process;
        var args = _options.BuildFindArguments();
        var startedUtc = DateTimeOffset.UtcNow;
        var command = _options.BuildCommandDescription();

        lock (_gate)
        {
            if (_started)
                throw new InvalidOperationException("The traversal has already started.");
            _started = true;

            try
            {
                process = _processFactory(args);
            }
            catch (Exception ex)
            {
                var detail = ErrorSanitizer.Sanitize(ex.Message);
                _completion = Task.FromResult(new FilesystemTraversalReceipt
                {
                    Status = FilesystemTraversalStatus.Failed,
                    StartedUtc = startedUtc,
                    DurationSeconds = 0,
                    RecordBudget = _options.RecordBudget,
                    DeadlineSeconds = _options.Deadline.TotalSeconds,
                    ExcludedPrefixes = _options.ExcludedPrefixes,
                    Command = command,
                    Detail = $"Failed to start traversal: {detail}"
                });
                return;
            }
        }

        _completion = Task.Run(() => RunAsync(process, startedUtc, command));
    }

    /// <summary>Completes when the traversal reaches a terminal state; never throws.</summary>
    public Task<FilesystemTraversalReceipt> Completion =>
        _completion ?? throw new InvalidOperationException("The traversal has not started yet.");

    private async Task<FilesystemTraversalReceipt> RunAsync(
        IFilesystemTraversalProcess process,
        DateTimeOffset startedUtc,
        string command)
    {
        var stopwatch = Stopwatch.StartNew();
        long records = 0;
        long malformed = 0;
        var budgetReached = false;
        Exception? abnormalEnd = null;
        string stderr = string.Empty;

        using var deadlineCts = CancellationTokenSource.CreateLinkedTokenSource(_cancellationToken);
        deadlineCts.CancelAfter(_options.Deadline);

        // Killing the process closes both pipes, which unblocks pending reads deterministically.
        using var deadlineRegistration = deadlineCts.Token.Register(() => process.Kill());

        var stderrTask = Task.Run(async () =>
        {
            try
            {
                return await process.Stderr.ReadToEndAsync(CancellationToken.None);
            }
            catch
            {
                return string.Empty;
            }
        });

        try
        {
            // Pin the reader once: implementations may hand out fresh readers per access.
            var stdout = process.Stdout;
            string? line;
            while ((line = await stdout.ReadLineAsync(CancellationToken.None)) != null)
            {
                if (line.Length == 0)
                    continue;

                var record = FilesystemRecord.TryParse(line);
                if (record is null)
                {
                    malformed++;
                    continue;
                }

                records++;
                Dispatch(record.Value);

                if (records >= _options.RecordBudget)
                {
                    budgetReached = true;
                    process.Kill();
                    break;
                }
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            // A killed process can surface pipe I/O errors instead of a clean EOF. The receipt
            // must always resolve; record the abnormal end and classify below.
            abnormalEnd = ex;
        }

        try
        {
            await process.WaitForExitAsync(CancellationToken.None);
        }
        catch
        {
            // Already dead or unreapable; classification below does not depend on it.
        }

        try
        {
            stderr = await stderrTask;
        }
        catch
        {
            // Stderr is advisory (permission-limited detection); ignore failures.
        }

        // Capture the exit code before disposal: reading Process state after Dispose throws.
        int? exitCode = null;
        try
        {
            exitCode = process.ExitCode;
        }
        catch (Exception ex) when (ex is InvalidOperationException or ObjectDisposedException)
        {
            // Unreaped or already-torn-down process; classified as abnormal below.
        }

        process.Dispose();

        var permissionLimited =
            !string.IsNullOrEmpty(stderr) &&
            DataSourceCapability.ContainsPermissionDenied(stderr);

        FilesystemTraversalStatus status;
        string detail;
        if (_cancellationToken.IsCancellationRequested)
        {
            status = FilesystemTraversalStatus.Cancelled;
            detail = "The audit was cancelled while the traversal was running.";
        }
        else if (deadlineCts.IsCancellationRequested)
        {
            status = FilesystemTraversalStatus.TimedOut;
            detail = $"Traversal exceeded the {_options.Deadline.TotalSeconds:0.#} s deadline.";
        }
        else if (budgetReached)
        {
            status = FilesystemTraversalStatus.Bounded;
            detail = $"Traversal stopped at the {_options.RecordBudget} record budget.";
        }
        else if (abnormalEnd is null && exitCode == 0)
        {
            if (malformed > 0)
            {
                status = FilesystemTraversalStatus.Partial;
                detail = $"{malformed} traversal line(s) could not be parsed; coverage is not provably complete.";
            }
            else
            {
                status = FilesystemTraversalStatus.Completed;
                detail = permissionLimited
                    ? "Traversal completed; some directories were not readable (permission limited)."
                    : "Traversal completed.";
            }
        }
        else if (records > 0)
        {
            status = FilesystemTraversalStatus.Partial;
            var cause = abnormalEnd is not null
                ? ErrorSanitizer.Sanitize(abnormalEnd.Message)
                : string.IsNullOrWhiteSpace(stderr) ? "abnormal exit" : ErrorSanitizer.Sanitize(stderr.Trim());
            detail = $"The traversal ended abnormally after {records} records: {cause}";
        }
        else
        {
            status = FilesystemTraversalStatus.Failed;
            var cause = abnormalEnd is not null
                ? ErrorSanitizer.Sanitize(abnormalEnd.Message)
                : string.IsNullOrWhiteSpace(stderr) ? "no output" : ErrorSanitizer.Sanitize(stderr.Trim());
            detail = $"The traversal produced no records: {cause}";
        }

        stopwatch.Stop();
        return new FilesystemTraversalReceipt
        {
            Status = status,
            StartedUtc = startedUtc,
            DurationSeconds = stopwatch.Elapsed.TotalSeconds,
            RecordsExamined = records,
            RecordBudget = _options.RecordBudget,
            DeadlineSeconds = _options.Deadline.TotalSeconds,
            ExcludedPrefixes = _options.ExcludedPrefixes,
            PermissionLimited = permissionLimited,
            MalformedLines = malformed,
            Command = command,
            Detail = detail
        };
    }

    private void Dispatch(FilesystemRecord record)
    {
        Action<FilesystemRecord>[] sinks;
        lock (_gate)
        {
            sinks = _sinks.ToArray();
        }

        foreach (var sink in sinks)
        {
            sink(record);
        }
    }
}

/// <summary>
/// Loads the operator-managed traversal exclusion list from
/// <c>&lt;config&gt;/VulcansTrace/scan-exclusions.txt</c>: one absolute path prefix per line,
/// '#' comments and blank lines ignored. Excluded subtrees are pruned from the traversal
/// entirely (they are never visited, not merely filtered afterwards), which is how
/// generated evidence trees (hundreds of thousands of files of another tool's own output)
/// stop dominating the audit's traversal budget.
/// </summary>
public static class FilesystemTraversalPolicy
{
    /// <summary>File name of the exclusion list inside the VulcansTrace config directory.</summary>
    public const string ExclusionsFileName = "scan-exclusions.txt";

    /// <summary>Maximum number of exclusion prefixes honored from the file.</summary>
    public const int MaxExclusions = 256;

    /// <summary>
    /// Loads exclusions. Missing file yields an empty list with no warnings. Invalid lines
    /// (relative paths, trailing slashes) are skipped and reported through <paramref name="warnings"/>.
    /// </summary>
    public static bool TryLoad(string? configDirectory, out IReadOnlyList<string> exclusions, out IReadOnlyList<string> warnings)
    {
        var path = Path.Combine(VulcansTraceConfig.GetDirectory(configDirectory), ExclusionsFileName);
        var results = new List<string>();
        var problems = new List<string>();

        try
        {
            if (!File.Exists(path))
            {
                exclusions = Array.Empty<string>();
                warnings = Array.Empty<string>();
                return false;
            }

            foreach (var rawLine in File.ReadLines(path))
            {
                var line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith('#'))
                    continue;

                if (!Path.IsPathRooted(line))
                {
                    problems.Add($"scan-exclusions.txt: ignoring non-absolute path '{line}'.");
                    continue;
                }

                var normalized = line.TrimEnd('/');
                if (normalized.Length == 0)
                {
                    // The root itself; refusing keeps the traversal meaningful.
                    problems.Add("scan-exclusions.txt: ignoring exclusion of the filesystem root.");
                    continue;
                }

                if (!results.Contains(normalized, StringComparer.Ordinal))
                    results.Add(normalized);

                if (results.Count >= MaxExclusions)
                {
                    problems.Add($"scan-exclusions.txt: reached the {MaxExclusions}-entry limit; further entries ignored.");
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            // An unreadable policy file must never break the audit; it degrades to no exclusions.
            exclusions = results;
            warnings = new[] { $"scan-exclusions.txt could not be read ({ErrorSanitizer.Sanitize(ex.Message)}); no exclusions applied." };
            return false;
        }

        exclusions = results;
        warnings = problems;
        return results.Count > 0;
    }
}

/// <summary>
/// A scanner that consumes the audit's shared bounded filesystem traversal instead of
/// running its own full-rootfs sweep. The coordinator registers sinks from every scoped
/// scanner before starting one traversal, then hands each scanner the same scope.
/// </summary>
public interface ITraversalScopedScanner : IScanner
{
    /// <summary>Traversal parameters this scanner wants for the audit. The first scoped
    /// scanner's options win; AgentFactory constructs all scoped scanners with one shared
    /// options instance, so in production they agree by construction.</summary>
    FilesystemTraversalOptions TraversalOptions { get; }

    /// <summary>
    /// Registers this scanner's record sink(s) before the traversal starts. Called once per
    /// coordinated scan; the most recent registration replaces any previous per-scan state.
    /// </summary>
    void RegisterTraversalSinks(FilesystemTraversalScope scope);
}
