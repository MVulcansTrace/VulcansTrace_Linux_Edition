namespace VulcansTrace.Linux.Agent.Scanners;

/// <summary>
/// Scans the filesystem for permission anomalies: world-writable files outside expected paths,
/// unexpected SUID/SGID binaries, unowned files, world-writable directories without sticky bit,
/// and /tmp mount hardening.
///
/// When coordinated by <see cref="ScannerCoordinator"/>, the four rootfs categories consume the
/// audit's single shared bounded traversal (see <see cref="ITraversalScopedScanner"/>) instead of
/// running four concurrent full-rootfs find sweeps; the per-source capabilities carry the shared
/// traversal receipt, and a non-completed traversal adds a warning and keeps the FSYS rules
/// NotApplicable so partial results are never presented as a completed audit. Standalone
/// invocations (unit tests, direct calls) keep the legacy per-category find path.
///
/// Design notes / limitations:
/// • Uses -xdev to avoid crossing filesystem boundaries (network mounts, etc.). SUID binaries
///   on separate /home, /usr, or /opt mounts are only visible if they share the root filesystem.
/// • Container overlay filesystems under /var/lib/docker/ are scanned as part of root filesystem.
/// • Filenames containing newlines may break line-based parsing; this is a known edge case.
/// • SUID whitelist is hardcoded; custom legitimate SUID binaries may trigger false positives.
/// </summary>
public sealed class FilesystemAuditScanner : ITraversalScopedScanner
{
    private const int DefaultMaxOutputChars = 1_048_576;
    private static readonly TimeSpan DefaultCommandTimeout = TimeSpan.FromSeconds(60);
    private readonly TimeSpan _commandTimeout;
    private readonly int _maxOutputChars;
    private readonly FilesystemTraversalOptions _traversalOptions;

    // Per-scan traversal state; replaced on every RegisterTraversalSinks call.
    private FilesystemTraversalScope? _activeScope;
    private List<FilesystemAuditEntry>? _worldWritableFiles;
    private List<FilesystemAuditEntry>? _suidSgidBinaries;
    private List<FilesystemAuditEntry>? _unownedFiles;
    private List<FilesystemAuditEntry>? _worldWritableDirs;

    /// <summary>
    /// Initializes a new instance of the <see cref="FilesystemAuditScanner"/> class.
    /// </summary>
    /// <param name="commandTimeout">Maximum runtime for each legacy filesystem command. Defaults to 60 seconds.</param>
    /// <param name="maxOutputChars">Maximum captured stdout or stderr characters per command. Defaults to 1 MiB.</param>
    /// <param name="traversalOptions">Parameters for the shared traversal path. Defaults to <see cref="FilesystemTraversalOptions.Default"/>.</param>
    public FilesystemAuditScanner(
        TimeSpan? commandTimeout = null,
        int maxOutputChars = DefaultMaxOutputChars,
        FilesystemTraversalOptions? traversalOptions = null)
    {
        _commandTimeout = commandTimeout ?? DefaultCommandTimeout;
        if (_commandTimeout <= TimeSpan.Zero)
            throw new ArgumentOutOfRangeException(nameof(commandTimeout), "Command timeout must be positive.");
        if (maxOutputChars <= 0)
            throw new ArgumentOutOfRangeException(nameof(maxOutputChars), "Maximum output size must be positive.");

        _maxOutputChars = maxOutputChars;
        _traversalOptions = traversalOptions ?? FilesystemTraversalOptions.Default;
    }

    /// <inheritdoc />
    public string Name => "FilesystemAudit";

    /// <inheritdoc />
    public FilesystemTraversalOptions TraversalOptions => _traversalOptions;

    private static readonly string[] WorldWritableExpectedPrefixes =
    {
        "/tmp/", "/var/tmp/", "/dev/shm/", "/var/cache/", "/var/spool/"
    };

    private static readonly string[] WorldWritableExpectedPaths =
    {
        "/tmp", "/var/tmp", "/dev/shm", "/var/cache", "/var/spool"
    };

    /// <inheritdoc />
    public void RegisterTraversalSinks(FilesystemTraversalScope scope)
    {
        ArgumentNullException.ThrowIfNull(scope);
        _worldWritableFiles = new List<FilesystemAuditEntry>();
        _suidSgidBinaries = new List<FilesystemAuditEntry>();
        _unownedFiles = new List<FilesystemAuditEntry>();
        _worldWritableDirs = new List<FilesystemAuditEntry>();
        _activeScope = scope;
        scope.AddSink(HandleTraversalRecord);
    }

    private void HandleTraversalRecord(FilesystemRecord record)
    {
        if (record.IsRegularFile)
        {
            if (record.IsWorldWritable && !IsExpectedWorldWritablePath(record.Path))
                _worldWritableFiles!.Add(ToEntry(record, "WorldWritableFile"));
            if (record.IsSuid || record.IsSgid)
                _suidSgidBinaries!.Add(ToEntry(record, SuidSgidCategory(record)));
            if (record.IsUnowned)
                _unownedFiles!.Add(ToEntry(record, "UnownedFile"));
        }
        else if (record.IsDirectory && record.IsWorldWritable && !record.HasStickyBit)
        {
            _worldWritableDirs!.Add(ToEntry(record, "WorldWritableDirNoSticky"));
        }
    }

    /// <inheritdoc />
    public async Task ScanAsync(ScanDataBuilder builder, CancellationToken cancellationToken)
    {
        if (_activeScope is not null)
        {
            await ScanWithSharedTraversalAsync(builder, cancellationToken).ConfigureAwait(false);
            return;
        }

        var tasks = new List<Task>
        {
            ScanWorldWritableFilesAsync(builder, cancellationToken),
            ScanSuidSgidBinariesAsync(builder, cancellationToken),
            ScanUnownedFilesAsync(builder, cancellationToken),
            ScanWorldWritableDirsNoStickyAsync(builder, cancellationToken),
            ScanTmpMountAsync(builder, cancellationToken)
        };

        await Task.WhenAll(tasks).ConfigureAwait(false);
    }

    private async Task ScanWithSharedTraversalAsync(ScanDataBuilder builder, CancellationToken cancellationToken)
    {
        var scope = _activeScope!;
        _activeScope = null;

        // /tmp mount hardening is independent of the rootfs traversal; run it alongside.
        var tmpMountTask = ScanTmpMountAsync(builder, cancellationToken);
        var receipt = await scope.Completion.ConfigureAwait(false);

        foreach (var entry in _worldWritableFiles!)
            builder.AddFilesystemAudit(entry);
        foreach (var entry in _suidSgidBinaries!)
            builder.AddFilesystemAudit(entry);
        foreach (var entry in _unownedFiles!)
            builder.AddFilesystemAudit(entry);
        foreach (var entry in _worldWritableDirs!)
            builder.AddFilesystemAudit(entry);

        AddTraversalCapability(builder, "find-world-writable-files", receipt);
        AddTraversalCapability(builder, "find-suid-sgid", receipt);
        AddTraversalCapability(builder, "find-unowned-files", receipt);
        AddTraversalCapability(builder, "find-world-writable-dirs", receipt);

        if (!receipt.IsComplete)
        {
            builder.AddWarning(
                $"Filesystem audit incomplete: traversal {receipt.Status} after {receipt.DurationSeconds:0.0}s " +
                $"covering {receipt.RecordsExamined} entries — {receipt.Detail} " +
                "Filesystem findings may be partial.");
        }

        await tmpMountTask.ConfigureAwait(false);
    }

    private static void AddTraversalCapability(
        ScanDataBuilder builder,
        string sourceName,
        FilesystemTraversalReceipt receipt)
    {
        var status = receipt.Status switch
        {
            FilesystemTraversalStatus.Completed => receipt.PermissionLimited
                ? CapabilityStatus.PermissionLimited
                : CapabilityStatus.Available,
            _ => CapabilityStatus.Unavailable
        };

        builder.AddCapability(new DataSourceCapability
        {
            SourceName = sourceName,
            Status = status,
            Detail = $"{receipt.Status}: {receipt.Detail} Records examined: {receipt.RecordsExamined}.",
            Command = receipt.Command
        });
    }

    private static FilesystemAuditEntry ToEntry(in FilesystemRecord record, string category) => new()
    {
        Path = record.Path,
        Mode = record.NumericMode,
        Owner = record.OwnerName,
        Group = record.GroupName,
        AuditCategory = category
    };

    private static string SuidSgidCategory(in FilesystemRecord record)
    {
        if (!int.TryParse(record.NumericMode, out var mode))
            return "SuidBinary";

        var firstDigit = mode / 1000;
        return firstDigit switch
        {
            4 or 5 => "SuidBinary",
            2 or 3 => "SgidBinary",
            6 or 7 => "SuidSgidBinary",
            _ => "SuidBinary"
        };
    }

    private async Task ScanWorldWritableFilesAsync(ScanDataBuilder builder, CancellationToken cancellationToken)
    {
        var (stdout, stderr, success) = await RunFindAsync(
            new[] { "/", "-xdev", "-type", "f", "-perm", "-002", "-exec", "stat", "-c", "%a %U %G %n", "{}", "+" },
            cancellationToken);

        var status = DataSourceCapability.FromCommandResult(success, stdout, stderr);
        if (!string.IsNullOrWhiteSpace(stderr) && DataSourceCapability.ContainsPermissionDenied(stderr))
            status = CapabilityStatus.PermissionLimited;

        builder.AddCapability(new DataSourceCapability
        {
            SourceName = "find-world-writable-files",
            Status = status,
            Detail = stderr,
            Command = "find / -xdev -type f -perm -002 -exec stat -c '%a %U %G %n' {} +"
        });

        if (!string.IsNullOrWhiteSpace(stdout))
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var entry = FilePermissionScanner.ParseStatLine(line.Trim());
                if (entry == null) continue;
                if (!seen.Add(entry.Path)) continue;
                if (IsExpectedWorldWritablePath(entry.Path)) continue;

                builder.AddFilesystemAudit(new FilesystemAuditEntry
                {
                    Path = entry.Path,
                    Mode = entry.Mode,
                    Owner = entry.Owner,
                    Group = entry.Group,
                    AuditCategory = "WorldWritableFile"
                });
            }
        }
    }

    private async Task ScanSuidSgidBinariesAsync(ScanDataBuilder builder, CancellationToken cancellationToken)
    {
        var (stdout, stderr, success) = await RunFindAsync(
            new[] { "/", "-xdev", "(", "-perm", "-4000", "-o", "-perm", "-2000", ")", "-type", "f", "-exec", "stat", "-c", "%a %U %G %n", "{}", "+" },
            cancellationToken);

        var status = DataSourceCapability.FromCommandResult(success, stdout, stderr);
        if (!string.IsNullOrWhiteSpace(stderr) && DataSourceCapability.ContainsPermissionDenied(stderr))
            status = CapabilityStatus.PermissionLimited;

        builder.AddCapability(new DataSourceCapability
        {
            SourceName = "find-suid-sgid",
            Status = status,
            Detail = stderr,
            Command = "find / -xdev ( -perm -4000 -o -perm -2000 ) -type f -exec stat -c '%a %U %G %n' {} +"
        });

        if (!string.IsNullOrWhiteSpace(stdout))
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var entry = FilePermissionScanner.ParseStatLine(line.Trim());
                if (entry == null) continue;
                if (!seen.Add(entry.Path)) continue;
                if (!int.TryParse(entry.Mode, out var mode)) continue;

                var firstDigit = mode / 1000;
                var category = firstDigit switch
                {
                    4 or 5 => "SuidBinary",
                    2 or 3 => "SgidBinary",
                    6 or 7 => "SuidSgidBinary",
                    _ => "SuidBinary"
                };

                builder.AddFilesystemAudit(new FilesystemAuditEntry
                {
                    Path = entry.Path,
                    Mode = entry.Mode,
                    Owner = entry.Owner,
                    Group = entry.Group,
                    AuditCategory = category
                });
            }
        }
    }

    private async Task ScanUnownedFilesAsync(ScanDataBuilder builder, CancellationToken cancellationToken)
    {
        var (stdout, stderr, success) = await RunFindAsync(
            new[] { "/", "-xdev", "(", "-nouser", "-o", "-nogroup", ")", "-type", "f", "-exec", "stat", "-c", "%a %U %G %n", "{}", "+" },
            cancellationToken);

        var status = DataSourceCapability.FromCommandResult(success, stdout, stderr);
        if (!string.IsNullOrWhiteSpace(stderr) && DataSourceCapability.ContainsPermissionDenied(stderr))
            status = CapabilityStatus.PermissionLimited;

        builder.AddCapability(new DataSourceCapability
        {
            SourceName = "find-unowned-files",
            Status = status,
            Detail = stderr,
            Command = "find / -xdev ( -nouser -o -nogroup ) -type f -exec stat -c '%a %U %G %n' {} +"
        });

        if (!string.IsNullOrWhiteSpace(stdout))
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var entry = FilePermissionScanner.ParseStatLine(line.Trim());
                if (entry == null) continue;
                if (!seen.Add(entry.Path)) continue;

                builder.AddFilesystemAudit(new FilesystemAuditEntry
                {
                    Path = entry.Path,
                    Mode = entry.Mode,
                    Owner = entry.Owner,
                    Group = entry.Group,
                    AuditCategory = "UnownedFile"
                });
            }
        }
    }

    private async Task ScanWorldWritableDirsNoStickyAsync(ScanDataBuilder builder, CancellationToken cancellationToken)
    {
        var (stdout, stderr, success) = await RunFindAsync(
            new[] { "/", "-xdev", "-type", "d", "-perm", "-002", "!", "-perm", "-1000", "-exec", "stat", "-c", "%a %U %G %n", "{}", "+" },
            cancellationToken);

        var status = DataSourceCapability.FromCommandResult(success, stdout, stderr);
        if (!string.IsNullOrWhiteSpace(stderr) && DataSourceCapability.ContainsPermissionDenied(stderr))
            status = CapabilityStatus.PermissionLimited;

        builder.AddCapability(new DataSourceCapability
        {
            SourceName = "find-world-writable-dirs",
            Status = status,
            Detail = stderr,
            Command = "find / -xdev -type d -perm -002 ! -perm -1000 -exec stat -c '%a %U %G %n' {} +"
        });

        if (!string.IsNullOrWhiteSpace(stdout))
        {
            var seen = new HashSet<string>(StringComparer.Ordinal);
            foreach (var line in stdout.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                var entry = FilePermissionScanner.ParseStatLine(line.Trim());
                if (entry == null) continue;
                if (!seen.Add(entry.Path)) continue;

                builder.AddFilesystemAudit(new FilesystemAuditEntry
                {
                    Path = entry.Path,
                    Mode = entry.Mode,
                    Owner = entry.Owner,
                    Group = entry.Group,
                    AuditCategory = "WorldWritableDirNoSticky"
                });
            }
        }
    }

    private async Task ScanTmpMountAsync(ScanDataBuilder builder, CancellationToken cancellationToken)
    {
        // First get the mount target to determine if /tmp is a separate partition
        var (targetOut, targetErr, targetSuccess) = await RunCommandAsync(
            "findmnt", new[] { "-n", "-o", "TARGET", "/tmp" }, cancellationToken);

        if (targetSuccess && !string.IsNullOrWhiteSpace(targetOut))
        {
            builder.SetTmpMountTarget(targetOut.Trim());
        }

        // Then get the mount options
        var (stdout, stderr, success) = await RunCommandAsync(
            "findmnt", new[] { "-n", "-o", "OPTIONS", "/tmp" }, cancellationToken);

        if (!success || string.IsNullOrWhiteSpace(stdout))
        {
            (stdout, stderr, success) = await RunCommandAsync(
                "sh", new[] { "-c", "mount | grep ' on /tmp type ' | sed 's/.*(//;s/).*//'" }, cancellationToken);
        }

        var status = DataSourceCapability.FromCommandResult(success, stdout, stderr);
        builder.AddCapability(new DataSourceCapability
        {
            SourceName = "findmnt-tmp",
            Status = status,
            Detail = stderr,
            Command = "findmnt -n -o OPTIONS /tmp"
        });

        if (success && !string.IsNullOrWhiteSpace(stdout))
        {
            builder.SetTmpMountOptions(stdout.Trim());
        }
    }

    private static bool IsExpectedWorldWritablePath(string path)
    {
        // Use Ordinal comparison because Linux filesystems are case-sensitive by default.
        foreach (var expected in WorldWritableExpectedPrefixes)
        {
            if (path.StartsWith(expected, StringComparison.Ordinal))
                return true;
        }
        foreach (var expected in WorldWritableExpectedPaths)
        {
            if (path.Equals(expected, StringComparison.Ordinal))
                return true;
        }
        return false;
    }

    private async Task<(string? Stdout, string? Stderr, bool Success)> RunFindAsync(
        string[] args, CancellationToken ct)
    {
        return await RunCommandAsync("find", args, ct);
    }

    internal async Task<(string? Stdout, string? Stderr, bool Success)> RunCommandAsync(
        string fileName, string[] args, CancellationToken ct)
    {
        return await ScannerCommandRunner.RunAsync(fileName, args, ct, _commandTimeout, _maxOutputChars);
    }
}
