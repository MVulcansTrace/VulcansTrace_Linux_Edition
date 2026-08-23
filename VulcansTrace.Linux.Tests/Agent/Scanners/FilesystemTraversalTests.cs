using VulcansTrace.Linux.Agent.Scanners;
using VulcansTrace.Linux.Agent.ThreatIntel;
using VulcansTrace.Linux.Core.Security;
using VulcansTrace.Linux.Core.ThreatIntel;
using Xunit;

namespace VulcansTrace.Linux.Tests.Agent.Scanners;

public class FilesystemTraversalTests
{
    // =====================================================================
    // FilesystemRecord parsing and predicates
    // =====================================================================

    [Fact]
    public void FilesystemRecord_SuidFile_PredicatesAndNumericMode()
    {
        var record = FilesystemRecord.TryParse("f|-rwsr-xr-x|root|0|root|0|/usr/bin/mount")!.Value;

        Assert.True(record.IsRegularFile);
        Assert.True(record.IsSuid);
        Assert.False(record.IsSgid);
        Assert.False(record.IsWorldWritable);
        Assert.Equal("4755", record.NumericMode);
    }

    [Fact]
    public void FilesystemRecord_SgidWorldWritableFile_BothBitsDetected()
    {
        var record = FilesystemRecord.TryParse("f|-rwxrwsrwx|root|0|root|0|/opt/shared/tool")!.Value;

        Assert.True(record.IsSgid);
        Assert.True(record.IsWorldWritable);
        Assert.Equal("2777", record.NumericMode);
    }

    [Fact]
    public void FilesystemRecord_StickyWorldWritableDir_Detected()
    {
        var record = FilesystemRecord.TryParse("d|drwxrwxrwt|root|0|root|0|/tmp")!.Value;

        Assert.True(record.IsDirectory);
        Assert.True(record.IsWorldWritable);
        Assert.True(record.HasStickyBit);
        Assert.Equal("1777", record.NumericMode);
    }

    [Fact]
    public void FilesystemRecord_WorldWritableDirWithoutSticky_Detected()
    {
        var record = FilesystemRecord.TryParse("d|drwxrwxrwx|root|0|root|0|/opt/shared")!.Value;

        Assert.True(record.IsWorldWritable);
        Assert.False(record.HasStickyBit);
    }

    [Fact]
    public void FilesystemRecord_UnownedOwnerOrGroup_DetectedByNameIdMismatch()
    {
        var unownedUser = FilesystemRecord.TryParse("f|-rw-r--r--|9999|9999|root|0|/opt/orphan")!.Value;
        var unownedGroup = FilesystemRecord.TryParse("f|-rw-r--r--|root|0|9999|9999|/opt/orphan2")!.Value;
        var owned = FilesystemRecord.TryParse("f|-rw-r--r--|m2010|1000|m2010|1000|/home/m2010/notes")!.Value;

        Assert.True(unownedUser.IsUnowned);
        Assert.True(unownedGroup.IsUnowned);
        Assert.False(owned.IsUnowned);
        Assert.Equal("644", owned.NumericMode);
    }

    [Fact]
    public void FilesystemRecord_PathContainingPipe_PreservedInPathField()
    {
        var record = FilesystemRecord.TryParse("f|-rw-r--r--|root|0|root|0|/opt/a|b|c")!.Value;

        Assert.Equal("/opt/a|b|c", record.Path);
    }

    [Fact]
    public void FilesystemRecord_SymlinkAndSpecialModes_NotPlainRegularFile()
    {
        var link = FilesystemRecord.TryParse("l|lrwxrwxrwx|root|0|root|0|/usr/bin/sudo")!.Value;
        var suidNoExec = FilesystemRecord.TryParse("f|-rwSr--r--|root|0|root|0|/opt/odd")!.Value;

        Assert.False(link.IsRegularFile);
        Assert.True(suidNoExec.IsSuid);
        Assert.Equal("4644", suidNoExec.NumericMode);
    }

    [Theory]
    [InlineData("")]
    [InlineData("garbage")]
    [InlineData("xx|-rw-r--r--|root|0|root|0|/opt/a")]
    [InlineData("f|short|root|0|root|0|/opt/a")]
    [InlineData("f|-rw-r--r--|root|0|root|0|")]
    public void FilesystemRecord_MalformedLines_ReturnNull(string line)
    {
        Assert.Null(FilesystemRecord.TryParse(line));
    }

    // =====================================================================
    // Options
    // =====================================================================

    [Fact]
    public void Options_BuildFindArguments_PruneExcludedPrefixes()
    {
        var options = new FilesystemTraversalOptions(
            excludedPrefixes: new[] { "/home/op/results", "/var/cache/big" });

        var args = options.BuildFindArguments().ToArray();

        Assert.Equal("/", args[0]);
        Assert.Equal("-xdev", args[1]);
        var firstPrune = Array.IndexOf(args, "-path");
        Assert.True(firstPrune > 0, "exclusions must be expressed as -path ... -prune");
        Assert.Equal("/home/op/results", args[firstPrune + 1]);
        Assert.Equal("-prune", args[firstPrune + 2]);
        Assert.Contains("%y|%M|%U|%u|%G|%g|%p\\n", args);
    }

    [Fact]
    public void Options_CommandDescription_StartsWithFindRoot()
    {
        var options = new FilesystemTraversalOptions(excludedPrefixes: new[] { "/opt/excluded" });

        var command = options.BuildCommandDescription();

        Assert.StartsWith("find / -xdev", command);
        Assert.Contains("-path /opt/excluded -prune", command);
    }

    // =====================================================================
    // Scope terminal states
    // =====================================================================

    [Fact]
    public async Task Scope_CompletedTraversal_FansOutToEverySink()
    {
        var lines = new[]
        {
            "f|-rw-r--r--|root|0|root|0|/etc/hosts",
            "d|drwxr-xr-x|root|0|root|0|/etc",
            "f|-rwsr-xr-x|root|0|root|0|/usr/bin/mount"
        };
        var first = new List<FilesystemRecord>();
        var second = new List<FilesystemRecord>();

        var scope = new FilesystemTraversalScope(
            FilesystemTraversalOptions.Default with { Deadline = TimeSpan.FromSeconds(10) },
            _ => new FakeTraversalProcess(lines));
        scope.AddSink(first.Add);
        scope.AddSink(second.Add);
        scope.Start();

        var receipt = await scope.Completion;

        Assert.Equal(FilesystemTraversalStatus.Completed, receipt.Status);
        Assert.True(receipt.IsComplete);
        Assert.Equal(3, receipt.RecordsExamined);
        Assert.Equal(3, first.Count);
        Assert.Equal(3, second.Count);
        Assert.Contains("/usr/bin/mount", first.Select(r => r.Path));
    }

    [Fact]
    public async Task Scope_PermissionDeniedStderr_CompletedButPermissionLimited()
    {
        var scope = new FilesystemTraversalScope(
            FilesystemTraversalOptions.Default,
            _ => new FakeTraversalProcess(
                new[] { "f|-rw-r--r--|root|0|root|0|/etc/hosts" },
                stderr: "find: '/root': Permission denied"));

        scope.Start();
        var receipt = await scope.Completion;

        Assert.Equal(FilesystemTraversalStatus.Completed, receipt.Status);
        Assert.True(receipt.PermissionLimited);
        Assert.Contains("permission limited", receipt.Detail);
    }

    [Fact]
    public async Task Scope_MalformedLine_OnOtherwiseCleanExit_DowngradesToPartial()
    {
        var scope = new FilesystemTraversalScope(
            FilesystemTraversalOptions.Default,
            _ => new FakeTraversalProcess(new[] { "f|-rw-r--r--|root|0|root|0|/etc/hosts", "not a record" }));

        scope.Start();
        var receipt = await scope.Completion;

        Assert.Equal(FilesystemTraversalStatus.Partial, receipt.Status);
        Assert.Equal(1, receipt.MalformedLines);
        Assert.Equal(1, receipt.RecordsExamined);
    }

    [Fact]
    public async Task Scope_RecordBudgetReached_StopsEarlyAsBounded()
    {
        var lines = new[]
        {
            "f|-rw-r--r--|root|0|root|0|/a",
            "f|-rw-r--r--|root|0|root|0|/b",
            "f|-rw-r--r--|root|0|root|0|/c",
            "f|-rw-r--r--|root|0|root|0|/d"
        };
        var seen = new List<FilesystemRecord>();
        var process = new FakeTraversalProcess(lines);

        var scope = new FilesystemTraversalScope(
            new FilesystemTraversalOptions(deadline: TimeSpan.FromSeconds(10), recordBudget: 3),
            _ => process);
        scope.AddSink(seen.Add);
        scope.Start();

        var receipt = await scope.Completion;

        Assert.Equal(FilesystemTraversalStatus.Bounded, receipt.Status);
        Assert.False(receipt.IsComplete);
        Assert.Equal(3, receipt.RecordsExamined);
        Assert.Equal(3, seen.Count);
        Assert.True(process.Killed, "the budget must kill the traversal process");
    }

    [Fact]
    public async Task Scope_DeadlineExceeded_TimesOutAndKills()
    {
        var process = new FakeTraversalProcess(
            new[] { "f|-rw-r--r--|root|0|root|0|/a" },
            hangAfterLines: true);

        var scope = new FilesystemTraversalScope(
            new FilesystemTraversalOptions(deadline: TimeSpan.FromMilliseconds(150), recordBudget: 1000),
            _ => process);
        scope.Start();

        var receipt = await scope.Completion;

        Assert.Equal(FilesystemTraversalStatus.TimedOut, receipt.Status);
        Assert.False(receipt.IsComplete);
        Assert.Equal(1, receipt.RecordsExamined);
        Assert.True(process.Killed);
        Assert.Contains("deadline", receipt.Detail);
    }

    [Fact]
    public async Task Scope_AuditCancelled_ReportsCancelled()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        var process = new FakeTraversalProcess(Array.Empty<string>(), hangAfterLines: true);

        var scope = new FilesystemTraversalScope(
            new FilesystemTraversalOptions(deadline: TimeSpan.FromSeconds(30), recordBudget: 1000),
            _ => process,
            cts.Token);
        scope.Start();

        var receipt = await scope.Completion;

        Assert.Equal(FilesystemTraversalStatus.Cancelled, receipt.Status);
        Assert.True(process.Killed);
    }

    [Fact]
    public async Task Scope_AbnormalExitWithRecords_ReportsPartial()
    {
        var scope = new FilesystemTraversalScope(
            FilesystemTraversalOptions.Default,
            _ => new FakeTraversalProcess(new[] { "f|-rw-r--r--|root|0|root|0|/a" }, exitCode: 1));

        scope.Start();
        var receipt = await scope.Completion;

        Assert.Equal(FilesystemTraversalStatus.Partial, receipt.Status);
        Assert.Equal(1, receipt.RecordsExamined);
    }

    [Fact]
    public async Task Scope_AbnormalExitWithoutRecords_ReportsFailed()
    {
        var scope = new FilesystemTraversalScope(
            FilesystemTraversalOptions.Default,
            _ => new FakeTraversalProcess(Array.Empty<string>(), exitCode: 1));

        scope.Start();
        var receipt = await scope.Completion;

        Assert.Equal(FilesystemTraversalStatus.Failed, receipt.Status);
        Assert.False(receipt.IsComplete);
    }

    [Fact]
    public async Task Scope_ProcessFactoryThrows_ReportsFailedReceipt()
    {
        var scope = new FilesystemTraversalScope(
            FilesystemTraversalOptions.Default,
            _ => throw new InvalidOperationException("find not found"));

        scope.Start();
        var receipt = await scope.Completion;

        Assert.Equal(FilesystemTraversalStatus.Failed, receipt.Status);
        Assert.Contains("find not found", receipt.Detail);
    }

    [Fact]
    public void Scope_StartLifecycle_Guards()
    {
        var notStarted = new FilesystemTraversalScope(
            FilesystemTraversalOptions.Default,
            _ => new FakeTraversalProcess(new[] { "f|-rw-r--r--|root|0|root|0|/a" }));

        // Completion before Start is a programming error, not a receipt.
        Assert.Throws<InvalidOperationException>(() => { _ = notStarted.Completion; });

        notStarted.AddSink(_ => { });
        notStarted.Start();

        // Sinks cannot join a traversal that already started, and Start is once-only.
        Assert.Throws<InvalidOperationException>(() => notStarted.AddSink(_ => { }));
        Assert.Throws<InvalidOperationException>(notStarted.Start);
    }

    // =====================================================================
    // Exclusion policy
    // =====================================================================

    [Fact]
    public void Policy_MissingFile_NoExclusionsNoWarnings()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), "vt-policy", Guid.NewGuid().ToString());

        var loaded = FilesystemTraversalPolicy.TryLoad(baseDir, out var exclusions, out var warnings);

        Assert.False(loaded);
        Assert.Empty(exclusions);
        Assert.Empty(warnings);
    }

    [Fact]
    public void Policy_ValidFile_NormalizesAndWarnsOnInvalidLines()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), "vt-policy", Guid.NewGuid().ToString());
        var configDir = Path.Combine(baseDir, "VulcansTrace");
        Directory.CreateDirectory(configDir);
        File.WriteAllLines(
            Path.Combine(configDir, FilesystemTraversalPolicy.ExclusionsFileName),
            new[]
            {
                "# generated evidence trees",
                "/home/op/tool/results",
                "/home/op/tool/results/",   // trailing slash normalizes to the same prefix
                "relative/path",            // rejected: not absolute
                "",                         // ignored
                "/var/cache/huge"
            });

        try
        {
            var loaded = FilesystemTraversalPolicy.TryLoad(baseDir, out var exclusions, out var warnings);

            Assert.True(loaded);
            Assert.Equal(new[] { "/home/op/tool/results", "/var/cache/huge" }, exclusions);
            Assert.Single(warnings);
            Assert.Contains("relative/path", warnings[0]);
        }
        finally
        {
            Directory.Delete(baseDir, recursive: true);
        }
    }

    [Fact]
    public void Policy_RootExclusion_Rejected()
    {
        var baseDir = Path.Combine(Path.GetTempPath(), "vt-policy", Guid.NewGuid().ToString());
        var configDir = Path.Combine(baseDir, "VulcansTrace");
        Directory.CreateDirectory(configDir);
        File.WriteAllLines(
            Path.Combine(configDir, FilesystemTraversalPolicy.ExclusionsFileName),
            new[] { "/", "/opt/ok" });

        try
        {
            var loaded = FilesystemTraversalPolicy.TryLoad(baseDir, out var exclusions, out var warnings);

            Assert.True(loaded);
            Assert.Equal(new[] { "/opt/ok" }, exclusions);
            Assert.Single(warnings);
        }
        finally
        {
            Directory.Delete(baseDir, recursive: true);
        }
    }

    // =====================================================================
    // FilesystemAuditScanner scoped path
    // =====================================================================

    private static FilesystemTraversalScope CreateScopeFor(
        IReadOnlyList<string> lines,
        FilesystemTraversalOptions? options = null,
        int exitCode = 0)
        => new(
            options ?? (FilesystemTraversalOptions.Default with { Deadline = TimeSpan.FromSeconds(10) }),
            _ => new FakeTraversalProcess(lines, exitCode: exitCode));

    [Fact]
    public async Task FilesystemAuditScanner_ScopedScan_ClassifiesAllFourCategories()
    {
        var scanner = new FilesystemAuditScanner();
        var lines = new[]
        {
            "f|-rw-rw-rw-|root|0|root|0|/opt/app/world-writable.txt",
            "f|-rw-rw-rw-|root|0|root|0|/tmp/expected.txt",          // expected prefix: skipped
            "f|-rwsr-xr-x|root|0|root|0|/usr/bin/mount",             // whitelisted SUID, still recorded
            "f|-rwxr-sr-x|root|0|root|0|/opt/odd/sgid-tool",
            "f|-rw-r--r--|9999|9999|root|0|/opt/orphan.log",
            "d|drwxrwxrwx|root|0|root|0|/opt/shared-nosticky",
            "d|drwxrwxrwt|root|0|root|0|/tmp",                       // sticky: skipped
            "l|lrwxrwxrwx|root|0|root|0|/usr/bin/link"               // not a file/dir: ignored
        };
        var scope = CreateScopeFor(lines);
        scanner.RegisterTraversalSinks(scope);
        scope.Start();

        var builder = new ScanDataBuilder();
        await scanner.ScanAsync(builder, CancellationToken.None);
        var data = builder.Build();

        var ww = data.FilesystemAudits.Where(e => e.AuditCategory == "WorldWritableFile").ToList();
        var suid = data.FilesystemAudits.Where(e => e.AuditCategory is "SuidBinary" or "SgidBinary" or "SuidSgidBinary").ToList();
        var unowned = data.FilesystemAudits.Where(e => e.AuditCategory == "UnownedFile").ToList();
        var dirs = data.FilesystemAudits.Where(e => e.AuditCategory == "WorldWritableDirNoSticky").ToList();

        Assert.Single(ww);
        Assert.Equal("/opt/app/world-writable.txt", ww[0].Path);
        Assert.Equal("666", ww[0].Mode);
        Assert.Equal(2, suid.Count);
        Assert.Contains(suid, e => e.Path == "/usr/bin/mount" && e.Mode == "4755" && e.AuditCategory == "SuidBinary");
        Assert.Contains(suid, e => e.Path == "/opt/odd/sgid-tool" && e.Mode == "2755" && e.AuditCategory == "SgidBinary");
        Assert.Single(unowned);
        Assert.Equal("/opt/orphan.log", unowned[0].Path);
        Assert.Single(dirs);
        Assert.Equal("/opt/shared-nosticky", dirs[0].Path);

        foreach (var source in new[] { "find-world-writable-files", "find-suid-sgid", "find-unowned-files", "find-world-writable-dirs", "findmnt-tmp" })
        {
            Assert.Contains(data.Capabilities, c => c.SourceName == source);
        }

        Assert.Contains(data.Capabilities, c =>
            c.SourceName == "find-world-writable-files" && c.Status == CapabilityStatus.Available);
        Assert.DoesNotContain(data.Warnings, w => w.Contains("Filesystem audit incomplete"));
    }

    [Fact]
    public async Task FilesystemAuditScanner_ScopedScan_IncompleteTraversal_WarnsAndMarksUnavailable()
    {
        var scanner = new FilesystemAuditScanner();
        var process = new FakeTraversalProcess(
            new[] { "f|-rw-rw-rw-|root|0|root|0|/opt/app/world-writable.txt" },
            hangAfterLines: true);
        var scope = new FilesystemTraversalScope(
            new FilesystemTraversalOptions(deadline: TimeSpan.FromMilliseconds(150), recordBudget: 1000),
            _ => process);
        scanner.RegisterTraversalSinks(scope);
        scope.Start();

        var builder = new ScanDataBuilder();
        await scanner.ScanAsync(builder, CancellationToken.None);
        var data = builder.Build();

        // Found entries are still surfaced (they are real), but never as a completed audit.
        Assert.Single(data.FilesystemAudits, e => e.AuditCategory == "WorldWritableFile");
        Assert.Contains(data.Warnings, w => w.Contains("Filesystem audit incomplete") && w.Contains("TimedOut"));
        Assert.Contains(data.Capabilities, c =>
            c.SourceName == "find-suid-sgid" && c.Status == CapabilityStatus.Unavailable);
    }

    // =====================================================================
    // ScannerCoordinator shared traversal
    // =====================================================================

    private sealed class RecordingScopedScanner : ITraversalScopedScanner
    {
        private FilesystemTraversalScope? _scope;
        public List<FilesystemRecord> Records { get; } = new();
        public string Name => "Recording";
        public FilesystemTraversalOptions TraversalOptions { get; }

        public RecordingScopedScanner(FilesystemTraversalOptions? options = null)
            => TraversalOptions = options ?? (FilesystemTraversalOptions.Default with { Deadline = TimeSpan.FromSeconds(10) });

        public void RegisterTraversalSinks(FilesystemTraversalScope scope)
        {
            _scope = scope;
            scope.AddSink(Records.Add);
        }

        public async Task ScanAsync(ScanDataBuilder builder, CancellationToken cancellationToken)
            => await _scope!.Completion;
    }

    [Fact]
    public async Task ScannerCoordinator_OneTraversalFansOutToAllScopedScanners()
    {
        var lines = new[]
        {
            "f|-rw-r--r--|root|0|root|0|/etc/hosts",
            "f|-rwsr-xr-x|root|0|root|0|/usr/bin/mount"
        };
        var first = new RecordingScopedScanner();
        var second = new RecordingScopedScanner();
        var coordinator = new ScannerCoordinator(
            new IScanner[] { first, second },
            _ => new FakeTraversalProcess(lines));

        var result = await coordinator.RunAsync(CancellationToken.None);

        Assert.Equal(2, first.Records.Count);
        Assert.Equal(2, second.Records.Count);
        Assert.NotNull(result.ScanData.FilesystemTraversal);
        Assert.Equal(FilesystemTraversalStatus.Completed, result.ScanData.FilesystemTraversal!.Status);
        Assert.True(result.ScanData.FilesystemAuditCompleted);
    }

    [Fact]
    public async Task ScannerCoordinator_IncompleteTraversal_MarksAuditIncomplete()
    {
        var scanner = new RecordingScopedScanner(
            new FilesystemTraversalOptions(deadline: TimeSpan.FromMilliseconds(150), recordBudget: 1000));
        var coordinator = new ScannerCoordinator(
            new IScanner[] { scanner },
            _ => new FakeTraversalProcess(Array.Empty<string>(), hangAfterLines: true));

        var result = await coordinator.RunAsync(CancellationToken.None);

        Assert.Equal(FilesystemTraversalStatus.TimedOut, result.ScanData.FilesystemTraversal!.Status);
        Assert.False(result.ScanData.FilesystemAuditCompleted);
    }

    [Fact]
    public async Task ScannerCoordinator_SubsetSelection_StillSharesOneTraversal()
    {
        var lines = new[] { "f|-rw-r--r--|root|0|root|0|/etc/hosts" };
        var included = new RecordingScopedScanner();
        var coordinator = new ScannerCoordinator(
            new IScanner[] { included, new NoopScanner() },
            _ => new FakeTraversalProcess(lines));

        var result = await coordinator.RunAsync(CancellationToken.None, new[] { "Recording" });

        Assert.Single(included.Records);
        Assert.True(result.ScanData.FilesystemAuditCompleted);
    }

    private sealed class NoopScanner : IScanner
    {
        public string Name => "Noop";
        public Task ScanAsync(ScanDataBuilder builder, CancellationToken cancellationToken) => Task.CompletedTask;
    }

    // =====================================================================
    // YaraScanner scoped path
    // =====================================================================

    [Fact]
    public async Task YaraScanner_ScopedTraversal_DiscoversSuidTargetsAndCompletes()
    {
        var targetPath = Path.Combine(Path.GetTempPath(), $"vt-yara-target-{Guid.NewGuid():N}");
        await File.WriteAllTextAsync(targetPath, "binary payload");
        try
        {
            var engine = new FakeYaraEngine();
            var scanner = new YaraScanner(
                engine,
                customRulesDirectory: Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));
            var lines = new[]
            {
                $"f|-rwsr-xr-x|root|0|root|0|{targetPath}",
                "f|-rw-r--r--|root|0|root|0|/etc/hosts" // not SUID: not a target
            };
            var scope = CreateScopeFor(lines);
            scanner.RegisterTraversalSinks(scope);
            scope.Start();

            var builder = new ScanDataBuilder();
            await scanner.ScanAsync(builder, CancellationToken.None);
            var data = builder.Build();

            // Aggregate YaraScanCompleted also depends on live /proc readability
            // (root-owned processes are permission-limited on a normal host), so the
            // scoped-path contract here is: traversal-discovered targets were scanned,
            // non-SUID records were not, and no traversal warning was raised.
            Assert.Contains(engine.ScannedPaths, p => p == targetPath);
            Assert.DoesNotContain(engine.ScannedPaths, p => p.Contains("hosts", StringComparison.Ordinal));
            Assert.DoesNotContain(data.Warnings, w => w.Contains("YARA SUID/SGID discovery"));
        }
        finally
        {
            File.Delete(targetPath);
        }
    }

    [Fact]
    public async Task YaraScanner_ScopedTraversal_IncompleteDiscovery_MarksIncomplete()
    {
        var engine = new FakeYaraEngine();
        var scanner = new YaraScanner(
            engine,
            customRulesDirectory: Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString()));
        var scope = new FilesystemTraversalScope(
            new FilesystemTraversalOptions(deadline: TimeSpan.FromMilliseconds(150), recordBudget: 1000),
            _ => new FakeTraversalProcess(Array.Empty<string>(), hangAfterLines: true));
        scanner.RegisterTraversalSinks(scope);
        scope.Start();

        var builder = new ScanDataBuilder();
        await scanner.ScanAsync(builder, CancellationToken.None);
        var data = builder.Build();

        Assert.False(data.YaraScanCompleted);
        Assert.Contains(data.Warnings, w => w.Contains("YARA SUID/SGID discovery"));
        Assert.Contains(data.Capabilities, c =>
            c.SourceName == "yara-suid-sgid" && c.Status == CapabilityStatus.PermissionLimited);
    }

    // =====================================================================
    // FileHashScanner scoped path
    // =====================================================================

    [Fact]
    public async Task FileHashScanner_ScopedTraversal_HashesTraversalDiscoveredTargets()
    {
        var targetPath = Path.Combine(Path.GetTempPath(), $"vt-hash-target-{Guid.NewGuid():N}");
        await File.WriteAllTextAsync(targetPath, "hash me");
        try
        {
            var store = new InMemoryThreatIntelStore();
            store.Import(new[]
            {
                new IocEntry
                {
                    Type = IocType.FileHash,
                    Value = new string('a', 64),
                    Algorithm = "SHA-256",
                    Source = "test"
                }
            });
            var scanner = new FileHashScanner(store);
            var lines = new[] { $"f|-rwsr-xr-x|root|0|root|0|{targetPath}" };
            var scope = CreateScopeFor(lines);
            scanner.RegisterTraversalSinks(scope);
            scope.Start();

            var builder = new ScanDataBuilder();
            await scanner.ScanAsync(builder, CancellationToken.None);
            var data = builder.Build();

            Assert.Contains(data.FileHashes, h => h.Path == targetPath && h.Algorithm == "SHA-256");
            Assert.Contains(data.Capabilities, c =>
                c.SourceName == "file-hash" && c.Status == CapabilityStatus.Available);
        }
        finally
        {
            File.Delete(targetPath);
        }
    }

    // =====================================================================
    // Fakes
    // =====================================================================

    private sealed class FakeTraversalProcess : IFilesystemTraversalProcess
    {
        private readonly string[] _lines;
        private readonly string _stderr;
        private readonly bool _hangAfterLines;
        private readonly TaskCompletionSource _releaseGate = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private volatile bool _exited;

        public FakeTraversalProcess(
            IReadOnlyList<string> lines,
            int exitCode = 0,
            string stderr = "",
            bool hangAfterLines = false)
        {
            _lines = lines.ToArray();
            ExitCodeValue = exitCode;
            _stderr = stderr;
            _hangAfterLines = hangAfterLines;
            // Single stable reader instance: the scope pins Stdout once and loops it.
            Stdout = new FakeLineReader(_lines, () => _releaseGate.Task, _hangAfterLines);
            Stderr = new StringReader(_stderr);
        }

        public bool Killed { get; private set; }

        private int ExitCodeValue { get; }

        public TextReader Stdout { get; }
        public TextReader Stderr { get; }

        public int? ExitCode => _exited ? ExitCodeValue : null;

        public Task<int> WaitForExitAsync(CancellationToken ct)
        {
            _exited = true;
            return Task.FromResult(ExitCodeValue);
        }

        public bool Kill()
        {
            Killed = true;
            _exited = true;
            _releaseGate.TrySetResult();
            return true;
        }

        public void Dispose()
        {
            _releaseGate.TrySetResult();
        }
    }

    private sealed class FakeLineReader : TextReader
    {
        private readonly string[] _lines;
        private readonly Func<Task> _releaseGate;
        private readonly bool _hangAfterLines;
        private int _index;

        public FakeLineReader(string[] lines, Func<Task> releaseGate, bool hangAfterLines)
        {
            _lines = lines;
            _releaseGate = releaseGate;
            _hangAfterLines = hangAfterLines;
        }

        public override ValueTask<string?> ReadLineAsync(CancellationToken cancellationToken)
        {
            if (_index < _lines.Length)
            {
                return ValueTask.FromResult<string?>(_lines[_index++]);
            }

            if (_hangAfterLines)
            {
                return new ValueTask<string?>(ReadAfterHangAsync());
            }

            return ValueTask.FromResult<string?>(null);
        }

        private async Task<string?> ReadAfterHangAsync()
        {
            await _releaseGate().ConfigureAwait(false);
            return null;
        }

        public override string? ReadLine()
        {
            if (_index < _lines.Length)
            {
                return _lines[_index++];
            }

            if (_hangAfterLines)
            {
                _releaseGate().GetAwaiter().GetResult();
            }

            return null;
        }
    }

    private sealed class FakeYaraEngine : IYaraEngine
    {
        public bool IsAvailable => true;
        public List<string> ScannedPaths { get; } = new();

        public IReadOnlyList<string> CompileRules(string rulesText, string? @namespace = null)
            => Array.Empty<string>();

        public IReadOnlyList<YaraMatchDetail> ScanFile(string path, int timeoutSeconds = 30, CancellationToken cancellationToken = default)
        {
            lock (ScannedPaths)
            {
                ScannedPaths.Add(path);
            }

            return Array.Empty<YaraMatchDetail>();
        }

        public void Dispose()
        {
        }
    }
}
