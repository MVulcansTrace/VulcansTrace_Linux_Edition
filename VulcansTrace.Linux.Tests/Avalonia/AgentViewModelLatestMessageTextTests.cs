using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using VulcansTrace.Linux.Agent;
using VulcansTrace.Linux.Agent.Explanations;
using VulcansTrace.Linux.Agent.Query;
using VulcansTrace.Linux.Agent.Reports;
using VulcansTrace.Linux.Agent.Remediation;
using VulcansTrace.Linux.Avalonia.ViewModels;
using VulcansTrace.Linux.Core;
using Xunit;

namespace VulcansTrace.Linux.Tests.Avalonia;

// On Linux/AT-SPI, chat bubbles added after Avalonia's initial tree sync never
// receive automation peers, so AgentViewModel mirrors the newest user/agent
// bubble AutomationNames into LatestUserMessageText / LatestAgentMessageText
// and AgentView carries them in hidden TextBlocks (see docs/UI_V2_WIREFRAME.md).
[Collection(AvaloniaUiTestCollection.Name)]
public class AgentViewModelLatestMessageTextTests
{
    private static RemediationPlanBuilder PlanBuilder => new(new ExplanationProvider());

    private static AgentViewModel CreateViewModel() => new(
        new NoopAgent(),
        new InMemoryAuditHistoryStore(),
        PlanBuilder,
        new RemediationExecutor(new ProcessRunner()));

    [AvaloniaFact]
    public void LatestMessageText_DefaultsToWelcomeAgentName_AndNoUserMessage()
    {
        var vm = CreateViewModel();

        var welcome = Assert.Single(vm.Messages);
        Assert.Equal(string.Empty, vm.LatestUserMessageText);
        Assert.Equal(welcome.AutomationName, vm.LatestAgentMessageText);
    }

    [AvaloniaFact]
    public void AddingMessages_UpdatesLatestText_AndRaisesPropertyChanges()
    {
        var vm = CreateViewModel();
        vm.Messages.Clear();
        var changed = new List<string?>();
        vm.PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        var user = new AgentMessageViewModel { Text = "prove PROC-001", IsUser = true };
        vm.Messages.Add(user);

        Assert.Contains(nameof(AgentViewModel.LatestUserMessageText), changed);
        Assert.Contains(nameof(AgentViewModel.LatestAgentMessageText), changed);
        Assert.Equal(user.AutomationName, vm.LatestUserMessageText);
        Assert.Equal(string.Empty, vm.LatestAgentMessageText);

        var agent = new AgentMessageViewModel { Text = "PROC-001 is currently passing." };
        vm.Messages.Add(agent);

        Assert.Equal(agent.AutomationName, vm.LatestAgentMessageText);

        var newerUser = new AgentMessageViewModel { Text = "verify PROC-001", IsUser = true };
        vm.Messages.Add(newerUser);

        Assert.Equal(newerUser.AutomationName, vm.LatestUserMessageText);
    }

    [AvaloniaFact]
    public void StreamingAgentMessage_ExcludedUntilFlush_ThenMirrored()
    {
        var vm = CreateViewModel();
        vm.Messages.Clear();
        var reply = new AgentMessageViewModel { IsStreaming = true };
        reply.StreamingText = "PROC-001 is currently";
        vm.Messages.Add(reply);

        // A still-streaming reply is not yet the newest completed agent message,
        // so the accessibility mirror keeps the previous value.
        Assert.Equal(string.Empty, vm.LatestAgentMessageText);

        var changed = new List<string?>();
        vm.PropertyChanged += (_, e) => changed.Add(e.PropertyName);

        reply.FlushStreaming("PROC-001 is currently passing.");

        Assert.Contains(nameof(AgentViewModel.LatestAgentMessageText), changed);
        Assert.Equal(reply.AutomationName, vm.LatestAgentMessageText);
        Assert.Contains("PROC-001 is currently passing.", vm.LatestAgentMessageText);
    }

    /// <summary>Agent stub whose operations are never invoked by these tests.</summary>
    private sealed class NoopAgent : IAgent
    {
        public Task<AgentResult> AskAsync(string query, string? rawLog, IProgress<AgentAuditProgress>? progress, CancellationToken ct) =>
            throw new NotSupportedException();

        public void RecordLogAnalysisResult(AgentResult result) =>
            throw new NotSupportedException();

        public Task<AgentResult> RunAuditAsync(AgentIntent intent, string? rawLog, IProgress<AgentAuditProgress>? progress, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> ExplainFindingAsync(Finding finding, IProgress<AgentAuditProgress>? progress, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> SetBaselineAsync(string name, string? description, IProgress<AgentAuditProgress>? progress, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> CheckDriftAsync(AgentIntent intent, string? rawLog, IProgress<AgentAuditProgress>? progress, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> GetBaselineAsync(AgentIntent intent, IProgress<AgentAuditProgress>? progress, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> StartRemediationAsync(string findingReference, IProgress<AgentAuditProgress>? progress, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> VerifyRemediationAsync(string sessionId, IProgress<AgentAuditProgress>? progress, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> MarkSessionExportedAsync(string sessionId, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> ListRemediationSessionsAsync(CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> LoadRemediationSessionAsync(string sessionId, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> DeleteRemediationSessionAsync(string sessionId, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> AddSessionNoteAsync(string sessionId, string text, IReadOnlyList<string>? evidenceLinks, CancellationToken ct) =>
            throw new NotSupportedException();

        public Task<AgentResult> AddStepNoteAsync(string sessionId, string ruleId, string text, IReadOnlyList<string>? evidenceLinks, CancellationToken ct) =>
            throw new NotSupportedException();
    }
}
