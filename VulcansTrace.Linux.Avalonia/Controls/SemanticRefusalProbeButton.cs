using Avalonia.Automation;
using Avalonia.Automation.Peers;
using Avalonia.Automation.Provider;
using Avalonia.Controls;

namespace VulcansTrace.Linux.Avalonia.Controls;

/// <summary>
/// Machine-mode diagnostic button whose semantic invoke path refuses before
/// dispatch. Pointer activation remains a benign no-op; the control exists so
/// automation clients can prove that an application-side refusal is surfaced
/// without falling back to synthetic coordinate input.
/// </summary>
public sealed class SemanticRefusalProbeButton : Button
{

    protected override AutomationPeer OnCreateAutomationPeer() =>
        new SemanticRefusalProbeAutomationPeer(this);

    private sealed class SemanticRefusalProbeAutomationPeer(
        SemanticRefusalProbeButton owner)
        : ButtonAutomationPeer(owner), IInvokeProvider
    {
        void IInvokeProvider.Invoke() =>
            throw new ElementNotEnabledException();
    }
}
