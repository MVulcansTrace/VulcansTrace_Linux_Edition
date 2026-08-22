using Avalonia.Automation;
using Avalonia.Automation.Peers;
using Avalonia.Automation.Provider;
using VulcansTrace.Linux.Avalonia.Controls;
using Xunit;

namespace VulcansTrace.Linux.Tests.Avalonia;

[Collection(AvaloniaUiTestCollection.Name)]
public class SemanticRefusalProbeButtonTests
{
    [AvaloniaFact]
    public void AutomationPeer_AdvertisesInvokeAndRefusesBeforeDispatch()
    {
        var control = new SemanticRefusalProbeButton();
        var peer = ControlAutomationPeer.CreatePeerForElement(control);
        var provider = peer.GetProvider<IInvokeProvider>();

        Assert.NotNull(provider);
        Assert.Throws<ElementNotEnabledException>(() => provider.Invoke());
    }
}
