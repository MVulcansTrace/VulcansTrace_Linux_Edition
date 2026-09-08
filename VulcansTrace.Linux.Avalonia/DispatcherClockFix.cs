using System;
using System.Diagnostics;
using System.Reflection;
using Avalonia.Threading;

namespace VulcansTrace.Linux.Avalonia;

/// <summary>
/// Works around an Avalonia 12.0.5 (and 11.x) X11 main-loop CPU spin.
/// </summary>
/// <remarks>
/// <para>
/// <c>Dispatcher.UIThread</c> is first created inside
/// <c>Dispatcher.InitializeUIThreadDispatcher</c> with a <c>null</c> platform
/// implementation, so its <c>_timeProvider</c> is bound to a private
/// <see cref="Stopwatch"/> started at that moment. The X11 platform then
/// replaces the implementation but never replaces the time provider, leaving
/// two clocks with different origins: the dispatcher schedules
/// <c>DueTimeInMs</c> on its own stopwatch while
/// <c>X11PlatformThreading.RunLoop</c> compares <c>_nextTimer</c> against its
/// own stopwatch, which started earlier (during
/// <c>new X11PlatformThreading()</c>). The gap is the JIT/type-load time
/// between those two lines: 3 ms on an idle host, 15-30 ms when the host is
/// busy at launch.
/// </para>
/// <para>
/// With the dispatcher clock behind the X11 clock, every armed timer is
/// already "due" from the loop's point of view but "not yet due" from the
/// dispatcher's, so <c>RunLoop</c> takes its <c>continue</c> fast path
/// (XFlush + XPending, ~2.5 million recvmsg/s) until the dispatcher clock
/// catches up. A permanent 16 ms <c>MediaContext</c> timer therefore costs
/// gap/16 of one core: 12% at 3 ms, and a flat 100% once the gap exceeds the
/// interval. AT-SPI calls, which wait on the UI thread, run 5-15x slower.
/// </para>
/// <para>
/// This binds the dispatcher time provider to the platform clock
/// (<c>PlatformImpl.Now</c>), which is what the constructor does when it is
/// given an implementation up front. Remove once Avalonia's
/// <c>Dispatcher.ReplaceImplementation</c> refreshes the provider itself.
/// </para>
/// </remarks>
internal static class DispatcherClockFix
{
    /// <summary>Rebinds the UI dispatcher clock to the platform clock.</summary>
    /// <returns><see langword="true"/> when the field was rebound.</returns>
    public static bool Apply()
    {
        const BindingFlags Private = BindingFlags.Instance | BindingFlags.NonPublic;
        var dispatcher = Dispatcher.UIThread;
        var impl = typeof(Dispatcher).GetField("_impl", Private)?.GetValue(dispatcher);
        var now = impl?.GetType().GetProperty("Now", BindingFlags.Instance | BindingFlags.Public);
        var field = typeof(Dispatcher).GetField("_timeProvider", Private);
        if (impl is null || now is null || now.PropertyType != typeof(long)
            || field is null || field.FieldType != typeof(Func<long>))
            return false;

        var getter = now.GetMethod!.CreateDelegate<Func<long>>(impl);
        field.SetValue(dispatcher, getter);
        return true;
    }
}
