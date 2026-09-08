using Avalonia;
using System;

namespace VulcansTrace.Linux.Avalonia;

/// <summary>
/// Application entry point and Avalonia app builder.
/// </summary>
class Program
{
    // Initialization code. Don't use any Avalonia, third-party APIs or any
    // SynchronizationContext-reliant code before AppMain is called: things aren't initialized
    // yet and stuff might break.
    /// <summary>
    /// Configures and starts the Avalonia desktop lifetime.
    /// </summary>
    /// <param name="args">Command-line arguments.</param>
    [STAThread]
    public static void Main(string[] args) => BuildAvaloniaApp()
        .StartWithClassicDesktopLifetime(args);

    // Avalonia configuration, don't remove; also used by visual designer.
    /// <summary>
    /// Builds the Avalonia application builder.
    /// </summary>
    /// <returns>The configured <see cref="AppBuilder"/>.</returns>
    public static AppBuilder BuildAvaloniaApp()
        => AppBuilder.Configure<App>()
            .UsePlatformDetect()
            // Render file pickers in-process (managed chooser) instead of
            // delegating to the DBus portal: the portal chooser belongs to
            // xdg-desktop-portal's process, which the Computer-Use harness
            // cannot observe or drive.
            .With(new X11PlatformOptions { UseDBusFilePicker = false })
            // Avalonia 12.0.5 leaves the UI dispatcher on a private stopwatch
            // after the X11 platform replaces its implementation; the two
            // clocks disagree by the platform-init JIT time and the X11 loop
            // busy-spins for that long on every timer tick. See
            // DispatcherClockFix.
            .AfterPlatformServicesSetup(_ => DispatcherClockFix.Apply())
            .WithInterFont()
            .LogToTrace();
}
