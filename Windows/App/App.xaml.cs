using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;

namespace Netzwerkscanner;

public static class Program
{
    const string Instance = @"Local\Netzwerkscanner-Fenster";
    [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int process);

    [STAThread]
    static int Main(string[] args)
    {
        // Derselbe Programmcode dient mit Administratorrechten als Hilfsprozess zum Mithören, dann ohne Fenster.
        if (args is [PacketListener.Argument, var pipe]) return PacketListener.Serve(pipe);
        using var signal = new EventWaitHandle(false, EventResetMode.AutoReset, Instance, out var isFirst);
        if (!isFirst) { AllowSetForegroundWindow(-1); signal.Set(); return 0; }
        WinRT.ComWrappersSupport.InitializeComWrappers();
        Application.Start(start =>
        {
            SynchronizationContext.SetSynchronizationContext(new DispatcherQueueSynchronizationContext(DispatcherQueue.GetForCurrentThread()));
            _ = new App(signal);
        });
        return 0;
    }
}

public partial class App : Application
{
    readonly EventWaitHandle signal;
    MainWindow? window;

    public App(EventWaitHandle signal)
    {
        this.signal = signal;
        InitializeComponent();
#if DEBUG
        if (Environment.GetEnvironmentVariable("NETZWERKSCANNER_DESIGN") == "dunkel") RequestedTheme = ApplicationTheme.Dark;
#endif
        UnhandledException += (_, e) => { Log(e.Exception); e.Handled = true; window?.Model.Fail(e.Message, "Unerwarteter Fehler"); };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        window = new MainWindow();
        window.Activate();
        // Ein zweiter Start holt nur das vorhandene Fenster nach vorn.
        ThreadPool.RegisterWaitForSingleObject(signal, (_, _) => window.DispatcherQueue.TryEnqueue(window.BringToFront), null, -1, false);
    }

    public static void Log(Exception e)
    {
        try { File.AppendAllText(Path.Combine(AppModel.Folder, "fehler.log"), $"{DateTime.Now:s} {e}\n\n"); } catch (IOException) { }
    }
}
