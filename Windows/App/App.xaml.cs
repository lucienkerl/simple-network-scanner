using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;

namespace NetworkScanner;

public static class Program
{
    const string Instance = @"Local\NetworkScanner-Window";
    [DllImport("user32.dll")] static extern bool AllowSetForegroundWindow(int process);

    [STAThread]
    static int Main(string[] args)
    {
        // The same program also serves as the elevated helper process for listening, then without a window.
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
#if DEBUG
        if (Environment.GetEnvironmentVariable("NETWORKSCANNER_LANGUAGE") is { Length: 2 } language) Language = language;
        if (Environment.GetEnvironmentVariable("NETWORKSCANNER_THEME") == "dark") RequestedTheme = ApplicationTheme.Dark;
#endif
        InitializeComponent();
        UnhandledException += (_, e) => { Log(e.Exception); e.Handled = true; window?.Model.Fail(e.Message, L("Unexpected Error")); };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        window = new MainWindow();
        window.Activate();
        // A second start only brings the existing window to the front.
        ThreadPool.RegisterWaitForSingleObject(signal, (_, _) => window.DispatcherQueue.TryEnqueue(window.BringToFront), null, -1, false);
    }

    public static void Log(Exception e)
    {
        try { File.AppendAllText(Path.Combine(AppModel.Folder, "error.log"), $"{DateTime.Now:s} {e}\n\n"); } catch (IOException) { }
    }
}

/// Text in XAML: {local:Tr Key='Copy'}
[Microsoft.UI.Xaml.Markup.MarkupExtensionReturnType(ReturnType = typeof(string))]
public sealed partial class Tr : Microsoft.UI.Xaml.Markup.MarkupExtension
{
    public string Key { get; set; } = "";
    protected override object ProvideValue() => L(Key);
}
