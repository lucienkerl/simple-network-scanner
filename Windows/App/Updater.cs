using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Runtime.InteropServices;

namespace NetworkScanner;

public enum UpdateState { Idle, Checking, Current, Loading, Ready, Available, Failed }

/// Looks for a new version when the app starts, downloads the setup and runs it when the app quits.
/// Nothing runs while the app is closed.
public sealed class Updater(AppModel model)
{
    public UpdateState State { get; private set; }
    public bool IsNoticeHidden;
    public static readonly string Installed = typeof(Updater).Assembly.GetName().Version!.ToString(3);
    string version = "", error = ""; string? setup;

    static readonly string Asset = $"SimpleNetworkScanner-Setup-{(RuntimeInformation.OSArchitecture == Architecture.Arm64 ? "arm64" : "x64")}.exe";
    static readonly string Folder = Path.Combine(Path.GetTempPath(), "SimpleNetworkScanner-Update");
    /// The setup always installs to this folder. A copy unpacked elsewhere must be replaced by hand.
    static bool CanInstall => AppContext.BaseDirectory.StartsWith(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", "Netzwerkscanner") + "\\", StringComparison.OrdinalIgnoreCase);
    static Uri Feed
    {
        get
        {
#if DEBUG
            if (Environment.GetEnvironmentVariable("NETWORKSCANNER_FEED") is { } text) return new(text);
#endif
            return Release.Latest;
        }
    }

    public bool IsBusy => State is UpdateState.Checking or UpdateState.Loading;
    public string Status => State switch
    {
        UpdateState.Checking => L("Checking for updates"), UpdateState.Current => L("This is the latest version."), UpdateState.Loading => L($"Downloading version {version}"),
        UpdateState.Ready => L($"Version {version} is ready and will be installed when you quit."), UpdateState.Available => L($"Version {version} is available."), UpdateState.Failed => error, _ => L("Not checked yet")
    };

    void Set(UpdateState state) { State = state; model.Notify(); }

    public async Task Check(bool byUser = false)
    {
        if (State == UpdateState.Ready) { IsNoticeHidden = false; model.Notify(); return; }
        if (IsBusy) return;
        Set(UpdateState.Checking);
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromMinutes(15) };
            http.DefaultRequestHeaders.UserAgent.ParseAdd("NetworkScanner");
            using var limit = new CancellationTokenSource(TimeSpan.FromSeconds(20));
            using var answer = await http.GetAsync(Feed, limit.Token);
            var release = answer.StatusCode == HttpStatusCode.OK ? Release.Parse(await answer.Content.ReadAsStringAsync(limit.Token)) : null;
            if (release is null) throw new InvalidDataException(L("GitHub did not provide any version information. Try again later."));
            if (!release.IsNewer(Installed)) { RemoveDownload(); Set(UpdateState.Current); return; }
            version = release.Version; IsNoticeHidden = false;
            if (!CanInstall || !release.Files.TryGetValue(Asset, out var file)) { Set(UpdateState.Available); return; }
            Set(UpdateState.Loading);
            setup = await Task.Run(() => Fetch(http, file)); Set(UpdateState.Ready);
        }
        catch (Exception e) when (e is HttpRequestException or OperationCanceledException or IOException or UnauthorizedAccessException or InvalidDataException)
        {
            // Being offline is normal for this app, so only a check by the user reports it.
            error = e.Message; Set(byUser ? UpdateState.Failed : UpdateState.Idle);
        }
    }

    static void RemoveDownload() { try { if (Directory.Exists(Folder)) Directory.Delete(Folder, true); } catch (Exception e) when (e is IOException or UnauthorizedAccessException) { } }

    static async Task<string> Fetch(HttpClient http, Release.File file)
    {
        if (Directory.Exists(Folder)) Directory.Delete(Folder, true);
        Directory.CreateDirectory(Folder);
        var path = Path.Combine(Folder, Asset);
        await using (var source = await http.GetStreamAsync(file.Url)) await using (var target = File.Create(path)) await source.CopyToAsync(target);
        if (await Release.Checksum(path) == file.Sha256) return path;
        Directory.Delete(Folder, true);
        throw new InvalidDataException(L("The downloaded update is damaged and was not installed."));
    }

    /// Call while the app quits. The setup waits until this process is gone.
    public void InstallWhenQuitting(bool restart = false)
    {
        if (setup is null) return;
        var path = setup; setup = null;
        try { Process.Start(new ProcessStartInfo(path, restart ? "/S /start" : "/S") { UseShellExecute = false, WorkingDirectory = Path.GetTempPath() }); }
        catch (System.ComponentModel.Win32Exception e) { App.Log(e); }
    }

    public void Restart() { InstallWhenQuitting(true); MainWindow.Current.Close(); }
}
