using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Reflection;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

/// Installs the app to %LOCALAPPDATA%\Programs. Switches: /S = no prompts, /start = open the app afterwards, /uninstall = remove.
/// Folder and registry key keep the name of the first version, so that updates find it.
static class Program
{
    const string Id = "Netzwerkscanner", Key = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Netzwerkscanner";
    static readonly bool IsGerman = System.Globalization.CultureInfo.CurrentUICulture.TwoLetterISOLanguageName == "de";
    static string T(string english, string german) => IsGerman ? german : english;
    const string Name = "Simple Network Scanner";
    static readonly string Target = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", Id);
    static string Shortcut(string name) => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), name + ".lnk");
    static readonly string Exe = Path.Combine(Target, "NetworkScanner.exe");
    static bool HasPayload => Assembly.GetExecutingAssembly().GetManifestResourceNames().Contains("app.zip");

    [STAThread]
    static int Main(string[] args)
    {
        Application.EnableVisualStyles();
        bool silent = args.Contains("/S", StringComparer.OrdinalIgnoreCase), remove = !HasPayload || args.Contains("/uninstall", StringComparer.OrdinalIgnoreCase);
        try
        {
            if (remove) return Uninstall(silent, args.Contains("/moved"));
            // After a failed update the old version is still in place and opens again.
            if (silent) { try { Install(_ => { }); } finally { if (args.Contains("/start", StringComparer.OrdinalIgnoreCase) && File.Exists(Exe)) Process.Start(new ProcessStartInfo(Exe) { UseShellExecute = false, WorkingDirectory = Target }); } return 0; }
            Application.Run(new SetupForm());
            return 0;
        }
        catch (Exception e) when (e is IOException || e is UnauthorizedAccessException || e is InvalidOperationException)
        {
            if (!silent) MessageBox.Show(e.Message, Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
    }

    static void CloseApp()
    {
        foreach (var p in Process.GetProcessesByName("NetworkScanner").Concat(Process.GetProcessesByName("Netzwerkscanner")))
        {
            string path; try { path = p.MainModule.FileName; } catch (Exception) { continue; } // belongs to another user
            if (!path.StartsWith(Target, StringComparison.OrdinalIgnoreCase)) continue;
            p.CloseMainWindow();
            if (!p.WaitForExit(8000)) throw new InvalidOperationException(T("Simple Network Scanner is still running. Quit it and try again.", "Simple Network Scanner läuft noch. Beende die App und versuche es noch einmal."));
        }
    }

    static void Install(Action<double> progress)
    {
        CloseApp();
        string fresh = Target + ".new", old = Target + ".old";
        foreach (var d in new[] { fresh, old }) if (Directory.Exists(d)) Directory.Delete(d, true);
        long size = 0;
        using (var zip = new ZipArchive(Assembly.GetExecutingAssembly().GetManifestResourceStream("app.zip")))
        {
            var total = zip.Entries.Sum(e => e.Length);
            foreach (var e in zip.Entries)
            {
                var path = Path.Combine(fresh, e.FullName.Replace('/', '\\'));
                if (path.EndsWith("\\")) { Directory.CreateDirectory(path); continue; }
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                e.ExtractToFile(path);
                size += e.Length; progress((double)size / total);
            }
        }
        // Replace the old version only once everything is unpacked.
        if (Directory.Exists(Target)) Directory.Move(Target, old);
        try { Directory.Move(fresh, Target); } catch { if (Directory.Exists(old)) Directory.Move(old, Target); throw; }
        try { if (Directory.Exists(old)) Directory.Delete(old, true); } catch (Exception e) when (e is IOException || e is UnauthorizedAccessException) { }

        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        RemoveShortcuts();
        dynamic link = shell.CreateShortcut(Shortcut(Name));
        link.TargetPath = Exe; link.WorkingDirectory = Target; link.Description = T("Finds devices on the network", "Findet Geräte im Netzwerk"); link.Save();
        using (var k = Registry.CurrentUser.CreateSubKey(Key))
        {
            var remover = Path.Combine(Target, "Uninstall.exe");
            k.SetValue("DisplayName", Name); k.SetValue("DisplayVersion", Assembly.GetExecutingAssembly().GetName().Version.ToString(3)); k.SetValue("DisplayIcon", Exe); k.SetValue("Publisher", Name);
            k.SetValue("InstallLocation", Target); k.SetValue("UninstallString", $"\"{remover}\""); k.SetValue("QuietUninstallString", $"\"{remover}\" /S");
            k.SetValue("EstimatedSize", (int)(size / 1024), RegistryValueKind.DWord); k.SetValue("NoModify", 1, RegistryValueKind.DWord); k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        }
    }

    /// The first version used the German name.
    static void RemoveShortcuts() { File.Delete(Shortcut(Name)); File.Delete(Shortcut("Netzwerkscanner")); }

    static int Uninstall(bool silent, bool moved)
    {
        if (!moved)
        {
            if (!silent && MessageBox.Show(T("Remove Simple Network Scanner? History, your own names and settings are kept.", "Simple Network Scanner entfernen? Verlauf, eigene Namen und Einstellungen bleiben erhalten."), Name, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return 0;
            CloseApp();
            // A running program cannot delete itself, so a copy takes over.
            var copy = Path.Combine(Path.GetTempPath(), "NetworkScanner-Uninstall.exe");
            File.Copy(Assembly.GetExecutingAssembly().Location, copy, true);
            Process.Start(new ProcessStartInfo(copy, "/uninstall /moved" + (silent ? " /S" : "")) { UseShellExecute = false, WorkingDirectory = Path.GetTempPath() });
            return 0;
        }
        for (var i = 0; Directory.Exists(Target); i++)
            try { Directory.Delete(Target, true); } catch (Exception e) when (i < 20 && (e is IOException || e is UnauthorizedAccessException)) { Thread.Sleep(300); }
        RemoveShortcuts();
        Registry.CurrentUser.DeleteSubKey(Key, false);
        if (!silent) MessageBox.Show(T("Simple Network Scanner has been removed.", "Simple Network Scanner wurde entfernt."), Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
        Process.Start(new ProcessStartInfo("cmd.exe", $"/c ping -n 3 127.0.0.1 >nul & del \"{Assembly.GetExecutingAssembly().Location}\"") { UseShellExecute = false, CreateNoWindow = true });
        return 0;
    }

    sealed class SetupForm : Form
    {
        public SetupForm()
        {
            var isUpdate = File.Exists(Exe);
            AutoScaleMode = AutoScaleMode.Dpi; AutoScaleDimensions = new SizeF(96, 96);
            Font = new Font("Segoe UI", 9.75f); BackColor = Color.White; Text = Name; Icon = Icon.ExtractAssociatedIcon(Assembly.GetExecutingAssembly().Location);
            FormBorderStyle = FormBorderStyle.FixedDialog; MaximizeBox = MinimizeBox = false; StartPosition = FormStartPosition.CenterScreen; ClientSize = new Size(440, 190);
            var title = new Label { Text = isUpdate ? T("Update Simple Network Scanner", "Simple Network Scanner aktualisieren") : T("Install Simple Network Scanner", "Simple Network Scanner installieren"), Font = new Font("Segoe UI Semibold", 15f), AutoSize = true, Location = new Point(22, 20) };
            var text = new Label { Text = isUpdate ? T("History and settings are kept.", "Verlauf und Einstellungen bleiben erhalten.") : T("Installs only for your user account. Administrator rights are not required.", "Wird nur für dein Benutzerkonto eingerichtet. Administratorrechte sind nicht nötig."), Location = new Point(25, 60), Size = new Size(395, 44) };
            var bar = new ProgressBar { Location = new Point(25, 108), Size = new Size(390, 6), Maximum = 1000, Visible = false };
            var ok = new Button { Text = isUpdate ? T("Update", "Aktualisieren") : T("Install", "Installieren"), Location = new Point(295, 140), Size = new Size(120, 32), FlatStyle = FlatStyle.System };
            AcceptButton = ok; Controls.AddRange(new Control[] { title, text, bar, ok });
            var done = false; var busy = false;
            FormClosing += (_, e) => e.Cancel = busy;
            ok.Click += async (_, __) =>
            {
                if (done) { Process.Start(new ProcessStartInfo(Exe) { WorkingDirectory = Target }); Close(); return; }
                busy = true; ok.Enabled = false; bar.Visible = true; text.Text = T("Installing", "Wird installiert");
                try { await Task.Run(() => Install(v => BeginInvoke((Action)(() => bar.Value = (int)(v * 1000))))); title.Text = T("Done", "Fertig"); text.Text = T("You can find Simple Network Scanner in the Start menu.", "Du findest Simple Network Scanner im Startmenü."); ok.Text = T("Open", "Starten"); done = true; }
                catch (Exception e) { text.Text = e.Message; ok.Text = T("Try Again", "Erneut versuchen"); }
                busy = false; ok.Enabled = true; bar.Visible = false; ok.Focus();
            };
        }
    }
}
