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

/// Installiert die App nach %LOCALAPPDATA%\Programs. Schalter: /S = ohne Rückfragen, /uninstall = entfernen.
static class Program
{
    const string Name = "Netzwerkscanner", Key = @"Software\Microsoft\Windows\CurrentVersion\Uninstall\Netzwerkscanner";
    static readonly string Target = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs", Name);
    static readonly string Shortcut = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs), Name + ".lnk");
    static readonly string Exe = Path.Combine(Target, Name + ".exe");
    static bool HasPayload => Assembly.GetExecutingAssembly().GetManifestResourceNames().Contains("app.zip");

    [STAThread]
    static int Main(string[] args)
    {
        Application.EnableVisualStyles();
        bool silent = args.Contains("/S", StringComparer.OrdinalIgnoreCase), remove = !HasPayload || args.Contains("/uninstall", StringComparer.OrdinalIgnoreCase);
        try
        {
            if (remove) return Uninstall(silent, args.Contains("/moved"));
            if (silent) { Install(_ => { }); return 0; }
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
        foreach (var p in Process.GetProcessesByName(Name))
        {
            string path; try { path = p.MainModule.FileName; } catch (Exception) { continue; } // gehört einem anderen Benutzer
            if (!path.StartsWith(Target, StringComparison.OrdinalIgnoreCase)) continue;
            p.CloseMainWindow();
            if (!p.WaitForExit(8000)) throw new InvalidOperationException("Der Netzwerkscanner läuft noch. Beende ihn und versuche es noch einmal.");
        }
    }

    static void Install(Action<double> progress)
    {
        CloseApp();
        string fresh = Target + ".neu", old = Target + ".alt";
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
        // Erst wenn alles entpackt ist, die alte Version austauschen.
        if (Directory.Exists(Target)) Directory.Move(Target, old);
        try { Directory.Move(fresh, Target); } catch { if (Directory.Exists(old)) Directory.Move(old, Target); throw; }
        try { if (Directory.Exists(old)) Directory.Delete(old, true); } catch (Exception e) when (e is IOException || e is UnauthorizedAccessException) { }

        dynamic shell = Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
        dynamic link = shell.CreateShortcut(Shortcut);
        link.TargetPath = Exe; link.WorkingDirectory = Target; link.Description = "Findet Geräte im Netzwerk"; link.Save();
        using (var k = Registry.CurrentUser.CreateSubKey(Key))
        {
            var remover = Path.Combine(Target, "Deinstallieren.exe");
            k.SetValue("DisplayName", Name); k.SetValue("DisplayVersion", Assembly.GetExecutingAssembly().GetName().Version.ToString(3)); k.SetValue("DisplayIcon", Exe); k.SetValue("Publisher", Name);
            k.SetValue("InstallLocation", Target); k.SetValue("UninstallString", $"\"{remover}\""); k.SetValue("QuietUninstallString", $"\"{remover}\" /S");
            k.SetValue("EstimatedSize", (int)(size / 1024), RegistryValueKind.DWord); k.SetValue("NoModify", 1, RegistryValueKind.DWord); k.SetValue("NoRepair", 1, RegistryValueKind.DWord);
        }
    }

    static int Uninstall(bool silent, bool moved)
    {
        if (!moved)
        {
            if (!silent && MessageBox.Show("Netzwerkscanner entfernen? Verlauf, eigene Namen und Einstellungen bleiben erhalten.", Name, MessageBoxButtons.OKCancel, MessageBoxIcon.Question) != DialogResult.OK) return 0;
            CloseApp();
            // Ein laufendes Programm kann sich nicht selbst löschen, deshalb arbeitet eine Kopie weiter.
            var copy = Path.Combine(Path.GetTempPath(), "Netzwerkscanner-Deinstallieren.exe");
            File.Copy(Assembly.GetExecutingAssembly().Location, copy, true);
            Process.Start(new ProcessStartInfo(copy, "/uninstall /moved" + (silent ? " /S" : "")) { UseShellExecute = false, WorkingDirectory = Path.GetTempPath() });
            return 0;
        }
        for (var i = 0; Directory.Exists(Target); i++)
            try { Directory.Delete(Target, true); } catch (Exception e) when (i < 20 && (e is IOException || e is UnauthorizedAccessException)) { Thread.Sleep(300); }
        File.Delete(Shortcut);
        Registry.CurrentUser.DeleteSubKey(Key, false);
        if (!silent) MessageBox.Show("Netzwerkscanner wurde entfernt.", Name, MessageBoxButtons.OK, MessageBoxIcon.Information);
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
            var title = new Label { Text = isUpdate ? "Netzwerkscanner aktualisieren" : "Netzwerkscanner installieren", Font = new Font("Segoe UI Semibold", 15f), AutoSize = true, Location = new Point(22, 20) };
            var text = new Label { Text = isUpdate ? "Verlauf und Einstellungen bleiben erhalten." : "Wird nur für dein Benutzerkonto eingerichtet. Administratorrechte sind nicht nötig.", Location = new Point(25, 60), Size = new Size(395, 44) };
            var bar = new ProgressBar { Location = new Point(25, 108), Size = new Size(390, 6), Maximum = 1000, Visible = false };
            var ok = new Button { Text = isUpdate ? "Aktualisieren" : "Installieren", Location = new Point(295, 140), Size = new Size(120, 32), FlatStyle = FlatStyle.System };
            AcceptButton = ok; Controls.AddRange(new Control[] { title, text, bar, ok });
            var done = false; var busy = false;
            FormClosing += (_, e) => e.Cancel = busy;
            ok.Click += async (_, __) =>
            {
                if (done) { Process.Start(new ProcessStartInfo(Exe) { WorkingDirectory = Target }); Close(); return; }
                busy = true; ok.Enabled = false; bar.Visible = true; text.Text = "Wird installiert";
                try { await Task.Run(() => Install(v => BeginInvoke((Action)(() => bar.Value = (int)(v * 1000))))); title.Text = "Fertig"; text.Text = "Du findest den Netzwerkscanner im Startmenü."; ok.Text = "Starten"; done = true; }
                catch (Exception e) { text.Text = e.Message; ok.Text = "Erneut versuchen"; }
                busy = false; ok.Enabled = true; bar.Visible = false; ok.Focus();
            };
        }
    }
}
