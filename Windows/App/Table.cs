using System.Collections.ObjectModel;
using System.ComponentModel;
using Microsoft.UI.Input;
using Microsoft.UI.Text;
using Microsoft.UI.Xaml.Automation;
using Microsoft.UI.Xaml.Input;
using Microsoft.UI.Xaml.Media;

namespace Netzwerkscanner;

/// Spaltenbreiten, von Kopfzeile und Zeilen gemeinsam benutzt. Die letzte Spalte füllt den Rest.
/// Wird es eng, geben Hersteller und Name Platz ab, dann verschwinden MAC-Adresse und Hersteller.
public sealed class Columns(params double[] widths) : INotifyPropertyChanged
{
    const double Last = 150;
    readonly double[] shown = [.. widths];
    double available = double.MaxValue;
    public event PropertyChangedEventHandler? PropertyChanged;
    public GridLength C0 => new(shown[0]); public GridLength C1 => new(shown[1]); public GridLength C2 => new(shown[2]); public GridLength C3 => new(shown[3]);
    public GridLength At(int i) => new(shown[i]);
    public void Drag(int i, double by) { widths[i] = Math.Clamp(shown[i] + by, 70, 600); Update(); }
    public void Fit(double width) { available = width; Update(); }

    void Update()
    {
        var next = widths.ToArray(); var missing = next.Sum() + Last - available;
        foreach (var (i, least) in new[] { (2, 100.0), (0, 170.0), (3, 0.0), (2, 0.0) })
        {
            if (missing <= 0) break;
            // Eine halbe Spalte nützt nichts, dann lieber ganz ausblenden.
            var give = least == 0 ? next[i] : Math.Min(missing, Math.Max(0, next[i] - least)); next[i] -= give; missing -= give;
        }
        if (next.SequenceEqual(shown)) return;
        next.CopyTo(shown, 0);
        PropertyChanged?.Invoke(this, new(null));
    }
}

public static class Glyph
{
    public static string For(Category c) => c switch
    {
        Category.Esp => "\uE950", Category.Modbus => "\uEC4A", Category.Computer => "\uE977", Category.Phone => "\uE8EA",
        Category.Camera => "\uE714", Category.Printer => "\uE749", Category.Network => "\uE968", _ => "\uE7B8"
    };
    public static string For(Device? d) => For(d?.Categories.FirstOrDefault(Category.Other) ?? Category.Other);
}

/// Schmaler Griff zum Ziehen mit passendem Mauszeiger.
public sealed partial class Grip : UserControl
{
    double last;
    public event Action<double>? Dragged;
    public Grip()
    {
        Width = 9; IsTabStop = false;
        Content = new Border { Background = new SolidColorBrush(Microsoft.UI.Colors.Transparent), Child = new Border { Width = 1, Margin = new(0, 8, 0, 8), HorizontalAlignment = HorizontalAlignment.Center, Background = (Brush)Application.Current.Resources["DividerStrokeColorDefaultBrush"] } };
        ProtectedCursor = InputSystemCursor.Create(InputSystemCursorShape.SizeWestEast);
        PointerPressed += (_, e) => { last = e.GetCurrentPoint(null).Position.X; CapturePointer(e.Pointer); e.Handled = true; };
        PointerMoved += (_, e) => { if (PointerCaptures is not { Count: > 0 }) return; var x = e.GetCurrentPoint(null).Position.X; Dragged?.Invoke(x - last); last = x; };
        PointerReleased += (_, e) => ReleasePointerCapture(e.Pointer);
    }
}

/// Kopfzeile mit Sortierung und ziehbaren Spalten.
public sealed partial class TableHeader : Grid
{
    FrameworkElement? frame;
    readonly List<(Button Button, string Title, FontIcon Arrow)> buttons = [];
    public void Setup(Columns columns, string[] titles, Action<int> sort)
    {
        Height = 34; Padding = new(16, 0, 12, 0);
        for (var i = 0; i < titles.Length; i++)
        {
            var column = new ColumnDefinition { Width = i < titles.Length - 1 ? columns.At(i) : new(1, GridUnitType.Star) }; var index = i;
            ColumnDefinitions.Add(column);
            var arrow = new FontIcon { FontSize = 9, Margin = new(6, 2, 0, 0) };
            var button = new Button
            {
                Style = (Style)Application.Current.Resources["IconButton"], HorizontalAlignment = HorizontalAlignment.Stretch, HorizontalContentAlignment = HorizontalAlignment.Left, Padding = new(8, 0, 4, 0), Margin = new(-8, 2, 9, 2), MinHeight = 28,
                Content = new StackPanel { Orientation = Orientation.Horizontal, Children = { new TextBlock { Text = titles[i], Style = (Style)Application.Current.Resources["SecondaryCaption"] }, arrow } }
            };
            button.Click += (_, _) => sort(index);
            SetColumn(button, i); Children.Add(button); buttons.Add((button, titles[i], arrow));
            if (i == titles.Length - 1) break;
            var grip = new Grip { HorizontalAlignment = HorizontalAlignment.Right };
            grip.Dragged += d => columns.Drag(index, d);
            SetColumn(grip, i); Children.Add(grip);
        }
        columns.PropertyChanged += (_, _) => { for (var i = 0; i < titles.Length - 1; i++) { ColumnDefinitions[i].Width = columns.At(i); var on = columns.At(i).Value > 0 ? Visibility.Visible : Visibility.Collapsed; foreach (var c in Children.OfType<FrameworkElement>().Where(c => GetColumn(c) == i)) c.Visibility = on; } };
        // Die Breite des Rahmens zählt: Die Kopfzeile selbst wächst mit ihren Spalten.
        Loaded += (_, _) =>
        {
            if (frame != null || Parent is not FrameworkElement parent) return;
            frame = parent; frame.SizeChanged += (_, _) => Fit(); Fit();
        };
        void Fit() => columns.Fit(frame!.ActualWidth - Padding.Left - Padding.Right - 20);
    }
    public void ShowSort(int column, bool descending)
    {
        for (var i = 0; i < buttons.Count; i++)
        {
            var (button, title, arrow) = buttons[i];
            arrow.Glyph = i != column ? "" : descending ? "\uE70D" : "\uE70E";
            AutomationProperties.SetName(button, title + (i != column ? "" : descending ? ", absteigend sortiert" : ", aufsteigend sortiert"));
        }
    }
}

public sealed class Row(Columns columns) : INotifyPropertyChanged
{
    AppModel.Item item = null!;
    public event PropertyChangedEventHandler? PropertyChanged;
    public AppModel.Item Item { get => item; set { if (item == value) return; item = value; PropertyChanged?.Invoke(this, new(null)); } }
    public Columns Cols => columns;
    public Device Device => item.Device;
    public string Icon => Glyph.For(Device);
    public string Name => item.Name;
    public string Kind => Device.Kind;
    public string Ip => Device.Ip.ToString();
    public string Vendor => item.Vendor;
    public double VendorOpacity => Device.Vendor is null ? 0.65 : 1;
    public string Mac => Device.Mac ?? "";
    public string Services => item.Services;
    public string Note => item.Note ?? "";
    public Visibility NoteVisible => item.Note is null ? Visibility.Collapsed : Visibility.Visible;
    public Visibility NewVisible => item.IsNew ? Visibility.Visible : Visibility.Collapsed;
    public Windows.UI.Text.FontWeight Weight => item.IsNew ? FontWeights.SemiBold : FontWeights.Normal;
    /// Vorlesetext der Zeile
    public override string ToString() => string.Join(", ", new[] { item.IsNew ? "Neu" : "", Name, Ip, Kind, Vendor, Services }.Where(t => t.Length > 0));
}

public sealed class Group<T>(string title, IEnumerable<T> items) : ObservableCollection<T>(items) { public string Title => title; public override string ToString() => title; }

public sealed class MissingRow(Columns columns, ScanHistory.Missing item)
{
    public Columns Cols => columns;
    public ScanHistory.Missing Item => item;
    public string Name => item.Name;
    public string Ip => item.Ip.ToString();
    public string Vendor => item.Vendor ?? "";
    public string Mac => item.Mac ?? "";
    public string LastSeen => item.LastSeen.ToString("g");
    public string Note => item.Note ?? "";
    public Visibility NoteVisible => item.Note is null ? Visibility.Collapsed : Visibility.Visible;
    public override string ToString() => $"{Name}, zuletzt {Ip}, {LastSeen}";
}

static class Lists
{
    /// Gleicht die sichtbare Liste an, ohne sie neu aufzubauen. So bleiben Bildlauf und Tastaturfokus erhalten.
    public static bool Sync<T>(ObservableCollection<T> target, IReadOnlyList<T> wanted) where T : class
    {
        var changed = false; var keep = wanted.ToHashSet(ReferenceEqualityComparer.Instance);
        for (var i = target.Count - 1; i >= 0; i--) if (!keep.Contains(target[i])) { target.RemoveAt(i); changed = true; }
        for (var i = 0; i < wanted.Count; i++)
        {
            if (i < target.Count && ReferenceEquals(target[i], wanted[i])) continue;
            var old = target.IndexOf(wanted[i]);
            if (old >= 0) target.Move(old, i); else target.Insert(i, wanted[i]);
            changed = true;
        }
        return changed;
    }

    /// Rechtsklick wählt die Zeile aus, falls sie es noch nicht ist, wie im Explorer.
    public static void SelectOnRightClick(ListView list) => list.RightTapped += (_, e) =>
    {
        if ((e.OriginalSource as FrameworkElement)?.DataContext is { } item && list.Items.Contains(item) && !list.SelectedItems.Contains(item)) { list.SelectedItems.Clear(); list.SelectedItems.Add(item); }
    };

    public static MenuFlyoutItem Add(this MenuFlyout menu, string text, string? glyph, Action work, bool enabled = true, string? keys = null)
    {
        var item = new MenuFlyoutItem { Text = text, IsEnabled = enabled };
        if (glyph is not null) item.Icon = new FontIcon { Glyph = glyph };
        if (keys is not null) item.KeyboardAcceleratorTextOverride = keys;
        item.Click += (_, _) => work();
        menu.Items.Add(item);
        return item;
    }
}
