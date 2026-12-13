using System.Diagnostics;
using System.Security.Principal;
using System.Text;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using TpmPcrChecker.Core;

namespace TpmPcrChecker.Gui;

public partial class MainWindow : Window
{
    private static readonly Color PassColor = Color.FromRgb(74, 222, 128);
    private static readonly Color WarnColor = Color.FromRgb(251, 191, 36);
    private static readonly Color FailColor = Color.FromRgb(248, 113, 113);
    private static readonly Color MutedColor = Color.FromRgb(138, 146, 166);

    private static readonly Brush PassBrush = Freeze(new SolidColorBrush(PassColor));
    private static readonly Brush WarnBrush = Freeze(new SolidColorBrush(WarnColor));
    private static readonly Brush FailBrush = Freeze(new SolidColorBrush(FailColor));
    private static readonly Brush MutedBrush = Freeze(new SolidColorBrush(MutedColor));
    private static readonly Brush PrimaryBrush = Freeze(new SolidColorBrush(Color.FromRgb(238, 240, 245)));
    private static readonly Brush DimBrush = Freeze(new SolidColorBrush(Color.FromRgb(85, 93, 112)));
    private static readonly Brush ActiveDigestBrush = Freeze(new SolidColorBrush(Color.FromRgb(168, 176, 194)));

    private static readonly Brush MatchPillBg = Freeze(new SolidColorBrush(Color.FromRgb(16, 40, 28)));
    private static readonly Brush MatchPillBorder = Freeze(new SolidColorBrush(Color.FromRgb(30, 74, 50)));
    private static readonly Brush MismatchPillBg = Freeze(new SolidColorBrush(Color.FromRgb(48, 20, 24)));
    private static readonly Brush MismatchPillBorder = Freeze(new SolidColorBrush(Color.FromRgb(94, 34, 42)));

    private static readonly Brush NormalRowBg = Freeze(new SolidColorBrush(Color.FromRgb(20, 22, 29)));
    private static readonly Brush AltRowBg = Freeze(new SolidColorBrush(Color.FromRgb(22, 24, 32)));
    private static readonly Brush MismatchRowBg = Freeze(new SolidColorBrush(Color.FromRgb(36, 19, 22)));

    private AttestationCheckReport? _lastReport;
    private int _toastVersion;

    public MainWindow()
    {
        InitializeComponent();
        AdminButton.Visibility = IsAdministrator() ? Visibility.Collapsed : Visibility.Visible;
        SizeChanged += (_, _) => UpdateOuterClip();
        Loaded += async (_, _) =>
        {
            UpdateOuterClip();
            await RunCheckAsync();
        };
    }

    private void UpdateOuterClip()
    {
        if (WindowState == WindowState.Maximized)
        {
            OuterFrame.CornerRadius = new CornerRadius(0);
            OuterFrame.BorderThickness = new Thickness(0);
            OuterFrame.Clip = null;
        }
        else
        {
            OuterFrame.CornerRadius = new CornerRadius(14);
            OuterFrame.BorderThickness = new Thickness(1);
            OuterFrame.Clip = new RectangleGeometry(new Rect(0, 0, ActualWidth, ActualHeight), 14, 14);
        }
    }

    private async Task RunCheckAsync()
    {
        RecheckButton.IsEnabled = false;
        SetStatusTheme(MutedColor, MutedBrush);
        VerdictTitle.Text = "Checking TPM PCR state...";
        VerdictDetail.Text = "Reading hardware TPM registers and replaying Windows TCG Measured Boot log.";
        CounterValue.Text = "--";

        var report = await Task.Run(TpmAttestationChecker.RunCheck);
        _lastReport = report;
        ApplyReport(report);
        RecheckButton.IsEnabled = true;
    }

    private void ApplyReport(AttestationCheckReport report)
    {
        (Color c, Brush b) = report.Verdict switch
        {
            CheckVerdict.Pass => (PassColor, PassBrush),
            CheckVerdict.Warning => (WarnColor, WarnBrush),
            _ => (FailColor, FailBrush)
        };

        SetStatusTheme(c, b);
        VerdictTitle.Text = report.Headline;
        VerdictDetail.Text = report.Explanation;

        ChipsPanel.Children.Clear();
        if (report.Environment.TpmPresent)
        {
            AddChip($"TPM {report.Environment.TpmVersion}.0 · {report.Environment.ManufacturerId} {report.Environment.FirmwareVersion}", PrimaryBrush, b);
            TitleBankTag.Text = $"{report.Environment.ManufacturerId} TPM 2.0";
        }
        else
        {
            AddChip("TPM unavailable", FailBrush, FailBrush);
            TitleBankTag.Text = "NO TPM";
        }

        AddChip($"Boot: {report.Environment.FirmwareBootMode}", report.Environment.FirmwareBootMode == "UEFI" ? PrimaryBrush : WarnBrush, report.Environment.FirmwareBootMode == "UEFI" ? PassBrush : WarnBrush);

        string sbText = report.Environment.SecureBootEnabled switch
        {
            true => "Secure Boot: On",
            false => "Secure Boot: Off",
            null => "Secure Boot: Unknown"
        };
        Brush sbDot = report.Environment.SecureBootEnabled == true ? PassBrush : WarnBrush;
        AddChip(sbText, report.Environment.SecureBootEnabled == true ? PrimaryBrush : WarnBrush, sbDot);
        AddChip($"{report.Environment.TcgEventCount} TCG events", MutedBrush, null);

        BankCombo.Items.Clear();
        foreach (var bank in report.Banks)
            BankCombo.Items.Add(bank.AlgorithmName);
        BankSelectorPanel.Visibility = report.Banks.Count > 1 ? Visibility.Visible : Visibility.Collapsed;
        if (BankCombo.Items.Count > 0)
            BankCombo.SelectedIndex = 0;

        PopulateList();
    }

    private void SetStatusTheme(Color color, Brush brush)
    {
        ShieldOutline.Stroke = brush;
        ShieldOutline.Fill = Freeze(new SolidColorBrush(Color.FromArgb(44, color.R, color.G, color.B)));
        ShieldDot.Fill = brush;
        HeroAccentStripe.Background = brush;
        VerdictTitle.Foreground = brush;
        CounterValue.Foreground = brush;
        GlowColorStop.Color = Color.FromArgb(36, color.R, color.G, color.B);
    }

    private void AddChip(string text, Brush textBrush, Brush? dotBrush)
    {
        var sp = new StackPanel { Orientation = Orientation.Horizontal };
        if (dotBrush is not null)
        {
            sp.Children.Add(new System.Windows.Shapes.Ellipse
            {
                Width = 6,
                Height = 6,
                Fill = dotBrush,
                Margin = new Thickness(0, 0, 6, 0),
                VerticalAlignment = VerticalAlignment.Center
            });
        }
        sp.Children.Add(new TextBlock
        {
            Text = text,
            FontFamily = (FontFamily)FindResource("MonoFont"),
            FontSize = 10.5,
            Foreground = textBrush,
            VerticalAlignment = VerticalAlignment.Center
        });

        ChipsPanel.Children.Add(new Border
        {
            Background = (Brush)FindResource("BgSurfaceBrush"),
            BorderBrush = (Brush)FindResource("BorderSubtleBrush"),
            BorderThickness = new Thickness(1),
            CornerRadius = new CornerRadius(6),
            Padding = new Thickness(9, 4, 9, 4),
            Margin = new Thickness(0, 0, 6, 0),
            Child = sp
        });
    }

    private void PopulateList()
    {
        if (_lastReport is null || _lastReport.Banks.Count == 0)
        {
            PcrList.ItemsSource = null;
            return;
        }

        int idx = Math.Clamp(BankCombo.SelectedIndex, 0, _lastReport.Banks.Count - 1);
        var bank = _lastReport.Banks[idx];

        CounterValue.Text = $"{bank.MismatchCount}/{bank.Rows.Count}";
        CounterCaption.Text = bank.MismatchCount == 1 ? "MISMATCH" : "MISMATCHES";

        var items = new List<PcrRowView>(bank.Rows.Count);
        for (int i = 0; i < bank.Rows.Count; i++)
        {
            var r = bank.Rows[i];
            bool isZeroOrEmpty = r.ReplayedHex.All(c => c == '0' || c == 'f');

            Brush rowBg = !r.Matches ? MismatchRowBg : (i % 2 == 1 ? AltRowBg : NormalRowBg);
            Brush digestColor = !r.Matches ? PrimaryBrush : (isZeroOrEmpty ? DimBrush : ActiveDigestBrush);
            Brush hwDigestColor = !r.Matches ? FailBrush : digestColor;

            items.Add(new PcrRowView(
                $"PCR[{r.Index:D2}]",
                r.Matches ? "MATCH" : "MISMATCH",
                r.EventCount.ToString(),
                r.Purpose,
                r.ReplayedHex,
                r.HardwareHex,
                rowBg,
                r.Matches ? MatchPillBg : MismatchPillBg,
                r.Matches ? MatchPillBorder : MismatchPillBorder,
                r.Matches ? PassBrush : FailBrush,
                r.EventCount > 0 ? PrimaryBrush : DimBrush,
                digestColor,
                hwDigestColor));
        }

        PcrList.ItemsSource = items;
    }

    private void PcrRow_MouseLeftButtonUp(object sender, MouseButtonEventArgs e)
    {
        if (sender is FrameworkElement { DataContext: PcrRowView row })
        {
            string text = $"{row.PcrLabel} ({row.StatusText}) - {row.Purpose}\r\nLog: {row.ReplayedHex}\r\nTPM: {row.HardwareHex}";
            Clipboard.SetText(text);
            _ = ShowToastAsync($"Copied {row.PcrLabel}");
        }
    }

    private async void RecheckButton_Click(object sender, RoutedEventArgs e) => await RunCheckAsync();

    private void CopyButton_Click(object sender, RoutedEventArgs e)
    {
        if (_lastReport is null)
            return;

        var r = _lastReport;
        var sb = new StringBuilder();
        sb.AppendLine($"TPM PCR Attestation Check ({r.CheckedAt:yyyy-MM-dd HH:mm:ss})");
        sb.AppendLine($"Verdict: {r.Verdict} - {r.Headline}");
        sb.AppendLine($"Details: {r.Explanation}");
        sb.AppendLine($"TPM: v{r.Environment.TpmVersion}.0 ({r.Environment.ManufacturerId} {r.Environment.FirmwareVersion})");
        sb.AppendLine($"Boot Mode: {r.Environment.FirmwareBootMode} | Secure Boot: {r.Environment.SecureBootEnabled}");
        sb.AppendLine($"TCG Log: {r.Environment.TcgLogSource} ({r.Environment.TcgLogBytes} bytes, {r.Environment.TcgEventCount} events)");

        foreach (var bank in r.Banks)
        {
            sb.AppendLine();
            sb.AppendLine($"[{bank.AlgorithmName}] Mismatches: {bank.MismatchCount}");
            foreach (var row in bank.Rows)
            {
                sb.AppendLine($"  PCR[{row.Index:D2}] {(row.Matches ? "MATCH   " : "MISMATCH")} (ev={row.EventCount}) {row.Purpose}");
                if (!row.Matches)
                {
                    sb.AppendLine($"    Log: {row.ReplayedHex}");
                    sb.AppendLine($"    TPM: {row.HardwareHex}");
                }
            }
        }

        Clipboard.SetText(sb.ToString());
        _ = ShowToastAsync("Copied report");
    }

    private async Task ShowToastAsync(string message)
    {
        int version = ++_toastVersion;
        ToastText.Text = message;
        ToastBadge.Visibility = Visibility.Visible;
        await Task.Delay(1800);
        if (_toastVersion == version)
            ToastBadge.Visibility = Visibility.Collapsed;
    }

    private async void Window_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.F5 || (e.Key == Key.R && (Keyboard.Modifiers & ModifierKeys.Control) != 0))
        {
            e.Handled = true;
            await RunCheckAsync();
        }
    }

    private void BankCombo_SelectionChanged(object sender, SelectionChangedEventArgs e) => PopulateList();
    private void MinimizeButton_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;
    private void MaximizeButton_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;
    private void CloseButton_Click(object sender, RoutedEventArgs e) => Close();

    private void AdminButton_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            string? exe = Environment.ProcessPath;
            if (string.IsNullOrEmpty(exe))
                return;
            Process.Start(new ProcessStartInfo(exe)
            {
                UseShellExecute = true,
                Verb = "runas"
            });
            Application.Current.Shutdown();
        }
        catch
        {
        }
    }

    private static bool IsAdministrator()
    {
        using var id = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private static T Freeze<T>(T freezable) where T : Freezable
    {
        freezable.Freeze();
        return freezable;
    }

    private sealed record PcrRowView(
        string PcrLabel,
        string StatusText,
        string EventCount,
        string Purpose,
        string ReplayedHex,
        string HardwareHex,
        Brush RowBackground,
        Brush PillBackground,
        Brush PillBorder,
        Brush StatusColor,
        Brush EventsColor,
        Brush DigestColor,
        Brush HardwareDigestColor);
}
