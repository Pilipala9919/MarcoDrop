using System.Windows;
using System.Windows.Input;
using System.Windows.Media.Animation;
using MarcoDrop.Protocol;

namespace MarcoDrop.Desktop;

/// <summary>
/// Incoming request, presented like a system notification: it slides in
/// above the notification area and asks for one decision.
/// </summary>
public partial class OfferWindow : Window
{
    private bool docked = true;
    internal bool Accepted { get; private set; }

    internal OfferWindow(TransferOffer offer, string folder)
    {
        InitializeComponent();
        Backdrop.Attach(this);
        var name = DisplayText.Plain(offer.SenderName);
        if (string.IsNullOrWhiteSpace(name)) name = "未具名设备";
        int count = offer.FileNames.Count;
        SenderLabel.Text = $"“{name}”想与你共享 {count} 个项目";
        OfferedFiles.ItemsSource = offer.FileNames.Select(DisplayText.Plain).ToList();
        Destination.Text = "保存到 " + folder;
        Destination.ToolTip = folder;
        PeerValue.Text = offer.PeerFingerprint;
        PeerDetails.Visibility = string.IsNullOrEmpty(offer.PeerFingerprint) ? Visibility.Collapsed : Visibility.Visible;
        Loaded += (_, _) =>
        {
            PlaceInCorner();
            Motion.To(Body, OpacityProperty, 1, 260, from: 0);
            Motion.To(this, LeftProperty, Left, 460, from: Left + 36,
                ease: new BackEase { EasingMode = EasingMode.EaseOut, Amplitude = 0.25 },
                completed: () => BeginAnimation(LeftProperty, null));
            Activate();
            AcceptOffer.Focus();
        };
        SizeChanged += (_, _) => { if (docked) PlaceInCorner(); };
        PreviewKeyDown += (_, args) =>
        {
            if (args.Key != Key.Escape) return;
            args.Handled = true;
            Close();
        };
    }

    private void PlaceInCorner()
    {
        var work = SystemParameters.WorkArea;
        Left = Math.Max(work.Left, work.Right - ActualWidth - 12);
        Top = Math.Max(work.Top, work.Bottom - ActualHeight - 12);
    }

    private void OnHeaderMouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ButtonState != MouseButtonState.Pressed || e.ClickCount != 1) return;
        BeginAnimation(LeftProperty, null);
        docked = false;
        DragMove();
    }

    private void OnAccept(object sender, RoutedEventArgs e)
    {
        Accepted = true;
        Close();
    }

    private void OnDecline(object sender, RoutedEventArgs e) => Close();
}
