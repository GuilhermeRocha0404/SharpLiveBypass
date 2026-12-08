using System.ComponentModel;
using System.Windows;
using SharpLiveBypass.App.ViewModels;
using SharpLiveBypass.App.Views;

namespace SharpLiveBypass.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _initialized;
    private bool _allowExit;
    private bool _shutdownInProgress;

    public MainWindow()
        : this(startHidden: false)
    {
    }

    public MainWindow(bool startHidden)
    {
        InitializeComponent();
        _viewModel = new MainViewModel
        {
            CaptchaPromptHandler = (url, paths) => ProtonCaptchaWindow.ShowCaptcha(this, url, paths),
            ShowWindowRequested = BringToForeground,
            ExitApplicationRequested = () => _ = RequestExplicitExitAsync()
        };
        DataContext = _viewModel;
        Closing += OnClosing;

        if (startHidden)
        {
            // Ensure the tray icon is registered with the Windows shell even before Show() is ever called.
            TrayIcon.ForceCreate(enablesEfficiencyMode: false);
        }
    }

    public void BeginInitialize(bool startedHidden)
    {
        if (_initialized)
        {
            return;
        }

        _initialized = true;
        _ = _viewModel.InitializeAsync(startedHidden);
    }

    public void BringToForeground()
    {
        if (!IsVisible)
        {
            Show();
        }

        if (WindowState == WindowState.Minimized)
        {
            WindowState = WindowState.Normal;
        }

        Activate();
        Topmost = true;
        Topmost = false;
        Focus();
    }

    public async Task RequestExplicitExitAsync()
    {
        if (_shutdownInProgress)
        {
            return;
        }

        _shutdownInProgress = true;
        _allowExit = true;

        try
        {
            await _viewModel.DisposeAsync();
        }
        finally
        {
            TrayIcon.Dispose();
            Close();
            Application.Current?.Shutdown();
        }
    }

    public void ShutdownForSessionEnding()
    {
        if (_shutdownInProgress)
        {
            return;
        }

        _shutdownInProgress = true;
        _allowExit = true;

        try
        {
            _viewModel.DisposeAsync().AsTask().Wait(TimeSpan.FromSeconds(4));
        }
        catch
        {
            // Best-effort teardown during Windows logoff/shutdown.
        }
        finally
        {
            TrayIcon.Dispose();
        }
    }

    private async void ProtonLoginButton_Click(object sender, RoutedEventArgs e)
    {
        var password = ProtonPasswordBox.Password;
        ProtonPasswordBox.Clear();
        await _viewModel.LoginProtonAsync(password);
    }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_allowExit)
        {
            return;
        }

        if (_viewModel.MinimizeToTrayOnClose)
        {
            e.Cancel = true;
            Hide();
            return;
        }

        e.Cancel = true;
        await RequestExplicitExitAsync();
    }

    private void Window_DragOver(object sender, DragEventArgs e)
    {
        e.Effects = e.Data.GetDataPresent(DataFormats.FileDrop)
            ? DragDropEffects.Copy
            : DragDropEffects.None;
        e.Handled = true;
    }

    private async void Window_Drop(object sender, DragEventArgs e)
    {
        if (!e.Data.GetDataPresent(DataFormats.FileDrop))
        {
            return;
        }

        if (e.Data.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
        {
            await _viewModel.ImportConfigFileAsync(files[0]);
        }
    }
}
