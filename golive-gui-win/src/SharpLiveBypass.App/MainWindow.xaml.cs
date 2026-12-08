using System.ComponentModel;
using System.Windows;
using SharpLiveBypass.App.ViewModels;
using SharpLiveBypass.App.Views;

namespace SharpLiveBypass.App;

public partial class MainWindow : Window
{
    private readonly MainViewModel _viewModel;
    private bool _shutdownCompleted;

    public MainWindow()
    {
        InitializeComponent();
        _viewModel = new MainViewModel
        {
            CaptchaPromptHandler = (url, paths) => ProtonCaptchaWindow.ShowCaptcha(this, url, paths)
        };
        DataContext = _viewModel;
        Loaded += OnLoaded;
        Closing += OnClosing;
    }

    private async void OnLoaded(object sender, RoutedEventArgs e)
    {
        await _viewModel.InitializeAsync();
    }

    private async void ProtonLoginButton_Click(object sender, RoutedEventArgs e)
    {
        var password = ProtonPasswordBox.Password;
        ProtonPasswordBox.Clear();
        await _viewModel.LoginProtonAsync(password);
    }

    private async void OnClosing(object? sender, CancelEventArgs e)
    {
        if (_shutdownCompleted || !_viewModel.IsTunnelActive)
        {
            return;
        }

        // Prevent leaving an orphaned tunnel when the user closes the window.
        e.Cancel = true;
        await _viewModel.DisposeAsync();
        _shutdownCompleted = true;
        Close();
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
