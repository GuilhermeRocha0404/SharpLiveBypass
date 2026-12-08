using System.Windows;
using SharpLiveBypass.App.Infrastructure;

namespace SharpLiveBypass.App;

public partial class App : Application
{
    private readonly SingleInstanceGuard? _singleInstance;
    private readonly bool _startHidden;
    private MainWindow? _mainWindow;

    public App()
    {
    }

    public App(SingleInstanceGuard singleInstance, bool startHidden)
    {
        _singleInstance = singleInstance;
        _startHidden = startHidden;
    }

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        SessionEnding += OnSessionEnding;

        _mainWindow = new MainWindow(_startHidden);
        MainWindow = _mainWindow;

        _singleInstance?.StartListening(() =>
        {
            Dispatcher.BeginInvoke(() => _mainWindow?.BringToForeground());
        });

        _mainWindow.BeginInitialize(_startHidden);

        if (!_startHidden)
        {
            _mainWindow.Show();
        }
    }

    private void OnSessionEnding(object sender, SessionEndingCancelEventArgs e)
    {
        // Best-effort clean teardown when Windows logs off or shuts down.
        _mainWindow?.ShutdownForSessionEnding();
    }
}
