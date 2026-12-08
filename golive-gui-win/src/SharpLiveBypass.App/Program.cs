using SharpLiveBypass.App.Infrastructure;
using SharpLiveBypass.Core;
using SharpLiveBypass.Core.WireSock;
using Velopack;

namespace SharpLiveBypass.App;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // Velopack install/update hooks must run before WPF initializes.
        VelopackApp.Build().Run();

        // Headless elevated supervisor mode: never loads WPF, never touches single-instance mutex.
        if (WireSockSupervisor.TryParseArgs(args, out var supervisorOptions) && supervisorOptions is not null)
        {
            return WireSockSupervisor.Run(supervisorOptions, AppPaths.CreateDefault());
        }

        using var singleInstance = SingleInstanceGuard.TryAcquire();
        if (!singleInstance.IsPrimaryInstance)
        {
            return 0;
        }

        var startHidden = args.Any(a => string.Equals(a, "--hidden", StringComparison.OrdinalIgnoreCase));

        var app = new App(singleInstance, startHidden);
        app.InitializeComponent();
        return app.Run();
    }
}
