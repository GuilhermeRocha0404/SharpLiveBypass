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

        // Headless elevated supervisor mode: never loads WPF or shows a window.
        if (WireSockSupervisor.TryParseArgs(args, out var supervisorOptions) && supervisorOptions is not null)
        {
            return WireSockSupervisor.Run(supervisorOptions, AppPaths.CreateDefault());
        }

        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }
}
