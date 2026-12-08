using Velopack;

namespace SharpLiveBypass.App;

public static class Program
{
    [STAThread]
    public static int Main(string[] args)
    {
        // Velopack hooks must run before any WPF window or heavy initialization.
        VelopackApp.Build().Run();

        // Future headless elevated supervisor entrypoint (--supervisor) will branch here
        // without initializing WPF.
        var app = new App();
        app.InitializeComponent();
        return app.Run();
    }
}
