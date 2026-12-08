using System.Threading;

namespace SharpLiveBypass.App.Infrastructure;

/// <summary>
/// Ensures only one GUI instance of SharpLiveBypass runs per Windows user session.
/// Secondary launches signal the existing instance to bring its window to the foreground.
/// Never used in elevated --supervisor mode.
/// </summary>
public sealed class SingleInstanceGuard : IDisposable
{
    public const string MutexName = @"Local\SharpLiveBypass_SingleInstance";
    public const string WakeEventName = @"Local\SharpLiveBypass_ShowWindow";

    private readonly Mutex _mutex;
    private readonly EventWaitHandle _wakeEvent;
    private readonly CancellationTokenSource _cts = new();
    private Thread? _listenerThread;
    private bool _disposed;

    public bool IsPrimaryInstance { get; }

    private SingleInstanceGuard(Mutex mutex, EventWaitHandle wakeEvent, bool isPrimaryInstance)
    {
        _mutex = mutex;
        _wakeEvent = wakeEvent;
        IsPrimaryInstance = isPrimaryInstance;
    }

    public static SingleInstanceGuard TryAcquire()
    {
        var mutex = new Mutex(initiallyOwned: true, name: MutexName, out var createdNew);
        var wakeEvent = new EventWaitHandle(initialState: false, EventResetMode.AutoReset, name: WakeEventName);

        if (!createdNew)
        {
            try
            {
                wakeEvent.Set();
            }
            catch
            {
                // Best-effort wakeup signal.
            }

            mutex.Dispose();
            wakeEvent.Dispose();
            return new SingleInstanceGuard(new Mutex(false), new EventWaitHandle(false, EventResetMode.AutoReset), isPrimaryInstance: false);
        }

        return new SingleInstanceGuard(mutex, wakeEvent, isPrimaryInstance: true);
    }

    public void StartListening(Action onWakeRequested)
    {
        if (!IsPrimaryInstance || _disposed || _listenerThread is not null)
        {
            return;
        }

        var handles = new WaitHandle[] { _wakeEvent, _cts.Token.WaitHandle };
        _listenerThread = new Thread(() =>
        {
            while (!_cts.IsCancellationRequested)
            {
                try
                {
                    var signaled = WaitHandle.WaitAny(handles);
                    if (signaled == 0 && !_cts.IsCancellationRequested)
                    {
                        onWakeRequested();
                    }
                    else
                    {
                        break;
                    }
                }
                catch (ObjectDisposedException)
                {
                    break;
                }
                catch
                {
                    // Keep listening unless cancelled.
                }
            }
        })
        {
            IsBackground = true,
            Name = "SharpLiveBypass.SingleInstanceListener"
        };

        _listenerThread.Start();
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        try
        {
            _cts.Cancel();
        }
        catch
        {
            // Ignore cancellation errors during shutdown.
        }

        if (IsPrimaryInstance)
        {
            try
            {
                _mutex.ReleaseMutex();
            }
            catch
            {
                // May be disposed from a non-owning thread on abrupt exit.
            }
        }

        _cts.Dispose();
        _wakeEvent.Dispose();
        _mutex.Dispose();
    }
}
