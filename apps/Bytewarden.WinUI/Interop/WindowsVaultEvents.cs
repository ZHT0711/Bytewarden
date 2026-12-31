using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Bytewarden.WinUI.Interop;

internal sealed partial class WindowsVaultEvents : IDisposable
{
    private const uint WmWtsSessionChange = 0x02B1;
    private const uint WmPowerBroadcast = 0x0218;
    private const nuint WtsSessionLock = 0x07;
    private const nuint PbtApmSuspend = 0x04;
    private const nuint PbtApmResumeAutomatic = 0x12;
    private const uint GaRootOwner = 3;
    private const uint NotifyForThisSession = 0;
    private const uint DeviceNotifyWindowHandle = 0;
    private const nuint SubclassId = 1;
    private readonly nint _window;
    private readonly Action<VaultTimeoutMode> _onEvent;
    private GCHandle _selfHandle;
    private readonly nint _powerRegistration;
    private bool _subclassed;

    internal WindowsVaultEvents(nint window, Action<VaultTimeoutMode> onEvent)
    {
        _window = window;
        _onEvent = onEvent;
        _selfHandle = GCHandle.Alloc(this);
        unsafe
        {
            _subclassed = SetWindowSubclass(window, &WindowProc, SubclassId, (nuint)GCHandle.ToIntPtr(_selfHandle));
        }
        if (_subclassed)
        {
            CanMonitorLock = WTSRegisterSessionNotification(window, NotifyForThisSession);
            _powerRegistration = RegisterSuspendResumeNotification(window, DeviceNotifyWindowHandle);
        }
        else
        {
            _selfHandle.Free();
        }
    }

    internal bool CanMonitorLock { get; }
    internal bool CanMonitorSleep => _powerRegistration != 0;

    internal bool IsForeground() => !IsIconic(_window) && GetAncestor(GetForegroundWindow(), GaRootOwner) == _window;

    internal static unsafe bool TryGetLastInput(out uint timestamp)
    {
        var info = new LastInputInfo { Size = (uint)sizeof(LastInputInfo) };
        var success = GetLastInputInfo(ref info);
        timestamp = info.Time;
        return success;
    }

    internal static uint MillisecondsSinceInput(uint timestamp) => unchecked(GetTickCount() - timestamp);

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint WindowProc(nint window, uint message, nuint parameter, nint data, nuint subclassId, nuint reference)
    {
        if (reference != 0 && GCHandle.FromIntPtr((nint)reference).Target is WindowsVaultEvents self)
        {
            if (message == WmWtsSessionChange && parameter == WtsSessionLock)
                self._onEvent(VaultTimeoutMode.SystemLock);
            else if (message == WmPowerBroadcast && parameter is PbtApmSuspend or PbtApmResumeAutomatic)
                self._onEvent(VaultTimeoutMode.SystemSleep);
        }
        return DefSubclassProc(window, message, parameter, data);
    }

    public void Dispose()
    {
        if (_subclassed)
        {
            if (CanMonitorLock) WTSUnRegisterSessionNotification(_window);
            if (_powerRegistration != 0) UnregisterSuspendResumeNotification(_powerRegistration);
            unsafe
            {
                RemoveWindowSubclass(_window, &WindowProc, SubclassId);
            }
            _subclassed = false;
        }
        if (_selfHandle.IsAllocated) _selfHandle.Free();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct LastInputInfo
    {
        internal uint Size;
        internal uint Time;
    }

    [LibraryImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool SetWindowSubclass(nint window, delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nuint, nuint, nint> proc, nuint id, nuint reference);

    [LibraryImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool RemoveWindowSubclass(nint window, delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nuint, nuint, nint> proc, nuint id);

    [LibraryImport("comctl32.dll")]
    private static partial nint DefSubclassProc(nint window, uint message, nuint parameter, nint data);

    [LibraryImport("wtsapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSRegisterSessionNotification(nint window, uint flags);

    [LibraryImport("wtsapi32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool WTSUnRegisterSessionNotification(nint window);

    [LibraryImport("user32.dll")]
    private static partial nint RegisterSuspendResumeNotification(nint recipient, uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnregisterSuspendResumeNotification(nint handle);

    [LibraryImport("user32.dll")]
    private static partial nint GetForegroundWindow();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool IsIconic(nint window);

    [LibraryImport("user32.dll")]
    private static partial nint GetAncestor(nint window, uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetLastInputInfo(ref LastInputInfo info);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetTickCount();
}
