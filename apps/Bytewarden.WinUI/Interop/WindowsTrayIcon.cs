using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Microsoft.UI.Dispatching;

namespace Bytewarden.WinUI.Interop;

internal sealed partial class WindowsTrayIcon : IDisposable
{
    private const uint Add = 0, Delete = 2, SetVersion = 4, Version4 = 4;
    private const uint CallbackMessage = 0x8000 + 42;
    private const uint ContextMenu = 0x007B, Select = 0x0400, KeySelect = 0x0401;
    private const uint TrayIconId = 1, OpenCommand = 1, ExitCommand = 2, LockCommand = 3, LockAllCommand = 4;
    private const uint MenuFlags = 0x0100 | 0x0080 | 0x0002; // TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON
    private const nuint SubclassId = 2; // WindowsVaultEvents uses 1.

    private readonly nint _window;
    private readonly DispatcherQueue _dispatcher;
    private readonly Action _open, _exit, _unavailable;
    private readonly Action? _lock, _lockAll;
    private GCHandle _selfHandle;
    private readonly uint _taskbarCreated;
    private readonly nint _icon;
    private bool _attached, _registered, _disposed;

    internal WindowsTrayIcon(
        nint window,
        DispatcherQueue dispatcher,
        Action open,
        Action exit,
        Action unavailable,
        Action? lockCurrent = null,
        Action? lockAll = null)
    {
        _window = window;
        _dispatcher = dispatcher;
        _open = open;
        _exit = exit;
        _unavailable = unavailable;
        _lock = lockCurrent;
        _lockAll = lockAll;
        _taskbarCreated = RegisterWindowMessage("TaskbarCreated");
        _icon = LoadImage(0, Path.Combine(AppContext.BaseDirectory, "Assets", "AppIcon.ico"), 1, 0, 0, 0x0010 | 0x0040);
        if (_icon != 0 && _taskbarCreated != 0)
        {
            _selfHandle = GCHandle.Alloc(this);
            unsafe
            {
                _attached = SetWindowSubclass(window, &WindowProc, SubclassId, (nuint)GCHandle.ToIntPtr(_selfHandle));
            }
            if (!_attached) _selfHandle.Free();
        }
    }

    internal bool TryRegister()
    {
        if (_registered) return true;
        if (!_attached) return false;
        var data = IconData();
        if (!ShellNotifyIcon(Add, ref data)) return false;
        data.Version = Version4;
        if (!ShellNotifyIcon(SetVersion, ref data))
        {
            ShellNotifyIcon(Delete, ref data);
            return false;
        }
        _registered = true;
        return true;
    }

    private unsafe NotifyIconData IconData()
    {
        var data = new NotifyIconData
        {
            Size = (uint)sizeof(NotifyIconData),
            Window = _window,
            Id = TrayIconId,
            Flags = 0x1 | 0x2 | 0x4 | 0x80, // NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP
            Callback = CallbackMessage,
            Icon = _icon,
        };
        "Bytewarden".AsSpan().CopyTo(new Span<char>(data.ToolTip, 128));
        return data;
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
    private static nint WindowProc(nint window, uint message, nuint parameter, nint data, nuint id, nuint reference)
    {
        if (reference != 0 && GCHandle.FromIntPtr((nint)reference).Target is WindowsTrayIcon self)
            return self.HandleWindowMessage(window, message, parameter, data);
        return DefSubclassProc(window, message, parameter, data);
    }

    private nint HandleWindowMessage(nint window, uint message, nuint parameter, nint data)
    {
        if (message == CallbackMessage && _registered && ((uint)data >> 16) == TrayIconId)
        {
            switch ((uint)data & 0xFFFF)
            {
                case Select or KeySelect:
                    _dispatcher.TryEnqueue(() => { if (!_disposed) _open(); });
                    break;
                case ContextMenu:
                    var x = unchecked((short)parameter);
                    var y = unchecked((short)(parameter >> 16));
                    _dispatcher.TryEnqueue(() => ShowMenu(x, y));
                    break;
            }
            return 0;
        }
        if (message == _taskbarCreated && _registered)
        {
            _registered = false;
            _dispatcher.TryEnqueue(() => { if (!_disposed && !TryRegister()) _unavailable(); });
        }
        return DefSubclassProc(window, message, parameter, data);
    }

    private void ShowMenu(int x, int y)
    {
        if (!_registered || _disposed) return;
        var menu = CreatePopupMenu();
        if (menu == 0) return;
        uint selected = 0;
        try
        {
            if (!AppendMenu(menu, 0, OpenCommand, "打开 Bytewarden")) return;
            if (_lock is not null && !AppendMenu(menu, 0, LockCommand, "锁定当前账户")) return;
            if (_lockAll is not null && !AppendMenu(menu, 0, LockAllCommand, "锁定全部账户")) return;
            if (!AppendMenu(menu, 0, ExitCommand, "退出 Bytewarden")) return;
            SetForegroundWindow(_window);
            selected = TrackPopupMenuEx(menu, MenuFlags, x, y, _window, 0);
            // Required by the shell so the next tray popup dismisses correctly.
            PostMessage(_window, 0, 0, 0);
        }
        finally { DestroyMenu(menu); }
        if (selected == OpenCommand) _open();
        else if (selected == LockCommand) _lock?.Invoke();
        else if (selected == LockAllCommand) _lockAll?.Invoke();
        else if (selected == ExitCommand) _exit();
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        if (_registered)
        {
            var data = IconData();
            ShellNotifyIcon(Delete, ref data);
        }
        if (_attached)
        {
            unsafe
            {
                RemoveWindowSubclass(_window, &WindowProc, SubclassId);
            }
        }
        if (_selfHandle.IsAllocated) _selfHandle.Free();
        if (_icon != 0) DestroyIcon(_icon);
        _registered = _attached = false;
    }

    [StructLayout(LayoutKind.Sequential)]
    private unsafe struct NotifyIconData
    {
        internal uint Size;
        internal nint Window;
        internal uint Id, Flags, Callback;
        internal nint Icon;
        internal fixed char ToolTip[128];
        internal uint State, StateMask;
        internal fixed char Info[256];
        internal uint Version;
        internal fixed char InfoTitle[64];
        internal uint InfoFlags;
        internal Guid Guid;
        internal nint BalloonIcon;
    }

    [LibraryImport("shell32.dll", EntryPoint = "Shell_NotifyIconW")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ShellNotifyIcon(uint message, ref NotifyIconData data);
    [LibraryImport("user32.dll", EntryPoint = "RegisterWindowMessageW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint RegisterWindowMessage(string name);
    [LibraryImport("user32.dll", EntryPoint = "LoadImageW", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint LoadImage(nint instance, string name, uint type, int width, int height, uint flags);
    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyIcon(nint icon);
    [LibraryImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool SetWindowSubclass(nint window, delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nuint, nuint, nint> callback, nuint id, nuint reference);
    [LibraryImport("comctl32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool RemoveWindowSubclass(nint window, delegate* unmanaged[Stdcall]<nint, uint, nuint, nint, nuint, nuint, nint> callback, nuint id);
    [LibraryImport("comctl32.dll")]
    private static partial nint DefSubclassProc(nint window, uint message, nuint parameter, nint data);
    [LibraryImport("user32.dll")]
    private static partial nint CreatePopupMenu();
    [LibraryImport("user32.dll", EntryPoint = "AppendMenuW", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool AppendMenu(nint menu, uint flags, nuint item, string label);
    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool DestroyMenu(nint menu);
    [LibraryImport("user32.dll")]
    private static partial uint TrackPopupMenuEx(nint menu, uint flags, int x, int y, nint window, nint options);
    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetForegroundWindow(nint window);
    [LibraryImport("user32.dll", EntryPoint = "PostMessageW", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool PostMessage(nint window, uint message, nuint parameter, nint data);
}
