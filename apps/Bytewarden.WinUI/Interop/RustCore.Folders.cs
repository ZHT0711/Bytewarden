using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Bytewarden.WinUI.Interop;

internal static partial class RustCore
{
    [LibraryImport(LibraryName, EntryPoint = "bw_folder_create")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr FolderCreateNative(IntPtr name, ulong requestId);
    [LibraryImport(LibraryName, EntryPoint = "bw_folder_rename")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr FolderRenameNative(IntPtr id, IntPtr name, ulong requestId);
    [LibraryImport(LibraryName, EntryPoint = "bw_folders_delete")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr FoldersDeleteNative(IntPtr ids, ulong requestId);
    [LibraryImport(LibraryName, EntryPoint = "bw_vault_move_items")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr VaultMoveItemsNative(IntPtr data, ulong requestId);

    internal static VaultMutationResult CreateFolder(string name, CancellationToken token)
    {
        using var nameBuffer = new Utf8Buffer(name);
        return RunVaultRequest<VaultMutationResult>(requestId => FolderCreateNative(nameBuffer.Pointer, requestId), token, acknowledgedWrite: true);
    }

    internal static VaultMutationResult RenameFolder(string id, string name, CancellationToken token)
    {
        using var idBuffer = new Utf8Buffer(id);
        using var nameBuffer = new Utf8Buffer(name);
        return RunVaultRequest<VaultMutationResult>(requestId => FolderRenameNative(idBuffer.Pointer, nameBuffer.Pointer, requestId), token, acknowledgedWrite: true);
    }

    internal static VaultMutationResult DeleteFolders(string[] ids, CancellationToken token)
    {
        using var idsBuffer = new Utf8Buffer(JsonSerializer.Serialize(ids, JsonInfo<string[]>()));
        return RunVaultRequest<VaultMutationResult>(requestId => FoldersDeleteNative(idsBuffer.Pointer, requestId), token, acknowledgedWrite: true);
    }

    internal static VaultMutationResult MoveVaultItems(string[] ids, string? folderId, CancellationToken token)
    {
        using var data = new Utf8Buffer(JsonSerializer.Serialize(new VaultMoveRequest(ids, folderId), JsonInfo<VaultMoveRequest>()));
        return RunVaultRequest<VaultMutationResult>(requestId => VaultMoveItemsNative(data.Pointer, requestId), token, acknowledgedWrite: true);
    }
}
