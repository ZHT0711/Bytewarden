using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;

namespace Bytewarden.WinUI.Interop;

internal static partial class RustCore
{
    [LibraryImport(LibraryName, EntryPoint = "bw_vault_download_attachment")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr DownloadAttachmentNative(IntPtr attachmentId, IntPtr destination, ulong detailRequestId);
    [LibraryImport(LibraryName, EntryPoint = "bw_vault_upload_attachment")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr UploadAttachmentNative(IntPtr source, ulong detailRequestId);
    [LibraryImport(LibraryName, EntryPoint = "bw_vault_delete_attachment")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr DeleteAttachmentNative(IntPtr attachmentId, ulong detailRequestId);

    internal static void DownloadVaultAttachment(string attachmentId, string destination, ulong detailRequestId,
        CancellationToken token)
    {
        token.ThrowIfCancellationRequested();
        using var attachment = new Utf8Buffer(attachmentId);
        using var path = new Utf8Buffer(destination);
        using var registration = token.Register(() => CancelAuthRequestNative(detailRequestId));
        ReadJson<bool>(DownloadAttachmentNative(attachment.Pointer, path.Pointer, detailRequestId));
    }

    internal static VaultMutationResult UploadVaultAttachment(string source, ulong detailRequestId, CancellationToken token) =>
        RunAttachmentWrite(source, detailRequestId, token, UploadAttachmentNative);

    internal static VaultMutationResult DeleteVaultAttachment(string attachmentId, ulong detailRequestId, CancellationToken token) =>
        RunAttachmentWrite(attachmentId, detailRequestId, token, DeleteAttachmentNative);

    private static VaultMutationResult RunAttachmentWrite(string value, ulong detailRequestId, CancellationToken token,
        Func<IntPtr, ulong, IntPtr> operation)
    {
        token.ThrowIfCancellationRequested();
        using var input = new Utf8Buffer(value);
        using var registration = token.Register(() => CancelAuthRequestNative(detailRequestId));
        return ReadJson<VaultMutationResult>(operation(input.Pointer, detailRequestId));
    }
}
