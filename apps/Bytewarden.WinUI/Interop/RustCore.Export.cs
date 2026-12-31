using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text.Json;

namespace Bytewarden.WinUI.Interop;

internal sealed record VaultExportReport(int Items, int Folders, int SkippedRestricted, int OmittedAttachments, int OmittedUnsupported = 0);

internal sealed record VaultImportFormatInfo(string Id, string Label, string Extension, bool SupportsPassword);

internal sealed record VaultImportPreview(int Items, int Folders, int SkippedRecords, int SkippedFields, string[] Warnings);

internal static partial class RustCore
{
    private sealed record VaultExportRequest(string AccountId, string Destination, string Format, bool AllowPlaintext, string ExportPassword)
    {
        public override string ToString() => Format;
    }

    [LibraryImport(LibraryName, EntryPoint = "bw_vault_import_formats")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr VaultImportFormatsNative();

    internal static VaultImportFormatInfo[] ListImportFormats()
    {
        return ReadJson<VaultImportFormatInfo[]>(VaultImportFormatsNative());
    }

    [LibraryImport(LibraryName, EntryPoint = "bw_vault_import_preview")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr VaultImportPreviewNative(IntPtr account, IntPtr source, IntPtr format, IntPtr password, ulong requestId);

    internal static VaultImportPreview PreviewImportVault(string account, string path, string format, string password, CancellationToken token)
    {
        using var accountBuffer = new Utf8Buffer(account);
        using var source = new Utf8Buffer(path);
        using var formatBuffer = new Utf8Buffer(format);
        using var protection = new Utf8Buffer(password);
        return RunVaultRequest<VaultImportPreview>(
            id => VaultImportPreviewNative(accountBuffer.Pointer, source.Pointer, formatBuffer.Pointer, protection.Pointer, id),
            token, acknowledgedWrite: false);
    }

    [LibraryImport(LibraryName, EntryPoint = "bw_vault_import")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr VaultImportNative(IntPtr account, IntPtr source, IntPtr password, ulong requestId);

    [LibraryImport(LibraryName, EntryPoint = "bw_vault_import_with_format")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr VaultImportWithFormatNative(IntPtr account, IntPtr source, IntPtr format, IntPtr password, ulong requestId);

    internal static VaultMutationResult ImportVault(string account, string path, string password, CancellationToken token)
    {
        using var accountBuffer = new Utf8Buffer(account);
        using var source = new Utf8Buffer(path);
        using var protection = new Utf8Buffer(password);
        return RunVaultRequest<VaultMutationResult>(id => VaultImportNative(accountBuffer.Pointer, source.Pointer, protection.Pointer, id),
            token, acknowledgedWrite: true);
    }

    internal static VaultMutationResult ImportVaultWithFormat(string account, string path, string format, string password, CancellationToken token)
    {
        using var accountBuffer = new Utf8Buffer(account);
        using var source = new Utf8Buffer(path);
        using var formatBuffer = new Utf8Buffer(format);
        using var protection = new Utf8Buffer(password);
        return RunVaultRequest<VaultMutationResult>(
            id => VaultImportWithFormatNative(accountBuffer.Pointer, source.Pointer, formatBuffer.Pointer, protection.Pointer, id),
            token, acknowledgedWrite: true);
    }

    [LibraryImport(LibraryName, EntryPoint = "bw_vault_export")]
    [UnmanagedCallConv(CallConvs = [typeof(CallConvCdecl)])]
    private static partial IntPtr VaultExportNative(IntPtr request, IntPtr password, ulong requestId);

    internal static VaultExportReport ExportVault(string account, string path, string format, bool allowPlaintext,
        string masterPassword, string exportPassword, CancellationToken token)
    {
        using var request = new Utf8Buffer(JsonSerializer.Serialize(new VaultExportRequest(account, path, format, allowPlaintext, exportPassword),
            JsonInfo<VaultExportRequest>()));
        using var password = new Utf8Buffer(masterPassword);
        return RunVaultRequest<VaultExportReport>(id => VaultExportNative(request.Pointer, password.Pointer, id), token, acknowledgedWrite: true);
    }
}
