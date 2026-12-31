namespace Bytewarden.WinUI.Interop;

// Editable projections only. Cipher keys, passkey material, attachments and history stay in Rust.
internal sealed record VaultEditorData(string? Id, string Name, int ItemType, string? FolderId,
    bool Favorite, bool Reprompt, string? RevisionDate, string? Notes, Dictionary<string, string> Values,
    VaultUri[] Uris, VaultCustomField[] CustomFields, bool CanEdit, bool CanDelete, bool CanRestore,
    bool IsDeleted, bool IsArchived, bool CanArchive = false, string? EditBlockedReason = null,
    VaultPasskey[]? Passkeys = null, bool RemoveSavedPasskey = false);
internal sealed record VaultUri(string? Uri, int? Match);
internal sealed record VaultCustomField(string? Name, string? Value, int Type, int? LinkedId);
internal sealed record VaultMutationDelta(
    VaultItem[]? UpsertItems = null,
    string[]? RemoveItemIds = null,
    VaultFolder[]? UpsertFolders = null,
    string[]? RemoveFolderIds = null,
    int Failures = 0);
internal sealed record VaultMutationResult(VaultOverview? Overview = null, VaultMutationDelta? Delta = null, string? Id = null);

internal static class VaultMutationPatch
{
    internal static VaultOverview Apply(VaultOverview? current, VaultMutationResult result, out bool foldersChanged)
    {
        if (result.Overview is { } full)
        {
            foldersChanged = true;
            return full;
        }
        if (current is null)
            throw new InvalidOperationException("Cannot apply incremental mutation without an existing vault overview.");
        if (result.Delta is not { } delta)
        {
            foldersChanged = false;
            return current;
        }
        var items = current.Items.ToList();
        var folders = current.Folders.ToList();
        foldersChanged = false;

        if (delta.RemoveFolderIds is { Length: > 0 } removeFolderIds)
        {
            var removed = new HashSet<string>(removeFolderIds, StringComparer.Ordinal);
            if (folders.RemoveAll(f => removed.Contains(f.Id)) > 0)
                foldersChanged = true;
            for (var i = 0; i < items.Count; i++)
            {
                if (items[i].FolderId is { } fid && removed.Contains(fid))
                {
                    items[i] = items[i] with { FolderId = null };
                    foldersChanged = true;
                }
            }
        }

        if (delta.UpsertFolders is { Length: > 0 } upsertFolders)
        {
            foreach (var folder in upsertFolders)
            {
                var idx = folders.FindIndex(f => string.Equals(f.Id, folder.Id, StringComparison.Ordinal));
                if (idx >= 0) folders[idx] = folder;
                else folders.Add(folder);
            }
            folders.Sort(CompareFolders);
            foldersChanged = true;
        }

        if (delta.RemoveItemIds is { Length: > 0 } removeItemIds)
        {
            var removed = new HashSet<string>(removeItemIds, StringComparer.Ordinal);
            foreach (var item in items)
            {
                if (removed.Contains(item.Id) && item.FolderId is not null)
                    foldersChanged = true;
            }
            items.RemoveAll(item => removed.Contains(item.Id));
        }

        if (delta.UpsertItems is { Length: > 0 } upsertItems)
        {
            foreach (var item in upsertItems)
            {
                var idx = items.FindIndex(existing => string.Equals(existing.Id, item.Id, StringComparison.Ordinal));
                if (idx >= 0)
                {
                    var existing = items[idx];
                    if (!string.Equals(existing.FolderId, item.FolderId, StringComparison.Ordinal) ||
                        existing.Deleted != item.Deleted)
                        foldersChanged = true;
                    items[idx] = item;
                }
                else
                {
                    if (item.FolderId is not null) foldersChanged = true;
                    items.Add(item);
                }
            }
            items.Sort(CompareItems);
        }

        return current with
        {
            Items = [.. items],
            Folders = [.. folders],
            Failures = delta.Failures,
        };
    }

    private static int CompareItems(VaultItem left, VaultItem right)
    {
        var byFav = right.Favorite.CompareTo(left.Favorite);
        if (byFav != 0) return byFav;
        var byName = string.CompareOrdinal(left.Name.ToLowerInvariant(), right.Name.ToLowerInvariant());
        if (byName != 0) return byName;
        return string.CompareOrdinal(left.Id, right.Id);
    }

    private static int CompareFolders(VaultFolder left, VaultFolder right)
    {
        var byName = string.CompareOrdinal(left.Name.ToLowerInvariant(), right.Name.ToLowerInvariant());
        if (byName != 0) return byName;
        return string.CompareOrdinal(left.Id, right.Id);
    }
}
