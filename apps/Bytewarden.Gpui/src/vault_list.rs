use std::{cmp::Ordering, collections::HashMap};

use bytewarden_core::desktop::Item;
use zeroize::Zeroize;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    All,
    Favorites,
    Kind(u8),
    Passkeys,
    Archived,
    Trash,
}

pub const FILTERS: &[(Filter, &str, &str)] = &[
    (Filter::All, "我的保险库", "\u{e80f}"),
    (Filter::Favorites, "收藏夹", "\u{e734}"),
    (Filter::Kind(1), "登录", "\u{e774}"),
    (Filter::Kind(2), "安全笔记", "\u{e8a5}"),
    (Filter::Kind(3), "银行卡", "\u{e8c7}"),
    (Filter::Kind(4), "身份信息", "\u{e8d4}"),
    (Filter::Kind(5), "SSH 密钥", "\u{e756}"),
    (Filter::Kind(6), "银行账户", "\u{e825}"),
    (Filter::Kind(7), "驾驶执照", "\u{e804}"),
    (Filter::Kind(8), "护照", "\u{e909}"),
    (Filter::Passkeys, "通行密钥", "\u{e928}"),
    (Filter::Archived, "归档", "\u{e7b8}"),
    (Filter::Trash, "回收站", "\u{e74d}"),
];

pub fn icon_for(item: &Item) -> &'static str {
    FILTERS
        .iter()
        .find(|(filter, _, _)| *filter == Filter::Kind(item.item_type))
        .map_or("\u{e8a5}", |(_, _, icon)| *icon)
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum Sort {
    #[default]
    NameAsc,
    NameDesc,
    Recent,
    Oldest,
}
impl Sort {
    pub fn key(self) -> &'static str {
        match self {
            Self::NameAsc => "name-asc",
            Self::NameDesc => "name-desc",
            Self::Recent => "recent",
            Self::Oldest => "oldest",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "name-desc" => Self::NameDesc,
            "recent" => Self::Recent,
            "oldest" => Self::Oldest,
            _ => Self::NameAsc,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::NameAsc => "名称（A → Z）",
            Self::NameDesc => "名称（Z → A）",
            Self::Recent => "最近修改",
            Self::Oldest => "最早修改",
        }
    }
    pub fn next(self) -> Self {
        match self {
            Self::NameAsc => Self::NameDesc,
            Self::NameDesc => Self::Recent,
            Self::Recent => Self::Oldest,
            Self::Oldest => Self::NameAsc,
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Span {
    name_start: u32,
    sub_start: u32,
    host_start: u32,
    end: u32,
}

/// Lazy, per-sort projections. Pay no grouping cost for an unscoped vault or
/// a single folder lookup. Only folder IDs and source row numbers are retained.
#[derive(Default)]
enum FolderRows {
    #[default]
    Cold,
    Seen,
    Indexed {
        ids: HashMap<String, usize>,
        rows: Vec<Vec<usize>>,
    },
}

impl FolderRows {
    fn prepare(&mut self, order: &[usize], items: &[Item]) {
        match self {
            Self::Cold => *self = Self::Seen,
            Self::Seen => {
                // Read large Item structs and their folder IDs in source order. The
                // sort-order pass then touches only small integer slots; no repeated
                // hashing or random Item accesses while filling the ordered groups.
                let mut ids = HashMap::<String, usize>::new();
                let mut sizes = Vec::<usize>::new();
                let mut slots = Vec::with_capacity(items.len());
                for item in items {
                    let id = item.folder_id.as_deref().unwrap_or("");
                    let slot = match ids.get(id) {
                        Some(&slot) => slot,
                        None => {
                            let slot = sizes.len();
                            ids.insert(id.to_owned(), slot);
                            sizes.push(0);
                            slot
                        }
                    };
                    slots.push(slot);
                    sizes[slot] += 1;
                }
                let mut rows: Vec<_> = sizes.into_iter().map(Vec::with_capacity).collect();
                for pos in 0..items.len() {
                    let i = order.get(pos).copied().unwrap_or(pos);
                    rows[slots[i]].push(i);
                }
                *self = Self::Indexed { ids, rows };
            }
            Self::Indexed { .. } => {}
        }
    }

    fn get(&self, folder: &str) -> Option<&[usize]> {
        let Self::Indexed { ids, rows } = self else {
            return None;
        };
        Some(ids.get(folder).map_or(&[], |&slot| rows[slot].as_slice()))
    }
}

impl Span {
    // Rows past the last case conversion have no data in the arena.
    #[inline]
    fn at(spans: &[Self], index: usize) -> Self {
        spans.get(index).copied().unwrap_or_default()
    }

    #[inline]
    fn name<'a>(self, arena: &'a str, item: &'a Item) -> &'a str {
        if self.name_start == self.sub_start {
            &item.name
        } else {
            &arena[self.name_start as usize..self.sub_start as usize]
        }
    }
    #[inline]
    fn subtitle<'a>(self, arena: &'a str, item: &'a Item) -> &'a str {
        if self.sub_start == self.host_start {
            &item.subtitle
        } else {
            &arena[self.sub_start as usize..self.host_start as usize]
        }
    }
    #[inline]
    fn host<'a>(self, arena: &'a str, item: &'a Item) -> &'a str {
        if self.host_start == self.end {
            item.website_host.as_deref().unwrap_or_default()
        } else {
            &arena[self.host_start as usize..self.end as usize]
        }
    }
}

/// Keep only text that changes when lowercased. An empty range borrows its
/// original field from the same overview generation, including empty fields.
/// Item IDs and secret detail never enter search.
#[derive(Default)]
pub struct Index {
    arena: String,
    spans: Vec<Span>,
    // Empty when the overview already has the requested sort order.
    order: Vec<usize>,
    sort: Option<Sort>,
    folder_rows: FolderRows,
    host_buckets: Option<HashMap<String, Vec<usize>>>,
    palette: Option<(String, Vec<usize>)>,
}

impl Drop for Index {
    fn drop(&mut self) {
        self.arena.zeroize();
    }
}

impl Index {
    pub fn new(items: &[Item]) -> Self {
        // Size the buffer first to avoid copies of display metadata on growth.
        let mut spans = Vec::new();
        let mut bytes = 0usize;
        let offset = |n| u32::try_from(n).expect("normalized search index exceeds 4 GiB");
        for (index, item) in items.iter().enumerate() {
            let name_start = offset(bytes);
            bytes += lowercase_bytes(&item.name);
            let sub_start = offset(bytes);
            bytes += lowercase_bytes(&item.subtitle);
            let host_start = offset(bytes);
            if let Some(host) = item.website_host.as_deref() {
                bytes += lowercase_bytes(host);
            }
            if bytes == name_start as usize {
                continue;
            }
            // Keep direct indexing for mixed-case vaults without reserving a
            // full table for already-normalized names, subtitles and hosts.
            if index >= spans.capacity() {
                let capacity = if index < 64 {
                    items.len().min(64)
                } else {
                    items.len()
                };
                spans.reserve_exact(capacity - spans.len());
            }
            spans.resize(index, Span::default());
            spans.push(Span {
                name_start,
                sub_start,
                host_start,
                end: offset(bytes),
            });
        }
        let mut arena = String::with_capacity(bytes);
        for (item, span) in items.iter().zip(&spans) {
            if span.name_start == span.end {
                continue;
            }
            if span.name_start != span.sub_start {
                push_lowercase(&mut arena, &item.name);
            }
            if span.sub_start != span.host_start {
                push_lowercase(&mut arena, &item.subtitle);
            }
            if span.host_start != span.end
                && let Some(host) = item.website_host.as_deref()
            {
                push_lowercase(&mut arena, host);
            }
            debug_assert_eq!(arena.len(), span.end as usize);
        }
        Self {
            arena,
            spans,
            order: Vec::new(),
            sort: None,
            folder_rows: FolderRows::Cold,
            host_buckets: None,
            palette: None,
        }
    }

    #[inline]
    fn slices<'a>(&'a self, index: usize, item: &'a Item) -> (&'a str, &'a str, &'a str) {
        let span = Span::at(&self.spans, index);
        (
            span.name(&self.arena, item),
            span.subtitle(&self.arena, item),
            span.host(&self.arena, item),
        )
    }

    /// Expose pre-lowercased `(name, subtitle, host)` slices for an item index in
    /// the current overview snapshot without allocating.
    #[inline]
    pub(crate) fn item_slices<'a>(
        &'a self,
        index: usize,
        item: &'a Item,
    ) -> (&'a str, &'a str, &'a str) {
        self.slices(index, item)
    }

    /// Lazily build an exact-host bucket map for active, non-archived, non-restricted
    /// logins and return the matching item indices for `host` in O(1) average time.
    pub(crate) fn login_indices_for_host(&mut self, items: &[Item], host: &str) -> &[usize] {
        let buckets = self.host_buckets.get_or_insert_with(|| {
            let mut map = HashMap::<String, Vec<usize>>::new();
            for (index, item) in items.iter().enumerate() {
                if item.item_type != 1 || item.deleted || item.restricted || item.archived {
                    continue;
                }
                let Some(website_host) = item.website_host.as_deref() else {
                    continue;
                };
                if website_host.is_empty() {
                    continue;
                }
                map.entry(website_host.to_owned()).or_default().push(index);
            }
            map
        });
        buckets.get(host).map_or(&[], Vec::as_slice)
    }

    pub fn palette_items(&mut self, items: &[Item], query: &str) -> &[usize] {
        if !matches!(&self.palette, Some((previous, _)) if previous == query) {
            let parsed = parse_query(query);
            let hits = items
                .iter()
                .enumerate()
                .filter(|(index, item)| {
                    if item.deleted {
                        return false;
                    }
                    if parsed.is_empty() {
                        return true;
                    }
                    let (name, subtitle, host) = self.slices(*index, item);
                    matches_terms(item, name, subtitle, host, &parsed)
                })
                .map(|(index, _)| index)
                .take(if query.is_empty() { 4 } else { 8 })
                .collect();
            self.palette = Some((query.to_owned(), hits));
        }
        self.palette.as_ref().map_or(&[], |(_, hits)| hits)
    }

    /// None means no index has been built; Some(empty) is a known missing folder.
    pub fn indexed_folder_rows(&self, folder: &str) -> Option<&[usize]> {
        self.folder_rows.get(folder)
    }

    #[cfg(test)]
    pub fn visible(
        &mut self,
        items: &[Item],
        filter: Filter,
        folder: Option<&str>,
        sort: Sort,
        query: &str,
    ) -> Vec<usize> {
        let mut rows = Vec::new();
        self.visible_into(items, filter, folder, sort, query, &mut rows);
        rows
    }

    pub fn visible_into(
        &mut self,
        items: &[Item],
        filter: Filter,
        folder: Option<&str>,
        sort: Sort,
        query: &str,
        rows: &mut Vec<usize>,
    ) {
        rows.clear();
        if self.sort != Some(sort) {
            let arena = &self.arena;
            let spans = &self.spans;
            let compare = |i: &usize, j: &usize| {
                let (a, b) = (&items[*i], &items[*j]);
                let name = || {
                    Span::at(spans, *i)
                        .name(arena, a)
                        .cmp(Span::at(spans, *j).name(arena, b))
                };
                let order = match sort {
                    Sort::NameAsc => name(),
                    Sort::NameDesc => name().reverse(),
                    Sort::Recent => date_order(&b.revision_date, &a.revision_date).then_with(name),
                    Sort::Oldest => date_order(&a.revision_date, &b.revision_date).then_with(name),
                };
                order.then_with(|| a.id.cmp(&b.id)).then_with(|| i.cmp(j))
            };
            if (0..items.len()).is_sorted_by(|i, j| !compare(i, j).is_gt()) {
                self.order = Vec::new();
            } else {
                if self.order.is_empty() {
                    self.order = (0..items.len()).collect();
                }
                self.order.sort_unstable_by(compare);
            }
            self.sort = Some(sort);
            self.folder_rows = FolderRows::Cold;
        }
        if let Some(id) = folder {
            self.folder_rows.prepare(&self.order, items);
            if let Some(indices) = self.folder_rows.get(id) {
                return self.project(indices.iter().copied(), items, filter, None, query, rows);
            }
        }
        if self.order.is_empty() {
            self.project(0..items.len(), items, filter, folder, query, rows)
        } else {
            self.project(
                self.order.iter().copied(),
                items,
                filter,
                folder,
                query,
                rows,
            )
        }
    }

    fn project(
        &self,
        order: impl Iterator<Item = usize>,
        items: &[Item],
        filter: Filter,
        folder: Option<&str>,
        query: &str,
        rows: &mut Vec<usize>,
    ) {
        let parsed = parse_query(query);
        let eligible = order.filter(|&index| {
            let item = &items[index];
            category(item, filter)
                && folder.is_none_or(|f| item.folder_id.as_deref().unwrap_or("") == f)
        });
        // Pick the predicate once per query. Plain searches only inspect the
        // two display fields, so skip host slicing and per-item term dispatch.
        match parsed.as_slice() {
            [] => {
                if filter == Filter::All && folder.is_none() {
                    rows.reserve_exact(items.len());
                }
                rows.extend(eligible);
            }
            [
                QueryTerm {
                    kind: TermKind::Any(word),
                    negated: false,
                },
            ] => rows.extend(eligible.filter(|&i| self.matches_display(i, &items[i], word))),
            [
                QueryTerm {
                    kind: TermKind::Any(first),
                    negated: false,
                },
                QueryTerm {
                    kind: TermKind::Any(second),
                    negated: false,
                },
            ] => rows.extend(eligible.filter(|&i| {
                self.matches_display(i, &items[i], first)
                    && self.matches_display(i, &items[i], second)
            })),
            _ => rows.extend(eligible.filter(|&i| {
                let (name, subtitle, host) = self.slices(i, &items[i]);
                matches_terms(&items[i], name, subtitle, host, &parsed)
            })),
        }
    }

    #[inline]
    fn matches_display(&self, index: usize, item: &Item, word: &str) -> bool {
        let span = Span::at(&self.spans, index);
        let name = span.name(&self.arena, item);
        let subtitle = span.subtitle(&self.arena, item);
        let n = word.len();
        // For short strings, reject most positions by their end bytes before
        // comparing the whole word. Bound both dimensions and keep the standard
        // searcher for long fields, long phrases and very short queries.
        if (4..=16).contains(&n) && name.len().max(subtitle.len()) <= 128 {
            let needle = word.as_bytes();
            let first = needle[0];
            let last = needle[n - 1];
            // Matching complete UTF-8 byte sequences is equivalent to str::contains.
            // Keep fields separate so a match can never straddle their boundary.
            let contains = |field: &str| {
                field
                    .as_bytes()
                    .windows(n)
                    .any(|w| w[0] == first && w[n - 1] == last && w == needle)
            };
            contains(name) || contains(subtitle)
        } else {
            name.contains(word) || subtitle.contains(word)
        }
    }
}

// Match push_lowercase character by character, including expanding mappings
// such as U+0130. Zero means the snapshot already has the required spelling.
fn lowercase_bytes(text: &str) -> usize {
    if text.is_ascii() {
        return if text.bytes().any(|b| b.is_ascii_uppercase()) {
            text.len()
        } else {
            0
        };
    }
    let mut changed = false;
    let mut bytes = 0;
    for ch in text.chars() {
        for lower in ch.to_lowercase() {
            changed |= lower != ch;
            bytes += lower.len_utf8();
        }
    }
    if changed { bytes } else { 0 }
}

#[inline]
fn push_lowercase(out: &mut String, text: &str) {
    if text.is_ascii() {
        let start = out.len();
        out.push_str(text);
        out[start..].make_ascii_lowercase();
    } else {
        for ch in text.chars() {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
        }
    }
}

enum TermKind {
    Any(String),
    Name(String),
    Subtitle(String),
    Host(String),
    Kind(u8),
    Favorite,
    Reprompt,
    Organization,
    Personal,
    Archived,
}

struct QueryTerm {
    negated: bool,
    kind: TermKind,
}

fn matches_terms(item: &Item, name: &str, subtitle: &str, host: &str, terms: &[QueryTerm]) -> bool {
    terms.iter().all(|term| {
        let hit = match &term.kind {
            TermKind::Any(w) => name.contains(w.as_str()) || subtitle.contains(w.as_str()),
            TermKind::Name(w) => name.contains(w.as_str()),
            TermKind::Subtitle(w) => subtitle.contains(w.as_str()),
            TermKind::Host(w) => !host.is_empty() && host.contains(w.as_str()),
            TermKind::Kind(k) => item.item_type == *k,
            TermKind::Favorite => item.favorite,
            TermKind::Reprompt => item.reprompt,
            TermKind::Organization => item.organization_id.is_some(),
            TermKind::Personal => item.organization_id.is_none(),
            TermKind::Archived => item.archived,
        };
        if term.negated { !hit } else { hit }
    })
}

fn parse_type_token(val: &str) -> Option<u8> {
    match val {
        "1" | "login" | "logins" | "登录" => Some(1),
        "2" | "note" | "notes" | "笔记" | "安全笔记" => Some(2),
        "3" | "card" | "cards" | "银行卡" => Some(3),
        "4" | "id" | "identity" | "身份" | "身份信息" => Some(4),
        "5" | "ssh" | "key" | "密钥" => Some(5),
        "6" | "bank" | "银行" | "银行账户" => Some(6),
        "7" | "driver" | "license" | "驾照" | "驾驶执照" => Some(7),
        "8" | "passport" | "护照" => Some(8),
        _ => None,
    }
}

fn parse_query(query: &str) -> Vec<QueryTerm> {
    if query.is_empty() {
        return Vec::new();
    }
    let mut raw_tokens: Vec<(bool, bool, String)> = Vec::new();
    let mut quoted = false;
    let mut token_was_quoted = false;
    let mut buffer = String::new();

    for ch in query.chars() {
        if ch == '"' {
            if quoted {
                if !buffer.is_empty() {
                    let mut lower = String::with_capacity(buffer.len());
                    push_lowercase(&mut lower, &buffer);
                    buffer.clear();
                    raw_tokens.push((true, false, lower));
                }
                quoted = false;
                token_was_quoted = false;
            } else {
                if !buffer.is_empty() && buffer != "-" {
                    let mut lower = String::with_capacity(buffer.len());
                    push_lowercase(&mut lower, &buffer);
                    buffer.clear();
                    raw_tokens.push((token_was_quoted, false, lower));
                }
                let negated_quote = buffer == "-";
                buffer.clear();
                quoted = true;
                token_was_quoted = true;
                if negated_quote {
                    // Track leading `-` before a quoted phrase via a marker.
                    buffer.push('\0');
                }
            }
        } else if !quoted && ch.is_whitespace() {
            if !buffer.is_empty() {
                let mut lower = String::with_capacity(buffer.len());
                push_lowercase(&mut lower, &buffer);
                buffer.clear();
                raw_tokens.push((token_was_quoted, false, lower));
            }
            token_was_quoted = false;
        } else {
            buffer.push(ch);
        }
    }
    if !buffer.is_empty() {
        let mut lower = String::with_capacity(buffer.len());
        push_lowercase(&mut lower, &buffer);
        raw_tokens.push((token_was_quoted, false, lower));
    }

    let mut out = Vec::with_capacity(raw_tokens.len());
    for (was_quoted, _, token) in raw_tokens {
        if let Some(rest) = token.strip_prefix('\0') {
            if !rest.is_empty() {
                out.push(QueryTerm {
                    negated: true,
                    kind: TermKind::Any(rest.to_owned()),
                });
            }
            continue;
        }
        if was_quoted {
            out.push(QueryTerm {
                negated: false,
                kind: TermKind::Any(token),
            });
            continue;
        }
        let (negated, body) = match token.strip_prefix('-') {
            Some(stripped) if !stripped.is_empty() => (true, stripped),
            _ => (false, token.as_str()),
        };
        if let Some((prefix, val)) = body.split_once(':')
            && !val.is_empty()
        {
            match prefix {
                "host" | "uri" | "site" | "domain" => {
                    out.push(QueryTerm {
                        negated,
                        kind: TermKind::Host(val.to_owned()),
                    });
                    continue;
                }
                "name" | "title" => {
                    out.push(QueryTerm {
                        negated,
                        kind: TermKind::Name(val.to_owned()),
                    });
                    continue;
                }
                "user" | "username" | "sub" | "subtitle" => {
                    out.push(QueryTerm {
                        negated,
                        kind: TermKind::Subtitle(val.to_owned()),
                    });
                    continue;
                }
                "type" | "kind" => {
                    if let Some(k) = parse_type_token(val) {
                        out.push(QueryTerm {
                            negated,
                            kind: TermKind::Kind(k),
                        });
                        continue;
                    }
                }
                "is" | "has" => match val {
                    "fav" | "favorite" | "starred" => {
                        out.push(QueryTerm {
                            negated,
                            kind: TermKind::Favorite,
                        });
                        continue;
                    }
                    "reprompt" | "protected" => {
                        out.push(QueryTerm {
                            negated,
                            kind: TermKind::Reprompt,
                        });
                        continue;
                    }
                    "org" | "shared" | "organization" => {
                        out.push(QueryTerm {
                            negated,
                            kind: TermKind::Organization,
                        });
                        continue;
                    }
                    "personal" | "mine" => {
                        out.push(QueryTerm {
                            negated,
                            kind: TermKind::Personal,
                        });
                        continue;
                    }
                    "archived" => {
                        out.push(QueryTerm {
                            negated,
                            kind: TermKind::Archived,
                        });
                        continue;
                    }
                    _ => {}
                },
                _ => {}
            }
        }
        out.push(QueryTerm {
            negated,
            kind: TermKind::Any(body.to_owned()),
        });
    }
    out
}

#[cfg(test)]
fn visible(
    items: &[Item],
    filter: Filter,
    folder: Option<&str>,
    sort: Sort,
    query: &str,
) -> Vec<usize> {
    Index::new(items).visible(items, filter, folder, sort, query)
}

fn date_order(a: &str, b: &str) -> Ordering {
    a.cmp(b)
}

fn category(item: &Item, filter: Filter) -> bool {
    if filter == Filter::Trash {
        return item.deleted;
    }
    if item.deleted {
        return false;
    }
    match filter {
        Filter::Archived => item.archived,
        Filter::Favorites => item.favorite,
        Filter::All => !item.archived,
        Filter::Passkeys => item.has_passkey && !item.archived,
        Filter::Kind(kind) => !item.archived && kind == item.item_type,
        Filter::Trash => unreachable!(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn item(id: &str, name: &str, subtitle: &str) -> Item {
        Item {
            id: id.into(),
            name: name.into(),
            subtitle: subtitle.into(),
            item_type: 1,
            favorite: false,
            folder_id: None,
            organization_id: None,
            deleted: false,
            archived: false,
            reprompt: false,
            restricted: false,
            revision_date: "2026-11-25T00:00:00Z".into(),
            website_host: None,
            has_passkey: false,
            has_totp: false,
        }
    }

    #[test]
    fn passkey_filter_uses_only_active_login_metadata_and_respects_search() {
        let mut items = vec![
            item("0", "Regular", ""),
            item("1", "Alpha", ""),
            item("2", "Beta", ""),
            item("3", "Gone", ""),
            item("4", "Old", ""),
        ];
        for login in &mut items[1..] {
            login.has_passkey = true;
        }
        items[3].deleted = true;
        items[4].archived = true;
        assert_eq!(
            visible(&items, Filter::Passkeys, None, Sort::NameAsc, ""),
            [1, 2]
        );
        assert_eq!(
            visible(&items, Filter::Passkeys, None, Sort::NameAsc, "alpha"),
            [1]
        );
        let exported = serde_json::to_value(&items[1]).unwrap();
        assert!(exported.get("hasPasskey").is_none());
        assert!(exported.get("has_passkey").is_none());
    }

    #[test]
    fn palette_search_preserves_source_order_and_excludes_trash() {
        let mut items = vec![item("missing", "Unrelated", "")];
        items.extend((0..8).map(|i| item(&i.to_string(), "Équipe", "User")));
        items[2].deleted = true;
        items[3].archived = true;
        let mut index = Index::new(&items);
        assert_eq!(index.palette_items(&items, ""), &[0, 1, 3, 4]);
        assert_eq!(
            index.palette_items(&items, "équipe"),
            &[1, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(
            index.palette_items(&items, "équipe"),
            &[1, 3, 4, 5, 6, 7, 8]
        );
        assert_eq!(index.palette_items(&items, "user"), &[1, 3, 4, 5, 6, 7, 8]);
        assert!(index.palette_items(&items, "no-match").is_empty());
    }

    #[test]
    fn natural_projection_drops_order_storage_and_rebuilds_it_after_switching_sort() {
        let mut items = vec![
            item("a", "Alpha", ""),
            item("b", "alpha", ""),
            item("c", "Beta", ""),
        ];
        items[2].revision_date = "2025-03-01".into();
        let mut index = Index::new(&items);
        for (sort, expected, natural) in [
            (Sort::Recent, [0, 1, 2], true),
            (Sort::NameDesc, [2, 0, 1], false),
            (Sort::NameAsc, [0, 1, 2], true),
            (Sort::Oldest, [2, 0, 1], false),
            (Sort::Recent, [0, 1, 2], true),
        ] {
            assert_eq!(index.visible(&items, Filter::All, None, sort, ""), expected);
            assert_eq!(index.order.capacity() == 0, natural);
            assert_eq!(
                index.visible(&items, Filter::All, None, sort, "alpha"),
                [0, 1]
            );
        }
    }

    #[test]
    fn ten_thousand_items_keep_order_and_exact_search_results() {
        let items = (0..10_000)
            .map(|i| {
                let mut row = item(
                    &format!("id-{i:05}"),
                    &format!("条目 {:05}", (i * 7919) % 10_000),
                    "example.com 测试账户",
                );
                row.revision_date = format!("2026-11-{:02}T00:00:00Z", i % 28 + 1);
                row
            })
            .collect::<Vec<_>>();
        let start = std::time::Instant::now();
        for sort in [Sort::NameAsc, Sort::NameDesc, Sort::Recent, Sort::Oldest] {
            let ordered = visible(&items, Filter::All, None, sort, "");
            assert_eq!(ordered.len(), items.len());
            let mut unique = ordered.clone();
            unique.sort_unstable();
            assert_eq!(unique, (0..items.len()).collect::<Vec<_>>());
            for pair in ordered.windows(2) {
                let (a, b) = (&items[pair[0]], &items[pair[1]]);
                let names = a.name.to_lowercase().cmp(&b.name.to_lowercase());
                let comparison = match sort {
                    Sort::NameAsc => names,
                    Sort::NameDesc => names.reverse(),
                    Sort::Recent => b.revision_date.cmp(&a.revision_date).then(names),
                    Sort::Oldest => a.revision_date.cmp(&b.revision_date).then(names),
                }
                .then(a.id.cmp(&b.id));
                assert!(comparison != Ordering::Greater);
            }
            let found = visible(&items, Filter::All, None, sort, "EXAMPLE 09999");
            assert_eq!(found.len(), 1);
            assert_eq!(items[found[0]].name, "条目 09999");
        }
        eprintln!(
            "10k four sorts, exact searches and assertions: {:?}",
            start.elapsed()
        );
    }

    #[test]
    fn index_borrows_normalized_fields_and_only_copies_case_changes() {
        let mut items = [
            item("0", "中文 123", "alice@example.test"),
            item("1", "", "🚲"),
        ];
        items[0].website_host = Some("github.com".into());
        let index = Index::new(&items);
        assert_eq!(index.arena.capacity(), 0);
        assert_eq!(index.spans.capacity(), 0);
        let (name, subtitle, host) = index.slices(0, &items[0]);
        assert!(std::ptr::eq(name, items[0].name.as_str()));
        assert!(std::ptr::eq(subtitle, items[0].subtitle.as_str()));
        assert!(std::ptr::eq(
            host,
            items[0].website_host.as_deref().unwrap()
        ));
        items[0].name = "İ 上车".into();
        items[1].website_host = Some("EXAMPLE.test".into());
        items[1].subtitle = "ΣΩ ẞ".into();
        let mut index = Index::new(&items);
        assert_eq!(index.arena, "i\u{307} 上车σω ßexample.test");
        assert_eq!(
            index.slices(0, &items[0]),
            ("i\u{307} 上车", "alice@example.test", "github.com")
        );
        assert_eq!(index.slices(1, &items[1]), ("", "σω ß", "example.test"));
        assert_eq!(index.palette_items(&items, "host:example user:σω"), [1]);
    }

    #[test]
    fn normalized_rows_before_between_and_after_case_changes_are_borrowed() {
        let mut items: Vec<_> = (0..1024)
            .map(|i| item(&i.to_string(), "中文", "abc"))
            .collect();
        items[3].name = "AbC".into();
        items[17].website_host = Some("EXAMPLE.test".into());
        let mut index = Index::new(&items);
        assert_eq!(index.spans.len(), 18);
        assert!(index.spans.capacity() < items.len());
        assert_eq!(index.arena, "abcexample.test");
        for i in [0, 4, 16, 18, 1023] {
            assert_eq!(index.slices(i, &items[i]), ("中文", "abc", ""));
        }
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::Recent, "host:example"),
            [17]
        );
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::NameDesc, "name:abc"),
            [3]
        );
        items[1000].subtitle = "HELLO".into();
        let mut index = Index::new(&items);
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::Oldest, "hello"),
            [1000]
        );
        assert_eq!(index.slices(1023, &items[1023]), ("中文", "abc", ""));
    }

    #[test]
    fn plain_search_matches_general_predicate_across_filters_and_orderings() {
        let mut items = vec![
            item("0", "Alpha 合成", "USER03@example.test"),
            item("1", "合成 Alpha", "a@user03"),
            item("2", "İstanbul", "合成 🚲"),
            item("3", "", "Alpha 合成"),
            item("4", "xxAlpha", "beta"),
            item("5", "abaaaababa", "aaaaaaba"),
            item("6", &"中".repeat(43), "abcdefghijklmnopqr"),
            item("7", &"a".repeat(128), "abcdefghijklmnop"),
        ];
        items[0].website_host = Some("hostonly.test".into());
        items[0].favorite = true;
        items[1].folder_id = Some("work".into());
        items[1].has_passkey = true;
        items[2].archived = true;
        items[3].deleted = true;
        let mut index = Index::new(&items);
        for sort in [Sort::NameAsc, Sort::NameDesc, Sort::Recent, Sort::Oldest] {
            for filter in [
                Filter::All,
                Filter::Favorites,
                Filter::Kind(1),
                Filter::Passkeys,
                Filter::Archived,
                Filter::Trash,
            ] {
                for folder in [None, Some(""), Some("work")] {
                    for q in [
                        "",
                        "  ",
                        "alpha",
                        "AlpHa 合成",
                        "user03",
                        "03@",
                        "haBE",
                        "HOSTONLY",
                        "\"alpha 合成\"",
                        "i\u{307}st",
                        "🚲",
                        "alpha -user03",
                        "host:hostonly",
                        "type:login alpha",
                        "合成 alp 03",
                        "abc",
                        "abcd",
                        "aaaaaba",
                        "aaaaacba",
                        "合成",
                        "中中",
                        "abcdefghijklmnop",
                        "abcdefghijklmnopq",
                        "a",
                        "aa",
                        "aaaababa",
                    ] {
                        let result = index.visible(&items, filter, folder, sort, q);
                        let terms = parse_query(q);
                        let expected: Vec<_> = (0..items.len())
                            .map(|i| index.order.get(i).copied().unwrap_or(i))
                            .filter(|&i| {
                                let item = &items[i];
                                let (mut name, mut sub, mut host) =
                                    (String::new(), String::new(), String::new());
                                push_lowercase(&mut name, &item.name);
                                push_lowercase(&mut sub, &item.subtitle);
                                push_lowercase(
                                    &mut host,
                                    item.website_host.as_deref().unwrap_or_default(),
                                );
                                category(item, filter)
                                    && folder.is_none_or(|f| {
                                        item.folder_id.as_deref().unwrap_or("") == f
                                    })
                                    && matches_terms(item, &name, &sub, &host, &terms)
                            })
                            .collect();
                        assert_eq!(result, expected, "{q:?}, {sort:?}, {folder:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn cached_search_reuses_sort_order_across_queries_and_filter_changes() {
        let mut items = vec![
            item("z", "Zulu", "ALPHA 中文"),
            item("a", "alpha", "😀 中文"),
            item("b", "Alpha", "other"),
            item("i", "İstanbul", "example"),
        ];
        items[0].folder_id = Some("nested-folder".into());
        items[0].favorite = true;
        items[2].deleted = true;
        items[1].revision_date = "2026-11-26T00:00:00Z".into();
        let mut index = Index::new(&items);
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::NameAsc, ""),
            [1, 3, 0]
        );
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::NameAsc, "ALPHA 中文"),
            [1, 0]
        );
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::NameAsc, "😀"),
            [1]
        );
        assert_eq!(
            index.visible(
                &items,
                Filter::Favorites,
                Some("nested-folder"),
                Sort::NameAsc,
                "alpha"
            ),
            [0]
        );
        assert_eq!(
            index.visible(&items, Filter::Trash, None, Sort::NameAsc, "alpha"),
            [2]
        );
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::NameDesc, ""),
            [0, 3, 1]
        );
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::Recent, ""),
            [1, 3, 0]
        );
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::NameAsc, "i\u{307}STANBUL"),
            [3]
        );
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::NameAsc, ""),
            [1, 3, 0]
        );
        for sort in [Sort::NameAsc, Sort::NameDesc, Sort::Recent, Sort::Oldest] {
            assert_eq!(Sort::parse(sort.key()), sort);
        }
        assert_eq!(Sort::parse("future-setting"), Sort::NameAsc);
    }

    #[test]
    fn metadata_filters_compose_without_searching_ids() {
        let a = item("internal", "Team Alpha", "开发");
        let mut b = item("second", "Alpha Notes", "公开");
        b.folder_id = Some("folder".into());
        b.deleted = true;
        let items = [a, b];
        assert_eq!(
            visible(&items, Filter::All, None, Sort::NameAsc, "ALPHA 开发"),
            [0]
        );
        assert_eq!(
            visible(&items, Filter::All, None, Sort::NameAsc, "\"team alpha\""),
            [0]
        );
        assert!(visible(&items, Filter::All, None, Sort::NameAsc, "internal").is_empty());
        assert_eq!(
            visible(
                &items,
                Filter::Trash,
                Some("folder"),
                Sort::NameAsc,
                "alpha"
            ),
            [1]
        );
    }

    #[test]
    fn structured_search_operators_filter_host_field_type_flags_and_negation() {
        let mut gh = item("1", "GitHub Prod", "alice@company.com");
        gh.website_host = Some("github.com".into());
        gh.favorite = true;
        gh.organization_id = Some("org-1".into());

        let mut ssh = item("2", "Deploy Key", "SHA256:abcd");
        ssh.item_type = 5;
        ssh.reprompt = true;

        let mut gitlab = item("3", "GitLab Personal", "alice@home.org");
        gitlab.website_host = Some("gitlab.com".into());

        let items = [gh, ssh, gitlab];
        let mut index = Index::new(&items);

        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::NameAsc, "host:github"),
            [0]
        );
        assert_eq!(
            index.visible(
                &items,
                Filter::All,
                None,
                Sort::NameAsc,
                "type:ssh is:reprompt"
            ),
            [1]
        );
        assert_eq!(
            index.visible(
                &items,
                Filter::All,
                None,
                Sort::NameAsc,
                "user:alice -is:org"
            ),
            [2]
        );
        assert_eq!(
            index.visible(&items, Filter::All, None, Sort::NameAsc, "is:fav name:prod"),
            [0]
        );
        assert_eq!(index.palette_items(&items, "type:ssh"), &[1]);
    }
}
