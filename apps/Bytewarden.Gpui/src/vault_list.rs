use std::{cmp::Ordering, collections::HashMap};

use bytewarden_core::desktop::Item;
use zeroize::Zeroize;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Filter {
    All,
    Favorites,
    Kind(u8),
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

#[derive(Clone, Copy)]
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
                for &i in order {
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

/// Contiguous-arena normalized display metadata and one lazily selected order per snapshot.
/// Packs all lowercased `name`, `subtitle`, and `website_host` slices into a single `String`
/// buffer (2 heap allocations for 10,000 items instead of 30,000), zeroized on drop.
/// Item IDs and secret detail never enter search.
#[derive(Default)]
pub struct Index {
    arena: String,
    spans: Vec<Span>,
    order: Vec<usize>,
    sort: Option<Sort>,
    folder_rows: FolderRows,
    palette: Option<(String, Vec<usize>)>,
}

impl Drop for Index {
    fn drop(&mut self) {
        self.arena.zeroize();
    }
}

impl Index {
    pub fn new(items: &[Item]) -> Self {
        let estimated_bytes: usize = items
            .iter()
            .map(|it| {
                it.name.len() + it.subtitle.len() + it.website_host.as_deref().map_or(0, str::len)
            })
            .sum();
        let mut arena = String::with_capacity(estimated_bytes);
        let mut spans = Vec::with_capacity(items.len());

        for item in items {
            let name_start = arena.len() as u32;
            push_lowercase(&mut arena, &item.name);
            let sub_start = arena.len() as u32;
            push_lowercase(&mut arena, &item.subtitle);
            let host_start = arena.len() as u32;
            if let Some(host) = item.website_host.as_deref() {
                push_lowercase(&mut arena, host);
            }
            let end = arena.len() as u32;
            spans.push(Span {
                name_start,
                sub_start,
                host_start,
                end,
            });
        }

        Self {
            arena,
            spans,
            order: (0..items.len()).collect(),
            sort: None,
            folder_rows: FolderRows::Cold,
            palette: None,
        }
    }

    #[inline]
    fn slices(&self, index: usize) -> (&str, &str, &str) {
        let s = self.spans[index];
        (
            &self.arena[s.name_start as usize..s.sub_start as usize],
            &self.arena[s.sub_start as usize..s.host_start as usize],
            &self.arena[s.host_start as usize..s.end as usize],
        )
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
                    let (name, subtitle, host) = self.slices(*index);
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

    pub fn visible(
        &mut self,
        items: &[Item],
        filter: Filter,
        folder: Option<&str>,
        sort: Sort,
        query: &str,
    ) -> Vec<usize> {
        if self.sort != Some(sort) {
            let arena = &self.arena;
            let spans = &self.spans;
            self.order.sort_unstable_by(|i, j| {
                let (a, b) = (&items[*i], &items[*j]);
                let si = spans[*i];
                let sj = spans[*j];
                let name_a = &arena[si.name_start as usize..si.sub_start as usize];
                let name_b = &arena[sj.name_start as usize..sj.sub_start as usize];
                let name = name_a.cmp(name_b);
                let order = match sort {
                    Sort::NameAsc => name,
                    Sort::NameDesc => name.reverse(),
                    Sort::Recent => date_order(&b.revision_date, &a.revision_date).then(name),
                    Sort::Oldest => date_order(&a.revision_date, &b.revision_date).then(name),
                };
                order.then(a.id.cmp(&b.id)).then(i.cmp(j))
            });
            self.sort = Some(sort);
            self.folder_rows = FolderRows::Cold;
        }
        if folder.is_some() {
            self.folder_rows.prepare(&self.order, items);
        }
        let indexed = folder.and_then(|f| self.folder_rows.get(f));
        let scan_folder = folder.filter(|_| indexed.is_none());
        let parsed = parse_query(query);
        indexed
            .unwrap_or(&self.order)
            .iter()
            .copied()
            .filter(|index| {
                let item = &items[*index];
                if !category(item, filter) {
                    return false;
                }
                if scan_folder.is_some_and(|f| item.folder_id.as_deref().unwrap_or("") != f) {
                    return false;
                }
                if parsed.is_empty() {
                    return true;
                }
                let (name, subtitle, host) = self.slices(*index);
                matches_terms(item, name, subtitle, host, &parsed)
            })
            .collect()
    }
}

#[inline]
fn push_lowercase(out: &mut String, text: &str) {
    if text.is_ascii() {
        let start = out.len();
        out.push_str(text);
        // SAFETY: `text` is pure ASCII, so lowercasing bytes in place preserves UTF-8 validity.
        unsafe { out.as_bytes_mut()[start..].make_ascii_lowercase() };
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
        }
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
