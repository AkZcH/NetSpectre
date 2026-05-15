use std::cmp::Reverse;
use std::collections::HashMap;
use std::hash::Hash;

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RankedItem<T> {
    pub item: T,
    pub count: u64,
}

pub fn top_n<T>(counts: &HashMap<T, u64>, limit: usize) -> Vec<RankedItem<T>>
where
    T: Clone + Eq + Hash + Ord,
{
    let mut items: Vec<_> = counts
        .iter()
        .map(|(item, count)| RankedItem {
            item: item.clone(),
            count: *count,
        })
        .collect();

    items.sort_by_key(|item| (Reverse(item.count), item.item.clone()));
    items.truncate(limit);
    items
}
