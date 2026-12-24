// Copyright 2026 Open Rattle contributors
// SPDX-License-Identifier: Apache-2.0

//! Which side's `eq` the methods of a slice call: an `eq` can see it, and `strip_prefix` differs from `starts_with`.

use std::cell::Cell;

thread_local! {
    static LEFT: Cell<&'static str> = Cell::new("");
}

struct Sided(&'static str);

impl PartialEq for Sided {
    fn eq(&self, _: &Self) -> bool {
        LEFT.with(|left| left.set(self.0));
        true
    }
}

fn left(work: impl FnOnce() -> bool) -> &'static str {
    assert!(work());
    LEFT.with(|left| left.replace("nobody"))
}

fn main() {
    let (items, part) = ([Sided("items"), Sided("items")], [Sided("part")]);
    println!("== {}", left(|| items[..1] == part[..]));
    println!("contains {}", left(|| items.contains(&part[0])));
    println!("starts_with {}", left(|| items.starts_with(&part)));
    println!("ends_with {}", left(|| items.ends_with(&part)));
    println!("strip_prefix {}", left(|| items.strip_prefix(&part).is_some()));
    println!("strip_suffix {}", left(|| items.strip_suffix(&part).is_some()));
}
