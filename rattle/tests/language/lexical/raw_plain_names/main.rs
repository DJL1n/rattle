// Copyright 2026 Anthropic PBC
// SPDX-License-Identifier: Apache-2.0

//! As in Rust, `r#` may come before any name, and `r#a` is the name `a`. A lifetime may have it too.

fn f(r#foo: u64) -> u64 {
    foo + r#foo
}

fn g(r#ensures: u64) -> u64 {
    r#ensures
}

fn h<'r#type>(x: &'r#type u64) -> &'r#type u64 {
    x
}

fn k<'r#a>(x: &'r#a u64) -> &'r#a u64 {
    x
}

fn main() {
    let value = 3;
    println!("{} {} {} {}", f(1), g(2), h(&value), r#k(&value));
}
