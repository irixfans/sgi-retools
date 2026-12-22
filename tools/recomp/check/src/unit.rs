//! What a translated unit declares: the routine it defines and everything it calls.

use std::collections::HashMap;

use anyhow::{Context, Result};
use quote::ToTokens;

use crate::emu::Signature;

pub struct Unit {
    pub name: String,
    pub signature: Signature,
    /// Which parameters are pointers.
    pub pointers: Vec<bool>,
    pub externs: HashMap<String, Signature>,
    /// Globals declared by name, which have no address to link to.
    pub statics: Vec<String>,
}

fn mask(ty: &syn::Type, aliases: &HashMap<String, syn::Type>) -> u64 {
    let syn::Type::Path(path) = ty else { return u32::MAX.into() };
    let name = path.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default();
    match name.as_str() {
        "c_char" | "c_schar" | "c_uchar" | "i8" | "u8" | "bool" => 0xff,
        "c_short" | "c_ushort" | "i16" | "u16" => 0xffff,
        "c_longlong" | "c_ulonglong" | "i64" | "u64" | "f64" | "c_double" => u64::MAX,
        _ => aliases.get(&name).map_or(u32::MAX.into(), |t| mask(t, aliases)),
    }
}

fn signature(sig: &syn::Signature, aliases: &HashMap<String, syn::Type>) -> Signature {
    let params = sig.inputs.iter().filter_map(|a| match a {
        syn::FnArg::Typed(t) => Some(mask(&t.ty, aliases)),
        syn::FnArg::Receiver(_) => None,
    });
    let result = match &sig.output {
        syn::ReturnType::Default => 0,
        syn::ReturnType::Type(_, t) => mask(t, aliases),
    };
    Signature { params: params.collect(), result }
}

/// `#![feature]` lines and `let ref mut` are all the Rust in a unit that syn needs no help with.
pub fn parse(text: &str) -> Result<Unit> {
    let file = syn::parse_file(text).context("unit does not parse")?;
    let aliases: HashMap<String, syn::Type> = file
        .items
        .iter()
        .filter_map(|i| match i {
            syn::Item::Type(t) => Some((t.ident.to_string(), (*t.ty).clone())),
            _ => None,
        })
        .collect();
    let mut externs = HashMap::new();
    let mut statics = Vec::new();
    for item in &file.items {
        let syn::Item::ForeignMod(block) = item else { continue };
        for foreign in &block.items {
            match foreign {
                syn::ForeignItem::Fn(f) => {
                    externs.insert(f.sig.ident.to_string(), signature(&f.sig, &aliases));
                }
                syn::ForeignItem::Static(s) => statics.push(s.ident.to_string()),
                _ => {}
            }
        }
    }
    let routine = file
        .items
        .iter()
        .find_map(|i| match i {
            syn::Item::Fn(f) if f.attrs.iter().any(|a| a.to_token_stream().to_string().contains("no_mangle")) => Some(f),
            _ => None,
        })
        .context("unit defines no routine")?;
    let pointers = routine.sig.inputs.iter().map(|a| matches!(a, syn::FnArg::Typed(t) if matches!(*t.ty, syn::Type::Ptr(_)))).collect();
    Ok(Unit {
        name: routine.sig.ident.to_string(),
        signature: signature(&routine.sig, &aliases),
        pointers,
        externs,
        statics,
    })
}
