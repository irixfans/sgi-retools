//! What a translated unit declares: the routine it defines and everything it calls.

use std::collections::HashMap;

use anyhow::{Context, Result};
use quote::ToTokens;

use crate::emu::{Abi, Signature};

pub struct Unit {
    pub name: String,
    pub signature: Signature,
    /// Which parameters are pointers.
    pub pointers: Vec<bool>,
    pub externs: HashMap<String, Signature>,
    /// Globals declared by name, which have no address to link to.
    pub statics: Vec<String>,
}

fn mask(ty: &syn::Type, aliases: &HashMap<String, syn::Type>, abi: Abi) -> u64 {
    // pointers and longs are as wide as the registers of the ABI
    let word = if abi == Abi::N64 { u64::MAX } else { u32::MAX.into() };
    let syn::Type::Path(path) = ty else { return word };
    let name = path.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default();
    match name.as_str() {
        "c_char" | "c_schar" | "c_uchar" | "i8" | "u8" | "bool" => 0xff,
        "c_short" | "c_ushort" | "i16" | "u16" => 0xffff,
        "c_longlong" | "c_ulonglong" | "i64" | "u64" | "f64" | "c_double" => u64::MAX,
        "c_long" | "c_ulong" | "isize" | "usize" | "intptr_t" | "uintptr_t" => word,
        "c_int" | "c_uint" | "i32" | "u32" => u32::MAX.into(),
        _ => aliases.get(&name).map_or(word, |t| mask(t, aliases, abi)),
    }
}

fn signature(sig: &syn::Signature, aliases: &HashMap<String, syn::Type>, abi: Abi) -> Signature {
    let params = sig.inputs.iter().filter_map(|a| match a {
        syn::FnArg::Typed(t) => Some(mask(&t.ty, aliases, abi)),
        syn::FnArg::Receiver(_) => None,
    });
    let result = match &sig.output {
        syn::ReturnType::Default => 0,
        syn::ReturnType::Type(_, t) => mask(t, aliases, abi),
    };
    Signature { params: params.collect(), result }
}

/// `#![feature]` lines and `let ref mut` are all the Rust in a unit that syn needs no help with.
pub fn parse(text: &str, abi: Abi) -> Result<Unit> {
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
                    externs.insert(f.sig.ident.to_string(), signature(&f.sig, &aliases, abi));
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
            syn::Item::Fn(f) if f.attrs.iter().any(|a| { let a = a.to_token_stream().to_string(); a.contains("no_mangle") || a.contains("export_name") }) => Some(f),
            _ => None,
        })
        .context("unit defines no routine")?;
    let pointers = routine.sig.inputs.iter().map(|a| matches!(a, syn::FnArg::Typed(t) if matches!(*t.ty, syn::Type::Ptr(_)))).collect();
    Ok(Unit {
        name: routine.sig.ident.to_string(),
        signature: signature(&routine.sig, &aliases, abi),
        pointers,
        externs,
        statics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_routine_exported_by_name_is_the_routine() {
        let unit = parse("#[export_name = \"main\"]\npub unsafe extern \"C\" fn main() {}\n", Abi::N64);
        assert!(unit.is_ok(), "{:?}", unit.err());
    }
}
