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
    /// Which parameters are signed integers narrower than a word.
    pub signed: Vec<bool>,
    pub externs: HashMap<String, Signature>,
    /// The routine's parameter and result types as Rust compares them, and those it declares callees with.
    /// Variadic declarations are left out: they link by symbol.
    pub defined: String,
    pub declared: HashMap<String, String>,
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
    let (result, signed_result) = match &sig.output {
        syn::ReturnType::Default => (0, false),
        syn::ReturnType::Type(_, t) => (mask(t, aliases, abi), matches!(spelled(t, aliases, abi).as_str(), "i8" | "i16")),
    };
    let pointer = matches!(&sig.output, syn::ReturnType::Type(_, t) if spelled(t, aliases, abi).starts_with('*'));
    Signature { params: params.collect(), result, pointer, signed_result }
}

/// A type with the unit's aliases expanded and C's names for the integers replaced.
fn spelled(ty: &syn::Type, aliases: &HashMap<String, syn::Type>, abi: Abi) -> String {
    match ty {
        syn::Type::Ptr(p) => format!("*{}{}", if p.mutability.is_some() { "mut " } else { "const " }, spelled(&p.elem, aliases, abi)),
        syn::Type::Path(p) => {
            let Some(last) = p.path.segments.last() else { return String::new() };
            let name = last.ident.to_string();
            match name.as_str() {
                "c_char" | "c_schar" => "i8",
                "c_uchar" => "u8",
                "c_short" => "i16",
                "c_ushort" => "u16",
                "c_int" => "i32",
                "c_uint" => "u32",
                "c_long" => if abi == Abi::N64 { "i64" } else { "i32" },
                "c_ulong" => if abi == Abi::N64 { "u64" } else { "u32" },
                "c_longlong" => "i64",
                "c_ulonglong" => "u64",
                _ => match aliases.get(&name) {
                    Some(t) => return spelled(t, aliases, abi),
                    None => return last.to_token_stream().to_string(),
                },
            }
            .to_owned()
        }
        other => other.to_token_stream().to_string(),
    }
}

fn types(sig: &syn::Signature, aliases: &HashMap<String, syn::Type>, abi: Abi) -> String {
    let params: Vec<String> = sig
        .inputs
        .iter()
        .filter_map(|a| match a {
            syn::FnArg::Typed(t) => Some(spelled(&t.ty, aliases, abi)),
            syn::FnArg::Receiver(_) => None,
        })
        .collect();
    let result = match &sig.output {
        syn::ReturnType::Default => String::new(),
        syn::ReturnType::Type(_, t) => spelled(t, aliases, abi),
    };
    format!("({}) {result}", params.join(", "))
}

/// The callees each unit declares unlike their definitions. Such a unit checks alone but does not link.
pub fn disagreements<'a>(units: &[&'a Unit]) -> Vec<Option<&'a str>> {
    let defined: HashMap<&str, &str> = units.iter().map(|u| (u.name.as_str(), u.defined.as_str())).collect();
    units
        .iter()
        .map(|u| {
            let mut wrong: Vec<&str> =
                u.declared.iter().filter(|(n, t)| defined.get(n.as_str()).is_some_and(|d| d != t)).map(|(n, _)| n.as_str()).collect();
            wrong.sort();
            wrong.first().copied()
        })
        .collect()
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
    let mut declared = HashMap::new();
    for item in &file.items {
        let syn::Item::ForeignMod(block) = item else { continue };
        for foreign in &block.items {
            match foreign {
                syn::ForeignItem::Fn(f) => {
                    externs.insert(f.sig.ident.to_string(), signature(&f.sig, &aliases, abi));
                    // a bare `fn name();` never called is there for its address, which any signature has
                    let address_only = f.sig.inputs.is_empty()
                        && matches!(f.sig.output, syn::ReturnType::Default)
                        && text.matches(&format!("{}(", f.sig.ident)).count() == 1;
                    if f.sig.variadic.is_none() && !address_only {
                        declared.insert(f.sig.ident.to_string(), types(&f.sig, &aliases, abi));
                    }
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
    let signed = routine.sig.inputs.iter().filter_map(|a| match a {
        syn::FnArg::Typed(t) => Some(matches!(spelled(&t.ty, &aliases, abi).as_str(), "i8" | "i16")),
        syn::FnArg::Receiver(_) => None,
    });
    let signed = signed.collect();
    Ok(Unit {
        name: routine.sig.ident.to_string(),
        signature: signature(&routine.sig, &aliases, abi),
        pointers,
        signed,
        externs,
        defined: types(&routine.sig, &aliases, abi),
        declared,
        statics,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn synthetic_n64_results_extend_narrow_callee_types() {
        let text = r#"
            type Node = ::core::ffi::c_short;
            extern "C" { fn node() -> Node; fn byte() -> u8; }
            #[no_mangle]
            pub unsafe extern "C" fn caller() {}
        "#;
        let unit = parse(text, Abi::N64).unwrap();
        assert_eq!(unit.externs["node"].synthetic_return(Abi::N64, 0x1234_8001), 0xffff_ffff_ffff_8001);
        assert_eq!(unit.externs["byte"].synthetic_return(Abi::N64, 0xf234_80ff), 0xff);
    }

    #[test]
    fn a_callee_declared_unlike_its_definition_is_named() {
        let unit = |text: &str| parse(text, Abi::N64).unwrap();
        let callee = unit("#[no_mangle]\npub unsafe extern \"C\" fn f(a: u8) {}\n");
        let caller = |decl: &str| {
            unit(&format!("type uchar = ::core::ffi::c_uchar;\nextern \"C\" {{ fn f({decl}); }}\n#[no_mangle]\npub unsafe extern \"C\" fn g() {{}}\n"))
        };
        let taking = unit("extern \"C\" { fn f(); }\n#[no_mangle]\npub unsafe extern \"C\" fn g() -> usize { f as usize }\n");
        assert_eq!(disagreements(&[&callee, &taking])[1], None);
        let calling = unit("extern \"C\" { fn f(); }\n#[no_mangle]\npub unsafe extern \"C\" fn g() { f() }\n");
        assert_eq!(disagreements(&[&callee, &calling])[1], Some("f"));
        for (decl, wrong) in [("a: i8", Some("f")), ("a: uchar", None), ("a: u8", None), ("...", None)] {
            assert_eq!(disagreements(&[&callee, &caller(decl)])[1], wrong, "{decl}");
        }
    }

    #[test]
    fn c_long_has_the_selected_abis_width_in_declarations() {
        let definition = "#[no_mangle]\npub unsafe extern \"C\" fn f(p: *mut core::ffi::c_ulong) -> core::ffi::c_long { 0 }";
        for (abi, signed, unsigned, wrong) in [(Abi::N64, "i64", "u64", "i32"), (Abi::O32, "i32", "u32", "i64")] {
            let callee = parse(definition, abi).unwrap();
            let caller = |ret| parse(&format!(
                "extern \"C\" {{ fn f(p: *mut {unsigned}) -> {ret}; }}\n#[no_mangle]\npub unsafe extern \"C\" fn g() {{ f(core::ptr::null_mut()); }}",
            ), abi).unwrap();
            assert_eq!(disagreements(&[&callee, &caller(signed)])[1], None);
            assert_eq!(disagreements(&[&callee, &caller(wrong)])[1], Some("f"));
        }
    }

    #[test]
    fn a_routine_exported_by_name_is_the_routine() {
        let unit = parse("#[export_name = \"main\"]\npub unsafe extern \"C\" fn main() {}\n", Abi::N64);
        assert!(unit.is_ok(), "{:?}", unit.err());
    }
}
