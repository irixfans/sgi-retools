//! Ghidra splits one stack buffer or struct into several locals, which Rust is free to place anywhere. When a
//! routine lends one out, keep them all where their names say they were.

use std::collections::BTreeMap;

use quote::format_ident;
use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{Expr, Pat, Stmt, parse_quote};

use crate::ty::path_name;

/// How far below the frame's top a local sits: `uStack_57` is 0x57.
fn offset(name: &str) -> Option<u64> {
    let (kind, hex) = name.rsplit_once('_')?;
    (kind.ends_with("Stack") || kind == "local").then(|| u64::from_str_radix(hex, 16).ok())?
}

fn size(ty: &syn::Type, pointer_bytes: u64) -> Option<u64> {
    match ty {
        syn::Type::Ptr(_) => Some(pointer_bytes),
        syn::Type::Array(a) => match &a.len {
            Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(n), .. }) => Some(size(&a.elem, pointer_bytes)? * n.base10_parse::<u64>().ok()?),
            _ => None,
        },
        syn::Type::Path(p) => match p.path.segments.last()?.ident.to_string().as_str() {
            "i8" | "u8" | "bool" | "c_char" | "c_uchar" | "c_schar" => Some(1),
            "i16" | "u16" | "c_short" | "c_ushort" => Some(2),
            "i32" | "u32" | "f32" | "c_int" | "c_uint" | "c_float" => Some(4),
            "i64" | "u64" | "f64" | "c_longlong" | "c_ulonglong" | "c_double" => Some(8),
            "isize" | "usize" | "Option" => Some(pointer_bytes),
            _ => None,
        },
        _ => None,
    }
}

struct Local {
    name: syn::Ident,
    ty: syn::Type,
    value: Expr,
    size: u64,
}

#[derive(Default)]
struct Lent(bool);

impl<'a> Visit<'a> for Lent {
    fn visit_expr(&mut self, e: &'a Expr) {
        let place = match e {
            Expr::RawAddr(r) => Some(&*r.expr),
            Expr::Reference(r) => Some(&*r.expr),
            Expr::MethodCall(m) if matches!(m.method.to_string().as_str(), "as_mut_ptr" | "as_ptr") => Some(&*m.receiver),
            _ => None,
        };
        self.0 |= place.and_then(path_name).is_some_and(|n| offset(&n).is_some());
        visit::visit_expr(self, e);
    }
}

struct Fields<'a>(&'a BTreeMap<u64, Local>);

impl VisitMut for Fields<'_> {
    fn visit_expr_mut(&mut self, e: &mut Expr) {
        let local = path_name(e).and_then(|n| Some((offset(&n)?, n))).and_then(|(at, n)| self.0.get(&at).filter(|l| l.name == n));
        match local {
            Some(Local { name, .. }) => *e = parse_quote!(frame.#name),
            None => visit_mut::visit_expr_mut(self, e),
        }
    }
}

fn declared(stmt: &Stmt, pointer_bytes: u64) -> Option<(u64, Local)> {
    let Stmt::Local(local) = stmt else { return None };
    let Pat::Type(typed) = &local.pat else { return None };
    let Pat::Ident(name) = &*typed.pat else { return None };
    let at = offset(&name.ident.to_string())?;
    let value = (*local.init.as_ref()?.expr).clone();
    Some((at, Local { name: name.ident.clone(), ty: (*typed.ty).clone(), value, size: size(&typed.ty, pointer_bytes)? }))
}

/// Gathers the stack locals into one struct and returns its declaration, when any of them is pointed at.
pub fn gather(function: &mut syn::ItemFn, pointer_bits: u32) -> Option<syn::Item> {
    let mut lent = Lent::default();
    lent.visit_block(&function.block);
    if !lent.0 {
        return None;
    }
    let bytes = u64::from(pointer_bits / 8);
    let locals: BTreeMap<u64, Local> = function.block.stmts.iter().filter_map(|s| declared(s, bytes)).collect();
    let top = locals.keys().next_back()?.next_multiple_of(8);
    let (mut names, mut types, mut values): (Vec<syn::Ident>, Vec<syn::Type>, Vec<Expr>) = Default::default();
    let (mut end, mut gaps) = (0, 0);
    let mut gap = |from: u64, to: u64, names: &mut Vec<syn::Ident>, types: &mut Vec<syn::Type>, values: &mut Vec<Expr>| {
        if to > from {
            let length = syn::LitInt::new(&(to - from).to_string(), proc_macro2::Span::call_site());
            names.push(format_ident!("_gap{gaps}"));
            types.push(parse_quote!([u8; #length]));
            values.push(parse_quote!([0; #length]));
            gaps += 1;
        }
    };
    // the deepest local comes first in memory
    for (&at, local) in locals.iter().rev() {
        let start = top - at;
        // locals that overlap cannot be fields of one struct
        if start < end {
            return None;
        }
        gap(end, start, &mut names, &mut types, &mut values);
        names.push(local.name.clone());
        types.push(local.ty.clone());
        values.push(local.value.clone());
        end = start + local.size;
    }
    gap(end, top, &mut names, &mut types, &mut values);
    function.block.stmts.retain(|s| declared(s, bytes).is_none());
    Fields(&locals).visit_block_mut(&mut function.block);
    function.block.stmts.insert(0, parse_quote!(let mut frame: Frame = Frame { #(#names: #values),* };));
    Some(parse_quote!(#[repr(C, align(8))] struct Frame { #(#names: #types),* }))
}
