//! First passes: primitive types, names from the rules, and c2rust's place temporaries.

use std::collections::HashMap;

use syn::visit_mut::{self, VisitMut};
use syn::{Block, Expr, ForeignItem, Item, Pat, Stmt, Type, UnOp, parse_quote};

use crate::rules::Rules;
use crate::ty::{path_name, unparen};

struct Types<'a> {
    aliases: HashMap<String, Type>,
    rules: &'a Rules,
}

fn c_type(name: &str, pointer_bits: u32) -> Option<&'static str> {
    Some(match name {
        "c_char" | "c_schar" => "i8",
        "c_uchar" => "u8",
        "c_short" => "i16",
        "c_ushort" => "u16",
        "c_int" => "i32",
        "c_uint" => "u32",
        "c_long" if pointer_bits == 64 => "i64",
        "c_long" => "i32",
        "c_ulong" if pointer_bits == 64 => "u64",
        "c_ulong" => "u32",
        "c_longlong" => "i64",
        "c_ulonglong" => "u64",
        "c_float" => "f32",
        "c_double" => "f64",
        "intptr_t" => "isize",
        "uintptr_t" => "usize",
        _ => return None,
    })
}

impl VisitMut for Types<'_> {
    fn visit_type_mut(&mut self, ty: &mut Type) {
        for _ in 0..16 {
            let Type::Path(p) = ty else { break };
            let Some(last) = p.path.segments.last() else { break };
            let name = last.ident.to_string();
            let single = p.path.segments.len() == 1 && last.arguments.is_none();
            let next = if let Some(primitive) = c_type(&name, self.rules.pointer_bits) {
                primitive.to_string()
            } else if single && self.aliases.contains_key(&name) {
                *ty = self.aliases[&name].clone();
                continue;
            } else if single && self.rules.types.get(&name).is_some_and(|t| *t != name) {
                self.rules.types[&name].clone()
            } else {
                break;
            };
            match syn::parse_str(&next) {
                Ok(new) => *ty = new,
                Err(_) => break,
            }
        }
        visit_mut::visit_type_mut(self, ty);
    }

    fn visit_path_mut(&mut self, path: &mut syn::Path) {
        if path.segments.first().is_some_and(|s| s.ident == "core" || s.ident == "libc") {
            path.leading_colon = None;
        }
        visit_mut::visit_path_mut(self, path);
    }
}

/// Inline every type alias, so no unit carries definitions another could disagree with.
pub fn types(file: &mut syn::File, rules: &Rules) {
    let aliases = file
        .items
        .iter()
        .filter_map(|i| match i {
            Item::Type(t) if t.generics.params.is_empty() => Some((t.ident.to_string(), (*t.ty).clone())),
            _ => None,
        })
        .collect();
    file.items.retain(|i| !matches!(i, Item::Type(t) if t.generics.params.is_empty()));
    Types { aliases, rules }.visit_file_mut(file);
}

/// The address in a name Ghidra or the facts made from one.
pub fn placeholder(name: &str) -> Option<u64> {
    let hex = ["fn_", "FUN_", "func_0x"].iter().find_map(|p| name.strip_prefix(p))?;
    (hex.len() >= 6).then(|| u64::from_str_radix(hex, 16).ok()).flatten()
}

struct Names<'a>(&'a Rules);

impl Names<'_> {
    fn rename(&self, ident: &mut syn::Ident) {
        if let Some(address) = placeholder(&ident.to_string()) {
            let name = self.0.names.get(&address).cloned().unwrap_or_else(|| format!("fn_{address:x}"));
            *ident = syn::Ident::new(&name, ident.span());
        }
    }
}

impl VisitMut for Names<'_> {
    fn visit_expr_path_mut(&mut self, e: &mut syn::ExprPath) {
        if e.path.segments.len() == 1 {
            self.rename(&mut e.path.segments[0].ident);
        }
    }

    fn visit_foreign_item_fn_mut(&mut self, f: &mut syn::ForeignItemFn) {
        self.rename(&mut f.sig.ident);
    }

    fn visit_item_fn_mut(&mut self, f: &mut syn::ItemFn) {
        self.rename(&mut f.sig.ident);
        visit_mut::visit_item_fn_mut(self, f);
    }
}

pub fn names(file: &mut syn::File, rules: &Rules) {
    Names(rules).visit_file_mut(file);
}

/// A call through a constant address, as c2rust writes it: a transmute of the number, perhaps with `.expect()`.
fn constant_target(func: &Expr) -> Option<(u64, syn::TypeBareFn)> {
    let mut e = unparen(func);
    if let Expr::MethodCall(m) = e {
        if m.method != "expect" {
            return None;
        }
        e = unparen(&m.receiver);
    }
    let Expr::Call(call) = e else { return None };
    let Expr::Path(path) = unparen(&call.func) else { return None };
    let last = path.path.segments.last()?;
    let syn::PathArguments::AngleBracketed(generics) = &last.arguments else { return None };
    if last.ident != "transmute" || call.args.len() != 1 {
        return None;
    }
    let syn::GenericArgument::Type(mut target) = generics.args.last()?.clone() else { return None };
    if let Type::Path(p) = &target {
        let option = p.path.segments.last().filter(|s| s.ident == "Option")?;
        let syn::PathArguments::AngleBracketed(inner) = &option.arguments else { return None };
        let syn::GenericArgument::Type(t) = inner.args.first()? else { return None };
        target = t.clone();
    }
    let Type::BareFn(signature) = target else { return None };
    let mut address = unparen(&call.args[0]);
    while let Expr::Cast(c) = address {
        address = unparen(&c.expr);
    }
    let Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(n), .. }) = address else { return None };
    Some((n.base10_parse().ok()?, signature))
}

struct ConstantCalls<'a> {
    rules: &'a Rules,
    declared: HashMap<String, String>,
    added: Vec<ForeignItem>,
}

impl VisitMut for ConstantCalls<'_> {
    fn visit_expr_call_mut(&mut self, call: &mut syn::ExprCall) {
        visit_mut::visit_expr_call_mut(self, call);
        let Some((address, signature)) = constant_target(&call.func) else { return };
        let Some(name) = self.rules.names.get(&address) else { return };
        let ident = syn::Ident::new(name, proc_macro2::Span::call_site());
        let inputs = signature.inputs.iter().enumerate().map(|(i, a)| {
            let (arg, ty) = (syn::Ident::new(&format!("a{i}"), ident.span()), &a.ty);
            quote::quote!(#arg: #ty)
        });
        let output = &signature.output;
        let declaration: ForeignItem = parse_quote!(fn #ident(#(#inputs),*) #output;);
        let text = quote::quote!(#declaration).to_string();
        match self.declared.get(name) {
            Some(old) if *old != text => return,
            Some(_) => {}
            None => {
                self.declared.insert(name.clone(), text);
                self.added.push(declaration);
            }
        }
        *call.func = parse_quote!(#ident);
    }
}

/// What c2rust's `Some(p.expect(..)).expect(..)` wraps: the Option holding a code pointer, if `e` is that chain.
fn unchecked_pointer(e: &Expr) -> Option<&Expr> {
    let mut e = unparen(e);
    let mut stripped = false;
    loop {
        match e {
            Expr::MethodCall(m) if m.method == "expect" && m.args.len() == 1 => e = unparen(&m.receiver),
            Expr::Call(c) if c.args.len() == 1 && matches!(unparen(&c.func), Expr::Path(p) if p.path.is_ident("Some")) => {
                e = unparen(&c.args[0])
            }
            _ => return stripped.then_some(e),
        }
        stripped = true;
    }
}

struct PointerCalls {
    stub: syn::Ident,
    used: bool,
}

impl VisitMut for PointerCalls {
    fn visit_expr_call_mut(&mut self, call: &mut syn::ExprCall) {
        visit_mut::visit_expr_call_mut(self, call);
        let Expr::Call(cast) = unparen(&call.func) else { return };
        let Expr::Path(path) = unparen(&cast.func) else { return };
        let Some(last) = path.path.segments.last() else { return };
        let syn::PathArguments::AngleBracketed(generics) = &last.arguments else { return };
        let Some(syn::GenericArgument::Type(target)) = generics.args.last() else { return };
        if last.ident != "transmute" || cast.args.len() != 1 {
            return;
        }
        let Some(pointer) = unchecked_pointer(&cast.args[0]) else { return };
        // A Rust code pointer may not be 0, so a 0 word goes through a stub that jumps to 0 as the original does.
        let stub = &self.stub;
        *call.func = parse_quote!(::core::mem::transmute::<usize, #target>(match ::core::mem::transmute::<_, usize>(#pointer) {
            0 => #stub as usize,
            word => word,
        }));
        self.used = true;
    }
}

/// Calls through a code pointer, which c2rust checks for null, call whatever the pointer holds.
pub fn pointer_calls(file: &mut syn::File) {
    let Some(name) = file.items.iter().find_map(|i| match i {
        Item::Fn(f) => Some(f.sig.ident.to_string()),
        _ => None,
    }) else {
        return;
    };
    let mut calls = PointerCalls { stub: quote::format_ident!("{name}_null_call"), used: false };
    calls.visit_file_mut(file);
    if !calls.used {
        return;
    }
    let stub = calls.stub;
    // named after the routine, so units linked into one image never define it twice
    let text = format!(
        ".pushsection .text.{stub},\"ax\",@progbits\n.globl {stub}\n.hidden {stub}\n.set push\n.set noreorder\n{stub}:\n jr $0\n nop\n.set pop\n.popsection"
    );
    file.attrs.push(parse_quote!(#![feature(asm_experimental_arch)]));
    file.items.push(parse_quote!(extern "C" { fn #stub(); }));
    file.items.push(parse_quote!(::core::arch::global_asm!(#text);));
}

pub fn constant_calls(file: &mut syn::File, rules: &Rules) {
    let declared = file
        .items
        .iter()
        .filter_map(|i| match i {
            Item::ForeignMod(m) => Some(&m.items),
            _ => None,
        })
        .flatten()
        .filter_map(|i| match i {
            ForeignItem::Fn(f) => Some((f.sig.ident.to_string(), quote::quote!(#i).to_string())),
            _ => None,
        })
        .collect();
    let mut pass = ConstantCalls { rules, declared, added: Vec::new() };
    pass.visit_file_mut(file);
    if pass.added.is_empty() {
        return;
    }
    let block = file.items.iter_mut().find_map(|i| match i {
        Item::ForeignMod(m) => Some(m),
        _ => None,
    });
    match block {
        Some(m) => m.items.extend(pass.added),
        None => {
            let added = pass.added;
            file.items.insert(0, parse_quote!(extern "C" { #(#added)* }));
        }
    }
}

/// Ghidra prints a 32-bit pointer in a variadic list sign-extended to 64 bits, which o32 passes in two registers.
pub fn varargs(file: &mut syn::File, rules: &Rules) {
    if rules.pointer_bits != 32 {
        return;
    }
    let fixed: std::collections::HashMap<String, usize> = file
        .items
        .iter()
        .filter_map(|i| match i {
            Item::ForeignMod(m) => Some(&m.items),
            _ => None,
        })
        .flatten()
        .filter_map(|i| match i {
            ForeignItem::Fn(f) if f.sig.variadic.is_some() => Some((f.sig.ident.to_string(), f.sig.inputs.len())),
            _ => None,
        })
        .collect();
    Narrow(fixed).visit_file_mut(file);
}

struct Narrow(std::collections::HashMap<String, usize>);

fn literal_behind_casts(e: &Expr) -> Option<u64> {
    match e {
        Expr::Cast(c) => literal_behind_casts(&c.expr),
        Expr::Paren(p) => literal_behind_casts(&p.expr),
        Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(n), .. }) => n.base10_parse().ok(),
        _ => None,
    }
}

impl VisitMut for Narrow {
    fn visit_expr_call_mut(&mut self, call: &mut syn::ExprCall) {
        syn::visit_mut::visit_expr_call_mut(self, call);
        let Expr::Path(path) = &*call.func else { return };
        let Some(&fixed) = path.path.get_ident().and_then(|i| self.0.get(&i.to_string())) else { return };
        for argument in call.args.iter_mut().skip(fixed) {
            if let Some(value) = literal_behind_casts(argument).filter(|v| v >> 31 == 0x1_ffff_ffff) {
                let narrow = syn::LitInt::new(&format!("{:#x}u32", value as u32), proc_macro2::Span::call_site());
                *argument = parse_quote!(#narrow);
            }
        }
    }
}

fn has_call(e: &Expr) -> bool {
    struct Find(bool);
    impl<'a> syn::visit::Visit<'a> for Find {
        fn visit_expr_call(&mut self, _: &'a syn::ExprCall) {
            self.0 = true;
        }
    }
    let mut find = Find(false);
    syn::visit::Visit::visit_expr(&mut find, e);
    find.0
}

/// `let ref mut fresh0 = PLACE; *fresh0 = v;` is `PLACE = v;` when computing `v` does nothing else.
struct Fresh;

impl VisitMut for Fresh {
    fn visit_block_mut(&mut self, block: &mut Block) {
        visit_mut::visit_block_mut(self, block);
        let mut i = 0;
        while i + 1 < block.stmts.len() {
            let merged = match (&block.stmts[i], &block.stmts[i + 1]) {
                (Stmt::Local(local), Stmt::Expr(Expr::Assign(assign), semi)) => match (&local.pat, &local.init) {
                    (Pat::Ident(p), Some(init)) if p.by_ref.is_some() && p.ident.to_string().starts_with("fresh") => {
                        let through = match &*assign.left {
                            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => path_name(&u.expr),
                            _ => None,
                        };
                        (through == Some(p.ident.to_string()) && !has_call(&assign.right)).then(|| {
                            let mut assign = assign.clone();
                            assign.left = init.expr.clone();
                            Stmt::Expr(Expr::Assign(assign), *semi)
                        })
                    }
                    _ => None,
                },
                _ => None,
            };
            if let Some(stmt) = merged {
                block.stmts.splice(i..i + 2, [stmt]);
            }
            i += 1;
        }
    }
}

pub fn fresh(file: &mut syn::File) {
    Fresh.visit_file_mut(file);
}
