//! Turns c2rust's C-shaped unit for one routine into idiomatic Rust, as a rules file directs (RULES.md).

mod frame;
mod machine;
mod normalize;
mod rules;
mod tidy;
mod ty;
mod variadic;
mod volatile;

use std::collections::{BTreeSet, HashMap};

use anyhow::{Context, Result};
use syn::visit::Visit;
use syn::visit_mut::VisitMut;
use syn::{ForeignItem, Item};

pub use rules::Rules;
use ty::{Env, Ty};

pub struct Output {
    pub text: String,
    /// What still reads as machine code: left for a lint or a better rule.
    pub left: Vec<String>,
}

fn environment(file: &syn::File, function: &syn::ItemFn, pointer_bits: u32) -> Env {
    let mut env = Env { pointer_bits, ..Env::default() };
    let of = |t: &syn::Type| Ty::of(t, pointer_bits);
    for item in &file.items {
        if let Item::Struct(s) = item {
            for field in &s.fields {
                if let Some(name) = &field.ident {
                    env.fields.insert((s.ident.to_string(), name.to_string()), of(&field.ty));
                }
            }
        }
        let Item::ForeignMod(block) = item else { continue };
        for foreign in &block.items {
            match foreign {
                ForeignItem::Fn(f) => {
                    let params = f.sig.inputs.iter().filter_map(|a| match a {
                        syn::FnArg::Typed(t) => Some(of(&t.ty)),
                        syn::FnArg::Receiver(_) => None,
                    });
                    let result = match &f.sig.output {
                        syn::ReturnType::Default => None,
                        syn::ReturnType::Type(_, t) => Some(of(t)),
                    };
                    env.functions.insert(f.sig.ident.to_string(), (params.collect(), result));
                }
                ForeignItem::Static(s) => {
                    env.values.insert(s.ident.to_string(), of(&s.ty));
                }
                _ => {}
            }
        }
    }
    struct Bindings<'e>(&'e mut Env);
    impl<'a> Visit<'a> for Bindings<'_> {
        fn visit_pat_type(&mut self, p: &'a syn::PatType) {
            if let syn::Pat::Ident(name) = &*p.pat {
                let ty = Ty::of(&p.ty, self.0.pointer_bits);
                self.0.values.insert(name.ident.to_string(), ty);
            }
        }
    }
    Bindings(&mut env).visit_item_fn(function);
    env
}

/// What a reader would still have to decode.
fn lint(file: &syn::File, left: &mut BTreeSet<String>) {
    struct Lint<'l>(&'l mut BTreeSet<String>);
    impl<'a> Visit<'a> for Lint<'_> {
        fn visit_ident(&mut self, i: &'a proc_macro2::Ident) {
            let name = i.to_string();
            if normalize::placeholder(&name).is_some() {
                self.0.insert(format!("unnamed {name}"));
            } else if name == "current_block" {
                self.0.insert("state machine".into());
            } else if name == "transmute" {
                self.0.insert("number cast to a function pointer".into());
            } else if name == "asm" {
                self.0.insert("asm".into());
            }
        }
    }
    Lint(left).visit_file(file);
}

/// Rewrite one unit; `address` is its routine's, for the placement attributes.
pub fn rewrite(unit: &str, rules: &Rules, address: u64) -> Result<Output> {
    let mut file = syn::parse_file(unit).context("unit does not parse")?;
    // raw borrows are stable now; a variadic routine still needs its own feature line
    for attribute in &mut file.attrs {
        if let syn::Meta::List(list) = &mut attribute.meta {
            if list.path.is_ident("feature") {
                let kept: Vec<proc_macro2::TokenTree> =
                    list.tokens.clone().into_iter().filter(|t| matches!(t, proc_macro2::TokenTree::Ident(i) if i != "raw_ref_op")).collect();
                list.tokens = quote::quote!(#(#kept),*);
            }
        }
    }
    file.attrs.retain(|a| !matches!(&a.meta, syn::Meta::List(l) if l.path.is_ident("feature") && l.tokens.is_empty()));
    normalize::types(&mut file, rules);
    normalize::fresh(&mut file);
    normalize::constant_calls(&mut file, rules);
    normalize::pointer_calls(&mut file);
    normalize::names(&mut file, rules);
    normalize::varargs(&mut file, rules);
    let mut left = BTreeSet::new();
    let mut statics = HashMap::new();
    for item in &file.items {
        let Item::ForeignMod(block) = item else { continue };
        for foreign in &block.items {
            if let ForeignItem::Static(s) = foreign {
                let name = s.ident.to_string();
                if rules.cp0.registers.contains_key(&name) {
                    statics.insert(name, Ty::of(&s.ty, rules.pointer_bits));
                }
            }
        }
    }
    // c2rust makes only the routine `pub`; a static helper may come before it
    let at = file.items.iter().position(|i| matches!(i, Item::Fn(f) if matches!(f.vis, syn::Visibility::Public(_)))).context("unit defines no routine")?;
    let Item::Fn(mut function) = file.items[at].clone() else { unreachable!() };
    let env = environment(&file, &function, rules.pointer_bits);
    let mut machine = machine::Machine { rules, env: &env, constants: HashMap::new(), statics: statics.clone(), left: BTreeSet::new() };
    machine.constants = machine::constants(&machine, &function.block);
    machine.visit_block_mut(&mut function.block);
    left.extend(std::mem::take(&mut machine.left));
    let mut symbols = machine::Symbols { machine: &machine, used: BTreeSet::new(), called: BTreeSet::new() };
    symbols.visit_block_mut(&mut function.block);
    let (used, mut called) = (symbols.used, symbols.called);
    variadic::home_slots(&mut function, rules.pointer_bits);
    let frame = frame::gather(&mut function, rules.pointer_bits);
    tidy::function(&mut function, &env);
    tidy::parameters(&mut function);
    // the parameters have their new names by now
    let renamed = environment(&file, &function, rules.pointer_bits);
    tidy::Unchecked(&renamed).visit_block_mut(&mut function.block);
    let mut volatile = volatile::Volatile {
        env: &renamed,
        access64: rules.access64.as_ref(),
        device: rules.device_memory.as_ref(),
        unaligned: rules.unaligned.get(&address).map_or(&[], Vec::as_slice),
        locals: BTreeSet::new(),
        left: BTreeSet::new(),
        packed: false,
    };
    volatile::NullTests::default().visit_block_mut(&mut function.block);
    volatile.device_locals(&function.block);
    volatile.visit_block_mut(&mut function.block);
    left.extend(volatile.left);
    let packed = volatile.packed;
    // after the volatile pass: the list is the routine's own stack
    variadic::registers(&mut function, rules.pointer_bits);
    for attributes in rules.attributes.iter().filter(|a| (a.start..a.end).contains(&address)).take(1) {
        for line in &attributes.lines {
            let line = line.replace("{offset:05x}", &format!("{:05x}", address - attributes.offset_from));
            let parsed: syn::ItemStruct = syn::parse_str(&format!("{line} struct S;")).with_context(|| format!("attribute {line}"))?;
            function.attrs.extend(parsed.attrs);
        }
    }
    file.items[at] = Item::Fn(function);
    if packed {
        file.items.splice(at..at, volatile::unaligned_type());
    }
    if let Some(frame) = frame {
        file.items.insert(at, frame);
    }
    // what the runtime now does needs no declaration
    for item in &mut file.items {
        if let Item::ForeignMod(block) = item {
            let kept = std::mem::take(&mut block.items).into_iter().filter(|f| match f {
                ForeignItem::Static(s) => !statics.contains_key(&s.ident.to_string()),
                ForeignItem::Fn(f) => !rules.privileged.contains_key(&f.sig.ident.to_string()),
                _ => true,
            });
            block.items = kept.collect();
            for item in &mut block.items {
                if let ForeignItem::Fn(f) = item {
                    tidy::declaration(&mut f.sig);
                }
            }
            let mut seen = BTreeSet::new();
            block.items.retain(|f| match f {
                ForeignItem::Fn(f) => seen.insert(f.sig.ident.to_string()),
                _ => true,
            });
        }
    }
    file.items.retain(|i| !matches!(i, Item::ForeignMod(m) if m.items.is_empty()));
    // a routine the unit already declares or defines needs no second declaration
    for item in &file.items {
        match item {
            Item::Fn(f) => drop(called.remove(&f.sig.ident.to_string())),
            Item::ForeignMod(m) => m.items.iter().for_each(|f| {
                if let ForeignItem::Fn(f) = f {
                    called.remove(&f.sig.ident.to_string());
                }
            }),
            _ => {}
        }
    }
    if !called.is_empty() {
        let names = called.iter().map(|n| quote::format_ident!("{n}"));
        let block: Item = syn::parse_quote!(extern "C" { #(fn #names();)* });
        let at = file.items.iter().position(|i| matches!(i, Item::Fn(_))).context("unit defines no routine")?;
        file.items.insert(at, block);
    }
    if !used.is_empty() {
        let names = used.iter().map(|a| quote::format_ident!("g_{a:x}"));
        let block: Item = syn::parse_quote!(extern "C" { #(static mut #names: u8;)* });
        let at = file.items.iter().position(|i| matches!(i, Item::Fn(_))).context("unit defines no routine")?;
        file.items.insert(at, block);
    }
    lint(&file, &mut left);
    Ok(Output { text: prettyplease::unparse(&file), left: left.into_iter().collect() })
}
