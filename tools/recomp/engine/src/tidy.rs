//! Last passes: casts that say nothing, C strings, and tests and loops that read backwards.

use std::collections::HashSet;
use std::ffi::CString;

use proc_macro2::Span;
use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{BinOp, Expr, Lit, LitInt, Stmt, UnOp, parse_quote};

use crate::ty::{Env, Ty, comparison, is_literal, path_name, unparen};

struct Tidy<'a> {
    env: &'a Env,
    result: Option<Ty>,
}

fn int_lit(e: &mut Expr) -> Option<&mut LitInt> {
    match e {
        Expr::Lit(syn::ExprLit { lit: Lit::Int(i), .. }) => Some(i),
        Expr::Unary(u) if matches!(u.op, UnOp::Neg(_)) => int_lit(&mut u.expr),
        Expr::Paren(p) => int_lit(&mut p.expr),
        _ => None,
    }
}

impl Tidy<'_> {
    /// Drop a literal's suffix where `expected` already gives it that type.
    fn unsuffix(&self, e: &mut Expr, expected: Option<Ty>) {
        let Some(expected) = expected else { return };
        if !is_literal(e) || self.env.type_of(unparen(e)) != Some(expected) {
            return;
        }
        if let Some(lit) = int_lit(e) {
            let text = lit.to_string();
            let bare = text[..text.len() - lit.suffix().len()].to_string();
            *lit = LitInt::new(&bare, Span::call_site());
        }
    }

    fn c_string(&self, cast: &syn::ExprCast) -> Option<Expr> {
        let Ty::Ptr(to) = Ty::of(&cast.ty, self.env.pointer_bits) else { return None };
        if !matches!(*to, Ty::Int { bits: 8, signed: true }) {
            return None;
        }
        let mut e = unparen(&cast.expr);
        while let Expr::Cast(c) = e {
            e = unparen(&c.expr);
        }
        let Expr::Lit(syn::ExprLit { lit: Lit::ByteStr(bytes), .. }) = e else { return None };
        let value = bytes.value();
        let text = CString::new(value.strip_suffix(&[0])?).ok()?;
        let lit = syn::LitCStr::new(&text, Span::call_site());
        let pointer: Expr = parse_quote!(#lit.as_ptr());
        let mutable = matches!(&*cast.ty, syn::Type::Ptr(p) if p.mutability.is_some());
        let ty = &cast.ty;
        Some(if mutable { parse_quote!(#pointer as #ty) } else { pointer })
    }

    /// `n as T` as a literal of type `T`, when it fits.
    fn literal(&self, cast: &syn::ExprCast) -> Option<Expr> {
        let Ty::Int { signed, bits } = Ty::of(&cast.ty, self.env.pointer_bits) else { return None };
        let Expr::Lit(syn::ExprLit { lit: Lit::Int(lit), .. }) = unparen(&cast.expr) else { return None };
        let value: u128 = lit.base10_parse().ok()?;
        if value >= 1u128 << (bits - u32::from(signed)) {
            return None;
        }
        let text = lit.to_string();
        let ty = &cast.ty;
        let typed = format!("{}{}", &text[..text.len() - lit.suffix().len()], quote::quote!(#ty));
        let lit = LitInt::new(&typed, Span::call_site());
        Some(Expr::Lit(syn::ExprLit { attrs: Vec::new(), lit: Lit::Int(lit) }))
    }

    fn negated(&self, e: &Expr) -> Expr {
        match unparen(e) {
            Expr::Unary(u) if matches!(u.op, UnOp::Not(_)) => unparen(&u.expr).clone(),
            Expr::Binary(b) if comparison(&b.op) => {
                let mut b = b.clone();
                b.op = match b.op {
                    BinOp::Eq(_) => parse_quote!(!=),
                    BinOp::Ne(_) => parse_quote!(==),
                    BinOp::Lt(_) => parse_quote!(>=),
                    BinOp::Le(_) => parse_quote!(>),
                    BinOp::Gt(_) => parse_quote!(<=),
                    _ => parse_quote!(<),
                };
                Expr::Binary(b)
            }
            other => parse_quote!(!(#other)),
        }
    }
}

/// `x = x op y` as `x op= y`; only a plain variable is sure to be the same place both times.
fn updated(a: &syn::ExprAssign) -> Option<Expr> {
    let name = path_name(&a.left)?;
    let Expr::Binary(b) = unparen(&a.right) else { return None };
    if path_name(&b.left)? != name {
        return None;
    }
    let op: BinOp = match b.op {
        BinOp::Add(_) => parse_quote!(+=),
        BinOp::Sub(_) => parse_quote!(-=),
        BinOp::Mul(_) => parse_quote!(*=),
        BinOp::BitOr(_) => parse_quote!(|=),
        BinOp::BitAnd(_) => parse_quote!(&=),
        BinOp::BitXor(_) => parse_quote!(^=),
        BinOp::Shl(_) => parse_quote!(<<=),
        BinOp::Shr(_) => parse_quote!(>>=),
        _ => return None,
    };
    let (left, right) = (&a.left, &b.right);
    Some(Expr::Binary(syn::ExprBinary { attrs: Vec::new(), left: left.clone(), op, right: right.clone() }))
}

fn breaks_only(block: &syn::Block) -> bool {
    matches!(block.stmts.as_slice(), [Stmt::Expr(Expr::Break(b), _)] if b.expr.is_none() && b.label.is_none())
}

impl VisitMut for Tidy<'_> {
    fn visit_expr_mut(&mut self, e: &mut Expr) {
        if let Expr::Cast(c) = e {
            if let Some(new) = self.c_string(c) {
                *e = new;
                return;
            }
        }
        visit_mut::visit_expr_mut(self, e);
        let new = match e {
            Expr::Cast(c) => self.literal(c).or_else(|| {
                let same = !is_literal(&c.expr) && self.env.type_of(&c.expr) == Some(Ty::of(&c.ty, self.env.pointer_bits));
                same.then(|| (*c.expr).clone())
            }),
            Expr::Paren(p) => matches!(&*p.expr, Expr::Lit(_) | Expr::Path(_) | Expr::Paren(_) | Expr::MethodCall(_) | Expr::Call(_))
                .then(|| (*p.expr).clone()),
            Expr::Binary(b) => {
                if matches!(b.op, BinOp::Shl(_) | BinOp::Shr(_) | BinOp::ShlAssign(_) | BinOp::ShrAssign(_)) {
                    let own = self.env.type_of(unparen(&b.right));
                    self.unsuffix(&mut b.right, own);
                } else {
                    if !is_literal(&b.left) {
                        let other = self.env.type_of(&b.left);
                        self.unsuffix(&mut b.right, other);
                    }
                    if !is_literal(&b.right) {
                        let other = self.env.type_of(&b.right);
                        self.unsuffix(&mut b.left, other);
                    }
                }
                None
            }
            Expr::Assign(a) => {
                let left = self.env.type_of(&a.left);
                self.unsuffix(&mut a.right, left);
                updated(a)
            }
            Expr::MethodCall(m) if m.method == "offset" && matches!(self.env.type_of(&m.receiver), Some(Ty::Ptr(_))) => {
                // The firmware can compare a computed address before it knows that it is in bounds.
                m.method = syn::Ident::new("wrapping_offset", m.method.span());
                None
            }
            Expr::MethodCall(m) if m.method.to_string().starts_with("wrapping_") => {
                let receiver = self.env.type_of(&m.receiver);
                m.args.iter_mut().for_each(|a| self.unsuffix(a, receiver.clone()));
                // `divu` does not trap on zero; the R4000 leaves the result open, and the checker's CPU divides by one
                if matches!(m.method.to_string().as_str(), "wrapping_div" | "wrapping_rem") && !m.args.iter().all(constant) {
                    m.args.iter_mut().for_each(|a| *a = if path_name(a).is_some() { parse_quote!(#a.max(1)) } else { parse_quote!((#a).max(1)) });
                }
                None
            }
            Expr::Call(c) => {
                if let Some((params, _)) = path_name(&c.func).and_then(|n| self.env.functions.get(&n)) {
                    for (a, p) in c.args.iter_mut().zip(params.clone()) {
                        self.unsuffix(a, Some(p));
                    }
                }
                None
            }
            Expr::Return(r) => {
                if let Some(value) = &mut r.expr {
                    self.unsuffix(value, self.result.clone());
                }
                None
            }
            Expr::If(i) => {
                if let Expr::Unary(u) = &*i.cond {
                    if matches!(u.op, UnOp::Not(_)) && matches!(unparen(&u.expr), Expr::Binary(b) if comparison(&b.op)) {
                        *i.cond = self.negated(&u.expr);
                    }
                }
                None
            }
            Expr::Loop(l) => match l.body.stmts.first() {
                // a loop that opens by testing whether to leave is a `while`
                Some(Stmt::Expr(Expr::If(i), _)) if i.else_branch.is_none() && breaks_only(&i.then_branch) => {
                    let condition = self.negated(&i.cond);
                    let rest = &l.body.stmts[1..];
                    let label = &l.label;
                    Some(parse_quote!(#label while #condition { #(#rest)* }))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(new) = new {
            *e = new;
        }
    }

    fn visit_local_mut(&mut self, local: &mut syn::Local) {
        visit_mut::visit_local_mut(self, local);
        if let (syn::Pat::Type(t), Some(init)) = (&local.pat, &mut local.init) {
            let ty = Ty::of(&t.ty, self.env.pointer_bits);
            self.unsuffix(&mut init.expr, Some(ty));
        }
    }
}

/// The variable a place belongs to; writing through a pointer does not change the pointer.
fn root(e: &Expr) -> Option<String> {
    match unparen(e) {
        Expr::Field(f) => root(&f.base),
        Expr::Index(i) => root(&i.expr),
        other => path_name(other),
    }
}

/// Every variable that is assigned or lent out mutably, so must stay `mut`.
#[derive(Default)]
struct Mutated(HashSet<String>);

impl<'a> Visit<'a> for Mutated {
    fn visit_expr(&mut self, e: &'a Expr) {
        match e {
            Expr::Assign(a) => self.0.extend(root(&a.left)),
            Expr::Binary(b) if matches!(b.op, BinOp::AddAssign(_) | BinOp::SubAssign(_) | BinOp::MulAssign(_) | BinOp::DivAssign(_) | BinOp::RemAssign(_) | BinOp::BitXorAssign(_) | BinOp::BitAndAssign(_) | BinOp::BitOrAssign(_) | BinOp::ShlAssign(_) | BinOp::ShrAssign(_)) => {
                self.0.extend(root(&b.left))
            }
            Expr::Reference(r) if r.mutability.is_some() => self.0.extend(root(&r.expr)),
            Expr::RawAddr(r) if matches!(r.mutability, syn::PointerMutability::Mut(_)) => self.0.extend(root(&r.expr)),
            // a method may take its receiver by `&mut`
            Expr::MethodCall(m) => self.0.extend(root(&m.receiver)),
            Expr::Macro(m) => self.0.extend(m.mac.tokens.clone().into_iter().map(|t| t.to_string())),
            _ => {}
        }
        visit::visit_expr(self, e);
    }
}

struct Unmut(HashSet<String>);

impl VisitMut for Unmut {
    fn visit_pat_ident_mut(&mut self, p: &mut syn::PatIdent) {
        if p.by_ref.is_none() && !self.0.contains(&p.ident.to_string()) {
            p.mutability = None;
        }
    }
}

pub fn function(f: &mut syn::ItemFn, env: &Env) {
    let result = match &f.sig.output {
        syn::ReturnType::Default => None,
        syn::ReturnType::Type(_, t) => Some(Ty::of(t, env.pointer_bits)),
    };
    let mut pass = Tidy { env, result: result.clone() };
    pass.visit_block_mut(&mut f.block);
    if let Some(Stmt::Expr(last @ Expr::Return(_), semi)) = f.block.stmts.last_mut() {
        let Expr::Return(r) = last else { unreachable!() };
        match r.expr.take() {
            Some(value) => (*last, *semi) = (*value, None),
            None => drop(f.block.stmts.pop()),
        }
    }
    let mut mutated = Mutated::default();
    mutated.visit_block(&f.block);
    let mut unmut = Unmut(mutated.0);
    unmut.visit_block_mut(&mut f.block);
    f.sig.inputs.iter_mut().for_each(|a| unmut.visit_fn_arg_mut(a));
    if let Some(Stmt::Expr(tail, None)) = f.block.stmts.last_mut() {
        pass.unsuffix(tail, result);
    }
}

/// `a0` and `param_1` name where an argument arrived, not what it is.
fn plain(name: &str) -> Option<String> {
    let number = match name.strip_prefix("param_") {
        Some(n) => n.parse::<u32>().ok()?.checked_sub(1)?,
        None => name.strip_prefix('a')?.parse().ok()?,
    };
    Some(format!("arg{number}"))
}

struct Renames(std::collections::HashMap<String, String>);

impl syn::visit_mut::VisitMut for Renames {
    fn visit_ident_mut(&mut self, ident: &mut proc_macro2::Ident) {
        if let Some(to) = self.0.get(&ident.to_string()) {
            *ident = proc_macro2::Ident::new(to, ident.span());
        }
    }
}

fn renames(signature: &syn::Signature) -> Renames {
    let names = signature.inputs.iter().filter_map(|a| match a {
        syn::FnArg::Typed(t) => match &*t.pat {
            syn::Pat::Ident(p) => Some(p.ident.to_string()),
            _ => None,
        },
        syn::FnArg::Receiver(_) => None,
    });
    Renames(names.filter_map(|n| plain(&n).map(|to| (n, to))).collect())
}

/// Rename the routine's parameters wherever its body uses them.
pub fn parameters(function: &mut syn::ItemFn) {
    syn::visit_mut::VisitMut::visit_item_fn_mut(&mut renames(&function.sig), function);
}

pub fn declaration(signature: &mut syn::Signature) {
    syn::visit_mut::VisitMut::visit_signature_mut(&mut renames(signature), signature);
}

/// A literal, however c2rust cast it.
fn constant(e: &Expr) -> bool {
    match e {
        Expr::Cast(c) => constant(&c.expr),
        Expr::Paren(p) => constant(&p.expr),
        other => is_literal(other),
    }
}

fn through_deref(e: &Expr) -> bool {
    match e {
        Expr::Unary(u) => matches!(u.op, UnOp::Deref(_)),
        Expr::Field(f) => through_deref(&f.base),
        Expr::Index(i) => through_deref(&i.expr),
        Expr::Paren(p) => through_deref(&p.expr),
        _ => false,
    }
}

/// Indexes an array found at an address, or inside a structure reached by pointer, from its first element: the C
/// it came from checks no bounds.
pub struct Unchecked<'a>(pub &'a Env);

impl VisitMut for Unchecked<'_> {
    fn visit_expr_mut(&mut self, e: &mut Expr) {
        visit_mut::visit_expr_mut(self, e);
        let Expr::Index(i) = e else { return };
        let mut base = &*i.expr;
        while let Expr::Paren(p) = base {
            base = &p.expr;
        }
        if let Some((bytes, element)) = literal_array(base) {
            let index = &i.index;
            *e = parse_quote!(*(#bytes.as_ptr() as *const #element).offset((#index) as isize));
            return;
        }
        if let Expr::Field(f) = base
            && !constant(&i.index)
            && through_deref(&f.base)
            && let Some(Ty::Array(element, _)) = self.0.type_of(base)
            && let Ok(element) = syn::parse_str::<syn::Type>(&element.spell())
        {
            let index = &i.index;
            *e = parse_quote!(*((&raw const #base) as *mut #element).offset((#index) as isize));
            return;
        }
        let Expr::Unary(u) = base else { return };
        let (UnOp::Deref(_), mut cast) = (u.op, &*u.expr) else { return };
        while let Expr::Paren(p) = cast {
            cast = &p.expr;
        }
        let Expr::Cast(c) = cast else { return };
        let syn::Type::Ptr(pointer) = &*c.ty else { return };
        let syn::Type::Array(array) = &*pointer.elem else { return };
        if let (Some(at), Some(len)) = (literal(&i.index), literal(&array.len)) {
            if at < len {
                return;
            }
        }
        let mut element = pointer.clone();
        element.elem = array.elem.clone();
        let (from, element, index) = (&c.expr, syn::Type::Ptr(element), &i.index);
        *e = syn::parse_quote!(*(#from as #element).offset((#index) as isize));
    }
}

/// The bytes and element type of `transmute::<[u8; N], [T; N]>(*b"..")`, how c2rust writes a string's characters.
fn literal_array(e: &Expr) -> Option<(&syn::LitByteStr, &syn::Type)> {
    let Expr::Call(call) = e else { return None };
    let Expr::Path(function) = &*call.func else { return None };
    let last = function.path.segments.last().filter(|s| s.ident == "transmute")?;
    let syn::PathArguments::AngleBracketed(generics) = &last.arguments else { return None };
    let Some(syn::GenericArgument::Type(syn::Type::Array(array))) = generics.args.iter().nth(1) else { return None };
    let Some(Expr::Unary(deref)) = call.args.first() else { return None };
    match (deref.op, &*deref.expr) {
        (UnOp::Deref(_), Expr::Lit(syn::ExprLit { lit: Lit::ByteStr(bytes), .. })) => Some((bytes, &array.elem)),
        _ => None,
    }
}

fn literal(e: &Expr) -> Option<u64> {
    match e {
        Expr::Lit(syn::ExprLit { lit: Lit::Int(n), .. }) => n.base10_parse().ok(),
        _ => None,
    }
}
