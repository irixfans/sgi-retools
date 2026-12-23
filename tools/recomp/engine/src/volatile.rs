//! Every access through a raw pointer is volatile: rustc otherwise splits, merges or drops device accesses.

use syn::visit_mut::{self, VisitMut};
use syn::{BinOp, Expr, UnOp, parse_quote};

use crate::rules::Access64;
use crate::ty::{Env, Ty, unparen};

pub struct Volatile<'a> {
    pub env: &'a Env,
    /// Used only where a 64-bit access would otherwise be split.
    pub access64: Option<&'a Access64>,
}

fn is_load(call: &syn::ExprCall) -> bool {
    matches!(&*call.func, Expr::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "read_volatile"))
}

/// Does this expression name memory reached through a pointer?
fn through_pointer(e: &Expr) -> bool {
    match e {
        Expr::Unary(u) => matches!(u.op, UnOp::Deref(_)),
        Expr::Field(f) => through_pointer(&f.base),
        Expr::Index(i) => through_pointer(&i.expr),
        Expr::Paren(p) => through_pointer(&p.expr),
        _ => false,
    }
}

impl Volatile<'_> {
    /// The runtime's calls and whether the value is signed, when this access would be split.
    fn wide(&self, pointer: &Expr) -> Option<(syn::Path, syn::Path, bool)> {
        let Some(Ty::Ptr(to)) = self.env.type_of(pointer) else { return None };
        let Ty::Int { bits: 64, signed } = *to else { return None };
        let access = self.access64.filter(|_| self.env.pointer_bits == 32)?;
        Some((syn::parse_str(&access.read).ok()?, syn::parse_str(&access.write).ok()?, signed))
    }

    fn load(&self, from: &Expr) -> Expr {
        match self.wide(from) {
            Some((read, _, false)) => parse_quote!(#read(#from)),
            Some((read, _, true)) => {
                let from = atom(from);
                parse_quote!(#read(#from.cast()) as i64)
            }
            None => parse_quote!(::core::ptr::read_volatile(#from)),
        }
    }

    fn store(&self, to: &Expr, value: &Expr) -> Expr {
        match self.wide(to) {
            Some((_, write, false)) => parse_quote!(#write(#to, #value)),
            Some((_, write, true)) => {
                let (to, value) = (atom(to), atom(value));
                parse_quote!(#write(#to.cast(), #value as u64))
            }
            None => parse_quote!(::core::ptr::write_volatile(#to, #value)),
        }
    }

    /// Visit a place without loading from it: only the pointers and indices inside it are values.
    fn place(&mut self, e: &mut Expr) {
        match e {
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => self.visit_expr_mut(&mut u.expr),
            Expr::Field(f) => self.place(&mut f.base),
            Expr::Index(i) => {
                self.place(&mut i.expr);
                self.visit_expr_mut(&mut i.index);
            }
            Expr::Paren(p) => self.place(&mut p.expr),
            other => self.visit_expr_mut(other),
        }
    }
}

fn pointer(place: &Expr, mutable: bool) -> Expr {
    match unparen(place) {
        Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => unparen(&u.expr).clone(),
        other if mutable => parse_quote!(&raw mut #other),
        other => parse_quote!(&raw const #other),
    }
}

/// Parenthesised where quoting it before `.` or `as` would bind differently.
fn atom(e: &Expr) -> Expr {
    match e {
        Expr::Path(_) | Expr::Lit(_) | Expr::Paren(_) | Expr::Call(_) | Expr::MethodCall(_) => e.clone(),
        other => parse_quote!((#other)),
    }
}

fn operator(op: &BinOp) -> Option<BinOp> {
    Some(match op {
        BinOp::AddAssign(_) => parse_quote!(+),
        BinOp::SubAssign(_) => parse_quote!(-),
        BinOp::MulAssign(_) => parse_quote!(*),
        BinOp::DivAssign(_) => parse_quote!(/),
        BinOp::RemAssign(_) => parse_quote!(%),
        BinOp::BitXorAssign(_) => parse_quote!(^),
        BinOp::BitAndAssign(_) => parse_quote!(&),
        BinOp::BitOrAssign(_) => parse_quote!(|),
        BinOp::ShlAssign(_) => parse_quote!(<<),
        BinOp::ShrAssign(_) => parse_quote!(>>),
        _ => return None,
    })
}

impl VisitMut for Volatile<'_> {
    fn visit_expr_mut(&mut self, e: &mut Expr) {
        match e {
            Expr::Assign(a) if through_pointer(&a.left) => {
                self.place(&mut a.left);
                self.visit_expr_mut(&mut a.right);
                let to = pointer(&a.left, true);
                *e = self.store(&to, &a.right);
            }
            Expr::Binary(b) if operator(&b.op).is_some() && through_pointer(&b.left) => {
                self.place(&mut b.left);
                self.visit_expr_mut(&mut b.right);
                let (at, value, op) = (pointer(&b.left, true), &b.right, operator(&b.op));
                let update: Expr = match self.wide(&at) {
                    Some((read, write, false)) => parse_quote!(#write(__at, #read(__at) #op __value)),
                    Some((read, write, true)) => {
                        parse_quote!(#write(__at.cast(), ((#read(__at.cast()) as i64) #op __value) as u64))
                    }
                    None => parse_quote!(::core::ptr::write_volatile(__at, ::core::ptr::read_volatile(__at) #op __value)),
                };
                *e = parse_quote!({
                    let __at = #at;
                    let __value = #value;
                    #update
                });
            }
            Expr::Reference(r) => self.place(&mut r.expr),
            Expr::RawAddr(r) => self.place(&mut r.expr),
            // c2rust takes array places by autoref
            Expr::MethodCall(m) if matches!(m.method.to_string().as_str(), "as_mut_ptr" | "as_ptr") => {
                self.place(&mut m.receiver);
                m.args.iter_mut().for_each(|a| self.visit_expr_mut(a));
            }
            _ if through_pointer(e) => {
                self.place(e);
                let mut from = pointer(e, false);
                // the inner load would otherwise be inferred `*const`, which a `*mut` static or cast is not
                if matches!(&from, Expr::Call(c) if is_load(c)) {
                    from = parse_quote!(#from.cast_const());
                }
                *e = self.load(&from);
            }
            // c2rust's own volatile accesses split the same way
            Expr::Call(c) if (is_load(c) && c.args.len() == 1) && self.wide(&c.args[0]).is_some() => {
                self.visit_expr_mut(&mut c.args[0]);
                *e = self.load(&c.args[0]);
            }
            _ => visit_mut::visit_expr_mut(self, e),
        }
    }

    fn visit_local_mut(&mut self, local: &mut syn::Local) {
        // `let ref mut x = *p` borrows the place
        let borrows = matches!(&local.pat, syn::Pat::Ident(p) if p.by_ref.is_some());
        match &mut local.init {
            Some(init) if borrows => self.place(&mut init.expr),
            _ => visit_mut::visit_local_mut(self, local),
        }
    }
}
