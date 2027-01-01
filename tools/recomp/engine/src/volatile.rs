//! Every access through a raw pointer is volatile: rustc otherwise splits, merges or drops device accesses.

use std::collections::{BTreeMap, BTreeSet};

use syn::visit::{self, Visit};
use syn::visit_mut::{self, VisitMut};
use syn::{BinOp, Expr, UnOp, parse_quote};

use crate::rules::{Access64, DeviceMemory};
use crate::ty::{Env, Ty, path_name, unparen};

pub struct Volatile<'a> {
    pub env: &'a Env,
    /// Used only where a 64-bit access would otherwise be split.
    pub access64: Option<&'a Access64>,
    pub device: Option<&'a DeviceMemory>,
    /// Widths that may sit anywhere in this routine.
    pub unaligned: &'a [u32],
    /// Locals that only ever point into a listed structure, from [`device_locals`](Volatile::device_locals).
    pub locals: BTreeSet<String>,
    pub left: BTreeSet<String>,
    /// Whether the unit needs [`unaligned_type`].
    pub packed: bool,
}

/// The constant in `(base + n) as *mut T`: Ghidra merges byte accesses at such an offset into one wider one.
fn added(pointer: &Expr) -> Option<u32> {
    match pointer {
        Expr::Paren(p) => added(&p.expr),
        Expr::Cast(c) => added(&c.expr),
        Expr::Binary(b) if matches!(b.op, syn::BinOp::Add(_)) => match &*b.right {
            Expr::Lit(syn::ExprLit { lit: syn::Lit::Int(n), .. }) => n.base10_parse().ok(),
            _ => None,
        },
        _ => None,
    }
}

/// Is this all ones shifted by whole bytes, as in `-1i32 << n.wrapping_mul(8)`?
fn byte_mask(e: &Expr) -> bool {
    let ones = |e: &Expr| {
        let text = quote::quote!(#e).to_string().replace(' ', "");
        matches!(text.as_str(), "-1i32" | "-1i64" | "0xffffffffu32" | "0xffffffffffffffffu64")
    };
    match unparen(e) {
        Expr::Cast(c) => byte_mask(&c.expr),
        Expr::Binary(b) if matches!(b.op, BinOp::Shl(_) | BinOp::Shr(_)) => {
            ones(unparen(&b.left))
                && matches!(unparen(&b.right), Expr::MethodCall(m) if m.method == "wrapping_mul" && matches!(&m.args[0], Expr::Lit(l) if quote::quote!(#l).to_string() == "8"))
        }
        _ => false,
    }
}

/// The mask and the new bytes in `*p = *p & mask | bytes`, which is how Ghidra shows an `swl` or `sdr` on its own.
fn partial_store<'a>(place: &Expr, value: &'a Expr) -> Option<(&'a Expr, &'a Expr)> {
    let Expr::Binary(or) = unparen(value) else { return None };
    let kept = |e: &'a Expr| match unparen(e) {
        Expr::Binary(and) if matches!(and.op, BinOp::BitAnd(_)) && unparen(&and.left) == place && byte_mask(&and.right) => Some(&*and.right),
        _ => None,
    };
    if !matches!(or.op, BinOp::BitOr(_)) {
        return None;
    }
    kept(&or.left).map(|mask| (mask, &*or.right)).or_else(|| kept(&or.right).map(|mask| (mask, &*or.left)))
}

/// rustc loads and stores a packed value with the unaligned instructions. Ghidra shows those and the aligned ones
/// alike, but only they work on a misaligned address, so the address decides.
pub fn unaligned_type() -> [syn::Item; 2] {
    [
        parse_quote! {
            #[repr(C, packed)]
            #[derive(Clone, Copy)]
            struct Unaligned<T>(T);
        },
        parse_quote! {
            impl<T: Copy> Unaligned<T> {
                #[inline(always)]
                unsafe fn read(at: *const T) -> T {
                    if at.is_aligned() { ::core::ptr::read_volatile(at) } else { ::core::ptr::read_volatile(at.cast::<Self>()).0 }
                }
                #[inline(always)]
                unsafe fn write(at: *mut T, value: T) {
                    if at.is_aligned() { ::core::ptr::write_volatile(at, value) } else { ::core::ptr::write_volatile(at.cast::<Self>(), Self(value)) }
                }
            }
        },
    ]
}

/// The runtime's calls for one access, and the type of the value there.
struct Via {
    read: syn::Path,
    write: syn::Path,
    value: Ty,
    bits: u32,
}

/// Where a routine accesses memory through a local before it tests that local for null, the test reads
/// the local again: rustc takes the access for proof that the pointer is not null and drops the test.
#[derive(Default)]
pub struct NullTests {
    accessed: BTreeSet<String>,
}

/// The local under the offsets and casts of an address.
fn base(address: &Expr) -> Option<String> {
    match unparen(address) {
        Expr::Cast(c) => base(&c.expr),
        Expr::MethodCall(m) if matches!(m.method.to_string().as_str(), "offset" | "wrapping_offset" | "add" | "wrapping_add" | "cast") => {
            base(&m.receiver)
        }
        e => path_name(e),
    }
}

impl VisitMut for NullTests {
    fn visit_expr_mut(&mut self, e: &mut Expr) {
        visit_mut::visit_expr_mut(self, e);
        match e {
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => self.accessed.extend(base(&u.expr)),
            Expr::MethodCall(m) if m.method == "is_null" && m.args.is_empty() => {
                if let Some(name) = path_name(&m.receiver).filter(|n| self.accessed.contains(n)) {
                    let local = syn::Ident::new(&name, proc_macro2::Span::call_site());
                    *m.receiver = parse_quote!(::core::ptr::read_volatile(&raw const #local));
                }
            }
            _ => {}
        }
    }
}

fn is_call(call: &syn::ExprCall, name: &str) -> bool {
    matches!(&*call.func, Expr::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == name))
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
    fn listed(&self, ty: &Ty) -> bool {
        matches!(ty, Ty::Other(name) if self.device.is_some_and(|d| d.types.contains(name)))
    }

    /// Does this pointer reach into a listed structure? A pointer loaded out of one does not by itself.
    fn device_pointer(&self, e: &Expr) -> bool {
        if matches!(self.env.type_of(e), Some(Ty::Ptr(to)) if self.listed(&to)) {
            return true;
        }
        match e {
            Expr::Paren(p) => self.device_pointer(&p.expr),
            Expr::Cast(c) => self.device_pointer(&c.expr),
            Expr::RawAddr(r) => self.device_place(&r.expr),
            Expr::Reference(r) => self.device_place(&r.expr),
            Expr::MethodCall(m) => match m.method.to_string().as_str() {
                "as_mut_ptr" | "as_ptr" => self.device_place(&m.receiver),
                "offset" | "add" | "wrapping_offset" | "wrapping_add" => self.device_pointer(&m.receiver),
                _ => false,
            },
            Expr::Path(_) => path_name(e).is_some_and(|name| self.locals.contains(&name)),
            _ => false,
        }
    }

    pub fn device_locals(&mut self, block: &syn::Block) {
        let mut assigned = Assigned::default();
        assigned.visit_block(block);
        let mut found = true;
        while found {
            found = false;
            // a parameter arrives holding an address from elsewhere
            for (local, values) in assigned.values.iter().filter(|(name, _)| assigned.locals.contains(*name)) {
                // one value has to come from elsewhere; then it is assumed, as another may step it
                if !self.locals.contains(local) && values.iter().any(|v| self.device_pointer(v)) {
                    self.locals.insert(local.clone());
                    if values.iter().all(|v| self.device_pointer(v)) {
                        found = true;
                    } else {
                        self.locals.remove(local);
                    }
                }
            }
        }
    }

    fn device_place(&self, e: &Expr) -> bool {
        match e {
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => self.device_pointer(&u.expr),
            // a listed structure embedded in one that is not
            Expr::Field(f) => self.env.type_of(&f.base).is_some_and(|t| self.listed(&t)) || self.device_place(&f.base),
            Expr::Index(i) if matches!(self.env.type_of(&i.expr), Some(Ty::Array(..))) => self.device_place(&i.expr),
            Expr::Index(i) => self.device_pointer(&i.expr),
            Expr::Paren(p) => self.device_place(&p.expr),
            _ => false,
        }
    }

    /// The calls this access goes through: a listed structure's, or the ones that keep a 64-bit access whole.
    fn via(&mut self, pointer: &Expr) -> Option<Via> {
        let to = match self.env.type_of(pointer) {
            Some(Ty::Ptr(to)) => Some(*to),
            _ => None,
        };
        let (read, write, bits) = match self.device.filter(|_| self.device_pointer(pointer)) {
            Some(device) => {
                let bits = match to {
                    Some(Ty::Int { bits, .. }) => bits,
                    Some(Ty::Ptr(_)) => self.env.pointer_bits,
                    _ => {
                        self.left.insert(format!("device access of unknown width: {}", quote::quote!(#pointer)));
                        return None;
                    }
                };
                (format!("{}::read{bits}", device.path), format!("{}::write{bits}", device.path), bits)
            }
            None => {
                let access = self.access64.filter(|_| self.env.pointer_bits == 32)?;
                if !matches!(to, Some(Ty::Int { bits: 64, .. })) {
                    return None;
                }
                (access.read.clone(), access.write.clone(), 64)
            }
        };
        Some(Via { read: syn::parse_str(&read).ok()?, write: syn::parse_str(&write).ok()?, value: to?, bits })
    }

    /// `read(at)` as a value of the accessed type.
    fn read(&self, via: &Via, at: &Expr) -> Expr {
        let read = &via.read;
        if matches!(via.value, Ty::Int { signed: false, .. }) {
            return parse_quote!(#read(#at));
        }
        let at = atom(at);
        let ty: syn::Type = syn::parse_str(&via.value.spell()).expect("a type c2rust wrote");
        parse_quote!(#read(#at.cast()) as #ty)
    }

    fn write(&self, via: &Via, at: &Expr, value: &Expr) -> Expr {
        let write = &via.write;
        if matches!(via.value, Ty::Int { signed: false, .. }) {
            return parse_quote!(#write(#at, #value));
        }
        let (at, value) = (atom(at), atom(value));
        let unsigned = quote::format_ident!("u{}", via.bits);
        match via.value {
            Ty::Ptr(_) => parse_quote!(#write(#at.cast(), #value as usize as #unsigned)),
            _ => parse_quote!(#write(#at.cast(), #value as #unsigned)),
        }
    }

    /// May the routine access this pointer misaligned?
    fn misaligned(&self, pointer: &Expr) -> bool {
        let Some(Ty::Ptr(to)) = self.env.type_of(pointer) else { return false };
        let bits = match *to {
            Ty::Int { bits, .. } => bits,
            Ty::Ptr(_) => self.env.pointer_bits,
            _ => return false,
        };
        self.unaligned.contains(&bits) || bits >= 16 && added(pointer).is_some_and(|n| n % (bits / 8) != 0)
    }

    fn plain_load(&mut self, from: &Expr, misaligned: bool) -> Expr {
        self.packed |= misaligned;
        if misaligned { parse_quote!(Unaligned::read(#from)) } else { parse_quote!(::core::ptr::read_volatile(#from)) }
    }

    fn plain_store(&mut self, to: &Expr, value: &Expr, misaligned: bool) -> Expr {
        self.packed |= misaligned;
        if misaligned { parse_quote!(Unaligned::write(#to, #value)) } else { parse_quote!(::core::ptr::write_volatile(#to, #value)) }
    }

    fn load(&mut self, from: &Expr) -> Expr {
        match self.via(from) {
            Some(via) => self.read(&via, from),
            None => self.plain_load(from, self.misaligned(from)),
        }
    }

    fn store(&mut self, to: &Expr, value: &Expr) -> Expr {
        match self.via(to) {
            Some(via) => self.write(&via, to, value),
            None => self.plain_store(to, value, self.misaligned(to)),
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

/// What each variable is assigned in a routine, its null start aside.
#[derive(Default)]
struct Assigned<'ast> {
    locals: BTreeSet<String>,
    values: BTreeMap<String, Vec<&'ast Expr>>,
}

impl<'ast> Visit<'ast> for Assigned<'ast> {
    fn visit_expr_assign(&mut self, a: &'ast syn::ExprAssign) {
        if let Some(name) = path_name(&a.left) {
            self.values.entry(name).or_default().push(&a.right);
        }
        visit::visit_expr_assign(self, a);
    }

    fn visit_pat_ident(&mut self, p: &'ast syn::PatIdent) {
        self.locals.insert(p.ident.to_string());
    }
}

fn pointer(place: &Expr, mutable: bool) -> Expr {
    match unparen(place) {
        Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => unparen(&u.expr).clone(),
        other if mutable => parse_quote!(&raw mut #other),
        other => parse_quote!(&raw const #other),
    }
}

/// A reference has no `cast`, so take it as the raw pointer it coerces to.
fn raw(e: &Expr) -> Expr {
    match e {
        Expr::Reference(r) if r.mutability.is_some() => pointer(&r.expr, true),
        Expr::Reference(r) => pointer(&r.expr, false),
        other => other.clone(),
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
            // a load and store of the whole word would write back bytes the original leaves alone
            Expr::Assign(a) if through_pointer(&a.left) && partial_store(&a.left, &a.right).is_some() => {
                let (mask, new) = partial_store(&a.left, &a.right).expect("just matched");
                let (mut mask, mut new) = (mask.clone(), new.clone());
                self.visit_expr_mut(&mut mask);
                self.visit_expr_mut(&mut new);
                self.place(&mut a.left);
                let (to, mask, new) = (atom(&pointer(&a.left, true)), atom(&mask), atom(&new));
                *e = parse_quote! {
                    for (__i, (__keep, __new)) in #mask.to_ne_bytes().into_iter().zip(#new.to_ne_bytes()).enumerate() {
                        if __keep == 0 {
                            ::core::ptr::write_volatile(#to.cast::<u8>().add(__i), __new);
                        }
                    }
                };
            }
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
                let update: Expr = match self.via(&at) {
                    Some(via) => {
                        let (held, value): (Expr, Expr) = (parse_quote!(__at), parse_quote!(__value));
                        let read = self.read(&via, &held);
                        let read = atom(&read);
                        self.write(&via, &held, &parse_quote!(#read #op #value))
                    }
                    None => {
                        let (held, misaligned): (Expr, _) = (parse_quote!(__at), self.misaligned(&at));
                        let read = self.plain_load(&held, misaligned);
                        self.plain_store(&held, &parse_quote!(#read #op __value), misaligned)
                    }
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
                if matches!(&from, Expr::Call(c) if is_call(c, "read_volatile") || is_call(c, "read")) {
                    from = parse_quote!(#from.cast_const());
                }
                *e = self.load(&from);
            }
            // c2rust's own volatile accesses split the same way
            Expr::Call(c) if is_call(c, "read_volatile") && c.args.len() == 1
                && (self.via(&c.args[0]).is_some() || self.misaligned(&c.args[0])) => {
                self.visit_expr_mut(&mut c.args[0]);
                *e = self.load(&raw(&c.args[0]));
            }
            Expr::Call(c) if is_call(c, "write_volatile") && c.args.len() == 2
                && (self.via(&c.args[0]).is_some() || self.misaligned(&c.args[0])) => {
                c.args.iter_mut().for_each(|a| self.visit_expr_mut(a));
                *e = self.store(&raw(&c.args[0]), &c.args[1]);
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
