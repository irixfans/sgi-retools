//! What a variadic routine reads of its further arguments. Ghidra writes an o32 home slot's address, or a
//! register nothing assigns (`in_a1`), as an ordinary local; both are where the `VaList` points.

use syn::visit_mut::{self, VisitMut};
use syn::{Expr, FnArg, Pat, Stmt, parse_quote};

use crate::ty::path_name;

struct Slot {
    /// The home slot just past the named arguments.
    first: String,
    list: syn::Ident,
}

impl VisitMut for Slot {
    fn visit_expr_mut(&mut self, e: &mut Expr) {
        let taken = match e {
            Expr::RawAddr(r) => path_name(&r.expr),
            _ => None,
        };
        if taken.as_ref() == Some(&self.first) {
            let list = &self.list;
            *e = parse_quote!(::core::mem::transmute_copy::<_, *mut u32>(&#list));
        } else {
            visit_mut::visit_expr_mut(self, e);
        }
    }
}

/// The home slot a statement declares or stores to.
fn home(stmt: &Stmt) -> Option<String> {
    let name = match stmt {
        Stmt::Local(l) => match &l.pat {
            Pat::Type(t) => match &*t.pat {
                Pat::Ident(p) => Some(p.ident.to_string()),
                _ => None,
            },
            _ => None,
        },
        Stmt::Expr(Expr::Assign(a), _) => path_name(&a.left),
        _ => None,
    };
    name.filter(|n| n.contains("StackX_"))
}

pub fn home_slots(function: &mut syn::ItemFn, pointer_bits: u32) {
    let Some(variadic) = &function.sig.variadic else { return };
    let Some((pat, _)) = &variadic.pat else { return };
    let Pat::Ident(list) = &**pat else { return };
    let named = function.sig.inputs.iter().filter(|a| matches!(a, FnArg::Typed(_))).count();
    // a 64-bit image keeps its list elsewhere in the frame
    if pointer_bits != 32 {
        return;
    }
    let mut slot = Slot { first: format!("uStackX_{:x}", 4 * named), list: list.ident.clone() };
    let mut body = function.block.clone();
    body.stmts.retain(|s| home(s).is_none());
    slot.visit_block_mut(&mut body);
    // a slot still read by name means the routine does more with them than start a list
    if !quote::quote!(#body).to_string().contains("StackX_") {
        *function.block = *body;
    }
}

/// A local named for an argument register past the named ones starts as that word of the list, so callers pass
/// only what they have.
pub fn registers(function: &mut syn::ItemFn, pointer_bits: u32) {
    let Some((pat, _)) = function.sig.variadic.as_ref().and_then(|v| v.pat.as_ref()) else { return };
    let Pat::Ident(list) = &**pat else { return };
    let list = &list.ident;
    let named = function.sig.inputs.iter().filter(|a| matches!(a, FnArg::Typed(_))).count();
    let (names, word): (&[&str], syn::Type) = match pointer_bits {
        32 => (&["a0", "a1", "a2", "a3"], parse_quote!(u32)),
        _ => (&["a0", "a1", "a2", "a3", "t0", "t1", "t2", "t3"], parse_quote!(u64)),
    };
    for stmt in &mut function.block.stmts {
        let Stmt::Local(local) = stmt else { continue };
        let (Pat::Type(typed), Some(init)) = (&local.pat, &mut local.init) else { continue };
        let Pat::Ident(name) = &*typed.pat else { continue };
        let name = name.ident.to_string();
        // o32 names a register after its low half too
        let register = name.strip_prefix("in_").map(|r| r.strip_suffix("_lo").unwrap_or(r));
        let slot = register.and_then(|r| names.iter().position(|n| *n == r)).and_then(|n| n.checked_sub(named));
        if let Some(slot) = slot {
            let ty = &typed.ty;
            *init.expr = parse_quote!(*::core::mem::transmute_copy::<_, *const #word>(&#list).add(#slot) as #ty);
        }
    }
}
