//! The few types c2rust's output uses, and which type an expression has.

use std::collections::HashMap;

use quote::ToTokens;
use syn::{BinOp, Expr, Lit, Type, UnOp};

#[derive(Clone, PartialEq, Debug)]
pub enum Ty {
    Int { signed: bool, bits: u32 },
    Bool,
    Ptr(Box<Ty>),
    /// Element and length.
    Array(Box<Ty>, String),
    Other(String),
}

impl Ty {
    /// The type as Rust writes it.
    pub fn spell(&self) -> String {
        match self {
            Ty::Int { signed, bits } => format!("{}{bits}", if *signed { "i" } else { "u" }),
            Ty::Bool => "bool".into(),
            Ty::Ptr(to) => format!("*mut {}", to.spell()),
            Ty::Array(of, length) => format!("[{}; {length}]", of.spell()),
            Ty::Other(text) => text.clone(),
        }
    }

    pub fn of(ty: &Type, pointer_bits: u32) -> Ty {
        match ty {
            Type::Ptr(p) => Ty::Ptr(Box::new(Ty::of(&p.elem, pointer_bits))),
            Type::Paren(p) => Ty::of(&p.elem, pointer_bits),
            Type::Array(a) => Ty::Array(Box::new(Ty::of(&a.elem, pointer_bits)), a.len.to_token_stream().to_string()),
            _ => {
                let text = ty.to_token_stream().to_string();
                Ty::named(&text).unwrap_or(Ty::Other(text))
            }
        }
    }

    pub fn named(name: &str) -> Option<Ty> {
        if name == "bool" {
            return Some(Ty::Bool);
        }
        let (signed, size) = match name.split_at_checked(1)? {
            ("i", size) => (true, size),
            ("u", size) => (false, size),
            _ => return None,
        };
        let bits = match size {
            "8" | "16" | "32" | "64" => size.parse().ok()?,
            // as wide as a pointer, but a type of its own
            "size" => return Some(Ty::Other(name.into())),
            _ => return None,
        };
        Some(Ty::Int { signed, bits })
    }
}

/// What is in scope: locals and parameters, and what the declared functions take and return.
#[derive(Default)]
pub struct Env {
    pub pointer_bits: u32,
    pub values: HashMap<String, Ty>,
    pub functions: HashMap<String, (Vec<Ty>, Option<Ty>)>,
    /// The unit's structures, by structure and field name.
    pub fields: HashMap<(String, String), Ty>,
}

pub fn path_name(expr: &Expr) -> Option<String> {
    match expr {
        Expr::Path(p) if p.qself.is_none() => p.path.get_ident().map(ToString::to_string),
        _ => None,
    }
}

pub fn unparen(expr: &Expr) -> &Expr {
    match expr {
        Expr::Paren(p) => unparen(&p.expr),
        Expr::Group(g) => unparen(&g.expr),
        _ => expr,
    }
}

pub fn is_literal(expr: &Expr) -> bool {
    match unparen(expr) {
        Expr::Lit(_) => true,
        Expr::Unary(u) => matches!(u.op, UnOp::Neg(_)) && is_literal(&u.expr),
        _ => false,
    }
}

pub fn comparison(op: &BinOp) -> bool {
    matches!(op, BinOp::Eq(_) | BinOp::Ne(_) | BinOp::Lt(_) | BinOp::Le(_) | BinOp::Gt(_) | BinOp::Ge(_))
}

impl Env {
    /// None when it cannot be told, as for an unsuffixed literal.
    pub fn type_of(&self, expr: &Expr) -> Option<Ty> {
        match expr {
            Expr::Paren(p) => self.type_of(&p.expr),
            Expr::Group(g) => self.type_of(&g.expr),
            Expr::Path(_) => self.values.get(&path_name(expr)?).cloned(),
            Expr::Cast(c) => Some(Ty::of(&c.ty, self.pointer_bits)),
            Expr::Lit(l) => match &l.lit {
                Lit::Int(i) => Ty::named(i.suffix()),
                Lit::Bool(_) => Some(Ty::Bool),
                _ => None,
            },
            Expr::Unary(u) => match u.op {
                UnOp::Deref(_) => match self.type_of(&u.expr)? {
                    Ty::Ptr(inner) => Some(*inner),
                    _ => None,
                },
                _ => self.type_of(&u.expr),
            },
            Expr::Binary(b) => match b.op {
                BinOp::And(_) | BinOp::Or(_) => Some(Ty::Bool),
                ref op if comparison(op) => Some(Ty::Bool),
                BinOp::Shl(_) | BinOp::Shr(_) => self.type_of(&b.left),
                _ => self.type_of(&b.left).or_else(|| self.type_of(&b.right)),
            },
            Expr::Field(f) => match (self.type_of(&f.base)?, &f.member) {
                (Ty::Other(name), syn::Member::Named(field)) => self.fields.get(&(name, field.to_string())).cloned(),
                _ => None,
            },
            Expr::Index(i) => match self.type_of(&i.expr)? {
                Ty::Array(element, _) | Ty::Ptr(element) => Some(*element),
                _ => None,
            },
            Expr::RawAddr(r) => Some(Ty::Ptr(Box::new(self.type_of(&r.expr)?))),
            Expr::Reference(r) => Some(Ty::Ptr(Box::new(self.type_of(&r.expr)?))),
            Expr::MethodCall(m) => {
                let method = m.method.to_string();
                if method == "as_mut_ptr" || method == "as_ptr" {
                    return match self.type_of(&m.receiver)? {
                        Ty::Array(element, _) => Some(Ty::Ptr(element)),
                        _ => None,
                    };
                }
                if let Some(bits) = method.strip_prefix("read").and_then(|n| n.parse().ok()) {
                    return Some(Ty::Int { signed: false, bits });
                }
                (method.starts_with("wrapping_") || method == "offset").then(|| self.type_of(&m.receiver)).flatten()
            }
            // a load already made volatile, inside the place being looked at
            Expr::Call(c) if matches!(&*c.func, Expr::Path(p) if p.path.segments.last().is_some_and(|s| s.ident == "read_volatile")) => match self.type_of(c.args.first()?)? {
                Ty::Ptr(to) => Some(*to),
                _ => None,
            },
            Expr::Call(c) => self.functions.get(&path_name(&c.func)?)?.1.clone(),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Ty;

    #[test]
    fn a_pointer_to_an_array_keeps_its_length() {
        let ty: syn::Type = syn::parse_quote!(*mut [u32; 3]);
        assert_eq!(Ty::of(&ty, 32).spell(), "*mut [u32; 3]");
    }
}
