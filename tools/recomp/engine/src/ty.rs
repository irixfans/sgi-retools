//! The few types c2rust's output uses, and which type an expression has.

use std::collections::HashMap;

use quote::ToTokens;
use syn::{BinOp, Expr, Lit, Type, UnOp};

#[derive(Clone, PartialEq, Debug)]
pub enum Ty {
    Int { signed: bool, bits: u32 },
    Bool,
    Ptr(Box<Ty>),
    Other(String),
}

impl Ty {
    pub fn of(ty: &Type, pointer_bits: u32) -> Ty {
        match ty {
            Type::Ptr(p) => Ty::Ptr(Box::new(Ty::of(&p.elem, pointer_bits))),
            Type::Paren(p) => Ty::of(&p.elem, pointer_bits),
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
            Expr::MethodCall(m) => {
                let method = m.method.to_string();
                if let Some(bits) = method.strip_prefix("read").and_then(|n| n.parse().ok()) {
                    return Some(Ty::Int { signed: false, bits });
                }
                (method.starts_with("wrapping_") || method == "offset").then(|| self.type_of(&m.receiver)).flatten()
            }
            Expr::Call(c) => self.functions.get(&path_name(&c.func)?)?.1.clone(),
            _ => None,
        }
    }
}
