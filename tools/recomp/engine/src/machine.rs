//! Addresses and pseudo-operations: device windows, SGI's tables, privileged calls and CP0 statics.

use std::collections::{BTreeSet, HashMap, HashSet};

use proc_macro2::Span;
use syn::visit::Visit;
use syn::visit_mut::{self, VisitMut};
use syn::{BinOp, Expr, Lit, LitInt, UnOp, parse_quote};

use crate::rules::{Rules, Window};
use crate::ty::{Env, Ty, path_name, unparen};

pub struct Machine<'a> {
    pub rules: &'a Rules,
    pub env: &'a Env,
    /// Locals assigned once from a constant.
    pub constants: HashMap<String, u64>,
    /// CP0 statics the unit declares, with their type.
    pub statics: HashMap<String, Ty>,
    pub left: BTreeSet<String>,
}

fn truncate(value: u64, bits: u32) -> u64 {
    if bits >= 64 { value } else { value & ((1 << bits) - 1) }
}

impl Machine<'_> {
    fn bits(&self, ty: &Ty) -> Option<u32> {
        match ty {
            Ty::Int { bits, .. } => Some(*bits),
            Ty::Ptr(_) => Some(self.rules.pointer_bits),
            Ty::Other(name) if name == "usize" || name == "isize" => Some(self.rules.pointer_bits),
            _ => None,
        }
    }

    fn constant(&self, e: &Expr) -> Option<u64> {
        match e {
            Expr::Paren(p) => self.constant(&p.expr),
            Expr::Lit(l) => match &l.lit {
                Lit::Int(i) => i.base10_parse().ok(),
                _ => None,
            },
            Expr::Path(_) => self.constants.get(&path_name(e)?).copied(),
            Expr::Unary(u) if matches!(u.op, UnOp::Neg(_)) => {
                let bits = self.env.type_of(e).and_then(|t| self.bits(&t)).unwrap_or(64);
                Some(truncate(self.constant(&u.expr)?.wrapping_neg(), bits))
            }
            Expr::Cast(c) => {
                let mut v = self.constant(&c.expr)?;
                if let Some(Ty::Int { signed: true, bits }) = self.env.type_of(&c.expr) {
                    if bits < 64 && v >> (bits - 1) & 1 == 1 {
                        v |= u64::MAX << bits;
                    }
                }
                Some(truncate(v, self.bits(&Ty::of(&c.ty, self.rules.pointer_bits))?))
            }
            Expr::Binary(b) => {
                let (x, y) = (self.constant(&b.left)?, self.constant(&b.right)?);
                let v = match b.op {
                    BinOp::Add(_) => x.wrapping_add(y),
                    BinOp::Sub(_) => x.wrapping_sub(y),
                    BinOp::Mul(_) => x.wrapping_mul(y),
                    BinOp::BitOr(_) => x | y,
                    BinOp::BitAnd(_) => x & y,
                    BinOp::Shl(_) => x.checked_shl(y as u32)?,
                    _ => return None,
                };
                let bits = self.env.type_of(e).and_then(|t| self.bits(&t)).unwrap_or(64);
                Some(truncate(v, bits))
            }
            Expr::MethodCall(m) if m.args.len() == 1 => {
                let (x, y) = (self.constant(&m.receiver)?, self.constant(&m.args[0])?);
                let receiver = self.env.type_of(&m.receiver);
                let y = match &receiver {
                    Some(Ty::Ptr(to)) => y.wrapping_mul(u64::from(self.bits(to)? / 8)),
                    _ => y,
                };
                let v = match m.method.to_string().as_str() {
                    "wrapping_add" | "offset" => x.wrapping_add(y),
                    "wrapping_sub" => x.wrapping_sub(y),
                    "wrapping_mul" => x.wrapping_mul(y),
                    _ => return None,
                };
                Some(truncate(v, receiver.and_then(|t| self.bits(&t)).unwrap_or(64)))
            }
            _ => None,
        }
    }

    /// An address as its constant part and the terms that vary.
    fn terms(&self, e: &Expr, constant: &mut u64, vars: &mut Vec<Expr>) {
        if let Some(v) = self.constant(e) {
            *constant = constant.wrapping_add(v);
            return;
        }
        match e {
            Expr::Paren(p) => self.terms(&p.expr, constant, vars),
            Expr::Binary(b) if matches!(b.op, BinOp::Add(_) | BinOp::BitOr(_)) => {
                self.terms(&b.left, constant, vars);
                self.terms(&b.right, constant, vars);
            }
            Expr::MethodCall(m)
                if m.method == "wrapping_add" && m.args.len() == 1 && !matches!(self.env.type_of(&m.receiver), Some(Ty::Ptr(_))) =>
            {
                self.terms(&m.receiver, constant, vars);
                self.terms(&m.args[0], constant, vars);
            }
            _ => vars.push(e.clone()),
        }
    }

    /// The integer behind a pointer expression: casts to pointers and to address-sized integers name the same place.
    fn address_of<'e>(&self, pointer: &'e Expr) -> &'e Expr {
        let mut e = unparen(pointer);
        while let Expr::Cast(c) = e {
            let to = Ty::of(&c.ty, self.rules.pointer_bits);
            let narrows = self.bits(&to).is_some_and(|b| b < self.rules.pointer_bits);
            if narrows {
                break;
            }
            e = unparen(&c.expr);
        }
        e
    }

    fn shift_of(&self, e: &Expr) -> Option<u64> {
        match e {
            Expr::Paren(p) => self.shift_of(&p.expr),
            Expr::Cast(c) => self.shift_of(&c.expr),
            Expr::Binary(b) if matches!(b.op, BinOp::Shl(_)) => self.constant(&b.right),
            _ => None,
        }
    }

    /// `i` in `i * stride`, however c2rust spelled the product.
    fn index(&self, e: &Expr, stride: u64) -> Option<Expr> {
        match e {
            _ if stride == 1 => Some(e.clone()),
            Expr::Paren(p) => self.index(&p.expr, stride),
            Expr::Cast(c) => self.index(&c.expr, stride),
            Expr::Binary(b) if matches!(b.op, BinOp::Mul(_)) && self.constant(&b.right) == Some(stride) => Some((*b.left).clone()),
            Expr::Binary(b) if matches!(b.op, BinOp::Shl(_)) && self.constant(&b.right).is_some_and(|s| 1 << s == stride) => {
                Some((*b.left).clone())
            }
            Expr::MethodCall(m) if m.method == "wrapping_mul" && m.args.len() == 1 && self.constant(&m.args[0]) == Some(stride) => {
                Some((*m.receiver).clone())
            }
            _ => None,
        }
    }

    fn register(&self, window: &Window, offset: u64, vars: &[Expr]) -> Option<Expr> {
        let module: syn::Path = syn::parse_str(&window.registers).ok()?;
        let constant = |name: &str| -> Expr {
            let ident = syn::Ident::new(name, Span::call_site());
            parse_quote!(#module::#ident)
        };
        let array = window.offsets.range(..=offset).next_back().and_then(|(start, r)| {
            let (stride, count) = r.array?;
            let past = offset - start;
            (past < stride * count && past % stride == 0).then(|| (constant(&r.name), stride, past / stride))
        });
        let number = |n: u64| Expr::Lit(syn::ExprLit { attrs: Vec::new(), lit: Lit::Int(LitInt::new(&format!("{n:#x}"), Span::call_site())) });
        match (vars, array) {
            ([], Some((name, _, first))) => {
                let first = number(first);
                Some(parse_quote!(#name(#first)))
            }
            ([], None) => Some(window.offsets.get(&offset).map_or_else(|| number(offset), |r| constant(&r.name))),
            ([var], Some((name, stride, first))) => {
                let mut index = self.index(var, stride)?;
                if !matches!(self.env.type_of(&index), Some(Ty::Int { signed: false, bits: 32 })) {
                    index = parse_quote!((#index) as u32);
                }
                if first == 0 {
                    Some(parse_quote!(#name(#index)))
                } else {
                    let first = number(first);
                    Some(parse_quote!(#name((#index).wrapping_add(#first))))
                }
            }
            _ => None,
        }
    }

    /// The window and its accessor arguments (node terms, then register) for an address.
    fn window(&self, constant: u64, vars: &[Expr]) -> Option<(&Window, Vec<Expr>)> {
        let at = self.rules.physical(constant);
        let window = self.rules.windows.iter().find(|w| {
            let base = self.rules.physical(w.base);
            (base..base + w.size).contains(&at)
        })?;
        let (node, rest): (Vec<Expr>, Vec<Expr>) = vars
            .iter()
            .cloned()
            .partition(|v| window.variable_shift.is_some_and(|s| self.shift_of(v).is_some_and(|by| by >= u64::from(s))));
        let register = self.register(window, at - self.rules.physical(window.base), &rest)?;
        let mut arguments = Vec::new();
        if window.variable_shift.is_some() {
            let wide = Ty::Int { signed: false, bits: 64 };
            let node = node.into_iter().map(|v| match self.env.type_of(&v) {
                Some(ty) => self.value_as(v, &ty, &wide),
                None => v,
            });
            arguments.push(node.reduce(|a, b| parse_quote!(#a | #b)).unwrap_or_else(|| parse_quote!(0)));
        }
        arguments.push(register);
        Some((window, arguments))
    }

    fn table(&self, constant: u64) -> Option<&str> {
        let at = self.rules.physical(constant);
        let inside = |d: &&crate::rules::Data| (self.rules.physical(d.start)..self.rules.physical(d.end)).contains(&at);
        self.rules.data.iter().find(inside).map(|d| d.read.as_str())
    }

    /// The pointee of a pointer expression when it is a loadable width.
    fn pointee(&self, pointer: &Expr) -> Option<(Ty, u32)> {
        let Ty::Ptr(to) = self.env.type_of(pointer)? else { return None };
        let bits = self.bits(&to)?;
        Some((*to, bits))
    }

    fn value_as(&self, value: Expr, from: &Ty, to: &Ty) -> Expr {
        if from == to {
            return value;
        }
        match (to, syn::parse_str::<syn::Type>(&to.spell())) {
            (Ty::Ptr(_), Ok(ty)) => parse_quote!((#value) as usize as #ty),
            (_, Ok(ty)) => parse_quote!((#value) as #ty),
            _ => value,
        }
    }

    /// What a load through `pointer` becomes, if it is a device or a table.
    fn load(&mut self, pointer: &Expr) -> Option<Expr> {
        let (to, bits) = self.pointee(pointer)?;
        let (mut constant, mut vars) = (0, Vec::new());
        self.terms(self.address_of(pointer), &mut constant, &mut vars);
        let raw = Ty::Int { signed: false, bits };
        if let Some((window, arguments)) = self.window(constant, &vars) {
            if !window.widths.contains(&bits) {
                self.left.insert(format!("{bits}-bit width refused by {}", window.path));
                return None;
            }
            let path: syn::Path = syn::parse_str(&window.path).ok()?;
            let method = syn::Ident::new(&format!("read{bits}"), Span::call_site());
            let read: Expr = parse_quote!(#path.#method(#(#arguments),*));
            return Some(self.value_as(read, &raw, &to));
        }
        let read = self.table(constant)?.replace("{bits}", &bits.to_string());
        let read: syn::Path = syn::parse_str(&read).ok()?;
        let address: Expr = if vars.is_empty() {
            let text = format!("{constant:#x}");
            Expr::Lit(syn::ExprLit { attrs: Vec::new(), lit: Lit::Int(LitInt::new(&text, Span::call_site())) })
        } else {
            let e = self.address_of(pointer).clone();
            parse_quote!((#e) as usize)
        };
        Some(self.value_as(parse_quote!(#read(#address)), &raw, &to))
    }

    fn store(&mut self, pointer: &Expr, value: &Expr, op: Option<BinOp>) -> Option<Expr> {
        let (to, bits) = self.pointee(pointer)?;
        let (mut constant, mut vars) = (0, Vec::new());
        self.terms(self.address_of(pointer), &mut constant, &mut vars);
        let Some((window, mut arguments)) = self.window(constant, &vars) else {
            if self.table(constant).is_some() {
                self.left.insert(format!("store into the table at {constant:#x}"));
            }
            return None;
        };
        if !window.widths.contains(&bits) {
            self.left.insert(format!("{bits}-bit width refused by {}", window.path));
            return None;
        }
        let path: syn::Path = syn::parse_str(&window.path).ok()?;
        let method = syn::Ident::new(&format!("write{bits}"), Span::call_site());
        let value = match op {
            None => value.clone(),
            Some(op) => {
                let old = self.load(pointer)?;
                parse_quote!((#old) #op (#value))
            }
        };
        let raw = Ty::Int { signed: false, bits };
        arguments.push(self.value_as(value, &to, &raw));
        Some(parse_quote!(#path.#method(#(#arguments),*)))
    }

    /// A dereference that stays: write its constant address once, plainly, and count it.
    fn global(&mut self, pointer: &mut Expr) {
        let Some(Ty::Ptr(to)) = self.env.type_of(pointer) else { return };
        let Some(address) = self.constant(pointer) else { return };
        if self.rules.windows.iter().any(|w| {
            let base = self.rules.physical(w.base);
            (base..base + w.size).contains(&self.rules.physical(address))
        }) {
            return;
        }
        let Ok(ty) = syn::parse_str::<syn::Type>(&to.spell()) else { return };
        let text = LitInt::new(&format!("{address:#x}usize"), Span::call_site());
        *pointer = parse_quote!(#text as *mut #ty);
        if self.rules.symbol(address).is_none() {
            self.left.insert(format!("global {address:#x}"));
        }
    }

    /// The CP0 static whose low word this pointer names: Ghidra's `Status._4_4_`, big-endian.
    fn low_word(&self, pointer: &Expr) -> Option<String> {
        let Expr::Cast(word) = unparen(pointer) else { return None };
        let Expr::MethodCall(m) = unparen(&word.expr) else { return None };
        if m.method != "offset" || self.constant(m.args.first()?) != Some(4) {
            return None;
        }
        let Expr::Cast(bytes) = unparen(&m.receiver) else { return None };
        let Expr::RawAddr(address) = unparen(&bytes.expr) else { return None };
        path_name(&address.expr).filter(|n| self.statics.contains_key(n))
    }

    fn cp0_low(&self, name: &str, write: Option<&Expr>) -> Option<Expr> {
        let register = self.rules.cp0.registers.get(name)?.to_string();
        let key = if write.is_some() { "write32" } else { "read32" };
        let mut call = self.rules.cp0.calls.get(key)?.replace("{0}", &register);
        if let Some(value) = write {
            call = call.replace("{a1}", &quote::quote!(#value).to_string());
            return syn::parse_str(&call).ok();
        }
        let call: Expr = syn::parse_str(&call).ok()?;
        Some(parse_quote!((#call as u32)))
    }

    fn cp0(&self, name: &str, write: Option<Expr>) -> Option<Expr> {
        let register = self.rules.cp0.registers.get(name)?;
        let declared = self.statics.get(name)?;
        let wide = self.rules.pointer_bits == 64 && self.bits(declared) == Some(64);
        // mtc0 sign-extends its word, which Ghidra shows as a signed 32-bit value widened to the static
        if let Some(word) = write.as_ref().filter(|_| wide).and_then(|v| self.signed_word(v)) {
            let word = self.value_as(word, &Ty::Int { signed: true, bits: 32 }, &Ty::Int { signed: false, bits: 32 });
            let call = self.rules.cp0.calls.get("write32")?.replace("{0}", &register.to_string());
            return syn::parse_str(&call.replace("{a1}", &quote::quote!(#word).to_string())).ok();
        }
        let key = match (&write, wide) {
            (None, false) => "read32",
            (None, true) => "read64",
            (Some(_), false) => "write32",
            (Some(_), true) => "write64",
        };
        let mut call = self.rules.cp0.calls.get(key)?.replace("{0}", &register.to_string());
        if let Some(value) = write {
            let raw = Ty::Int { signed: false, bits: if wide { 64 } else { 32 } };
            let mut value = unparen(&value).clone();
            // the static was declared 64 bits wide, so a narrow value arrives widened
            if let Expr::Cast(c) = &value {
                if self.env.type_of(&c.expr) == Some(raw.clone()) {
                    value = unparen(&c.expr).clone();
                }
            }
            let value = match self.env.type_of(&value) {
                Some(t) if t == raw => value,
                _ => self.value_as(value, declared, &raw),
            };
            call = call.replace("{a1}", &quote::quote!(#value).to_string());
            return syn::parse_str(&call).ok();
        }
        let call: Expr = syn::parse_str(&call).ok()?;
        Some(self.value_as(call, &Ty::Int { signed: false, bits: if wide { 64 } else { 32 } }, declared))
    }

    /// The signed 32-bit value under the casts that widen `value` to 64 bits, if it is one.
    fn signed_word(&self, value: &Expr) -> Option<Expr> {
        let mut e = unparen(value);
        while let Expr::Cast(c) = e {
            let inner = unparen(&c.expr);
            match self.env.type_of(inner) {
                Some(Ty::Int { signed: true, bits: 32 }) => return Some(inner.clone()),
                Some(t) if self.bits(&t) == Some(64) => e = inner,
                _ => return None,
            }
        }
        None
    }

    /// Where the template takes an argument as a const, a CP0 static there names the register.
    fn designators(&self, call: &mut syn::ExprCall) {
        let Some(text) = path_name(&call.func).and_then(|n| self.rules.privileged.get(&n)) else { return };
        for (i, arg) in call.args.iter_mut().enumerate() {
            if !text.contains(&format!("::<{{{i}}}>")) {
                continue;
            }
            if let Some(number) = named_static(arg).and_then(|n| self.rules.cp0.registers.get(&n)) {
                let number = LitInt::new(&number.to_string(), Span::call_site());
                *arg = parse_quote!(#number);
            }
        }
    }

    fn privileged(&self, call: &syn::ExprCall) -> Option<Expr> {
        let mut text = self.rules.privileged.get(&path_name(&call.func)?)?.clone();
        for (i, argument) in call.args.iter().enumerate() {
            let plain = format!("{{{i}}}");
            if text.contains(&plain) {
                text = text.replace(&plain, &self.constant(argument)?.to_string());
            }
            let argument = quote::quote!((#argument)).to_string();
            text = text.replace(&format!("{{a{i}}}"), &argument);
        }
        syn::parse_str(&text).ok()
    }
}

fn deref_of(e: &Expr) -> Option<&Expr> {
    match unparen(e) {
        Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => Some(&u.expr),
        _ => None,
    }
}

fn compound(op: &BinOp) -> Option<BinOp> {
    Some(match op {
        BinOp::AddAssign(_) => parse_quote!(+),
        BinOp::SubAssign(_) => parse_quote!(-),
        BinOp::MulAssign(_) => parse_quote!(*),
        BinOp::BitOrAssign(_) => parse_quote!(|),
        BinOp::BitAndAssign(_) => parse_quote!(&),
        BinOp::BitXorAssign(_) => parse_quote!(^),
        BinOp::ShlAssign(_) => parse_quote!(<<),
        BinOp::ShrAssign(_) => parse_quote!(>>),
        _ => return None,
    })
}

impl Machine<'_> {
    /// Visit a place that must stay a place: only what computes its address is rewritten.
    fn place(&mut self, place: &mut Expr) {
        match place {
            Expr::Paren(p) => self.place(&mut p.expr),
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => {
                self.visit_expr_mut(&mut u.expr);
                self.global(&mut u.expr);
            }
            Expr::Field(f) => self.place(&mut f.base),
            Expr::Index(i) => {
                self.place(&mut i.expr);
                self.visit_expr_mut(&mut i.index);
            }
            Expr::Path(_) => {}
            other => self.visit_expr_mut(other),
        }
    }
}

/// Replaces each constant inside a known datum with that datum's symbol; runs after windows and tables, which
/// are chosen by the original address.
pub struct Symbols<'m, 'r> {
    pub machine: &'m Machine<'r>,
    pub used: BTreeSet<u64>,
    /// Routines a constant turned out to be.
    pub called: BTreeSet<String>,
}

impl VisitMut for Symbols<'_, '_> {
    fn visit_expr_mut(&mut self, e: &mut Expr) {
        // a local holding an address keeps its name; its initializer is what changes
        let constant = (!matches!(e, Expr::Path(_))).then(|| self.machine.constant(e)).flatten();
        let new: Expr = if let Some(name) = constant.and_then(|a| self.machine.rules.code.get(&a)) {
            self.called.insert(name.clone());
            let name = syn::Ident::new(name, Span::call_site());
            parse_quote!(#name as usize)
        } else {
            let Some((address, start)) = constant.and_then(|a| Some((a, self.machine.rules.symbol(a)?))) else {
                return visit_mut::visit_expr_mut(self, e);
            };
            self.used.insert(start);
            let name = syn::Ident::new(&format!("g_{start:x}"), Span::call_site());
            match address.wrapping_sub(start) {
                0 => parse_quote!(::core::ptr::addr_of_mut!(#name) as usize),
                // a cached view of an uncached datum is below it, which a 32-bit build takes only as a subtraction
                offset if (offset as i64) < 0 => {
                    let number = LitInt::new(&format!("{:#x}", offset.wrapping_neg()), Span::call_site());
                    parse_quote!(::core::ptr::addr_of_mut!(#name) as usize - #number)
                }
                offset => {
                    let number = LitInt::new(&format!("{offset:#x}"), Span::call_site());
                    parse_quote!(::core::ptr::addr_of_mut!(#name) as usize + #number)
                }
            }
        };
        *e = match self.machine.env.type_of(e) {
            Some(Ty::Other(t)) if t == "usize" => parse_quote!((#new)),
            Some(ty) => match syn::parse_str::<syn::Type>(&ty.spell()) {
                Ok(ty) => parse_quote!((#new) as #ty),
                Err(_) => parse_quote!((#new) as _),
            },
            None => parse_quote!((#new) as _),
        };
    }
}

impl VisitMut for Machine<'_> {
    fn visit_local_mut(&mut self, local: &mut syn::Local) {
        let by_ref = match &local.pat {
            syn::Pat::Ident(p) => p.by_ref.is_some(),
            _ => false,
        };
        if by_ref {
            if let Some(init) = &mut local.init {
                self.place(&mut init.expr);
            }
        } else {
            visit_mut::visit_local_mut(self, local);
        }
    }

    fn visit_expr_mut(&mut self, e: &mut Expr) {
        let new = match e {
            Expr::Assign(a) => {
                self.visit_expr_mut(&mut a.right);
                if let Some(name) = path_name(&a.left).filter(|n| self.statics.contains_key(n)) {
                    self.cp0(&name, Some((*a.right).clone()))
                } else if let Some(name) = deref_of(&a.left).and_then(|p| self.low_word(p)) {
                    self.cp0_low(&name, Some(&a.right))
                } else {
                    let stored = deref_of(&a.left).cloned().and_then(|p| self.store(&p, &a.right, None));
                    if stored.is_none() {
                        self.place(&mut a.left);
                    }
                    stored
                }
            }
            Expr::Binary(b) if compound(&b.op).is_some() => {
                self.visit_expr_mut(&mut b.right);
                let op = compound(&b.op);
                if let Some(name) = deref_of(&b.left).and_then(|p| self.low_word(p)) {
                    let (read, value) = (self.cp0_low(&name, None), &b.right);
                    let new = read.and_then(|read| self.cp0_low(&name, Some(&Expr::Binary(syn::ExprBinary {
                        attrs: Vec::new(),
                        left: Box::new(read),
                        op: op.expect("guarded by the arm"),
                        right: value.clone(),
                    }))));
                    if let Some(new) = new {
                        *e = new;
                    }
                    return;
                }
                let stored = deref_of(&b.left).cloned().and_then(|p| self.store(&p, &b.right, op));
                if stored.is_none() {
                    self.place(&mut b.left);
                }
                stored
            }
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) && self.low_word(&u.expr).is_some() => {
                self.low_word(&u.expr).and_then(|n| self.cp0_low(&n, None))
            }
            Expr::Unary(u) if matches!(u.op, UnOp::Deref(_)) => {
                self.visit_expr_mut(&mut u.expr);
                let loaded = self.load(&u.expr);
                if loaded.is_none() {
                    self.global(&mut u.expr);
                }
                loaded
            }
            Expr::Reference(r) => {
                self.place(&mut r.expr);
                None
            }
            Expr::RawAddr(r) => {
                self.place(&mut r.expr);
                None
            }
            Expr::Field(f) => {
                self.place(&mut f.base);
                None
            }
            Expr::Path(_) => path_name(e).filter(|n| self.statics.contains_key(n)).and_then(|n| self.cp0(&n, None)),
            Expr::Call(c) => {
                self.designators(c);
                c.args.iter_mut().for_each(|a| self.visit_expr_mut(a));
                let name = match unparen(&c.func) {
                    Expr::Path(p) => p.path.segments.last().map(|s| s.ident.to_string()).unwrap_or_default(),
                    _ => String::new(),
                };
                let register = c.args.first().and_then(register_behind).filter(|n| self.statics.contains_key(n));
                let volatile = match (name.as_str(), c.args.len()) {
                    ("read_volatile", 1) if register.is_some() => self.cp0(register.as_deref().unwrap_or_default(), None),
                    ("write_volatile", 2) if register.is_some() => self.cp0(register.as_deref().unwrap_or_default(), Some(c.args[1].clone())),
                    ("read_volatile", 1) => self.load(&c.args[0]),
                    ("write_volatile", 2) => self.store(&c.args[0].clone(), &c.args[1].clone(), None),
                    _ => None,
                };
                if volatile.is_some() {
                    volatile
                } else if name.ends_with("_volatile") {
                    if let Some(first) = c.args.first_mut() {
                        self.global(first);
                    }
                    None
                } else {
                    self.visit_expr_mut(&mut c.func);
                    self.privileged(c)
                }
            }
            _ => {
                visit_mut::visit_expr_mut(self, e);
                None
            }
        };
        if let Some(new) = new {
            *e = new;
        }
    }
}

/// The static an expression reads, through casts and `read_volatile`.
fn named_static(e: &Expr) -> Option<String> {
    match unparen(e) {
        Expr::Cast(c) => named_static(&c.expr),
        Expr::Call(c) => c.args.first().and_then(register_behind),
        e => path_name(e),
    }
}

/// The static whose address `addr_of!` or `addr_of_mut!` takes.
fn register_behind(pointer: &Expr) -> Option<String> {
    let Expr::Macro(m) = unparen(pointer) else { return None };
    m.mac.path.segments.last().filter(|s| s.ident == "addr_of" || s.ident == "addr_of_mut")?;
    Some(m.mac.parse_body::<syn::Ident>().ok()?.to_string())
}

/// Locals whose one assignment is a constant in the body's own statements, before any other use.
pub fn constants(machine: &Machine, body: &syn::Block) -> HashMap<String, u64> {
    struct Assigns(HashMap<String, usize>, HashSet<String>);
    impl<'a> Visit<'a> for Assigns {
        fn visit_expr_assign(&mut self, a: &'a syn::ExprAssign) {
            if let Some(name) = path_name(&a.left) {
                *self.0.entry(name).or_default() += 1;
            }
            syn::visit::visit_expr_assign(self, a);
        }
        fn visit_expr_binary(&mut self, b: &'a syn::ExprBinary) {
            if compound(&b.op).is_some() {
                self.1.extend(path_name(&b.left));
            }
            syn::visit::visit_expr_binary(self, b);
        }
        fn visit_expr_raw_addr(&mut self, r: &'a syn::ExprRawAddr) {
            self.1.extend(path_name(&r.expr));
        }
        fn visit_expr_reference(&mut self, r: &'a syn::ExprReference) {
            self.1.extend(path_name(&r.expr));
        }
    }
    let mut assigns = Assigns(HashMap::new(), HashSet::new());
    assigns.visit_block(body);
    let mut used: HashSet<String> = HashSet::new();
    let mut out = HashMap::new();
    for stmt in &body.stmts {
        if let syn::Stmt::Expr(Expr::Assign(a), _) = stmt {
            if let Some(name) = path_name(&a.left) {
                if assigns.0.get(&name) == Some(&1) && !assigns.1.contains(&name) && !used.contains(&name) {
                    if let Some(value) = machine.constant(&a.right) {
                        out.insert(name, value);
                        continue;
                    }
                }
            }
        }
        struct Uses<'u>(&'u mut HashSet<String>);
        impl<'a> Visit<'a> for Uses<'_> {
            fn visit_expr_path(&mut self, p: &'a syn::ExprPath) {
                self.0.extend(p.path.get_ident().map(ToString::to_string));
            }
        }
        Uses(&mut used).visit_stmt(stmt);
    }
    out
}
