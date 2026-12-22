//! The address map's `base_formula`, with the grammar and precedence of retools' `address_map.eval_formula`.

use anyhow::{Context, Result, bail};

/// A subexpression at nasid = widget = 0, and the lowest shift of a run-time variable in it.
#[derive(Clone, Copy)]
pub struct Term {
    pub value: u64,
    pub shift: Option<u32>,
}

pub fn eval(formula: &str, base: u64) -> Result<Term> {
    let mut parser = Parser { rest: formula, base };
    let term = parser.or()?;
    if !parser.rest.trim().is_empty() {
        bail!("unexpected {:?}", parser.rest.trim());
    }
    Ok(term)
}

struct Parser<'a> {
    rest: &'a str,
    base: u64,
}

impl Parser<'_> {
    fn eat(&mut self, token: &str) -> bool {
        match self.rest.trim_start().strip_prefix(token) {
            Some(rest) => {
                self.rest = rest;
                true
            }
            None => false,
        }
    }

    fn or(&mut self) -> Result<Term> {
        let mut a = self.shifted()?;
        while self.eat("|") {
            let b = self.shifted()?;
            a = Term { value: a.value | b.value, shift: lowest(a.shift, b.shift) };
        }
        Ok(a)
    }

    fn shifted(&mut self) -> Result<Term> {
        let mut a = self.sum()?;
        while self.eat("<<") {
            let by = self.sum()?;
            if by.shift.is_some() || by.value >= 64 || a.value > u64::MAX >> by.value {
                bail!("shift out of range");
            }
            a = Term { value: a.value << by.value, shift: a.shift.map(|s| s + by.value as u32) };
        }
        Ok(a)
    }

    fn sum(&mut self) -> Result<Term> {
        let mut a = self.atom()?;
        while self.eat("+") {
            let b = self.atom()?;
            a = Term { value: a.value.checked_add(b.value).context("sum past 64 bits")?, shift: lowest(a.shift, b.shift) };
        }
        Ok(a)
    }

    fn atom(&mut self) -> Result<Term> {
        if self.eat("(") {
            let inner = self.or()?;
            if !self.eat(")") {
                bail!("missing )");
            }
            return Ok(inner);
        }
        let text = self.rest.trim_start();
        let end = text.find(|c: char| !c.is_ascii_alphanumeric() && c != '_').unwrap_or(text.len());
        let (word, rest) = text.split_at(end);
        self.rest = rest;
        let value = match word {
            "base" => self.base,
            "nasid" | "widget" => return Ok(Term { value: 0, shift: Some(0) }),
            _ => match word.strip_prefix("0x") {
                Some(digits) => u64::from_str_radix(&digits.replace('_', ""), 16),
                None => word.parse(),
            }
            .with_context(|| format!("not an integer, base, nasid or widget: {word:?}"))?,
        };
        Ok(Term { value, shift: None })
    }
}

fn lowest(a: Option<u32>, b: Option<u32>) -> Option<u32> {
    a.into_iter().chain(b).min()
}
