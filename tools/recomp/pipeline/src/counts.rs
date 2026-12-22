//! Loads, stores and calls of a routine: in its instructions, and in the C Ghidra made of them.

use std::collections::HashSet;

use anyhow::{Context, Result};
use serde::Serialize;
use tree_sitter::{Node, Parser};

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize)]
pub struct Counts {
    pub loads: u32,
    pub stores: u32,
    pub calls: u32,
}

/// Which of the three the C has fewer of than the instructions.
pub fn dropped(asm: Counts, c: Counts) -> Vec<&'static str> {
    [("loads", asm.loads, c.loads), ("stores", asm.stores, c.stores), ("calls", asm.calls, c.calls)]
        .into_iter()
        .filter(|(_, asm, c)| c < asm)
        .map(|(kind, ..)| kind)
        .collect()
}

/// `words` are the instructions from `start`; `entries` the start of every routine, to tell a tail call from a jump.
pub fn asm_counts(words: &[u32], start: u64, n64: bool, entries: &HashSet<u64>) -> Counts {
    let mut counts = Counts::default();
    for (i, &w) in words.iter().enumerate() {
        let (op, base, funct) = (w >> 26, (w >> 21) & 31, w & 63);
        // n64 code loads addresses from slots at $gp; the C names the address instead.
        let slot = n64 && base == 28 && matches!(op, 35 | 39 | 55);
        match op {
            26 | 27 | 32..=39 | 48 | 49 | 52 | 53 | 55 if base != 29 && !slot => counts.loads += 1,
            40..=46 | 56 | 57 | 60 | 61 | 63 if base != 29 => counts.stores += 1,
            0 if funct == 9 => counts.calls += 1,
            1 if matches!((w >> 16) & 31, 16..=19) => counts.calls += 1,
            3 => counts.calls += 1,
            2 => {
                let pc = start + 4 * i as u64;
                let target = ((pc + 4) & !0x0fff_ffff) | u64::from((w & 0x03ff_ffff) << 2);
                counts.calls += u32::from(target != start && entries.contains(&target));
            }
            _ => {}
        }
    }
    counts
}

/// How an expression is used.
#[derive(Clone, Copy, PartialEq)]
enum Use {
    Read,
    Write,
    Update,
    Address,
}

struct Walk<'a> {
    text: &'a str,
    routines: &'a HashSet<&'a str>,
    locals: HashSet<&'a str>,
    arrays: HashSet<&'a str>,
    counts: Counts,
}

impl<'a> Walk<'a> {
    fn name(&self, node: Node) -> &'a str {
        &self.text[node.byte_range()]
    }

    fn declare(&mut self, node: Node) {
        if matches!(node.kind(), "parameter_declaration" | "declaration") {
            let mut cursor = node.walk();
            for mut d in node.children_by_field_name("declarator", &mut cursor) {
                let mut array = false;
                while d.kind() != "identifier" {
                    array |= d.kind() == "array_declarator";
                    match d.child_by_field_name("declarator").or_else(|| d.named_child(0)) {
                        Some(inner) => d = inner,
                        None => break,
                    }
                }
                self.locals.insert(self.name(d));
                if array {
                    self.arrays.insert(self.name(d));
                }
            }
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            self.declare(child);
        }
    }

    fn access(&mut self, how: Use) {
        self.counts.loads += u32::from(matches!(how, Use::Read | Use::Update));
        self.counts.stores += u32::from(matches!(how, Use::Write | Use::Update));
    }

    fn visit(&mut self, node: Node, how: Use) {
        let field = |name| node.child_by_field_name(name);
        let operator = field("operator").map_or("", |o| o.kind());
        match node.kind() {
            "identifier" => {
                if !self.locals.contains(self.name(node)) && !self.routines.contains(self.name(node)) {
                    self.access(how);
                }
            }
            "pointer_expression" => {
                if operator == "*" {
                    self.access(how);
                }
                let inner = if operator == "*" { Use::Read } else { Use::Address };
                field("argument").into_iter().for_each(|a| self.visit(a, inner));
            }
            "subscript_expression" => {
                if let (Some(base), Some(index)) = (field("argument"), field("index")) {
                    let global = base.kind() == "identifier" && !self.locals.contains(self.name(base));
                    if !(base.kind() == "identifier" && self.arrays.contains(self.name(base))) {
                        self.access(how);
                        if !global {
                            self.visit(base, Use::Read);
                        }
                    }
                    self.visit(index, Use::Read);
                }
            }
            "field_expression" => {
                if let Some(base) = field("argument") {
                    if operator == "->" {
                        self.access(how);
                        self.visit(base, Use::Read);
                    } else {
                        self.visit(base, how);
                    }
                }
            }
            "assignment_expression" => {
                let left = if operator == "=" { Use::Write } else { Use::Update };
                field("left").into_iter().for_each(|n| self.visit(n, left));
                field("right").into_iter().for_each(|n| self.visit(n, Use::Read));
            }
            "update_expression" => field("argument").into_iter().for_each(|a| self.visit(a, Use::Update)),
            "call_expression" => {
                if let Some(mut callee) = field("function") {
                    if callee.kind() == "identifier" {
                        let name = self.name(callee);
                        let routine = self.routines.contains(name) || name.starts_with("FUN_") || name.starts_with("fn_");
                        self.counts.calls += u32::from(routine || self.locals.contains(name));
                    } else {
                        self.counts.calls += 1;
                        while callee.kind() == "parenthesized_expression" {
                            callee = callee.named_child(0).unwrap_or(callee);
                        }
                        // The outermost `*` names the function; it is not a load.
                        if callee.kind() == "pointer_expression" {
                            callee = callee.child_by_field_name("argument").unwrap_or(callee);
                        }
                        self.visit(callee, Use::Read);
                    }
                }
                field("arguments").into_iter().for_each(|a| self.visit(a, Use::Read));
            }
            "declaration" => {
                let mut cursor = node.walk();
                for d in node.children_by_field_name("declarator", &mut cursor) {
                    d.child_by_field_name("value").into_iter().for_each(|v| self.visit(v, Use::Read));
                }
            }
            "sizeof_expression" => {}
            kind => {
                let inner = if matches!(kind, "parenthesized_expression" | "cast_expression") { how } else { Use::Read };
                let mut cursor = node.walk();
                for child in node.named_children(&mut cursor) {
                    self.visit(child, inner);
                }
            }
        }
    }
}

/// Counts in the body of the one function in `text`. `routines` are the names a call or reference may mean.
pub fn c_counts(text: &str, routines: &HashSet<&str>) -> Result<Counts> {
    let mut parser = Parser::new();
    parser.set_language(&tree_sitter_c::LANGUAGE.into())?;
    let tree = parser.parse(text, None).context("tree-sitter gave no tree")?;
    let mut cursor = tree.root_node().walk();
    let mut walk = Walk { text, routines, locals: HashSet::new(), arrays: HashSet::new(), counts: Counts::default() };
    let function = tree.root_node().named_children(&mut cursor).find(|n| n.kind() == "function_definition");
    let function = function.context("no function definition in the C")?;
    walk.declare(function);
    function.child_by_field_name("body").into_iter().for_each(|body| walk.visit(body, Use::Read));
    Ok(walk.counts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn counts(loads: u32, stores: u32, calls: u32) -> Counts {
        Counts { loads, stores, calls }
    }

    #[test]
    fn stack_traffic_and_global_pointer_slots_are_not_memory_accesses() {
        let words = [
            0xafbf001c, // sw ra,28(sp)
            0x8fbf001c, // lw ra,28(sp)
            0xdf998010, // ld t9,-32752(gp)
            0x8c820000, // lw v0,0(a0)
            0xa0a20004, // sb v0,4(a1)
            0xe4800008, // swc1 $f0,8(a0)
        ];
        assert_eq!(asm_counts(&words, 0x1000, true, &HashSet::new()), counts(1, 2, 0));
        assert_eq!(asm_counts(&words, 0x1000, false, &HashSet::new()), counts(2, 2, 0));
    }

    #[test]
    fn calls_are_links_and_jumps_to_another_routine() {
        let words = [
            0x0c000800, // jal 0x2000
            0x0320f809, // jalr t9
            0x04110004, // bal
            0x08000800, // j 0x2000, a routine entry
            0x08000404, // j 0x1010, inside this routine
            0x03e00008, // jr ra
        ];
        assert_eq!(asm_counts(&words, 0x1000, false, &HashSet::from([0x1000, 0x2000])), counts(0, 0, 4));
    }

    fn c(body: &str) -> Counts {
        let text = format!("void f(int *p,code *fp)\n{{\n  int i;\n  int a [4];\n  {body}\n}}\n");
        c_counts(&text, &HashSet::from(["g"])).unwrap()
    }

    #[test]
    fn dereferences_and_globals_are_accesses_but_locals_are_not() {
        assert_eq!(c("i = *p; a[0] = i; a[i] = 1;"), counts(1, 0, 0));
        assert_eq!(c("*p = 1; p[2] = 3; DAT_80001000 = p->x; DAT_80001004[1] = 0;"), counts(1, 4, 0));
        assert_eq!(c("*p |= 4; DAT_80001000++;"), counts(2, 2, 0));
        assert_eq!(c("p = &DAT_80001000; p = &p->x; i = **(int **)(p + 4);"), counts(2, 0, 0));
        assert_eq!(c("i = p->a.b + (int)*(uint *)0xbfc00000;"), counts(2, 0, 0));
    }

    #[test]
    fn calls_are_routines_and_function_pointers_not_decompiler_operations() {
        assert_eq!(c("g(); FUN_80001000(1); i = CONCAT44(i,i); cacheOp(1,p); (*fp)();"), counts(0, 0, 3));
        assert_eq!(c("(**(code **)(p + 4))(1);"), counts(1, 0, 1));
        assert_eq!(c("(*(code *)PTR_80001000)();"), counts(1, 0, 1));
    }

    #[test]
    fn only_a_shortfall_is_dropped() {
        assert_eq!(dropped(counts(2, 1, 1), counts(1, 3, 1)), ["loads"]);
    }
}
