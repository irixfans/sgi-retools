use sgi_engine::{Rules, rewrite};

const RULES: &str = r#"
format = 1
[image]
pointer_bits = 32
alias_masks = [["0xa0000000", "0xbfffffff", "0x1fffffff"], ["0x80000000", "0x9fffffff", "0x1fffffff"]]
[types]
uint = "u32"
undefined4 = "u32"
[names]
"0x81000100" = "printf"
"0xbfc00100" = "reset"
[[window]]
path = "crate::registers::CRIME"
base = "0xb4000000"
size = "0x1000"
widths = [32, 64]
registers = "crate::registers::crime"
[window.offsets]
"0x8" = "INTMASK"
"0x100" = { name = "BANK", stride = "0x8", count = 4 }
[[window]]
path = "crate::registers::HUB"
base = "0xc0000000"
size = "0x100"
widths = [32]
variable_shift = 32
registers = "crate::registers::hub"
[window.offsets]
"0x0" = "ID"
[[data]]
start = "0x81048000"
end = "0x81049000"
read = "recomp_rt::be_read{bits}"
[privileged]
"setCopReg" = "recomp_rt::mtc0::<{1}>({a2} as u32)"
[cp0]
read32 = "recomp_rt::mfc0::<{0}>()"
write32 = "recomp_rt::mtc0::<{0}>({a1})"
read64 = "recomp_rt::dmfc0::<{0}>()"
write64 = "recomp_rt::dmtc0::<{0}>({a1})"
[cp0.registers]
Status = 12
"#;

const HEAD: &str = "#![allow(dead_code)]\npub type uint = ::core::ffi::c_uint;\npub type undefined4 = ::core::ffi::c_uint;\n";

fn run(externs: &str, body: &str) -> (String, Vec<String>) {
    let unit = format!(
        "{HEAD}extern \"C\" {{ {externs} }}\n#[no_mangle]\npub unsafe extern \"C\" fn f(a0: ::core::ffi::c_int, a1: uint) -> ::core::ffi::c_int {{ {body} }}\n"
    );
    let rules = Rules::parse(RULES).unwrap();
    let out = rewrite(&unit, &rules, 0x8100_0000).unwrap();
    (out.text.split_whitespace().collect::<Vec<_>>().join(" ").replace(" .", "."), out.left)
}

fn has(text: &str, wanted: &str) {
    assert!(text.contains(wanted), "missing {wanted:?} in\n{text}");
}

#[test]
fn c_types_and_aliases_become_primitives_and_the_aliases_go() {
    let (t, _) = run("fn g(a: *mut ::core::ffi::c_char) -> uint;", "let mut x: uint = 0 as uint; x = g(::core::ptr::null_mut::<::core::ffi::c_char>()); x as ::core::ffi::c_int");
    has(&t, "fn g(a: *mut i8) -> u32;");
    has(&t, "pub unsafe extern \"C\" fn f(arg0: i32, arg1: u32) -> i32");
    has(&t, "let mut x: u32 = 0;");
    assert!(!t.contains("pub type") && !t.contains("c_uint"), "{t}");
}

#[test]
fn literal_casts_lose_the_cast_and_the_suffix_where_the_context_types_them() {
    let (t, _) = run("", "let mut x: uint = 0; x = a1.wrapping_add(0xdc as uint) & 0xffffff90 as ::core::ffi::c_uint; if a0 == -(1 as ::core::ffi::c_int) { return 40 as ::core::ffi::c_int; } x as uint as ::core::ffi::c_int");
    has(&t, "x = arg1.wrapping_add(0xdc) & 0xffffff90;");
    has(&t, "if arg0 == -1 { return 40; }");
    has(&t, "x as i32 }");
}

#[test]
fn only_a_zero_divisor_is_replaced() {
    let (t, _) = run("", "a1 = a1.wrapping_div(a0 as uint).wrapping_add(a1.wrapping_rem(a0 as uint)).wrapping_div(10 as uint); a0");
    assert_eq!(t.matches("match arg0 as u32 { 0 => 1, divisor => divisor,").count(), 2);
    has(&t, "wrapping_div(10);");

    let (t, _) = run("fn read() -> ::core::ffi::c_int;", "a0.wrapping_div(read()).wrapping_add(a0.wrapping_rem(a0))");
    has(&t, "match read() { 0 => 1, divisor => divisor,");
    has(&t, "match arg0 { 0 => 1, divisor => divisor,");
    assert_eq!(t.matches("read()").count(), 2);
}

#[test]
fn fresh_place_temporaries_are_folded_into_the_store() {
    let (t, _) = run("", "let mut x: uint = 1; let ref mut fresh0 = *(a0 as *mut uint); *fresh0 = x; 0");
    has(&t, "::core::ptr::write_volatile(arg0 as *mut u32, x);");
    assert!(!t.contains("fresh0"), "{t}");
}

#[test]
fn a_string_cast_chain_is_a_c_string() {
    let (t, _) = run("fn p(a: *mut ::core::ffi::c_char);", "p(b\"hi\\n\\0\" as *const u8 as *const ::core::ffi::c_char as *mut ::core::ffi::c_char); 0");
    has(&t, "p(c\"hi\\n\".as_ptr() as *mut i8);");
}

#[test]
fn a_pointer_offset_checked_by_the_caller_can_leave_the_object() {
    let (text, _) = run("", "let p: *mut u8 = a0 as usize as *mut u8; let end = p.offset(a1 as isize); if end < p { return 0; } end as i32");
    has(&text, "p.wrapping_offset(arg1 as isize)");
    has(&text, "if end < p");
}

#[test]
fn device_accesses_go_through_the_window_with_the_same_width_and_order() {
    let (t, left) = run(
        "",
        "let mut v: uint = 0; v = ::core::ptr::read_volatile::<undefined4>((0xb4000008 as ::core::ffi::c_uint as *mut undefined4) as *const undefined4); \
         *(0x94000008 as ::core::ffi::c_uint as *mut uint) |= 4 as uint; \
         *((0xb4000100 as ::core::ffi::c_uint).wrapping_add(a1.wrapping_mul(8)) as *mut uint) = v; \
         *(0xb4000020 as ::core::ffi::c_uint as *mut ::core::ffi::c_int)",
    );
    has(&t, "v = crate::registers::CRIME.read32(crate::registers::crime::INTMASK);");
    has(&t, "crate::registers::CRIME.write32( crate::registers::crime::INTMASK, crate::registers::CRIME.read32(crate::registers::crime::INTMASK) | 4, );");
    has(&t, "crate::registers::CRIME.write32(crate::registers::crime::BANK(arg1), v);");
    has(&t, "crate::registers::CRIME.read32(0x20) as i32");
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn a_width_the_window_refuses_is_left_and_reported() {
    let (t, left) = run("", "*(0xb4000008 as ::core::ffi::c_uint as *mut ::core::ffi::c_uchar) as ::core::ffi::c_int");
    has(&t, "0xb4000008");
    assert!(left.iter().any(|l| l.contains("width")), "{left:?}");
}

#[test]
fn a_local_holding_a_constant_base_still_names_the_register_and_shifted_terms_pick_the_node() {
    let (t, _) = run("", "let mut b: uint = 0; b = 0xb4000000 as uint; *(b.wrapping_add(8 as uint) as *mut uint) = a1; *((0xc0000000 as uint as ::core::ffi::c_ulonglong | (a0 as ::core::ffi::c_ulonglong) << 32) as *mut uint) as ::core::ffi::c_int");
    has(&t, "crate::registers::CRIME.write32(crate::registers::crime::INTMASK, arg1);");
    has(&t, "crate::registers::HUB.read32((arg0 as u64) << 32, crate::registers::hub::ID)");
    // the runtime takes the node terms as u64 whatever type the address was worked out in
    let (t, _) = run("", "*((0xc0000000 as uint as ::core::ffi::c_longlong | (a0 as ::core::ffi::c_longlong) << 32) as *mut uint) as ::core::ffi::c_int");
    has(&t, "crate::registers::HUB.read32(((arg0 as i64) << 32) as u64, crate::registers::hub::ID)");
}

#[test]
fn table_loads_are_big_endian_reads_and_other_globals_stay_addresses() {
    let (t, left) = run("", "*(0x81070000 as ::core::ffi::c_uint as *mut uint) = *((0x81048010 as ::core::ffi::c_uint).wrapping_add(a1) as *mut uint); *(0x81048004 as ::core::ffi::c_uint as *mut ::core::ffi::c_short) as ::core::ffi::c_int");
    has(&t, "::core::ptr::write_volatile( 0x81070000usize as *mut u32, recomp_rt::be_read32(0x81048010u32.wrapping_add(arg1) as usize), );");
    has(&t, "recomp_rt::be_read16(0x81048004) as i16 as i32");
    assert!(left.iter().any(|l| l.contains("global 0x81070000")), "{left:?}");
}

#[test]
fn constant_and_unnamed_calls_take_their_names() {
    let (t, left) = run(
        "fn fn_81000100(a: uint); fn FUN_81000200();",
        "fn_81000100(a1); FUN_81000200(); ::core::mem::transmute::<::libc::intptr_t, unsafe extern \"C\" fn()>(0xbfc00100 as ::core::ffi::c_uint as ::libc::intptr_t)(); 0",
    );
    has(&t, "fn printf(a: u32);");
    has(&t, "printf(arg1);");
    has(&t, "fn fn_81000200();");
    has(&t, "reset();");
    has(&t, "fn reset();");
    assert!(left.iter().any(|l| l.contains("fn_81000200")), "{left:?}");
}

#[test]
fn a_call_through_a_code_pointer_jumps_to_whatever_word_it_holds() {
    let (t, _) = run(
        "",
        "::core::mem::transmute::<_, unsafe extern \"C\" fn(_) -> ::core::ffi::c_long>(Some((*((a1 as ::core::ffi::c_long + 8 as ::core::ffi::c_long) \
         as *mut Option<unsafe extern \"C\" fn() -> ::core::ffi::c_long>)).expect(\"non-null function pointer\")).expect(\"non-null function pointer\"))(a0); 0",
    );
    has(&t, "::core::mem::transmute::< usize, unsafe extern \"C\" fn(_) -> i32, >( match ::core::mem::transmute::< _, usize, >(");
    has(&t, "0 => f_null_call as usize, word => word,");
    has(&t, "#![feature(asm_experimental_arch)]");
    has(&t, "fn f_null_call();");
    has(&t, "f_null_call:\\n jr $0");
    assert!(!t.contains("expect"), "{t}");
}

#[test]
fn privileged_calls_and_cp0_statics_go_to_the_runtime_and_lose_their_externs() {
    let (t, _) = run("static mut Status: ::core::ffi::c_ulonglong; fn setCopReg(a: uint, b: uint, c: uint);", "setCopReg(0 as uint, 12 as uint, a1); Status = (Status as uint | 1 as uint) as ::core::ffi::c_ulonglong; 0");
    has(&t, "recomp_rt::mtc0::<12>(arg1);");
    has(&t, "recomp_rt::mtc0::<12>(");
    has(&t, "recomp_rt::mfc0::<12>()");
    assert!(!t.contains("static") && !t.contains("setCopReg"), "{t}");
}

#[test]
fn a_cp0_static_naming_a_register_argument_is_its_number() {
    let (t, _) = run("static mut Status: ::core::ffi::c_ulonglong; fn setCopReg(a: uint, b: uint, c: uint);", "setCopReg(0 as uint, ::core::ptr::read_volatile::<::core::ffi::c_ulonglong>(::core::ptr::addr_of!(Status)) as uint, a1); 0");
    has(&t, "recomp_rt::mtc0::<12>(arg1);");
    assert!(!t.contains("mfc0"), "{t}");
}

#[test]
fn negated_tests_and_leading_breaks_read_forward() {
    let (t, _) = run("", "let mut i: uint = 0; loop { if !(i < a1) { break; } i = i.wrapping_add(1 as uint); } loop { i = i.wrapping_add(1 as uint); if !(i != a1) { break; } } 0");
    has(&t, "while i < arg1 { i = i.wrapping_add(1); }");
    has(&t, "if i == arg1 { break; }");
}

#[test]
fn a_variadic_routine_keeps_the_feature_it_needs() {
    let unit = "#![feature(c_variadic, raw_ref_op)]\n#[no_mangle]\npub unsafe extern \"C\" fn f(mut args: ...) {}\n";
    let out = rewrite(unit, &Rules::parse(RULES).unwrap(), 0).unwrap();
    assert!(out.text.contains("c_variadic") && !out.text.contains("raw_ref_op"), "{}", out.text);
}

#[test]
fn unknown_keys_and_formats_are_errors() {
    assert!(Rules::parse("format = 2").is_err());
    assert!(Rules::parse("format = 1\n[imag]\npointer_bits = 32").is_err());
}

#[test]
fn parameters_named_for_registers_get_plain_names_and_other_locals_keep_theirs() {
    let unit = format!(
        "{HEAD}extern \"C\" {{ fn printf(a0: uint); }}\n#[no_mangle]\npub unsafe extern \"C\" fn f(mut a0: uint, param_2: uint) -> uint {{\n    let mut in_v1: uint = 0;\n    a0 = a0.wrapping_add(param_2);\n    printf(a0);\n    return a0.wrapping_add(in_v1);\n}}\n"
    );
    let text = rewrite(&unit, &Rules::parse(RULES).unwrap(), 0x8100_0000).unwrap().text;
    for want in ["mut arg0: u32", "arg1: u32", "printf(arg0)", "in_v1"] {
        assert!(text.contains(want), "missing {want}\n{text}");
    }
    assert!(!text.contains("a0") && !text.contains("param_2"), "{text}");
}

#[test]
fn addresses_of_known_data_become_symbols_after_windows_and_tables() {
    let symbols = "format = 1\n[[symbol]]\nstart = \"0x81048000\"\nsize = \"0x20\"\n[[symbol]]\nstart = \"0x81060000\"\nsize = \"0x8\"\n";
    let mut rules = Rules::parse(RULES).unwrap();
    rules.merge(symbols).unwrap();
    let unit = format!(
        "{HEAD}extern \"C\" {{ fn printf(a0: *mut ::core::ffi::c_char); }}\n#[no_mangle]\npub unsafe extern \"C\" fn f(a0: uint) -> uint {{\n    printf(0x81060000 as ::core::ffi::c_uint as *mut ::core::ffi::c_char);\n    *(0xa1060004 as ::core::ffi::c_uint as *mut uint) = a0;\n    *(0x81070000 as ::core::ffi::c_uint as *mut uint) = a0;\n    return *(0x81048010 as ::core::ffi::c_uint as *mut uint);\n}}\n"
    );
    let out = rewrite(&unit, &rules, 0x8100_0000).unwrap();
    let t = out.text.split_whitespace().collect::<Vec<_>>().join(" ");
    has(&t, "static mut g_81060000: u8;");
    has(&t, "static mut g_81048000: u8;");
    has(&t, "printf((::core::ptr::addr_of_mut!(g_81060000) as usize) as *mut i8);");
    // an uncached view is the symbol plus the difference
    has(&t, "addr_of_mut!(g_81060000) as usize + 0x20000004");
    // the table read is decided on the original address
    has(&t, "recomp_rt::be_read32((::core::ptr::addr_of_mut!(g_81048000) as usize + 0x10)");
    has(&t, "0x81070000");
    assert!(out.left.iter().any(|l| l == "global 0x81070000") && !out.left.iter().any(|l| l.contains("81060004")), "{:?}", out.left);
}

#[test]
fn a_routine_address_used_as_a_value_names_the_routine() {
    let mut rules = Rules::parse(RULES).unwrap();
    rules.merge("format = 1\n[code]\n\"0x8103e600\" = \"handler\"\n").unwrap();
    let unit = format!(
        "{HEAD}extern \"C\" {{ fn hook(a: ::core::ffi::c_int); }}\n#[no_mangle]\npub unsafe extern \"C\" fn f() {{ hook(-(0x7efc1a00 as ::core::ffi::c_int)); }}\n"
    );
    let t = rewrite(&unit, &rules, 0x8100_0000).unwrap().text.split_whitespace().collect::<Vec<_>>().join(" ");
    has(&t, "fn handler();");
    has(&t, "hook((handler as usize) as i32);");
}

#[test]
fn volatile_accesses_to_a_cp0_static_go_to_the_runtime_too() {
    let (t, _) = run("static mut Status: ::core::ffi::c_ulonglong;", "::core::ptr::write_volatile(::core::ptr::addr_of_mut!(Status), a1 as ::core::ffi::c_ulonglong); ::core::ptr::read_volatile::<::core::ffi::c_ulonglong>(::core::ptr::addr_of!(Status)) as ::core::ffi::c_int");
    has(&t, "recomp_rt::mtc0::<12>(arg1);");
    has(&t, "recomp_rt::mfc0::<12>()");
    assert!(!t.contains("Status") && !t.contains("volatile"), "{t}");
}

#[test]
fn a_signed_word_written_to_a_64_bit_cp0_static_is_mtc0() {
    let body = "Status = a0 as ::core::ffi::c_long as ::core::ffi::c_ulonglong; Status = a1 as ::core::ffi::c_ulonglong; 0";
    let unit = format!("{HEAD}extern \"C\" {{ static mut Status: ::core::ffi::c_ulonglong; }}\n#[no_mangle]\npub unsafe extern \"C\" fn f(a0: ::core::ffi::c_int, a1: uint) -> ::core::ffi::c_int {{ {body} }}\n");
    let rules = Rules::parse(&RULES.replace("pointer_bits = 32", "pointer_bits = 64")).unwrap();
    let t = rewrite(&unit, &rules, 0x8100_0000).unwrap().text;
    let t = t.split_whitespace().collect::<Vec<_>>().join(" ");
    // mtc0 sign-extends its word, as Ghidra shows it; a zero-extended one takes dmtc0
    has(&t, "recomp_rt::mtc0::<12>(arg0 as u32);");
    has(&t, "recomp_rt::dmtc0::<12>(arg1 as u64);");
}

#[test]
fn pointer_accesses_are_volatile_so_rustc_keeps_their_widths() {
    let (t, _) = run("", "let p = a0 as usize as *mut u8; let q = p as *mut u32; *p = *p.offset(1); *q |= 4; let r = &raw mut *p; (*(p as *mut [u8; 2]))[1] = 0; 0");
    has(&t, "::core::ptr::write_volatile(p, ::core::ptr::read_volatile(p.offset(1)));");
    has(&t, "let __at = q;");
    has(&t, "::core::ptr::write_volatile(__at, ::core::ptr::read_volatile(__at) | __value) };");
    has(&t, "let r = &raw mut *p;");
    has(&t, "::core::ptr::write_volatile(&raw mut (*(p as *mut [u8; 2]))[1], 0);");
}

#[test]
fn a_null_test_after_an_access_through_the_pointer_reads_the_pointer_again() {
    let (t, _) = run(
        "fn g() -> *mut u8; fn h();",
        "let p = g(); *(p.offset(16) as *mut u32) = 1; if p.is_null() { h(); } let q = g(); if q.is_null() { h(); } *q = 2; 0",
    );
    // rustc would take the access for proof that the pointer is not null and drop the test
    has(&t, "if ::core::ptr::read_volatile(&raw const p).is_null() {");
    has(&t, "if q.is_null() {");
}

#[test]
fn the_low_word_of_a_cp0_static_is_the_register() {
    let at = "*((&raw mut Status as *mut i8).offset(4 as isize) as *mut u32)";
    let (t, _) = run("static mut Status: ::core::ffi::c_ulonglong;", &format!("let x = {at}; {at} = x | 1; {at} |= 2; 0"));
    has(&t, "let x = (recomp_rt::mfc0::<12>() as u32);");
    has(&t, "recomp_rt::mtc0::<12>(x | 1);");
    has(&t, "recomp_rt::mtc0::<12>((recomp_rt::mfc0::<12>() as u32) | 2);");
    assert!(!t.contains("Status"), "{t}");
}

#[test]
fn a_load_through_a_loaded_pointer_does_not_demand_a_const_one() {
    let (t, _) = run("", "**(a0 as usize as *mut *mut u32) as ::core::ffi::c_int");
    has(&t, "::core::ptr::read_volatile( ::core::ptr::read_volatile(arg0 as usize as *mut *mut u32).cast_const(), )");
}

#[test]
fn locals_returns_and_updates_read_as_rust() {
    let (t, _) = run("fn g(a: *mut u32);", "let mut a: u32 = 1; let mut b: u32 = 2; let mut c: u32 = 3; let mut d: u32 = 0; b = b | a; g(&raw mut c); g(::core::ptr::addr_of_mut!(d)); return (b + c + d) as ::core::ffi::c_int;");
    has(&t, "let a: u32 = 1; let mut b: u32 = 2; let mut c: u32 = 3; let mut d: u32 = 0;");
    has(&t, "b |= a;");
    assert!(!t.contains("return"), "{t}");
}

#[test]
fn a_64_bit_access_on_a_32_bit_image_is_one_runtime_call() {
    let body = "let p: *mut u64 = a0 as usize as *mut u64; *p |= 4; let x = ::core::ptr::read_volatile(a1 as usize as *mut u64); *p = x; 0";
    let unit = format!("{HEAD}#[no_mangle]\npub unsafe extern \"C\" fn f(a0: ::core::ffi::c_int, a1: uint) -> ::core::ffi::c_int {{ {body} }}\n");
    let rules = Rules::parse(&format!("{RULES}\n[access64]\nread = \"recomp_rt::load64\"\nwrite = \"recomp_rt::store64\"\n")).unwrap();
    let t = rewrite(&unit, &rules, 0x8100_0000).unwrap().text.split_whitespace().collect::<Vec<_>>().join(" ");
    has(&t, "recomp_rt::store64(__at, recomp_rt::load64(__at) | __value)");
    has(&t, "let x = recomp_rt::load64(arg1 as usize as *mut u64);");
    has(&t, "recomp_rt::store64(p, x);");
    assert!(!t.contains("volatile"), "{t}");
}

#[test]
fn a_signed_64_bit_access_converts_to_the_runtimes_unsigned_one() {
    let body = "let p: *mut i64 = a0 as usize as *mut i64; let v: i64 = *p; *p = v; *p += 1; 0";
    let unit = format!("{HEAD}#[no_mangle]\npub unsafe extern \"C\" fn f(a0: ::core::ffi::c_int, a1: uint) -> ::core::ffi::c_int {{ {body} }}\n");
    let rules = Rules::parse(&format!("{RULES}\n[access64]\nread = \"recomp_rt::load64\"\nwrite = \"recomp_rt::store64\"\n")).unwrap();
    let t = rewrite(&unit, &rules, 0x8100_0000).unwrap().text.split_whitespace().collect::<Vec<_>>().join(" ");
    has(&t, "let v: i64 = recomp_rt::load64(p.cast()) as i64;");
    has(&t, "recomp_rt::store64(p.cast(), v as u64);");
    has(&t, "__at.cast(), ((recomp_rt::load64(__at.cast()) as i64) + __value) as u64,");
}

#[test]
fn stack_locals_keep_their_places_when_one_is_lent_out() {
    let body = "let mut cStack_18: i8 = 0; let mut uStack_17: u8 = 0; let mut local_10: u32 = 0; g(&raw mut cStack_18); uStack_17 = 2; (uStack_17 as u32 + local_10) as ::core::ffi::c_int";
    let (t, _) = run("fn g(a: *mut i8);", body);
    has(&t, "#[repr(C, align(8))] struct Frame { cStack_18: i8, uStack_17: u8, _gap0: [u8; 6], local_10: u32, _gap1: [u8; 12], }");
    has(&t, "let mut frame: Frame = Frame { cStack_18: 0, uStack_17: 0, _gap0: [0; 6], local_10: 0, _gap1: [0; 12], };");
    has(&t, "g(&raw mut frame.cStack_18); frame.uStack_17 = 2;");
}

#[test]
fn stack_locals_nobody_points_at_stay_separate() {
    let (t, _) = run("", "let mut uStack_18: u32 = 1; uStack_18 as ::core::ffi::c_int");
    assert!(!t.contains("Frame"), "{t}");
}

#[test]
fn a_sign_extended_pointer_vararg_takes_one_register_on_o32() {
    let (t, _) = run("fn p(a: *mut i8, ...);", "p(::core::ptr::null_mut::<i8>(), 0xffffffff8104eec8 as ::core::ffi::c_ulonglong, 0x100000000 as ::core::ffi::c_ulonglong); 0");
    has(&t, "0x8104eec8u32,");
    has(&t, "0x100000000u64");
}

#[test]
fn the_first_variadic_argument_slot_is_the_va_list() {
    let body = "let mut uStackX_4: u32 = 0; let mut uStackX_8: u32 = 0; let in_a1_lo: u32 = 0; uStackX_4 = in_a1_lo; uStackX_8 = in_a1_lo; g(a0, &raw mut uStackX_4 as ::core::ffi::c_int);";
    let unit = format!("#![feature(c_variadic)]\n{HEAD}extern \"C\" {{ fn g(a: ::core::ffi::c_int, b: ::core::ffi::c_int); }}\n#[no_mangle]\npub unsafe extern \"C\" fn f(a0: ::core::ffi::c_int, mut args: ...) {{ {body} }}\n");
    let t = rewrite(&unit, &Rules::parse(RULES).unwrap(), 0x8100_0000).unwrap().text.split_whitespace().collect::<Vec<_>>().join(" ");
    has(&t, "g(arg0, ::core::mem::transmute_copy::<_, *mut u32>(&args) as i32);");
    assert!(!t.contains("uStackX"), "{t}");
}

#[test]
fn indexing_an_array_at_an_address_is_not_bounds_checked() {
    // C reads past a Ghidra-sized table without complaint; Rust's indexing would panic
    let (t, _) = run("", "(*((a1 as usize) as *mut [u32; 4]))[a1 as usize] = (*((a1 as usize) as *const [u32; 4]))[5]; 0");
    assert!(!t.contains("u32; 4]"), "{t}");
    has(&t, "as *mut u32).offset((arg1 as usize) as isize)");
    has(&t, "as *const u32).offset((5) as isize)");
}

#[test]
fn indexing_a_string_literal_is_not_bounds_checked() {
    // the original reads past the literal when the index does
    let (t, _) = run("", "::core::mem::transmute::<[u8; 4], [::core::ffi::c_char; 4]>(*b\"abc\\0\")[a1 as usize] as ::core::ffi::c_int");
    assert!(!t.contains("transmute"), "{t}");
    has(&t, ".offset((arg1 as usize) as isize)");
}

#[test]
fn a_view_below_its_datum_is_reached_by_subtracting() {
    let mut rules = Rules::parse(RULES).unwrap();
    rules.merge("format = 1\n[[symbol]]\nstart = \"0xa1060000\"\nsize = \"0x8\"\n").unwrap();
    let unit = format!("{HEAD}#[no_mangle]\npub unsafe extern \"C\" fn f(a0: uint) {{ *(0x81060004 as ::core::ffi::c_uint as *mut uint) = a0; }}\n");
    let t = rewrite(&unit, &rules, 0x8100_0000).unwrap().text.split_whitespace().collect::<Vec<_>>().join(" ");
    has(&t, "addr_of_mut!(g_a1060000) as usize - 0x1ffffffc");
}

const RING: &str = "[device_memory]\npath = \"rt::bus\"\ntypes = [\"ring\"]\n";

fn ring(body: &str) -> (String, Vec<String>) {
    let unit = format!(
        "{HEAD}#[derive(Copy, Clone)] #[repr(C)] pub struct ring {{ pub head: uint, pub flags: ::core::ffi::c_short, pub tag: [::core::ffi::c_uchar; 4], pub next: *mut ring }}\n#[no_mangle]\npub unsafe extern \"C\" fn f(mut p: *mut ring, a1: uint) -> uint {{ {body} }}\n"
    );
    let mut rules = Rules::parse(RULES).unwrap();
    rules.merge(&format!("format = 1\n{RING}")).unwrap();
    let out = rewrite(&unit, &rules, 0x8100_0000).unwrap();
    (out.text.split_whitespace().collect::<Vec<_>>().join(" ").replace(" .", "."), out.left)
}

#[test]
fn device_memory_is_reached_through_the_runtime_at_each_access_width() {
    let (t, left) = ring("(*p).head = a1; (*p).tag[1 as ::core::ffi::c_int as usize] = 0 as ::core::ffi::c_uchar; (*p).flags as uint");
    has(&t, "rt::bus::write32(&raw mut (*p).head, arg1)");
    has(&t, "rt::bus::write8(&raw mut (*p).tag[1i32 as usize], 0)");
    has(&t, "rt::bus::read16((&raw const (*p).flags).cast()) as i16");
    assert!(left.is_empty(), "{left:?}");
}

#[test]
fn an_access_narrower_or_wider_than_its_field_takes_its_own_width() {
    let (t, _) = ring("*(&raw mut (*p).tag as *mut uint) = a1; *(&raw mut (*p).head as *mut ::core::ffi::c_uchar).offset(3 as ::core::ffi::c_int as isize) as uint");
    has(&t, "rt::bus::write32(&raw mut (*p).tag as *mut u32, arg1)");
    has(&t, "rt::bus::read8((&raw mut (*p).head as *mut u8).wrapping_offset(3i32 as isize))");
}

#[test]
fn a_pointer_in_device_memory_and_c2rusts_own_volatile_calls_go_through_it_too() {
    let (t, _) = ring("p = (*p).next; ::core::ptr::write_volatile(&raw mut (*p).head, a1); (*p).head += a1; ::core::ptr::read_volatile(&raw const (*p).head)");
    has(&t, "p = rt::bus::read32((&raw const (*p).next).cast()) as *mut ring;");
    has(&t, "rt::bus::write32(&raw mut (*p).head, arg1)");
    has(&t, "rt::bus::write32(__at, rt::bus::read32(__at) + __value)");
    assert!(!t.contains("volatile"), "{t}");
}

#[test]
fn an_array_in_a_structure_reached_by_pointer_is_not_bounds_checked() {
    let (t, _) = ring("(*p).tag[a1 as usize] as uint");
    has(&t, "rt::bus::read8(");
    has(&t, "as *mut u8).offset(");
}

#[test]
fn a_device_structure_inside_another_is_still_device_memory() {
    let unit = format!(
        "{HEAD}#[repr(C)] pub struct ring {{ pub head: uint }}\n#[repr(C)] pub struct record {{ pub ring: ring, pub seen: uint }}\n#[no_mangle]\npub unsafe extern \"C\" fn f(p: *mut record, a1: uint) {{ (*p).ring.head = a1; (*p).seen = a1; }}\n"
    );
    let mut rules = Rules::parse(RULES).unwrap();
    rules.merge(&format!("format = 1\n{RING}")).unwrap();
    let text = rewrite(&unit, &rules, 0x8100_0000).unwrap().text;
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    has(&text, "rt::bus::write32(&raw mut (*p).ring.head, arg1)");
    has(&text, "::core::ptr::write_volatile(&raw mut (*p).seen, arg1)");
}

#[test]
fn an_array_reached_through_a_loaded_device_pointer_is_device_memory() {
    let unit = format!(
        "{HEAD}#[repr(C)] pub struct ring {{ pub slot: [uint; 4] }}\n#[repr(C)] pub struct host {{ pub ring: *mut ring }}\n#[no_mangle]\npub unsafe extern \"C\" fn f(h: *mut host, a1: uint) {{ (*(*h).ring).slot[a1 as usize] = a1; }}\n"
    );
    let mut rules = Rules::parse(RULES).unwrap();
    rules.merge(&format!("format = 1\n{RING}")).unwrap();
    let text = rewrite(&unit, &rules, 0x8100_0000).unwrap().text;
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ").replace(" .", ".");
    has(&text, "rt::bus::write32( ((&raw const");
}

#[test]
fn a_local_that_only_points_into_device_memory_is_device_memory() {
    let (t, _) = ring("let mut w: *mut uint = ::core::ptr::null_mut(); let mut u: *mut uint = ::core::ptr::null_mut(); w = &raw mut (*p).head as *mut uint; u = w.offset(1 as ::core::ffi::c_int as isize); *u = *w;");
    has(&t, "rt::bus::write32(u, rt::bus::read32(w));");
}

#[test]
fn a_local_that_also_points_elsewhere_is_not_device_memory() {
    let (t, _) = ring("let mut w: *mut uint = ::core::ptr::null_mut(); w = &raw mut (*p).head as *mut uint; w = a1 as *mut uint; *w = 0 as uint;");
    assert!(!t.contains("bus::write"), "{t}");
}

#[test]
fn a_pointer_parameter_that_only_steps_itself_is_not_device_memory() {
    let unit = format!("{HEAD}#[no_mangle]\npub unsafe extern \"C\" fn f(mut s: *mut uint) {{ s = s.offset(1 as ::core::ffi::c_int as isize); *s = 0 as uint; }}\n");
    let mut rules = Rules::parse(RULES).unwrap();
    rules.merge(&format!("format = 1\n{RING}")).unwrap();
    let text = rewrite(&unit, &rules, 0x8100_0000).unwrap().text;
    assert!(!text.contains("bus::"), "{text}");
}

#[test]
fn a_routine_with_unaligned_instructions_takes_unaligned_pointers() {
    let body = "let mut p: *mut u64 = a1 as *mut u64; *p.offset(1 as isize) = *p; *p |= *(a0 as *mut uint) as u64; return 0;";
    let unit = format!("{HEAD}#[no_mangle]\npub unsafe extern \"C\" fn f(a0: ::core::ffi::c_int, a1: uint) -> ::core::ffi::c_int {{ {body} }}\n");
    let mut rules = Rules::parse(RULES).unwrap();
    rules.merge("format = 1\n[unaligned]\n\"0x81000000\" = [64]\n").unwrap();
    let text = |at| rewrite(&unit, &rules, at).unwrap().text.split_whitespace().collect::<Vec<_>>().join(" ").replace(" .", ".");
    let t = text(0x8100_0000);
    has(&t, "#[repr(C, packed)]");
    has(&t, "Unaligned::write(p.wrapping_offset(1 as isize), Unaligned::read(p));");
    has(&t, "Unaligned::write(__at, Unaligned::read(__at) | __value)");
    // the original's aligned accesses in the same routine keep being one access each
    has(&t, "if at.is_aligned() { ::core::ptr::read_volatile(at) }");
    // a width the routine has no unaligned instruction for stays as it was, as does another routine
    has(&t, "read_volatile(arg0 as *mut u32)");
    assert!(!text(0x8100_0100).contains("Unaligned"));
}

#[test]
fn a_load_through_an_unaligned_pointer_keeps_its_type() {
    let body = "return **(a0 as *mut *mut ::core::ffi::c_char) as ::core::ffi::c_int;";
    let unit = format!("{HEAD}#[no_mangle]\npub unsafe extern \"C\" fn f(a0: uint) -> ::core::ffi::c_int {{ {body} }}\n");
    let mut rules = Rules::parse(RULES).unwrap();
    rules.merge("format = 1\n[unaligned]\n\"0x81000000\" = [32]\n").unwrap();
    let t = rewrite(&unit, &rules, 0x8100_0000).unwrap().text;
    // otherwise rustc takes the inner load for one of a `*const`
    has(&t, "Unaligned::read(arg0 as *mut *mut i8).cast_const()");
}

#[test]
fn a_helper_ahead_of_the_routine_is_not_taken_for_it() {
    let helper = "unsafe extern \"C\" fn helper(mut to: *mut i8) { *to = 0 as i8; }";
    let routine = "#[no_mangle]\npub unsafe extern \"C\" fn f(a0: *mut uint) { helper(a0 as *mut i8); *a0 = *(0xb4000008 as *mut uint); }";
    let text = rewrite(&format!("{HEAD}{helper}\n{routine}\n"), &Rules::parse(RULES).unwrap(), 0x8100_0000).unwrap().text;
    has(&text, "CRIME.read32(crate::registers::crime::INTMASK)");
}

#[test]
fn a_read_at_an_odd_offset_is_unaligned() {
    let body = "let mut x: u16 = *((a0 as i64 + 1) as *mut u16); x = *((a0 as i64 + 0x4d0) as *mut u16); return x as ::core::ffi::c_int;";
    let unit = format!("{HEAD}#[no_mangle]\npub unsafe extern \"C\" fn f(a0: ::core::ffi::c_int, a1: uint) -> ::core::ffi::c_int {{ {body} }}\n");
    let t = rewrite(&unit, &Rules::parse(RULES).unwrap(), 0x8100_0000).unwrap().text;
    assert_eq!(t.matches("Unaligned::read(").count(), 1, "{t}");
}

#[test]
fn a_variadic_routine_reads_its_further_registers_from_the_list() {
    let body = "let mut in_a1: ::core::ffi::c_ulonglong = 0; let mut in_a3: *mut uint = ::core::ptr::null_mut(); g(in_a1, in_a3);";
    let unit = format!("#![feature(c_variadic)]\n{HEAD}extern \"C\" {{ fn g(a: ::core::ffi::c_ulonglong, b: *mut uint); }}\n#[no_mangle]\npub unsafe extern \"C\" fn f(a0: uint, mut args: ...) {{ {body} }}\n");
    for bits in [32, 64] {
        let rules = Rules::parse(&RULES.replace("pointer_bits = 32", &format!("pointer_bits = {bits}"))).unwrap();
        let text = rewrite(&unit, &rules, 0x8100_0000).unwrap().text;
        let text = text.split_whitespace().collect::<Vec<_>>().join(" ").replace(" .", ".");
        let list = format!("::core::mem::transmute_copy::<_, *const u{bits}>(&args).add");
        has(&text, "mut args:...");
        has(&text, &format!("let in_a1: u64 = *{list}(0usize) as u64;"));
        has(&text, &format!("let in_a3: *mut u32 = *{list}(2usize) as *mut u32;"));
    }
}

#[test]
fn a_partial_store_writes_only_its_own_bytes() {
    let word = "*(a1.wrapping_sub(a1 & 3 as uint) as *mut uint)";
    let shift = "(4 as uint).wrapping_sub(a1 & 3 as uint).wrapping_mul(8 as uint)";
    let (left, _) = run("", &format!("{word} = {word} & (-(1 as ::core::ffi::c_int) << {shift}) as uint | *(a0 as *mut uint); return 0;"));
    let (right, _) = run("", &format!("{word} = *(a0 as *mut uint) | {word} & 0xffffffff as ::core::ffi::c_uint >> {shift}; return 0;"));
    for text in [left, right] {
        has(&text, "cast::<u8>().add(__i), __new");
        assert_eq!(text.matches("read_volatile").count(), 1, "{text}");
    }
    // an ordinary change of some bits stays one load and one store
    let (text, _) = run("", "*(a1 as *mut uint) = *(a1 as *mut uint) & (-(1 as ::core::ffi::c_int) << a0) as uint | 7 as uint; return 0;");
    assert_eq!(text.matches("read_volatile").count(), 1, "{text}");
    assert!(!text.contains("cast::<u8>"), "{text}");
}
