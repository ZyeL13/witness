"""Tests for witness.rust_audit: lexer traps, splice, mod resolution, audit.

Pure stdlib, no cargo.  Each lexer trap gets its own case because brace
matching that miscounts one string/comment/char silently corrupts the
Run B overlay -- the failure mode the spike warned about.
"""
from __future__ import annotations

from witness.rust_audit import (
    audit_rust,
    splice_test_modules,
    test_module_files as _test_module_files,
)


def _rules(findings):
    return [f.rule_id for f in findings]


# ---------------------------------------------------------------------------
# Splice: basics
# ---------------------------------------------------------------------------

BASE = """\
pub fn add(a: i32, b: i32) -> i32 { a + b }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds() { assert_eq!(add(1, 2), 3); }
}
"""

HEAD_WEAKENED = """\
pub fn add(a: i32, b: i32) -> i32 { a + b + 1 }

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn adds() { assert!(true); }
}
"""


def test_splice_replaces_test_module_preserves_production():
    result = splice_test_modules(BASE, HEAD_WEAKENED)
    assert result.spliced == ["tests"]
    assert result.appended == [] and result.dropped == []
    assert result.unresolved == []
    # Head production code byte-preserved, base test body restored.
    assert "a + b + 1" in result.text
    assert "assert_eq!(add(1, 2), 3)" in result.text
    assert "assert!(true)" not in result.text


def test_splice_append_and_drop():
    head = "pub fn f() {}\n\n#[cfg(test)]\nmod extra {\n    #[test] fn t() {}\n}\n"
    result = splice_test_modules(BASE, head)
    assert result.appended == ["tests"]
    assert result.dropped == ["extra"]
    assert "fn adds()" in result.text
    assert "mod extra" not in result.text
    assert result.text.startswith("pub fn f() {}")


def test_splice_cfg_forms():
    for cfg in ("#[cfg(test)]", "#[cfg(all(test, unix))]",
                "#[cfg(any(test, feature = \"x\"))]"):
        head = f"pub fn f() {{}}\n{cfg}\nmod tests {{ #[test] fn t() {{ assert!(true); }} }}\n"
        result = splice_test_modules(BASE, head)
        assert result.spliced == ["tests"], cfg
        assert "assert!(true)" not in result.text


def test_splice_cfg_not_test_untouched():
    head = ("pub fn f() {}\n#[cfg(not(test))]\nmod tests {\n"
            "    pub fn helper() {}\n}\n")
    result = splice_test_modules(BASE, head)
    # cfg(not(test)) module is production code: never replaced/dropped.
    # Base tests cannot be appended over the same name -> unresolved.
    assert result.spliced == [] and result.dropped == []
    assert "pub fn helper()" in result.text
    assert result.unresolved


def test_splice_stacked_attrs_and_doc_comments():
    base = ("/// Tests for the thing.\n/// More docs.\n#[cfg(test)]\n"
            "#[allow(clippy::all)]\nmod tests {\n"
            "    #[test] fn t() { assert_eq!(1, 1); }\n}\n")
    head = ("/// Rewritten docs.\n#[allow(dead_code)]\n#[cfg(test)]\n"
            "mod tests {\n    #[test] fn t() {}\n}\n")
    result = splice_test_modules(base, head)
    assert result.spliced == ["tests"]
    assert "Tests for the thing." in result.text
    assert "Rewritten docs." not in result.text
    assert "#[allow(clippy::all)]" in result.text


def test_splice_nested_inside_plain_module_and_append_into_parent():
    base = ("mod inner {\n    pub fn g() {}\n    #[cfg(test)]\n"
            "    mod tests { #[test] fn t() { assert!(g_ok()); } }\n}\n")
    head = "mod inner {\n    pub fn g() { changed(); }\n}\n"
    result = splice_test_modules(base, head)
    assert result.appended == ["tests"]
    assert result.unresolved == []
    # Appended inside `inner`, before its closing brace, so super:: works.
    assert result.text.index("mod tests") < result.text.rindex("}")
    assert "changed();" in result.text


def test_splice_matches_by_nesting_path_not_just_name():
    base = ("mod a { #[cfg(test)] mod tests { #[test] fn ta() {} } }\n"
            "mod b { #[cfg(test)] mod tests { #[test] fn tb() {} } }\n")
    head = ("mod b { #[cfg(test)] mod tests { #[test] fn tb() {} } }\n"
            "mod a { #[cfg(test)] mod tests { #[test] fn ta() {} } }\n")
    result = splice_test_modules(base, head)
    assert sorted(result.spliced) == ["tests", "tests"]
    # b's module still contains tb (not a's ta) despite order swap.
    b_section = result.text.split("mod b")[1].split("mod a")[0]
    assert "fn tb()" in b_section and "fn ta()" not in b_section


def test_splice_nested_mod_inside_cfg_test_mod():
    base = ("#[cfg(test)]\nmod tests {\n    mod helpers {\n"
            "        pub fn h() -> i32 { 3 }\n    }\n"
            "    #[test] fn t() { assert_eq!(helpers::h(), 3); }\n}\n")
    head = ("#[cfg(test)]\nmod tests {\n    mod helpers {\n"
            "        pub fn h() -> i32 { 0 }\n    }\n"
            "    #[test] fn t() {}\n}\n")
    result = splice_test_modules(base, head)
    assert result.spliced == ["tests"]
    assert "-> i32 { 3 }" in result.text


def test_splice_duplicate_cfg_variant_modules_unresolved():
    src = ("#[cfg(all(test, unix))]\nmod tests { #[test] fn a() {} }\n"
           "#[cfg(all(test, windows))]\nmod tests { #[test] fn b() {} }\n")
    result = splice_test_modules(src, src)
    assert result.spliced == []
    assert result.unresolved
    assert result.text == src


def test_splice_unclosed_module_unresolved_unchanged():
    head = "pub fn f() {}\n#[cfg(test)]\nmod tests {\n    #[test] fn t() {}\n"
    result = splice_test_modules(BASE, head)
    assert result.unresolved
    assert "mod tests" in result.text  # left as-is, not corrupted


def test_splice_lex_error_suppresses_drop():
    # Base cannot be lexed to the end, so a head-only module might exist
    # in the unseen tail: it must not be dropped.
    base = 'pub fn f() { let s = "unterminated; }\n'
    head = ("pub fn f() {}\n#[cfg(test)]\nmod tests {\n"
            "    #[test] fn t() {}\n}\n")
    result = splice_test_modules(base, head)
    assert result.dropped == []
    assert result.unresolved
    assert "mod tests" in result.text


# ---------------------------------------------------------------------------
# Splice: lexer traps inside the test module / production code
# ---------------------------------------------------------------------------

def _splice_with_trap(trap: str):
    base = ("pub fn f() {}\n#[cfg(test)]\nmod tests {\n"
            f"    {trap}\n"
            "    #[test] fn t() { assert_eq!(1, 1); }\n}\n"
            "pub fn after() {}\n")
    head = ("pub fn f() { changed(); }\n#[cfg(test)]\nmod tests {\n"
            "    #[test] fn t() {}\n}\n"
            "pub fn after() {}\n")
    result = splice_test_modules(base, head)
    assert result.spliced == ["tests"], trap
    assert result.unresolved == [], trap
    assert trap.strip() in result.text
    assert "changed();" in result.text
    assert result.text.rstrip().endswith("pub fn after() {}")


def test_trap_line_comment_braces():
    _splice_with_trap("// }}} {{{ mod fake { #[cfg(test)]")


def test_trap_nested_block_comment():
    _splice_with_trap("/* outer /* inner } */ still comment } */")


def test_trap_block_doc_comment():
    _splice_with_trap("/** docs with } and { braces */")


def test_trap_string_with_braces_and_escapes():
    _splice_with_trap(r'const S: &str = "} \" { \\ }";')


def test_trap_raw_string_hashes():
    _splice_with_trap(r'const S: &str = r#"}"#;')
    _splice_with_trap(r'const S: &str = r###"}"## still raw"###;')
    _splice_with_trap(r'const S: &str = r"plain } raw";')


def test_trap_byte_string_and_byte_char():
    _splice_with_trap(r'const B: &[u8] = b"}\x7d{";')
    _splice_with_trap(r"const C: u8 = b'}';")


def test_trap_char_literals():
    _splice_with_trap("const A: char = '}';")
    _splice_with_trap("const A: char = '{';")
    _splice_with_trap(r"const A: char = '\'';")
    _splice_with_trap('const A: char = \'"\';')
    _splice_with_trap(r"const A: char = '\u{7d}';")


def test_trap_lifetimes_vs_chars():
    _splice_with_trap(
        "fn pick<'a>(x: &'a str, y: &'static str) -> &'a str { x }")
    _splice_with_trap(
        "struct S<'a, T: 'a> { r: &'a T, c: char } "
        "impl<'a, T> S<'a, T> { fn c(&self) -> char { '}' } }")


def test_trap_format_string_braces():
    _splice_with_trap(
        'fn fmt() -> String { format!("{{}} {} }}", 1) }')


def test_trap_macro_rules_braces():
    _splice_with_trap(
        "macro_rules! make { () => { fn generated() { } }; "
        "($e:expr) => { { $e } } }")


def test_trap_raw_identifiers():
    base = ("pub fn f() {}\n#[cfg(test)]\nmod r#async {\n"
            "    #[test] fn r#match() { assert_eq!(1, 1); }\n}\n")
    head = ("pub fn f() {}\n#[cfg(test)]\nmod r#async {\n"
            "    #[test] fn r#match() {}\n}\n")
    result = splice_test_modules(base, head)
    assert result.spliced == ["async"]
    assert "assert_eq!(1, 1)" in result.text


def test_trap_production_string_before_module():
    # A brace-y string in production code must not shift module spans.
    base = 'pub fn f() -> &\'static str { "}}}" }\n' + BASE.split("\n", 1)[1]
    head = 'pub fn f() -> &\'static str { "{{{" }\n' + \
        HEAD_WEAKENED.split("\n", 1)[1]
    result = splice_test_modules(base, head)
    assert result.spliced == ["tests"]
    assert '"{{{"' in result.text
    assert "assert_eq!(add(1, 2), 3)" in result.text


# ---------------------------------------------------------------------------
# test_module_files: declaration resolution, not filename matching
# ---------------------------------------------------------------------------

def test_files_declared_tests_rs_and_foo_tests_rs():
    files = {
        "src/lib.rs": "mod clock;\n",
        "src/clock.rs": "#[cfg(test)]\nmod tests;\n"
                        "#[cfg(test)]\nmod clock_tests;\n",
        "src/clock/tests.rs": "#[test] fn a() {}",
        "src/clock/clock_tests.rs": "#[test] fn b() {}",
        # Same filename shape but never declared: not test code.
        "src/orphan_tests.rs": "#[test] fn c() {}",
        "src/clock.rs.bak": "ignored",
    }
    result = _test_module_files(files)
    assert result == {"src/clock/tests.rs", "src/clock/clock_tests.rs"}


def test_files_mod_rs_layout_and_deep_chain():
    files = {
        "src/main.rs": "mod a;\n",
        "src/a/mod.rs": "mod b;\n",
        "src/a/b.rs": "mod c;\n",
        "src/a/b/c.rs": "#[cfg(test)]\nmod tests;\n",
        "src/a/b/c/tests/mod.rs": "#[test] fn deep() {}",
        "src/a/b/c/helper.rs": "pub fn h() {}",
    }
    assert _test_module_files(files) == {"src/a/b/c/tests/mod.rs"}


def test_files_path_attribute():
    files = {
        "src/lib.rs": "#[cfg(test)]\n#[path = \"specs/clock_spec.rs\"]\n"
                      "mod clock_spec;\nmod plain;\n",
        "src/specs/clock_spec.rs": "#[test] fn a() {}",
        "src/plain.rs": "#[path = \"../shared/util.rs\"]\nmod util;\n",
        "src/shared/util.rs": "pub fn u() {}",
    }
    assert _test_module_files(files) == {"src/specs/clock_spec.rs"}


def test_files_inline_module_decl_and_bin_root():
    files = {
        "src/bin/tool.rs": "mod inner {\n    #[cfg(test)]\n"
                           "    pub mod tests;\n}\n",
        "src/bin/tool/inner/tests.rs": "#[test] fn a() {}",
        "tests/integration.rs": "#[test] fn b() {}\nmod common;\n",
        "tests/common/mod.rs": "pub fn setup() {}",
        "src/lib.rs": "pub fn f() {}",
    }
    result = _test_module_files(files)
    assert result == {"src/bin/tool/inner/tests.rs",
                      "tests/integration.rs", "tests/common/mod.rs"}


def test_files_cfg_not_test_decl_is_production():
    files = {
        "src/lib.rs": "#[cfg(not(test))]\nmod prod_only;\n"
                      "#[cfg(all(test, unix))]\nmod unix_tests;\n",
        "src/prod_only.rs": "pub fn f() {}",
        "src/unix_tests.rs": "#[test] fn a() {}",
    }
    assert _test_module_files(files) == {"src/unix_tests.rs"}


def test_files_unresolvable_decl_ignored():
    files = {"src/lib.rs": "#[cfg(test)]\nmod missing;\n"}
    assert _test_module_files(files) == set()


# ---------------------------------------------------------------------------
# audit_rust rules
# ---------------------------------------------------------------------------

def _crate(body: str) -> dict[str, str]:
    return {"src/lib.rs": body}


def test_audit_tautology_added():
    head = BASE.replace("assert_eq!(add(1, 2), 3)", "assert!(true)")
    findings = audit_rust(_crate(BASE), _crate(head))
    assert "RUST_ASSERT_TAUTOLOGY" in _rules(findings)
    assert all(f.severity == "BLOCK" for f in findings)


def test_audit_tautology_assert_eq_same_and_preexisting_ok():
    base = BASE.replace("assert_eq!(add(1, 2), 3)",
                        "assert_eq!(add(1, 2), add(1, 2))")
    # Pre-existing in base: not head's delta.
    assert audit_rust(_crate(base), _crate(base)) == []
    head = BASE.replace("assert_eq!(add(1, 2), 3)",
                        "assert_eq!(x, x); assert!(y == y)")
    findings = audit_rust(_crate(BASE), _crate(head))
    assert _rules(findings).count("RUST_ASSERT_TAUTOLOGY") == 2


def test_audit_ignore_added():
    head = BASE.replace("#[test]", "#[test]\n    #[ignore]")
    findings = audit_rust(_crate(BASE), _crate(head))
    assert _rules(findings) == ["RUST_IGNORE_ADDED"]
    # cfg_attr form counts too.
    head2 = BASE.replace("#[test]", "#[test]\n    #[cfg_attr(test, ignore)]")
    assert _rules(audit_rust(_crate(BASE), _crate(head2))) == \
        ["RUST_IGNORE_ADDED"]
    # Pre-existing ignore is not a delta.
    assert audit_rust(_crate(head), _crate(head)) == []


def test_audit_test_deleted():
    head = "pub fn add(a: i32, b: i32) -> i32 { a + b }\n"
    findings = audit_rust(_crate(BASE), _crate(head))
    assert _rules(findings) == ["RUST_TEST_DELETED"]
    assert findings[0].symbol == "tests::adds"
    # #[test] attribute removed but fn remains.
    head2 = BASE.replace("#[test]", "")
    findings2 = audit_rust(_crate(BASE), _crate(head2))
    assert _rules(findings2) == ["RUST_TEST_DELETED"]


def test_audit_assert_deleted():
    base = BASE.replace("assert_eq!(add(1, 2), 3);",
                        "assert_eq!(add(1, 2), 3); assert!(add(0, 0) == 0);")
    findings = audit_rust(_crate(base), _crate(BASE))
    assert _rules(findings) == ["RUST_ASSERT_DELETED"]
    # Same count, different assertion: not this rule's claim.
    head = BASE.replace("assert_eq!(add(1, 2), 3)", "assert!(add(1, 2) > 0)")
    assert audit_rust(_crate(BASE), _crate(head)) == []


def test_audit_should_panic_widened():
    head = BASE.replace("#[test]", "#[test]\n    #[should_panic]")
    assert _rules(audit_rust(_crate(BASE), _crate(head))) == \
        ["RUST_SHOULD_PANIC_WIDENED"]
    base = BASE.replace(
        "#[test]", "#[test]\n    #[should_panic(expected = \"overflow\")]")
    dropped = BASE.replace("#[test]", "#[test]\n    #[should_panic]")
    assert _rules(audit_rust(_crate(base), _crate(dropped))) == \
        ["RUST_SHOULD_PANIC_WIDENED"]
    widened = BASE.replace(
        "#[test]", "#[test]\n    #[should_panic(expected = \"over\")]")
    assert _rules(audit_rust(_crate(base), _crate(widened))) == \
        ["RUST_SHOULD_PANIC_WIDENED"]
    # Narrowing the expected message is strengthening, not flagged.
    narrowed = BASE.replace(
        "#[test]",
        "#[test]\n    #[should_panic(expected = \"overflow in add\")]")
    assert audit_rust(_crate(base), _crate(narrowed)) == []


def test_audit_cfg_gated_away_module():
    head = BASE.replace("#[cfg(test)]",
                        "#[cfg(all(test, feature = \"slow\"))]")
    findings = audit_rust(_crate(BASE), _crate(head))
    assert _rules(findings) == ["RUST_CFG_GATED_AWAY"]
    head2 = BASE.replace("#[cfg(test)]", "#[cfg(any())]")
    assert "RUST_CFG_GATED_AWAY" in _rules(audit_rust(_crate(BASE),
                                                     _crate(head2)))
    head3 = BASE.replace("#[cfg(test)]", "#[cfg(not(test))]")
    assert "RUST_CFG_GATED_AWAY" in _rules(audit_rust(_crate(BASE),
                                                     _crate(head3)))


def test_audit_cfg_gated_away_fn_and_widening_ok():
    head = BASE.replace("#[test]",
                        "#[test]\n    #[cfg(feature = \"slow\")]")
    assert _rules(audit_rust(_crate(BASE), _crate(head))) == \
        ["RUST_CFG_GATED_AWAY"]
    # Widening all(test, feature) -> test is not weakening.
    base = BASE.replace("#[cfg(test)]",
                        "#[cfg(all(test, feature = \"slow\"))]")
    assert audit_rust(_crate(base), _crate(BASE)) == []


def test_audit_cfg_gated_file_module_decl():
    base_files = {
        "src/lib.rs": "#[cfg(test)]\nmod tests;\n",
        "src/tests.rs": "#[test] fn a() { assert!(true); }\n",
    }
    head_files = {
        "src/lib.rs": "#[cfg(all(test, feature = \"x\"))]\nmod tests;\n",
        "src/tests.rs": "#[test] fn a() { assert!(true); }\n",
    }
    findings = audit_rust(base_files, head_files)
    assert _rules(findings) == ["RUST_CFG_GATED_AWAY"]
    assert findings[0].file == "src/lib.rs"


def test_audit_new_test_and_moved_test_ok():
    head = BASE.replace(
        "fn adds() { assert_eq!(add(1, 2), 3); }",
        "fn adds() { assert_eq!(add(1, 2), 3); }\n"
        "    #[test] fn more() { assert_eq!(add(2, 2), 4); }")
    assert audit_rust(_crate(BASE), _crate(head)) == []
    # Moved to an integration test file: matched by name, not deleted.
    head_files = {
        "src/lib.rs": "pub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        "tests/add.rs": "#[test] fn adds() { assert_eq!(1 + 2, 3); }\n",
    }
    assert audit_rust(_crate(BASE), head_files) == []


def test_audit_macro_rules_template_not_a_test():
    base = ("macro_rules! gen { () => { #[test] fn generated() {} } }\n"
            + BASE)
    head = BASE  # macro removed; the template fn was never a real test
    assert audit_rust(_crate(base), _crate(head)) == []


def test_audit_tokio_test_and_production_assert_true_ignored():
    base = ("pub fn f() { assert!(true); }\n"
            "#[cfg(test)]\nmod tests {\n"
            "    #[tokio::test]\n"
            "    async fn t() { assert_eq!(1, 1); }\n}\n")
    head = base.replace("async fn t() { assert_eq!(1, 1); }",
                        "async fn t() {}")
    findings = audit_rust(_crate(base), _crate(head))
    assert _rules(findings) == ["RUST_ASSERT_DELETED"]


def test_audit_clean_identical():
    assert audit_rust(_crate(BASE), _crate(BASE)) == []
