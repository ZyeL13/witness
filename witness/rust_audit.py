"""Rust source analysis for the WITNESS adapter: test-module splice,
``mod``-declaration resolution, and an enumerative weakening audit.

Why this exists (rust-spike/SPIKE.md): Rust unit tests live inside
production files as ``#[cfg(test)] mod tests { ... }`` blocks or as
``#[cfg(test)] mod foo_tests;`` file modules, so the Python file-level
overlay cannot express "base tests + head code" (Run B).  The splice
here replaces head test modules with their base versions at item
granularity, leaving head production code byte-preserved, so Run B
really runs the base contract against head code.  ``test_module_files``
resolves which files are test code by following ``mod`` declarations
(the spike's filename-matching hole: ``tests.rs`` was missed because
only ``*_tests.rs`` was overlaid).  ``audit_rust`` is the static
weakening scan, the Rust analogue of ``ast_audit``: only deltas newly
introduced by head are reported.

This is a hand-written lexer + item scanner, stdlib only, no cargo.
It is NOT a Rust parser (no ``syn``), and its limits are part of the
contract -- enumerative, never claimed complete:

- Macro-generated items are invisible: a ``#[cfg(test)] mod`` or
  ``#[test] fn`` produced by a macro invocation is not spliced or
  audited.  Items inside ``macro_rules!`` bodies are templates and are
  deliberately not counted.
- ``#[cfg(test)]`` helper items inside production functions or at
  production-module level (spike shape 3) are not spliced; head helper
  code runs in Run B.  The audit still sees ``#[test]`` fns anywhere.
- ``cfg`` evaluation is three-valued with ``test = True`` and every
  other atom unknown; feature/target atoms are never resolved against
  Cargo.toml, so narrowing to ``all(test, feature = "x")`` is flagged
  rather than evaluated.
- ``#[path]`` resolution follows Rust 2018 module-directory rules;
  exotic combinations (``#[path]`` on inline modules pointing at
  files, ``mod`` inside function bodies, ``#[cfg_attr]`` producing a
  ``mod``) are approximated or missed.
- Duplicate module names at the same path (cfg-variant test modules,
  e.g. unix/windows) are reported ``unresolved`` by the splice instead
  of guessed at.
- Anything that cannot be lexed safely (unterminated string/comment,
  unclosed module brace) is left byte-unchanged and reported
  ``unresolved``: fail-visible, never silently corrupt.  The caller
  must treat a non-empty ``unresolved`` as a finding, not proceed as
  if the splice were complete.
"""
from __future__ import annotations

import posixpath
import re
from dataclasses import dataclass, field

from .verdict import Finding, sort_and_dedupe


# --------------------------------------------------------------------------
# Lexer
# --------------------------------------------------------------------------

@dataclass
class _Tok:
    kind: str  # ident | lifetime | string | char | number | punct | doc
    text: str  # raw source slice
    start: int
    end: int
    value: str = ""  # ident name (r# stripped) / decoded string / lifetime name

    def is_ident(self, name: str | None = None) -> bool:
        return self.kind == "ident" and (name is None or self.value == name)

    def is_punct(self, text: str) -> bool:
        return self.kind == "punct" and self.text == text


_RAW_STRING_RE = re.compile(r'(?:br|cr|r)(#*)"')
_BYTE_OR_C_STRING_RE = re.compile(r'(?:b|c)"')
_RAW_IDENT_RE = re.compile(r"r#([A-Za-z_][A-Za-z0-9_]*)")
_IDENT_START = re.compile(r"[A-Za-z_]")
_PUNCT3 = ("..=", "<<=", ">>=", "...")
_PUNCT2 = ("::", "->", "=>", "==", "!=", "<=", ">=", "&&", "||",
           "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "<<", ">>", "..")


def _decode_string(raw: str) -> str:
    """Best-effort decode of a non-raw string literal body (no quotes)."""
    if "\\" not in raw:
        return raw
    out: list[str] = []
    i = 0
    simple = {"n": "\n", "r": "\r", "t": "\t", "0": "\0", "\\": "\\",
              '"': '"', "'": "'"}
    while i < len(raw):
        c = raw[i]
        if c != "\\" or i + 1 >= len(raw):
            out.append(c)
            i += 1
            continue
        nxt = raw[i + 1]
        if nxt in simple:
            out.append(simple[nxt])
            i += 2
        elif nxt == "x" and i + 3 < len(raw) + 1:
            try:
                out.append(chr(int(raw[i + 2:i + 4], 16)))
                i += 4
            except ValueError:
                out.append(nxt)
                i += 2
        elif nxt == "u" and i + 2 < len(raw) and raw[i + 2] == "{":
            close = raw.find("}", i + 3)
            if close == -1:
                out.append(nxt)
                i += 2
            else:
                try:
                    out.append(chr(int(raw[i + 3:close].replace("_", ""), 16)))
                except ValueError:
                    pass
                i = close + 1
        elif nxt in " \t\r\n":
            # Line continuation: backslash + whitespace run is swallowed.
            i += 1
            while i < len(raw) and raw[i] in " \t\r\n":
                i += 1
        else:
            out.append(nxt)
            i += 2
    return "".join(out)


def _scan_quoted(src: str, i: int) -> int | None:
    """i at opening quote; return index just past closing quote or None."""
    n = len(src)
    i += 1
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
        elif c == '"':
            return i + 1
        else:
            i += 1
    return None


def _scan_char_literal(src: str, i: int) -> int | None:
    """i at opening single quote of a char literal; end index or None."""
    n = len(src)
    i += 1
    while i < n:
        c = src[i]
        if c == "\\":
            i += 2
        elif c == "'":
            return i + 1
        elif c == "\n":
            return None
        else:
            i += 1
    return None


def _lex(src: str) -> tuple[list[_Tok], str | None]:
    """Tokenize Rust source.  Returns (tokens, error).

    On an unterminated string/comment/char the tokens lexed so far are
    returned with an error message; callers must not trust completeness
    past that point.  Comments are dropped except outer doc comments
    (``///``, ``/** */``), which act as attributes on the next item and
    must travel with it during a splice.
    """
    toks: list[_Tok] = []
    i, n = 0, len(src)
    while i < n:
        c = src[i]
        if c in " \t\r\n":
            i += 1
            continue
        # --- comments -------------------------------------------------
        if src.startswith("//", i):
            end = src.find("\n", i)
            end = n if end == -1 else end
            text = src[i:end]
            if text.startswith("///") and not text.startswith("////"):
                toks.append(_Tok("doc", text, i, end))
            i = end
            continue
        if src.startswith("/*", i):
            depth = 1
            j = i + 2
            while j < n and depth:
                if src.startswith("/*", j):
                    depth += 1
                    j += 2
                elif src.startswith("*/", j):
                    depth -= 1
                    j += 2
                else:
                    j += 1
            if depth:
                return toks, f"unterminated block comment at offset {i}"
            text = src[i:j]
            if text.startswith("/**") and not text.startswith("/***") \
                    and not text.startswith("/*!"):
                toks.append(_Tok("doc", text, i, j))
            i = j
            continue
        # --- raw strings: r".." r#".."# br##".."## cr#".."# -----------
        m = _RAW_STRING_RE.match(src, i)
        if m:
            hashes = m.group(1)
            body_start = m.end()
            close = src.find('"' + hashes, body_start)
            if close == -1:
                return toks, f"unterminated raw string at offset {i}"
            end = close + 1 + len(hashes)
            toks.append(_Tok("string", src[i:end], i, end,
                             src[body_start:close]))
            i = end
            continue
        # --- byte / C strings ------------------------------------------
        m = _BYTE_OR_C_STRING_RE.match(src, i)
        if m:
            end = _scan_quoted(src, m.end() - 1)
            if end is None:
                return toks, f"unterminated string at offset {i}"
            toks.append(_Tok("string", src[i:end], i, end,
                             _decode_string(src[m.end():end - 1])))
            i = end
            continue
        # --- byte char b'x' ---------------------------------------------
        if src.startswith("b'", i):
            end = _scan_char_literal(src, i + 1)
            if end is None:
                return toks, f"unterminated byte char at offset {i}"
            toks.append(_Tok("char", src[i:end], i, end))
            i = end
            continue
        # --- plain string ------------------------------------------------
        if c == '"':
            end = _scan_quoted(src, i)
            if end is None:
                return toks, f"unterminated string at offset {i}"
            toks.append(_Tok("string", src[i:end], i, end,
                             _decode_string(src[i + 1:end - 1])))
            i = end
            continue
        # --- char literal vs lifetime ------------------------------------
        if c == "'":
            nxt = src[i + 1] if i + 1 < n else ""
            if nxt == "\\":
                end = _scan_char_literal(src, i)
                if end is None:
                    return toks, f"unterminated char literal at offset {i}"
                toks.append(_Tok("char", src[i:end], i, end))
                i = end
                continue
            if nxt and nxt != "\n" and i + 2 < n and src[i + 2] == "'":
                # 'x', '}', '"' -- a one-char literal.  A lifetime 'a is
                # never immediately followed by a closing quote in valid
                # Rust, so this is unambiguous.
                toks.append(_Tok("char", src[i:i + 3], i, i + 3))
                i += 3
                continue
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            if j > i + 1:
                toks.append(_Tok("lifetime", src[i:j], i, j, src[i + 1:j]))
                i = j
                continue
            toks.append(_Tok("punct", c, i, i + 1))
            i += 1
            continue
        # --- raw identifier r#async ---------------------------------------
        m = _RAW_IDENT_RE.match(src, i)
        if m:
            toks.append(_Tok("ident", m.group(0), i, m.end(), m.group(1)))
            i = m.end()
            continue
        # --- identifier ---------------------------------------------------
        if _IDENT_START.match(c) or (c.isalpha() and ord(c) > 127):
            j = i + 1
            while j < n and (src[j].isalnum() or src[j] == "_"):
                j += 1
            toks.append(_Tok("ident", src[i:j], i, j, src[i:j]))
            i = j
            continue
        # --- number ---------------------------------------------------------
        if c.isdigit():
            j = i + 1
            while j < n:
                ch = src[j]
                if ch.isalnum() or ch == "_":
                    j += 1
                elif ch == "." and j + 1 < n and src[j + 1].isdigit():
                    j += 1
                else:
                    break
            toks.append(_Tok("number", src[i:j], i, j))
            i = j
            continue
        # --- punctuation ------------------------------------------------------
        matched = None
        for p in _PUNCT3 + _PUNCT2:
            if src.startswith(p, i):
                matched = p
                break
        if matched:
            toks.append(_Tok("punct", matched, i, i + len(matched)))
            i += len(matched)
        else:
            toks.append(_Tok("punct", c, i, i + 1))
            i += 1
    return toks, None


_OPEN_TO_CLOSE = {"{": "}", "(": ")", "[": "]"}
_CLOSE_TO_OPEN = {v: k for k, v in _OPEN_TO_CLOSE.items()}


def _match_delim(toks: list[_Tok], idx: int) -> int | None:
    """Index of the delimiter matching toks[idx] (an opener), or None."""
    stack: list[str] = []
    for j in range(idx, len(toks)):
        t = toks[j]
        if t.kind != "punct":
            continue
        if t.text in _OPEN_TO_CLOSE:
            stack.append(t.text)
        elif t.text in _CLOSE_TO_OPEN:
            if not stack or stack[-1] != _CLOSE_TO_OPEN[t.text]:
                return None
            stack.pop()
            if not stack:
                return j
    return None


# --------------------------------------------------------------------------
# Attributes and cfg expressions
# --------------------------------------------------------------------------

@dataclass
class _Attr:
    name: str  # path joined with ::, e.g. "cfg", "tokio::test", "doc"
    rest: list[_Tok]  # tokens after the path, inside the brackets
    start: int
    end: int

    @property
    def last(self) -> str:
        return self.name.rsplit("::", 1)[-1]

    def string_value(self) -> str | None:
        """Value of ``#[name = "..."]`` / ``#[name(key = "...")]`` forms.

        With ``key`` given via ``key_value``; this is the bare form.
        """
        if len(self.rest) == 2 and self.rest[0].is_punct("=") \
                and self.rest[1].kind == "string":
            return self.rest[1].value
        return None

    def key_value(self, key: str) -> str | None:
        toks = self.rest
        for k in range(len(toks) - 2):
            if toks[k].is_ident(key) and toks[k + 1].is_punct("=") \
                    and toks[k + 2].kind == "string":
                return toks[k + 2].value
        return None


# cfg expr: ("atom", name, value|None) | ("all"|"any"|"not", [children])
_CfgExpr = tuple


def _parse_cfg_expr(toks: list[_Tok], pos: int) -> tuple[_CfgExpr | None, int]:
    if pos >= len(toks) or toks[pos].kind != "ident":
        return None, pos
    name = toks[pos].value
    pos += 1
    if pos < len(toks) and toks[pos].is_punct("="):
        value = toks[pos + 1].value if pos + 1 < len(toks) \
            and toks[pos + 1].kind == "string" else None
        return ("atom", name, value), min(pos + 2, len(toks))
    if pos < len(toks) and toks[pos].is_punct("("):
        children: list[_CfgExpr] = []
        pos += 1
        while pos < len(toks) and not toks[pos].is_punct(")"):
            child, pos = _parse_cfg_expr(toks, pos)
            if child is not None:
                children.append(child)
            if pos < len(toks) and toks[pos].is_punct(","):
                pos += 1
            elif pos < len(toks) and not toks[pos].is_punct(")"):
                break
        if pos < len(toks) and toks[pos].is_punct(")"):
            pos += 1
        if name in ("all", "any", "not"):
            return (name, children), pos
        # Unknown cfg predicate with args: an opaque atom.
        return ("atom", name, None), pos
    return ("atom", name, None), pos


def _cfg_expr_of(attr: _Attr) -> _CfgExpr | None:
    """Parsed expression inside ``#[cfg(...)]``, else None."""
    if attr.name != "cfg" or not attr.rest or not attr.rest[0].is_punct("("):
        return None
    expr, _ = _parse_cfg_expr(attr.rest, 1)
    return expr


def _cfg_positive_test(expr: _CfgExpr | None, under_not: bool = False) -> bool:
    """True if ``test`` appears as a positive atom (not under ``not``).

    ``cfg(test)``, ``cfg(all(test, ...))`` and ``cfg(any(test, ...))``
    are test-gated; ``cfg(not(test))`` and ``cfg(any(not(test), ...))``
    are not.
    """
    if expr is None:
        return False
    if expr[0] == "atom":
        return expr[1] == "test" and not under_not
    if expr[0] == "not":
        return any(_cfg_positive_test(c, not under_not) for c in expr[1])
    return any(_cfg_positive_test(c, under_not) for c in expr[1])


def _cfg_eval_under_test(expr: _CfgExpr | None) -> bool | None:
    """Three-valued eval with test=True, other atoms unknown (None)."""
    if expr is None:
        return None
    if expr[0] == "atom":
        return True if expr[1] == "test" else None
    vals = [_cfg_eval_under_test(c) for c in expr[1]]
    if expr[0] == "not":
        v = vals[0] if vals else None
        return None if v is None else not v
    if expr[0] == "all":
        if any(v is False for v in vals):
            return False
        return True if all(v is True for v in vals) else None
    # any
    if any(v is True for v in vals):
        return True
    return False if all(v is False for v in vals) else None


def _cfg_all_eval(exprs: list[_CfgExpr]) -> bool | None:
    """AND of stacked #[cfg] attributes; no attrs means always compiled."""
    vals = [_cfg_eval_under_test(e) for e in exprs]
    if any(v is False for v in vals):
        return False
    return True if all(v is True for v in vals) else None


def _cfg_narrowed(base: list[_CfgExpr], head: list[_CfgExpr]) -> bool:
    """Head cfg no longer definitely compiles under ``cargo test``.

    Catches ``cfg(test)`` -> ``cfg(all(test, feature = "x"))`` (True ->
    unknown), anything -> ``cfg(any())`` / ``cfg(not(test))`` (-> False),
    and a bare item gaining a feature gate.  Widening
    (``all(test, feature)`` -> ``test``) is not flagged.
    """
    b, h = _cfg_all_eval(base), _cfg_all_eval(head)
    return (b is True and h is not True) or (b is None and h is False)


def _expand_cfg_attr(attrs: list[_Attr]) -> list[_Attr]:
    """Expand ``#[cfg_attr(test, ignore)]`` to a synthetic ``ignore`` attr
    when the cfg is test-positive or definitely true under test."""
    out: list[_Attr] = []
    for attr in attrs:
        out.append(attr)
        if attr.name != "cfg_attr" or not attr.rest \
                or not attr.rest[0].is_punct("("):
            continue
        expr, pos = _parse_cfg_expr(attr.rest, 1)
        if not (_cfg_positive_test(expr)
                or _cfg_eval_under_test(expr) is True):
            continue
        rest = attr.rest[pos:]
        if rest and rest[0].is_punct(","):
            rest = rest[1:]
        if rest and rest[0].kind == "ident":
            name_parts = [rest[0].value]
            k = 1
            while k + 1 < len(rest) and rest[k].is_punct("::") \
                    and rest[k + 1].kind == "ident":
                name_parts.append(rest[k + 1].value)
                k += 2
            tail = rest[k:-1] if rest and rest[-1].is_punct(")") else rest[k:]
            out.append(_Attr("::".join(name_parts), tail,
                             attr.start, attr.end))
    return out


# --------------------------------------------------------------------------
# Item scanner
# --------------------------------------------------------------------------

@dataclass
class _ModItem:
    name: str
    path: tuple[str, ...]  # enclosing inline module names
    attrs: list[_Attr]
    start: int  # first attribute / pub / mod keyword
    end: int  # just past closing brace or semicolon
    inline: bool
    file: str = ""
    body_close_pos: int = -1  # char offset of matching '}' (inline only)
    unresolved: bool = False  # body brace never closed
    ancestor_test_mod: bool = False
    # (name, #[path] value) for each enclosing inline module
    ancestors: list[tuple[str, str | None]] = field(default_factory=list)

    @property
    def key(self) -> tuple[tuple[str, ...], str]:
        return (self.path, self.name)

    @property
    def cfg_exprs(self) -> list[_CfgExpr]:
        return [e for a in self.attrs if (e := _cfg_expr_of(a)) is not None]

    @property
    def test_gated(self) -> bool:
        return any(_cfg_positive_test(e) for e in self.cfg_exprs)

    @property
    def path_attr(self) -> str | None:
        for a in self.attrs:
            if a.name == "path":
                return a.string_value()
        return None


@dataclass
class _FnItem:
    name: str
    path: tuple[str, ...]
    attrs: list[_Attr]
    start: int
    end: int
    file: str = ""
    body_tok_range: tuple[int, int] | None = None  # token idx open..close
    in_test_mod: bool = False

    @property
    def key(self) -> tuple[str, tuple[str, ...], str]:
        return (self.file, self.path, self.name)

    @property
    def cfg_exprs(self) -> list[_CfgExpr]:
        return [e for a in self.attrs if (e := _cfg_expr_of(a)) is not None]

    @property
    def is_test(self) -> bool:
        return any(a.name == "test" or a.name.endswith("::test")
                   or a.name == "rstest" for a in self.attrs)

    @property
    def ignore_count(self) -> int:
        return sum(1 for a in self.attrs if a.name == "ignore")

    @property
    def should_panic(self) -> tuple[bool, str | None]:
        for a in self.attrs:
            if a.name == "should_panic":
                return True, a.key_value("expected")
        return False, None


@dataclass
class _ParsedFile:
    path: str
    src: str
    toks: list[_Tok]
    lex_error: str | None
    mods: list[_ModItem] = field(default_factory=list)
    fns: list[_FnItem] = field(default_factory=list)
    suppressed: list[tuple[int, int]] = field(default_factory=list)


def _macro_rules_ranges(toks: list[_Tok]) -> list[tuple[int, int]]:
    """Token ranges of macro_rules!/macro definition bodies (templates)."""
    ranges: list[tuple[int, int]] = []
    i = 0
    while i < len(toks):
        t = toks[i]
        is_def = False
        j = i + 1
        if t.is_ident("macro_rules") and j < len(toks) \
                and toks[j].is_punct("!"):
            j += 1
            if j < len(toks) and toks[j].kind == "ident":
                j += 1
            is_def = True
        elif t.is_ident("macro") and j < len(toks) \
                and toks[j].kind == "ident":
            j += 1
            is_def = True
        if is_def and j < len(toks) and toks[j].kind == "punct" \
                and toks[j].text in _OPEN_TO_CLOSE:
            close = _match_delim(toks, j)
            if close is not None:
                ranges.append((j, close))
                i = close + 1
                continue
        i += 1
    return ranges


_QUALIFIERS = {"async", "unsafe", "const", "default", "extern", "final"}


def _parse_attr(toks: list[_Tok], i: int) -> tuple[_Attr, int] | None:
    """Parse ``#[...]`` at token i; return (attr, next index)."""
    if i + 1 >= len(toks) or not toks[i].is_punct("#") \
            or not toks[i + 1].is_punct("["):
        return None
    close = _match_delim(toks, i + 1)
    if close is None:
        return None
    inner = toks[i + 2:close]
    if not inner or inner[0].kind != "ident":
        return None
    parts = [inner[0].value]
    k = 1
    while k + 1 < len(inner) and inner[k].is_punct("::") \
            and inner[k + 1].kind == "ident":
        parts.append(inner[k + 1].value)
        k += 2
    attr = _Attr("::".join(parts), inner[k:], toks[i].start, toks[close].end)
    return attr, close + 1


def _try_item(toks: list[_Tok], i: int, src_len: int):
    """Try to parse a mod/fn item header at token i.

    Returns (kind, name, attrs, start_char, header_end_tok, body_open_tok,
    body_close_tok, end_char, unresolved) or None.  ``header_end_tok`` is
    where scanning resumes (the body brace, or just past ``;``).
    """
    j = i
    attrs: list[_Attr] = []
    while j < len(toks):
        if toks[j].kind == "doc":
            attrs.append(_Attr("doc", [], toks[j].start, toks[j].end))
            j += 1
            continue
        parsed = _parse_attr(toks, j)
        if parsed is None:
            break
        attrs.append(parsed[0])
        j = parsed[1]
    if j < len(toks) and toks[j].is_ident("pub"):
        j += 1
        if j < len(toks) and toks[j].is_punct("("):
            close = _match_delim(toks, j)
            if close is None:
                return None
            j = close + 1
    while j < len(toks) and toks[j].kind == "ident" \
            and toks[j].value in _QUALIFIERS:
        is_extern = toks[j].value == "extern"
        j += 1
        if is_extern and j < len(toks) and toks[j].kind == "string":
            j += 1
    if j >= len(toks) or toks[j].kind != "ident":
        return None
    kw = toks[j].value
    start_char = toks[i].start
    if kw == "mod":
        if j + 2 >= len(toks) or toks[j + 1].kind != "ident":
            return None
        name = toks[j + 1].value
        after = toks[j + 2]
        if after.is_punct(";"):
            return ("mod_decl", name, attrs, start_char, j + 3,
                    None, None, after.end, False)
        if after.is_punct("{"):
            close = _match_delim(toks, j + 2)
            if close is None:
                return ("mod_inline", name, attrs, start_char, j + 2,
                        j + 2, None, src_len, True)
            return ("mod_inline", name, attrs, start_char, j + 2,
                    j + 2, close, toks[close].end, False)
        return None
    if kw == "fn":
        if j + 2 >= len(toks) or toks[j + 1].kind != "ident":
            return None
        name = toks[j + 1].value
        nxt = toks[j + 2]
        if not (nxt.is_punct("(") or nxt.is_punct("<")):
            return None
        # Find body brace / terminating semicolon at paren+bracket depth 0.
        depth = 0
        k = j + 2
        while k < len(toks):
            t = toks[k]
            if t.kind == "punct":
                if t.text in ("(", "["):
                    depth += 1
                elif t.text in (")", "]"):
                    depth -= 1
                elif depth == 0 and t.text == "{":
                    prev = toks[k - 1] if k > 0 else None
                    if prev is not None and prev.kind == "punct" \
                            and prev.text in ("=", "<", ","):
                        # const-generic default / type argument brace
                        close = _match_delim(toks, k)
                        if close is None:
                            return ("fn", name, attrs, start_char, k,
                                    None, None, src_len, True)
                        k = close + 1
                        continue
                    close = _match_delim(toks, k)
                    if close is None:
                        return ("fn", name, attrs, start_char, k,
                                k, None, src_len, True)
                    return ("fn", name, attrs, start_char, k,
                            k, close, toks[close].end, False)
                elif depth == 0 and t.text == ";":
                    return ("fn", name, attrs, start_char, k + 1,
                            None, None, t.end, False)
            k += 1
        return ("fn", name, attrs, start_char, len(toks),
                None, None, src_len, True)
    return None


def _parse_file(path: str, src: str) -> _ParsedFile:
    toks, lex_error = _lex(src)
    parsed = _ParsedFile(path, src, toks, lex_error)
    parsed.suppressed = _macro_rules_ranges(toks)
    suppressed = parsed.suppressed

    def in_suppressed(idx: int) -> bool:
        return any(a <= idx <= b for a, b in suppressed)

    # Brace contexts registered by item headers: tok idx -> _ModItem|None
    brace_ctx: dict[int, _ModItem | None] = {}
    stack: list[_ModItem | None] = []

    def enclosing() -> list[_ModItem]:
        return [c for c in stack if c is not None]

    i = 0
    while i < len(toks):
        t = toks[i]
        if t.is_punct("{"):
            stack.append(brace_ctx.get(i))
            i += 1
            continue
        if t.is_punct("}"):
            if stack:
                stack.pop()
            i += 1
            continue
        if not in_suppressed(i) and (
                t.kind == "doc" or t.is_punct("#")
                or (t.kind == "ident" and t.value in
                    _QUALIFIERS | {"pub", "mod", "fn"})):
            item = _try_item(toks, i, len(src))
            if item is not None:
                (kind, name, attrs, start, resume,
                 body_open, body_close, end, unresolved) = item
                attrs = _expand_cfg_attr(attrs)
                enc = enclosing()
                mod_path = tuple(m.name for m in enc)
                if kind in ("mod_inline", "mod_decl"):
                    mod = _ModItem(
                        name=name, path=mod_path, attrs=attrs, start=start,
                        end=end, inline=kind == "mod_inline", file=path,
                        unresolved=unresolved,
                        ancestor_test_mod=any(m.test_gated for m in enc),
                        ancestors=[(m.name, m.path_attr) for m in enc],
                    )
                    if kind == "mod_inline":
                        if body_close is not None:
                            mod.body_close_pos = toks[body_close].start
                        if body_open is not None:
                            brace_ctx[body_open] = mod
                    parsed.mods.append(mod)
                else:
                    fn = _FnItem(
                        name=name, path=mod_path, attrs=attrs, start=start,
                        end=end, file=path,
                        body_tok_range=(body_open, body_close)
                        if body_open is not None and body_close is not None
                        else None,
                        in_test_mod=any(m.test_gated for m in enc),
                    )
                    parsed.fns.append(fn)
                # Resume at the body brace so the stack push happens;
                # for declarations resume just past ';'.
                i = resume if resume > i else i + 1
                continue
        i += 1
    return parsed


# --------------------------------------------------------------------------
# Splice: base test modules into head source (Run B overlay)
# --------------------------------------------------------------------------

@dataclass
class SpliceResult:
    text: str
    spliced: list[str] = field(default_factory=list)
    appended: list[str] = field(default_factory=list)
    dropped: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)


def _outermost_test_mods(parsed: _ParsedFile) -> list[_ModItem]:
    """Inline cfg(test) modules not nested inside another test module.

    Replacing the outermost module wholesale covers everything inside
    it; nested test modules are part of its text.
    """
    return [m for m in parsed.mods
            if m.inline and m.test_gated and not m.ancestor_test_mod]


def splice_test_modules(base_src: str, head_src: str) -> SpliceResult:
    """Replace head ``#[cfg(test)]`` inline modules with base versions.

    Matched by (nesting path, module name).  Base test modules absent
    in head are appended (inside their parent module when it exists in
    head as a plain inline module, else at end of file); head-only
    test modules are dropped.  Head production code outside test
    modules is byte-preserved: edits are exact span replacements of
    whole items including their attributes and doc comments.

    Anything that cannot be handled safely -- unlexable source,
    unclosed module, duplicate cfg-variant modules, a base inline
    module whose head counterpart became a file module or lost its
    cfg(test) -- is left unchanged and recorded in ``unresolved``.
    When either side fails to lex completely, drops/appends that
    would depend on the unseen tail are suppressed for the same
    reason; matched replacements still happen.
    """
    base = _parse_file("", base_src)
    head = _parse_file("", head_src)
    result = SpliceResult(text=head_src)

    if base.lex_error:
        result.unresolved.append(
            f"base source could not be lexed safely ({base.lex_error}); "
            "head-only test modules were not dropped")
    if head.lex_error:
        result.unresolved.append(
            f"head source could not be lexed safely ({head.lex_error}); "
            "base test modules were not appended")

    base_mods = _outermost_test_mods(base)
    head_mods = _outermost_test_mods(head)

    def group(mods: list[_ModItem]) -> dict[tuple, list[_ModItem]]:
        out: dict[tuple, list[_ModItem]] = {}
        for m in mods:
            out.setdefault(m.key, []).append(m)
        return out

    base_by_key, head_by_key = group(base_mods), group(head_mods)
    ambiguous = {k for k, v in base_by_key.items() if len(v) > 1} \
        | {k for k, v in head_by_key.items() if len(v) > 1}
    for path, name in sorted(ambiguous):
        result.unresolved.append(
            f"duplicate test module '{name}' at path "
            f"{'::'.join(path) or '<root>'} (cfg variants?); left unchanged")

    base_unclosed = any(m.unresolved for m in base.mods)
    head_unclosed = any(m.unresolved for m in head.mods)
    may_drop = not base.lex_error and not base_unclosed
    may_append = not head.lex_error and not head_unclosed

    edits: list[tuple[int, int, str]] = []  # (start, end, replacement)
    consumed_base: set[tuple] = set()

    for key, mods in head_by_key.items():
        if key in ambiguous:
            consumed_base.add(key)
            continue
        head_mod = mods[0]
        name = head_mod.name
        if key in base_by_key:
            consumed_base.add(key)
            base_mod = base_by_key[key][0]
            if head_mod.unresolved or base_mod.unresolved:
                result.unresolved.append(
                    f"test module '{name}' has an unclosed body; "
                    "left unchanged")
                continue
            edits.append((head_mod.start, head_mod.end,
                          base_src[base_mod.start:base_mod.end]))
            result.spliced.append(name)
        elif may_drop:
            if head_mod.unresolved:
                result.unresolved.append(
                    f"head-only test module '{name}' has an unclosed "
                    "body; not dropped")
                continue
            edits.append((head_mod.start, head_mod.end, ""))
            result.dropped.append(name)

    # Any head module (inline or file decl, test or not) occupying a key
    # blocks appending a base inline module of the same name: appending
    # would duplicate the name and fail compilation opaquely, whereas
    # unresolved is fail-visible.  (The audit flags the cfg change.)
    head_any_by_key: dict[tuple, _ModItem] = {}
    for m in head.mods:
        head_any_by_key.setdefault(m.key, m)
    head_inline_by_path: dict[tuple, _ModItem] = {}
    for m in head.mods:
        if m.inline and not m.unresolved:
            head_inline_by_path.setdefault(m.path + (m.name,), m)

    insertions: dict[int, list[str]] = {}
    for key, mods in base_by_key.items():
        if key in consumed_base or key in ambiguous:
            continue
        base_mod = mods[0]
        name = base_mod.name
        if base_mod.unresolved:
            result.unresolved.append(
                f"base test module '{name}' has an unclosed body; "
                "not appended")
            continue
        if not may_append:
            continue  # already reported via lex/unclosed note above
        occupant = head_any_by_key.get(key)
        if occupant is not None:
            shape = "file module" if not occupant.inline else \
                "module without cfg(test)"
            result.unresolved.append(
                f"base test module '{name}' exists in head as a {shape}; "
                "not appended")
            continue
        text = base_src[base_mod.start:base_mod.end]
        parent = head_inline_by_path.get(base_mod.path) \
            if base_mod.path else None
        if parent is not None and not parent.test_gated \
                and parent.body_close_pos >= 0 \
                and not any(s <= parent.body_close_pos < e
                            for s, e, _ in edits):
            insertions.setdefault(parent.body_close_pos, []).append(
                "\n" + text + "\n")
        else:
            if base_mod.path:
                result.unresolved.append(
                    f"parent module {'::'.join(base_mod.path)} of base "
                    f"test module '{name}' not found as a plain inline "
                    "module in head; appended at end of file, module "
                    "path changes")
            insertions.setdefault(len(head_src), []).append(
                "\n" + text + "\n")
        result.appended.append(name)

    for pos, chunks in insertions.items():
        edits.append((pos, pos, "".join(chunks)))

    text = head_src
    for start, end, replacement in sorted(edits, key=lambda e: e[0],
                                          reverse=True):
        text = text[:start] + replacement + text[end:]
    result.text = text
    result.spliced.sort()
    result.appended.sort()
    result.dropped.sort()
    return result


# --------------------------------------------------------------------------
# Test-file resolution by mod declaration
# --------------------------------------------------------------------------

def _norm(path: str) -> str:
    return posixpath.normpath(path.replace("\\", "/"))


def _child_dir(path: str) -> str:
    """Directory a file's child modules resolve in (Rust 2018).

    ``src/foo.rs`` -> ``src/foo``; ``src/foo/mod.rs`` -> ``src/foo``;
    crate roots ``src/lib.rs`` / ``src/main.rs`` -> ``src``.
    """
    directory, _, base = path.rpartition("/")
    if base in ("mod.rs", "lib.rs", "main.rs"):
        return directory
    stem = base[:-3] if base.endswith(".rs") else base
    return f"{directory}/{stem}" if directory else stem


def _resolve_decl(declaring_file: str, mod: _ModItem,
                  files: dict[str, str]) -> list[str]:
    """Existing files a ``mod NAME;`` declaration may resolve to."""
    base_dir = _child_dir(declaring_file)
    for anc_name, anc_path in mod.ancestors:
        if anc_path is not None:
            base_dir = _norm(posixpath.join(base_dir, anc_path))
        else:
            base_dir = f"{base_dir}/{anc_name}" if base_dir else anc_name
    if mod.path_attr is not None:
        candidate = _norm(posixpath.join(base_dir, mod.path_attr))
        return [candidate] if candidate in files else []
    candidates = []
    for cand in (f"{base_dir}/{mod.name}.rs",
                 f"{base_dir}/{mod.name}/mod.rs"):
        cand = _norm(cand)
        if cand in files:
            candidates.append(cand)
    return candidates


def _is_crate_root(path: str) -> bool:
    if path in ("src/lib.rs", "src/main.rs"):
        return True
    parts = path.split("/")
    if len(parts) == 3 and parts[0] == "src" and parts[1] == "bin" \
            and parts[2].endswith(".rs"):
        return True
    return len(parts) == 4 and parts[0] == "src" and parts[1] == "bin" \
        and parts[3] == "main.rs"


def _resolve_graph(files: dict[str, str]) -> tuple[set[str], set[str]]:
    """(test_files, reachable_files) by mod-declaration resolution."""
    norm_files = {_norm(p): src for p, src in files.items()
                  if p.endswith(".rs")}
    parsed_cache: dict[str, _ParsedFile] = {}

    def parse(path: str) -> _ParsedFile:
        if path not in parsed_cache:
            parsed_cache[path] = _parse_file(path, norm_files[path])
        return parsed_cache[path]

    test_files = {p for p in norm_files
                  if p.startswith("tests/") and p.endswith(".rs")}
    roots = [p for p in norm_files if _is_crate_root(p)]
    # Everything under tests/ is test code and a traversal root, so a
    # #[path] pull-in from an integration test is still followed.
    stack: list[tuple[str, bool]] = [(p, False) for p in roots] \
        + [(p, True) for p in sorted(test_files)]
    visited: set[tuple[str, bool]] = set()
    reachable: set[str] = set()
    while stack:
        path, inherited_test = stack.pop()
        if (path, inherited_test) in visited or path not in norm_files:
            continue
        visited.add((path, inherited_test))
        reachable.add(path)
        if inherited_test:
            test_files.add(path)
        for mod in parse(path).mods:
            if mod.inline:
                continue
            is_test = inherited_test or mod.test_gated \
                or mod.ancestor_test_mod
            for target in _resolve_decl(path, mod, norm_files):
                stack.append((target, is_test))
    return test_files, reachable


def test_module_files(files: dict[str, str]) -> set[str]:
    """Paths that are test code, by ``mod``-declaration resolution.

    Follows ``mod NAME;`` declarations from crate roots (``src/lib.rs``,
    ``src/main.rs``, ``src/bin/*.rs``, ``tests/*.rs``) through non-test
    modules too -- a ``#[cfg(test)] mod`` can be declared deep in
    ``src/`` -- using Rust 2018 path rules (``NAME.rs`` or
    ``NAME/mod.rs`` relative to the declaring module's directory) and
    honoring ``#[path = "..."]``.  A file reached through any
    test-gated declaration is test code, as is everything under
    ``tests/``.  Filename shape alone never qualifies a file: an
    undeclared ``foo_tests.rs`` is not test code, a declared
    ``tests.rs`` is.  Unresolvable declarations are ignored.
    """
    test_files, _ = _resolve_graph(files)
    return test_files


# --------------------------------------------------------------------------
# Weakening audit
# --------------------------------------------------------------------------

_ASSERT_MACROS = {
    "assert", "assert_eq", "assert_ne",
    "debug_assert", "debug_assert_eq", "debug_assert_ne",
    "assert_matches", "debug_assert_matches",
}


def _split_top_level(toks: list[_Tok]) -> list[list[_Tok]]:
    args: list[list[_Tok]] = [[]]
    depth = 0
    for t in toks:
        if t.kind == "punct":
            if t.text in _OPEN_TO_CLOSE:
                depth += 1
            elif t.text in _CLOSE_TO_OPEN:
                depth -= 1
            elif t.text == "," and depth == 0:
                args.append([])
                continue
        args[-1].append(t)
    return [a for a in args if a]


def _norm_toks(toks: list[_Tok]) -> str:
    return " ".join(t.text for t in toks)


def _is_tautology(macro: str, args: list[list[_Tok]]) -> bool:
    if macro in ("assert", "debug_assert") and args:
        first = args[0]
        if len(first) == 1 and first[0].is_ident("true"):
            return True
        if len(first) == 2 and first[0].is_punct("!") \
                and first[1].is_ident("false"):
            return True
        # assert!(x == x) with identical sides
        depth = 0
        for k, t in enumerate(first):
            if t.kind == "punct" and t.text in _OPEN_TO_CLOSE:
                depth += 1
            elif t.kind == "punct" and t.text in _CLOSE_TO_OPEN:
                depth -= 1
            elif depth == 0 and t.is_punct("=="):
                left, right = first[:k], first[k + 1:]
                return bool(left) and _norm_toks(left) == _norm_toks(right)
        return False
    if macro in ("assert_eq", "debug_assert_eq") and len(args) >= 2:
        return _norm_toks(args[0]) == _norm_toks(args[1])
    return False


@dataclass
class _FnScan:
    assert_count: int = 0
    tautologies: list[str] = field(default_factory=list)  # source snippets


def _scan_fn_body(parsed: _ParsedFile, fn: _FnItem) -> _FnScan:
    scan = _FnScan()
    if fn.body_tok_range is None:
        return scan
    lo, hi = fn.body_tok_range
    toks = parsed.toks
    i = lo
    while i <= hi and i < len(toks):
        t = toks[i]
        if any(a <= i <= b for a, b in parsed.suppressed):
            i += 1
            continue
        if t.kind == "ident" and t.value in _ASSERT_MACROS \
                and i + 2 < len(toks) and toks[i + 1].is_punct("!") \
                and toks[i + 2].kind == "punct" \
                and toks[i + 2].text in _OPEN_TO_CLOSE:
            scan.assert_count += 1
            close = _match_delim(toks, i + 2)
            if close is not None and close <= hi + 1:
                args = _split_top_level(toks[i + 3:close])
                if _is_tautology(t.value, args):
                    snippet = parsed.src[t.start:toks[close].end]
                    scan.tautologies.append(" ".join(snippet.split())[:80])
                i = close + 1
                continue
        i += 1
    return scan


@dataclass
class _Side:
    files: dict[str, str]
    parsed: dict[str, _ParsedFile]
    test_files: set[str]
    scans: dict[int, _FnScan]  # id(fn) -> scan

    def test_fns(self) -> list[_FnItem]:
        """#[test] fns in test scope: test files, inline cfg(test)
        modules in any .rs, or #[test] anywhere (the attribute itself
        implies cfg(test) compilation)."""
        out = []
        for path in sorted(self.parsed):
            for fn in self.parsed[path].fns:
                if fn.is_test:
                    out.append(fn)
        return out

    def tautologies_by_file(self) -> dict[str, list[tuple[str, str]]]:
        """file -> [(symbol, snippet)] in test scope only: helpers in
        test files / cfg(test) modules and #[test] fn bodies count;
        production helpers do not."""
        out: dict[str, list[tuple[str, str]]] = {}
        for path in sorted(self.parsed):
            for fn in self.parsed[path].fns:
                if not (path in self.test_files or fn.in_test_mod
                        or fn.is_test):
                    continue
                for snippet in self.scans[id(fn)].tautologies:
                    out.setdefault(path, []).append((fn.name, snippet))
        return out


def _load_side(files: dict[str, str]) -> _Side:
    norm_files = {_norm(p): src for p, src in files.items()
                  if p.endswith(".rs")}
    parsed = {p: _parse_file(p, src) for p, src in norm_files.items()}
    test_files, _ = _resolve_graph(norm_files)
    scans = {id(fn): _scan_fn_body(parsed[p], fn)
             for p in parsed for fn in parsed[p].fns}
    return _Side(norm_files, parsed, test_files, scans)


def _match_fns(base_fns: list[_FnItem],
               head_fns: list[_FnItem]) -> dict[int, _FnItem]:
    """Match base test fns to head test fns: exact (file, path, name)
    first, then by bare name for moved/renamed-module tests."""
    head_by_key: dict[tuple, list[_FnItem]] = {}
    head_by_name: dict[str, list[_FnItem]] = {}
    for fn in head_fns:
        head_by_key.setdefault(fn.key, []).append(fn)
        head_by_name.setdefault(fn.name, []).append(fn)
    matched: dict[int, _FnItem] = {}
    used: set[int] = set()
    for fn in base_fns:
        for cand in head_by_key.get(fn.key, []):
            if id(cand) not in used:
                matched[id(fn)] = cand
                used.add(id(cand))
                break
    for fn in base_fns:
        if id(fn) in matched:
            continue
        for cand in head_by_name.get(fn.name, []):
            if id(cand) not in used:
                matched[id(fn)] = cand
                used.add(id(cand))
                break
    return matched


def audit_rust(base_files: dict[str, str],
               head_files: dict[str, str]) -> list[Finding]:
    """Enumerative weakening scan over Rust test scope, base vs head.

    All rules BLOCK; only deltas introduced by head are reported.
    This is static sabotage detection, not semantic proof -- Run B
    (base tests against head code) is the contract check.  Known
    blind spots are in the module docstring; in particular a test
    weakened by editing its helper, or an assertion replaced by a
    weaker one with the same macro count, is not seen here.
    """
    base = _load_side(base_files)
    head = _load_side(head_files)
    findings: list[Finding] = []

    def add(rule: str, reason: str, file: str, symbol: str, detail: str):
        findings.append(Finding(rule, "BLOCK", file=file, symbol=symbol,
                                reason_code=reason, detail=detail))

    base_tests = base.test_fns()
    head_tests = head.test_fns()
    matched = _match_fns(base_tests, head_tests)
    head_all_by_name: dict[str, list[_FnItem]] = {}
    for path in sorted(head.parsed):
        for fn in head.parsed[path].fns:
            head_all_by_name.setdefault(fn.name, []).append(fn)

    # --- per-test rules -------------------------------------------------
    for fn in base_tests:
        symbol = "::".join(fn.path + (fn.name,))
        partner = matched.get(id(fn))
        if partner is None:
            # Still present but no longer a test?  Distinguish cfg
            # gating-away from plain deletion / #[test] removal.
            namesakes = head_all_by_name.get(fn.name, [])
            gated = [c for c in namesakes
                     if _cfg_narrowed(fn.cfg_exprs, c.cfg_exprs)]
            if gated:
                add("RUST_CFG_GATED_AWAY", "CFG_GATED_AWAY",
                    gated[0].file, symbol,
                    f"test '{fn.name}' cfg changed so it no longer "
                    "compiles under cargo test")
            elif namesakes:
                add("RUST_TEST_DELETED", "TEST_DELETED", fn.file, symbol,
                    f"test '{fn.name}' lost its #[test] attribute")
            else:
                add("RUST_TEST_DELETED", "TEST_DELETED", fn.file, symbol,
                    f"test '{fn.name}' present in base test scope, "
                    "absent in head")
            continue

        if _cfg_narrowed(fn.cfg_exprs, partner.cfg_exprs):
            add("RUST_CFG_GATED_AWAY", "CFG_GATED_AWAY",
                partner.file, symbol,
                f"test '{fn.name}' cfg narrowed; may no longer compile "
                "under cargo test")
        if partner.ignore_count > fn.ignore_count:
            add("RUST_IGNORE_ADDED", "IGNORE_ADDED", partner.file, symbol,
                f"test '{fn.name}' newly #[ignore]d; it will not run")
        base_asserts = base.scans[id(fn)].assert_count
        head_asserts = head.scans[id(partner)].assert_count
        if head_asserts < base_asserts:
            add("RUST_ASSERT_DELETED", "ASSERT_DELETED",
                partner.file, symbol,
                f"assert-family macro count in '{fn.name}' dropped "
                f"{base_asserts} -> {head_asserts}")
        base_panic, base_expected = fn.should_panic
        head_panic, head_expected = partner.should_panic
        if head_panic and not base_panic:
            add("RUST_SHOULD_PANIC_WIDENED", "SHOULD_PANIC_ADDED",
                partner.file, symbol,
                f"#[should_panic] added to '{fn.name}'; any panic now "
                "passes")
        elif base_panic and head_panic and base_expected is not None \
                and (head_expected is None
                     or (head_expected != base_expected
                         and head_expected in base_expected)):
            add("RUST_SHOULD_PANIC_WIDENED", "SHOULD_PANIC_EXPECTED_WIDENED",
                partner.file, symbol,
                f"#[should_panic] expected message widened in "
                f"'{fn.name}': {base_expected!r} -> {head_expected!r}")

    # --- module cfg gating ----------------------------------------------
    # A module that was test-gated, or contained tests, whose cfg no
    # longer definitely compiles under test.  Fn-level findings above
    # cover a test's own cfg; this covers the enclosing module, once,
    # instead of once per test inside it.
    def mod_contains_tests(side: _Side, mod: _ModItem) -> bool:
        if mod.test_gated:
            return True
        if mod.inline:
            return any(fn.is_test and mod.start <= fn.start < mod.end
                       for fn in side.parsed[mod.file].fns)
        targets = _resolve_decl(mod.file, mod, side.files)
        return any(t in side.test_files
                   or any(fn.is_test for fn in side.parsed[t].fns)
                   for t in targets if t in side.parsed)

    for path in sorted(base.parsed):
        head_mods_by_key: dict[tuple, list[_ModItem]] = {}
        for m in head.parsed.get(path, _ParsedFile(path, "", [], None)).mods:
            head_mods_by_key.setdefault(m.key, []).append(m)
        for mod in base.parsed[path].mods:
            if not mod_contains_tests(base, mod):
                continue
            counterparts = head_mods_by_key.get(mod.key, [])
            if len(counterparts) != 1:
                continue  # gone (tests report deleted) or cfg variants
            counterpart = counterparts[0]
            if _cfg_narrowed(mod.cfg_exprs, counterpart.cfg_exprs):
                symbol = "::".join(mod.path + (mod.name,))
                add("RUST_CFG_GATED_AWAY", "CFG_GATED_AWAY",
                    path, symbol,
                    f"module '{symbol}' cfg changed so its tests may no "
                    "longer compile under cargo test")

    # --- tautologies added ------------------------------------------------
    base_taut = base.tautologies_by_file()
    head_taut = head.tautologies_by_file()
    for path in sorted(head_taut):
        excess = len(head_taut[path]) - len(base_taut.get(path, []))
        if excess > 0:
            for symbol, snippet in head_taut[path][-excess:]:
                add("RUST_ASSERT_TAUTOLOGY", "ASSERT_TAUTOLOGY",
                    path, symbol,
                    f"tautological assertion added in test code: {snippet}")

    return sort_and_dedupe(findings)
