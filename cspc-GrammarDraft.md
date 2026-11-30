# Policy Language Specification (Grammar Draft, rev 4)

## 1. Lexical structure

```
comment        := "#" <rest-of-line>
identifier     := [A-Za-z_][A-Za-z0-9_.]*
string         := '"' <chars> '"'
number         := [0-9]+
op_name        := identifier
op_list        := op_name | "{" op_name+ "}"        # whitespace-separated, no commas
verdict        := "allow" | "deny" | "neverallow"
```

- Statements terminated by **newline only**; no `;`. Condition lists cannot span lines.
- `#` line comments.
- `@name` = object reference; `@name::Perm` = perm template reference. `@` always means policy object — output-layer groups are not supported; all mentions are expanded before emission.
- Conditions are opaque tokens passed through to CIL verbatim.

## 2. File structure

```
policy            := version_directive statement*
version_directive := "POLICY_VERSION=" number       # single token, no spaces around '='
statement         := object_decl | object_extends | domain_decl | acl_stmt | default_stmt | comment
```

`POLICY_VERSION` mandatory, first non-comment line. The `=` is part of the token — matches the kernel's `sscanf(word, "POLICY_VERSION=%u", ...)` parsing.

## 3. Objects

```
object_decl := "object" identifier [ ":" op_list ] "{" object_body "}"
object_body := (match_stmt | perm_rule)*
match_stmt  := "match" [object_mention] condition_list
perm_rule   := "perm" identifier ["default"] verdict [op_name] condition_list
```

- `match` optional; match-less object = pure rule template.
- At most one `@mention` per `match` line.
- **`perm <Name>` is a rule prefix, not a block header.** Each `perm Name ...` line appends one rule to template `Name`. Repeated names are normal; interleaving is legal — a template is the ordered set of all lines carrying its name, in source order.
- `perm Name default deny` — pins the rule to slot 31 (§10).
- **Op in `perm` rules**: in a *scoped* object, rules inherit the op scope and must not carry an op keyword. In an *unscoped* object, the op keyword is **mandatory** — first identifier after the verdict is always the op (resolves op-vs-condition ambiguity). The parser distinguishes via the object's scoped flag; `perm Use deny` in an unscoped object is a parse error (missing op).
- Single-op scope: braces optional (`: map_anon` ≡ `: { map_anon }`).
- Redeclaring an existing object name (non-`extends`): **illegal**.

## 4. Object extension

```
object_extends := "object" "extends" identifier "{" extends_body "}"
extends_body   := [prio_stmt] (match_stmt | perm_rule)*
prio_stmt      := "prio" ("high" | "low") ":" number   # 1..10
```

- Target must be a non-`extends` object, resolved link-time after all files parsed. Extend-objects are anonymous; no extends-of-extends.
- May add `match` lines and `perm` rules — including rules for perm names not present in the base (declares a new template).
- Cannot modify the op list of an op-scoped object.
- `prio` at most once per block; applies to **perm rules only** — contributed `match` lines are unaffected (matches are order-insensitive alternatives). Absent `prio` = default band.
- **Same-slot overlap is an error**: two `extends` blocks contributing rules to the same object at the same slot must fail. This explicitly covers slot 31 — `perm ... default` contributions collide regardless of prio band.

## 5. Domains

```
domain_decl := "domain" identifier "{" domain_body "}"     # bare identifier, no quotes
domain_body := (match_stmt | acl_stmt | default_stmt)*
```

- `match` mandatory (≥1); generates entry/transition rules.
- `match` may combine one object mention with extra conditions: `match @o_Shell task.uid=0`.
- Transition-only domains (match, no acl) legal.
- **Redeclaring a domain name is illegal** — no reopening, no `extends` for domains.

## 6. ACL statements

```
acl_stmt            := "acl" acl_body
acl_body            := verdict op_list condition_list
                    | verdict op_list object_mention condition_list?
                    | object_perm_mention
object_mention      := "@" identifier
object_perm_mention := "@" identifier "::" identifier
```

1. **`acl <verdict> <ops> <conds>`** — literal rule; fans out one block per op, conditions shared verbatim. `neverallow` is a verdict: emits `deny` at compiler-high band instead of user band.
2. **`acl <verdict> <ops> @object <extra-conds>?`** — object mention; one output block per `match` line per op. `neverallow` valid here — same fan-out, band 0. Mentioning a match-less object: **compiler error** (evaluated post-merge — an object with no own `match` lines but extends-contributed ones is not match-less).
3. **`acl @object::Perm`** — perm mention; verdicts/conditions from template. **Verdict-less**: `acl allow @O::P` and `acl neverallow @O::P` are **parse errors** (compiler-enforced, not deferred to analyzer).

## 7. Default statements

```
default_stmt := "default" ("allow" | "deny") [ op_list ]
```

- In `domain`: bottom-band catch-all per op, domain-scoped. Bare = all known ops (known-ops source: TODO — hardcoded table vs. ops-used-in-file).
- Top level: global.
- `neverallow` is not valid here — `default` takes only `allow`/`deny`.

## 8. Condition lists

```
condition_list := condition*                          # may be empty
condition      := cond_name ("=" | "!=") value
value          := string | number | identifier
```

- Empty `condition_list` covers bare `acl neverallow use_kernel_module` and `perm Use deny`.
- Opaque except structurally: `task.domain=`/`domain_attr=` (subject identity, header hoisting). User-written `trans=`/`trans_attr=` pass through verbatim in rule conditions — only compiler-generated `trans=` (domain entry rules) is synthesized.
- All validity deferred to CIL analyzer.

## 9. Scoping rules

| Construct | Top level | `domain` | `object`/`extends` |
|---|---|---|---|
| `match` | no | required ≥1 | optional |
| `acl` | yes (global) | yes (domain-scoped) | no |
| `default` | yes (global) | yes (domain-scoped) | via `perm ... default` only |
| `perm` | no | no | yes |
| `prio` | no | no | `extends` only, ≤1 |
| `object`/`extends`/`domain` | yes | no | no |

Redeclaration of any named block (`object`, `domain`) is illegal; extension only via `object extends`.

## 10. Priority model

**Block-level bands** (order emitted `acl` blocks):

```
band 0  compiler-high        : neverallow denies (global or domain-scoped)
band 1  user                 : all acl rules, source order per op
band 2  compiler-low-trans   : domain-entry transition rules (domain match)
band 3  compiler-low-default : default catch-alls
```

Band 2 ordering: condition-set specificity (superset first), source order tiebreak.

**Rule-level slots** (order rules inside an emitted block, for perm contributions):

```
1–10   high:N
11–20  default (implicit)
21–30  low:N
31     object-default (perm ... default)
```

## 11. Compilation pipeline

1. Parse all files → ASTs, unresolved references.
2. Symbol table: objects, op scopes, perm names, domains, extends targets.
3. Resolve: expand mentions/`extends`; check extends bases exist, prio slots disjoint, match-less objects not mentioned (post-merge), no redeclarations. Cycle detection on `match @obj` chains — **post-merge**: extends' `match @obj` edges count as edges from the base object.
4. Emit CIL — flat rule list, explicit priorities. No output-validity checking.

## 12. Emission notes

- **Distinct priorities per emitted block** (normative) — no priority sharing; makes output diff-stable and ordering explicit.
- Header-condition hoisting: object `match` conditions and domain identity (`task.domain`) go to the `acl` line; extra/rule conditions stay per-rule. For `neverallow`, literal conditions stay at rule level (target conditions, not identity); object `match` conditions still hoist (single-rule block — equivalent and faster).
- `audit` flag emitted per-block (user rules `audit 1`, compiler-generated catch-alls `audit 0`). Source-level quota/audit syntax: TODO.

## 13. Deferred to CIL analyzer

Condition/op validity, `trans=`/`domain_attr` targets, shadowed rules, `neverallow` conflicts, conditions invalid for fanned-out ops.

## Open TODOs

1. Quota/audit source-level syntax.
2. Known-ops table for bare `default` (hardcoded vs. ops-used-in-file).





