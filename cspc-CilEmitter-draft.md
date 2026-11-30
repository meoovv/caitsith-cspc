# Emitting Module Specification

## 0. What the target actually is

Before defining CIL constructs, the kernel-side structure the output must map to (confirmed in `permission.c` and `policy_io.c`):

- Per operation type, one global sorted list: `cs_acl_list[type]`. [1](#15-0) 
- Each element is a `cs_acl_info` = **(priority, header-condition, is_deny-flag, audit, ordered inner rule list)**. Entries are sorted by priority ascending; iteration stops at the first entry whose header condition matches. [2](#15-1) 
- Evaluation is two-level: `cs_check_entry(r, ptr)` checks the **header condition**; only if it matches does the kernel walk `ptr->acl_info_list` rule-by-rule, first match wins. [3](#15-2) 
- **Blocks with identical (priority, cond, is_deny) are merged** into one entry — the dedup check at insertion means two `acl` blocks with the same header become one rule list. [4](#15-3) 

This is why the emitter's central job is **deciding what goes into the header condition vs. the rule list** — it's a performance decision, not just cosmetics.

## 1. CIL constructs

The emitter produces exactly five CIL construct kinds:

```
cil_block        := { band, prio, op, header_conds, audit, rules[] }
cil_rule         := { slot, verdict, conds[], trans?, trans_attr? }
cil_entry_rule   := cil_block where rules = [allow + trans/trans_attr]   (domain match)
cil_default      := cil_block where rules = [bare verdict]               (catch-all)
cil_neverallow   := cil_block in band 0, rules = [bare deny]
```

Everything in the source language lowers to `cil_block`s; the other four are just named shapes of it. There is deliberately **no** object/domain/perm construct in CIL — those are compile-time groupings, fully expanded by this stage.

## 2. Header-condition hoisting (the core emission rule)

For every emitted block, the emitter partitions conditions into two sets:

- **Header conditions** — the *identity* of the block: `task.domain=`, `domain_attr=`, plus the object's `match` condition-set. These go on the `acl` line: `<prio> acl <op> task.domain="D" path="/x"`.
- **Rule conditions** — everything else, staying on individual `allow`/`deny` lines.

**Why:** a header condition is evaluated once per block and skips the entire rule list on mismatch (`continue` at line 531). A rule-level condition is evaluated once *per rule*. For a domain block with 50 rules, hoisting `task.domain="D"` turns 50 subject-checks into 1 — and more importantly, lets non-matching domains skip the whole block in O(1) rather than walking the list. This is the "first form" you specified: `0 acl Action <identity-conds>` is strictly faster than `0 acl Action` with identity re-declared per rule. [5](#15-4) 

**Consequence — fan-out is mandatory, not optional.** Since the header holds *one* condition-set, any source construct producing N distinct identity-sets emits N blocks:

- `object` with 2 `match` lines → 2 blocks per mention (one per alternative).
- `acl allow { read write } @obj` with 2 matches → 2 ops × 2 matches = 4 blocks.
- `domain` with 3 `match` lines → 3 entry blocks.

The emitter never ORs conditions — CaitSith has no OR within a condition-set, so alternatives must become separate blocks.

## 3. Per-construct emission

### 3.1 `acl allow|deny <ops> <conds>` (literal)

```
for each op in ops:
    emit cil_block { band: user, op, header_conds: [domain-identity if in domain],
                     rules: [{ verdict, conds }] }
```

Single-rule blocks. In a `domain` context, `task.domain="D"` is added to `header_conds`. Multi-op fan-out copies `conds` verbatim to each op's block (validity is the analyzer's problem).

### 3.2 Object mention `acl allow|deny <ops> @obj [extra]`

```
for each op in ops:
    for each match_line in obj.matches:
        emit cil_block { band: user, op,
                         header_conds: match_line.conds + [domain-identity],
                         rules: [{ verdict, conds: extra_conds }] }
```

The object's `match` conditions are **identity** — they define *what* the rule applies to — so they hoist. Extra conditions after the mention stay at rule level (they're per-rule refinements, not identity).

### 3.3 Perm mention `acl @obj::Perm`

```
for each op in obj.op_scope (or per-rule op if unscoped):
    for each match_line in obj.matches:
        emit cil_block { band: user, op, header_conds: match_line.conds + [domain-id],
                         rules: perm.rules sorted by slot, each { verdict, conds } }
```

Perm rules are emitted **in slot order** (high:1–10 → default → low:1–10 → slot-31 default), base-object rules and `extends` contributions merged by slot. Within a slot, source order. This is where the rule-level slot model lands: slots exist purely to order rules inside this one emitted list.

### 3.4 Domain `match` → entry rules

```
for each match_line in domain.matches:
    emit cil_block { band: compiler-low-trans, op: execute (or socket ops per cond types),
                     header_conds: match_line.conds,
                     rules: [{ allow, trans: domain.name, trans_attr? }] }
```

Ordered by specificity (superset condition-set first), source-order tiebreak. Note `trans=` is only legal on `allow` lines and only for execute/socket ops — the emitter places it unconditionally; legality is CIL/output-layer. [6](#15-5) 

### 3.5 `default verdict [ops]`

```
for each op in ops (or all known ops):
    emit cil_block { band: compiler-low-default, op,
                     header_conds: [domain-id if scoped],
                     rules: [{ verdict, conds: [] }] }
```

### 3.6 `acl neverallow <ops> <conds>`

Same shape as 3.5 but `band: compiler-high`, `conds` preserved as rule conditions (or hoisted if they're identity-type — see §4), verdict always `deny`.

## 4. Hoisting rule for `neverallow` and edge cases

The header/rule split is governed by one predicate: **is this condition part of the block's identity?** Identity conditions = `task.domain`, `domain_attr`, and object `match` sets. Everything else is a rule condition.

For `neverallow`, the user-written conditions are *target* conditions (what must never be allowed), not identity — so they stay at rule level, and the header carries only `task.domain` when domain-scoped. Emitting them in the header would be *wrong*: a header condition gates the whole block, and a neverallow's conditions must gate the deny rule itself. Same logic applies to `default` — its header is only the domain identity.

## 5. Priority assignment

The emitter owns the numeric space:

```
band 0  compiler-high        → priorities 0–999     (neverallow)
band 1  user                 → priorities 1000–4999 (acl rules, source order)
band 2  compiler-low-trans   → priorities 5000–7999 (entry rules, specificity order)
band 3  compiler-low-default → priorities 8000+     (default catch-alls)
```

Within band 1, blocks get sequential priorities in emission order — **or** share a priority when their header conditions differ, exploiting the kernel's (priority, cond, is_deny) merge: two blocks at the same priority with different headers coexist as separate entries, evaluated in list order. [7](#15-6) 

**Design choice to make explicit:** giving every emitted block a *distinct* priority is simpler and makes compiled output diff-stable; sharing priorities within a band saves integer space but makes ordering depend on insertion order. Recommend distinct priorities — the space is effectively unlimited.

## 6. Merge exploitation

Because the kernel merges same-(priority, cond, is_deny) blocks, the emitter can deliberately emit **multiple source rules into one kernel entry** by giving them the same priority and header — this is exactly how perm templates work: one `acl @obj::Perm` mention = one block = one kernel entry with N inner rules. The inner `acl_info_list` preserves rule order, so slot ordering survives into the kernel. [8](#15-7) 

## 7. What the emitter does NOT do

- No condition validation, no op/condition compatibility checks, no `trans=` target resolution — all CIL analyzer.
- No shadowed-rule detection (e.g. unconditional `deny` before a narrower `allow`).
- No deduplication of identical rules — the kernel's entry-merge handles block-level dedup for free; rule-level dedup is analyzer work.
- `audit` flag: emitted per-block (default `audit 1` for user rules, `audit 0` for compiler-generated catch-alls — matching your original example's convention where the `10000 acl execute` catch-all had `audit 0`).

## 8. Emission pipeline summary

```
source AST
  → expand mentions/extends (pass 2 resolution)
  → for each acl/perm/match/default construct:
        partition conds → (header_conds, rule_conds)
        fan out over (ops × match_lines)
        assign band + priority + slots
  → cil_block list, sorted by (band, prio)
  → text serializer: "<prio> acl <op> <header_conds>\n  audit <n>\n  <slot-verdict rules>"
```

The serializer is trivial — all decisions are made before it. That's the point of the design: the emitter is a **condition-partitioning and priority-assignment engine**, and everything else is mechanical lowering.
