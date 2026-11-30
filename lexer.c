/* cspc.c — CSP compiler, stage 1: stdin -> AST -> construct dump */  
#include <stdio.h>  
#include <stdlib.h>  
#include <string.h>  
#include <ctype.h>  

typedef struct object_extend object_extend;

  
/* ================= lexer ================= */  
  
typedef enum {  
    TOK_EOF, TOK_NEWLINE, TOK_SPACE, TOK_STRING, TOK_NUMBER,  
    TOK_MENTION,            /* @  */  
    TOK_COLON,         /* :  */  
    TOK_DOUBLE_COLON,  /* :: */  
    TOK_LBRACE,        /* {  */  
    TOK_RBRACE,        /* }  */  
} token_kind;  
  
typedef struct {  
    token_kind kind;  
    const char *start, *end;   /* slice into source buffer */  
    int line;  
} token;  
  
static const char *source;  
static token *tokens;  
static size_t token_count, token_capacity, position;  
static int current_line;  
  
static void push_token(token_kind kind, const char *start, const char *end) {  
    if (token_count == token_capacity) {  
        token_capacity = token_capacity ? token_capacity * 2 : 512;  
        tokens = realloc(tokens, token_capacity * sizeof(token));  
    }  
    tokens[token_count++] = (token){ kind, start, end, current_line };  
}  
  
static void lex(const char *text) {  
    source = text;  
    const char *ptr = text;  
    current_line = 1;  
    while (*ptr) {  
        char c = *ptr;
        if (c == '\n') { push_token(TOK_NEWLINE, ptr, ptr + 1); current_line++; ptr++; continue; }  
        if (c == ' ' || c == '\t' || c == '\r') { ptr++; continue; }  
        if (c == '#') { while (*ptr && *ptr != '\n') ptr++; continue; }  
        if (c == '@') { push_token(TOK_MENTION, ptr, ++ptr); continue; }  
        if (c == '{') { push_token(TOK_LBRACE, ptr, ++ptr); continue; }  
        if (c == '}') { push_token(TOK_RBRACE, ptr, ++ptr); continue; }  
        if (c == ':') {  
            if (ptr[1] == ':') { push_token(TOK_DOUBLE_COLON, ptr, ptr + 2); ptr += 2; }  
            else             { push_token(TOK_COLON, ptr, ++ptr); }  
            continue;  
        }  
        if (c == '"') {  
            const char *start = ++ptr;  
            while (*ptr && *ptr != '"') ptr++;  
            push_token(TOK_STRING, start, ptr);  
            if (*ptr) ptr++;  
            continue;  
        }  
        if (isdigit(c)) {  
            const char *start = ptr;  
            while (isdigit(*ptr)) ptr++;  
            push_token(TOK_NUMBER, start, ptr);  
            continue;  
        }  
        if (isalpha(c) || c == '_') {  
            const char *start = ptr;  
            while (isalnum(*ptr) || *ptr == '_' || *ptr == '.') ptr++;  
            push_token(TOK_SPACE, start, ptr);  
            continue;  
        }  
        /* Non-structural char (= ! [ ] * etc): only legal inside raw  
           condition text. Skip it — the token is garbage that  
           rest_of_line() will discard anyway. */  
        ptr++;
    }  
    push_token(TOK_EOF, ptr, ptr);  
}  
  
/* ================= AST ================= */  
  
typedef struct string_list {  
    char *string;  
    struct string_list *next;  
} string_list;  
  
typedef struct match_line {  
    char *object_ref;            /* @mention name, or NULL */  
    char *conditions_raw;        /* rest of line, verbatim */  
    struct match_line *next;  
} match_line;  
  
typedef struct perm_rule {       /* one 'perm Name ...' line */  
    char *perm_name;  
    bool is_object_default;       /* 'default' keyword -> slot 31 */  
    int verdict;                 /* VERDICT_ALLOW / VERDICT_DENY */  
    char *operation;             /* per-rule op (unscoped object), or NULL */  
    char *conditions_raw;  
    struct perm_rule *next;  
} perm_rule;  
  
typedef enum acl_verdict { 
    VERDICT_ALLOW, VERDICT_DENY, VERDICT_NEVERALLOW
} acl_verdict;  
  
typedef enum acl_kind {  
    ACL_LITERAL,         /* acl [neverallow] allow|deny <ops> <conds> */  
    ACL_OBJECT_MENTION,  /* acl [neverallow] allow|deny <ops> @obj <extra> */  
    ACL_PERM_MENTION     /* acl @obj::Perm */  
} acl_kind;
  
typedef struct acl_statement {  
    acl_kind kind;  
    bool is_neverallow;           /* -> band compiler-high, verdict deny */  
    acl_verdict verdict;  
    string_list *operations;  
    char *object_ref;  
    char *perm_ref;  
    char *conditions_raw;        /* literal conds or extra-conds, verbatim */  
    struct acl_statement *next;  
} acl_statement;  
  
typedef struct default_statement {  
    acl_verdict verdict;  
    string_list *operations;     /* NULL = apply for all known ops */  
    struct default_statement *next;  
} default_statement;  


typedef enum object_stack_state {
    OBJECT_STATE_NEWMEET = 0,
    OBJECT_STATE_INSTACK = 1,
    OBJECT_STATE_CHECKED = 2
} object_stack_state;

typedef struct object_decl {  
    char *name;  
    bool is_extend;  
    string_list *operation_scope;   /* NULL = unscoped */  
    match_line *matches;  
    perm_rule *rules;
    /* for extends */
    object_extend *extensions;
    int priority_band;              /* 0 default, 1 high, 2 low */  
    int priority_number;           /* 1..10 */  
    object_stack_state stack_state;
    struct object_decl *next;  
} object_decl; 

typedef struct object_extend {
    object_decl *ext;
    struct object_extend *next;
} object_extend;

  
typedef struct domain_decl {  
    char *name;  
    match_line *matches;  
    acl_statement *acls;  
    default_statement *defaults;  
    struct domain_decl *next;  
} domain_decl;  
  
typedef struct {  
    long version;  
    object_decl *objects;  
    domain_decl *domains;  
    acl_statement *acls;  
    default_statement *defaults;  
} policy;  
  
static policy parsed_policy;  
  
/* ================= parser helpers ================= */  
  
static inline token *peek(void)
{
    return &tokens[position];
}  
  
static bool accept(token_kind kind)
{
    if (peek()->kind == kind) {
        position++;
        return true;
    }  
    return false;  
}  
  
static token *expect(token_kind kind, const char *what)
{
    if (peek()->kind != kind) {  
        fprintf(stderr, "line %d: expected %s\n", peek()->line, what);  
        exit(1);  
    }  
    return &tokens[position++];  
}  
  
static inline bool keyword_is(const char *word)
{
    const token *t = peek();  
    return t->kind == TOK_SPACE &&  
           (size_t)(t->end - t->start) == strlen(word) &&  
           !memcmp(t->start, word, t->end - t->start);  
}  
  
static inline bool accept_keyword(const char *word)
{
    if (keyword_is(word)) {
        position++;
        return true;
    }  
    return false;  
}  
  
static char *copy_slice(const char *start, const char *end)
{
    char *out = malloc(end - start + 1);  
    memcpy(out, start, end - start);  
    out[end - start] = 0;  
    return out;  
}  
  
static inline char *token_text(const token *t)
{
    return copy_slice(t->start, t->end);
}
  
/* Raw rest-of-line: source slice from the last consumed token's end to  
   '\n', trimmed, cut at '#'. Also skips any tokens the lexer produced  
   inside the raw region so the parser lands on the next statement. */  
static char *rest_of_line(void)
{
    const char *from = tokens[position - 1].end;  
    const char *maybe_end = from;  
    const char *hash = NULL;  
    while (*maybe_end && *maybe_end != '\n') {
        if (*maybe_end == '#') hash = maybe_end;
        maybe_end++;
    }
    const char *end = hash ? hash : maybe_end;  

    while (from < end && isspace(*from)) from++;  
    while (end > from && isspace(end[-1])) end--;

    while (peek()->kind != TOK_NEWLINE && peek()->kind != TOK_EOF)
        position++;  
    accept(TOK_NEWLINE);
    return copy_slice(from, end);  
}  
  
static inline void skip_blank_lines(void)
{
    while (accept(TOK_NEWLINE)) {}
}
  
/* ================= grammar ================= */  
  
static string_list *parse_operation_list(void) {  
    string_list *head = NULL, **tail = &head;  
    if (accept(TOK_LBRACE)) {  
        while (peek()->kind == TOK_SPACE) {  
            *tail = malloc(sizeof(string_list));  
            (*tail)->string = token_text(expect(TOK_SPACE, "operation name"));  
            (*tail)->next = NULL;  
            tail = &(*tail)->next;  
        };  
        expect(TOK_RBRACE, "'}'");  
    } else {  
        head = malloc(sizeof(string_list));  
        head->string = token_text(expect(TOK_SPACE, "operation name"));  
        head->next = NULL;  
    }  
    return head;  
}  
  
static match_line *parse_match_line(void) {  
    match_line *match = calloc(1, sizeof(match_line));  
    if (accept(TOK_MENTION))  
        match->object_ref = token_text(expect(TOK_SPACE, "object name after @"));  
    match->conditions_raw = rest_of_line();  
    return match;  
}  
  
static perm_rule *parse_perm_rule(bool object_is_scoped) {  
    perm_rule *rule = calloc(1, sizeof(perm_rule));  

    rule->perm_name = token_text(expect(TOK_SPACE, "perm name"));  
    rule->is_object_default = accept_keyword("default");  
    if (accept_keyword("allow"))
        rule->verdict = VERDICT_ALLOW;  
    else if (accept_keyword("deny"))
        rule->verdict = VERDICT_DENY;  
    else { 
        fprintf(stderr, "line %d: expected allow|deny\n", peek()->line);
        exit(1);
    }
    if (!object_is_scoped && peek()->kind == TOK_SPACE)  
        rule->operation = token_text(&tokens[position++]);  
    rule->conditions_raw = rest_of_line();  

    return rule;  
}  
  
static acl_statement *parse_acl_statement(void) {  
    acl_statement *acl = calloc(1, sizeof(acl_statement));  

    /* @O::P (no verdict) */
    if (accept(TOK_MENTION)) {  
        acl->kind = ACL_PERM_MENTION;  
        acl->object_ref = token_text(expect(TOK_SPACE, "object name"));  
        expect(TOK_DOUBLE_COLON, "'::'");  
        acl->perm_ref = token_text(expect(TOK_SPACE, "perm name"));  
        /* Should be empty */
        acl->conditions_raw = rest_of_line();  
        return acl;  
    }  
  
    if (accept_keyword("allow"))           acl->verdict = VERDICT_ALLOW;  
    else if (accept_keyword("deny"))       acl->verdict = VERDICT_DENY;  
    else if (accept_keyword("neverallow")) acl->verdict = VERDICT_NEVERALLOW;  
    else {  
        fprintf(stderr, "line %d: expected allow|deny|neverallow|@object::perm\n",  
                peek()->line);  
        exit(1);  
    }  
  
    acl->operations = parse_operation_list();  
  
    if (accept(TOK_MENTION)) {  
        acl->kind = ACL_OBJECT_MENTION;  
        acl->object_ref = token_text(expect(TOK_SPACE, "object name"));  
        acl->conditions_raw = rest_of_line();      /* extra-conds, verbatim */  
    } else {  
        acl->kind = ACL_LITERAL;  
        acl->conditions_raw = rest_of_line();      /* literal conds, verbatim */  
    }  
    return acl;  
}

  
static default_statement *parse_default_statement(void) {  
    default_statement *def = calloc(1, sizeof(default_statement));  

    if (accept_keyword("allow"))      def->verdict = VERDICT_ALLOW;  
    else if (accept_keyword("deny"))  def->verdict = VERDICT_DENY;  
    else { fprintf(stderr, "line %d: expected allow|deny\n", peek()->line); exit(1); }  

    if (peek()->kind == TOK_SPACE || peek()->kind == TOK_LBRACE)
        def->operations = parse_operation_list();  
    expect(TOK_NEWLINE, "end of line");  

    return def;  
}  
  
static void parse_object(bool is_extend) {  
    object_decl *object = calloc(1, sizeof(object_decl));  

    object->is_extend = is_extend;  
    object->name = token_text(expect(TOK_SPACE, "object name"));  
    if (!is_extend && accept(TOK_COLON))  
        object->operation_scope = parse_operation_list();  
    accept(TOK_NEWLINE);
    expect(TOK_LBRACE, "'{'");  
    expect(TOK_NEWLINE, "newline after '{'");  
  
    match_line **match_tail = &object->matches;  
    perm_rule **perm_tail = &object->rules;  
    for (;;) {
        skip_blank_lines();  
        if (accept(TOK_RBRACE)) { accept(TOK_NEWLINE); break; }  
        if (accept_keyword("match")) {  
            *match_tail = parse_match_line();  
            match_tail = &(*match_tail)->next;  
        }
        else if (accept_keyword("perm")) {  
            *perm_tail = parse_perm_rule(object->operation_scope != NULL);  
            perm_tail = &(*perm_tail)->next;  

        }
        else if (is_extend && accept_keyword("prio")) {  
            if (accept_keyword("high"))      object->priority_band = 1;  
            else if (accept_keyword("low"))  object->priority_band = 2;  
            else {
                fprintf(stderr, "line %d: expected high|low\n", peek()->line);
                exit(1);
            }  
            expect(TOK_COLON, "':'");  
            accept(TOK_SPACE);  
            object->priority_number = atoi(token_text(expect(TOK_NUMBER, "1..10")));  
            expect(TOK_NEWLINE, "end of line");  
        }
        else {  
            fprintf(stderr, "line %d: bad object body\n", peek()->line); exit(1);  
        }  
    }  
    object->next = parsed_policy.objects;  
    parsed_policy.objects = object;  
}  
  
static void parse_domain(void) {  
    domain_decl *domain = calloc(1, sizeof(domain_decl));  

    domain->name = token_text(expect(TOK_STRING, "domain name"));  
    accept(TOK_NEWLINE);
    expect(TOK_LBRACE, "'{'");  
    expect(TOK_NEWLINE, "newline after '{'");  
  
    match_line **match_tail = &domain->matches;  
    acl_statement **acl_tail = &domain->acls;  
    default_statement **default_tail = &domain->defaults;  
    for (;;) {  
        skip_blank_lines();  
        if (accept(TOK_RBRACE)) { 
            accept(TOK_NEWLINE); break; 
        }  
        if (accept_keyword("match")) {  
            *match_tail = parse_match_line();  
            match_tail = &(*match_tail)->next;  
        }
        else if (accept_keyword("acl")) {  
            *acl_tail = parse_acl_statement();  
            acl_tail = &(*acl_tail)->next;  
        }
        else if (accept_keyword("default")) {  
            *default_tail = parse_default_statement();  
            default_tail = &(*default_tail)->next;  
        } else {  
            fprintf(stderr, "line %d: bad domain body\n", peek()->line); exit(1);  
        }  
    }  
    domain->next = parsed_policy.domains;  
    parsed_policy.domains = domain;  
}  
  
static void parse_policy(void) {  
    skip_blank_lines();  
    if (!accept_keyword("POLICY_VERSION")) {  
        fprintf(stderr, "line %d: POLICY_VERSION must be first\n", peek()->line);  
        exit(1);  
    }  
    char *rest = rest_of_line();              /* "= VERSION" */  
    parsed_policy.version = atol(rest[0] == '=' ? rest + 1 : rest);  
  
    acl_statement **acl_tail = &parsed_policy.acls;  
    default_statement **default_tail = &parsed_policy.defaults;  
    for (;;) {  
        skip_blank_lines();  
        if (peek()->kind == TOK_EOF) break;
          
        if (accept_keyword("object")) {  
            parse_object(accept_keyword("extends"));  
        } else if (accept_keyword("domain")) {  
            parse_domain();  
        } else if (accept_keyword("acl")) {  
            *acl_tail = parse_acl_statement();  
            acl_tail = &(*acl_tail)->next;  
        } else if (accept_keyword("default")) {  
            *default_tail = parse_default_statement();  
            default_tail = &(*default_tail)->next;  
        } else {  
            fprintf(stderr, "line %d: bad statement\n", peek()->line);
            exit(1);
        }  
    }  
}
