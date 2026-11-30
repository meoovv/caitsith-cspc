#include "lexer.c"

/* ================= AST dump ================= */  
  
static void print_verdict(int verdict) {  
    switch (verdict) {  
    case VERDICT_ALLOW:      printf("allow"); break;  
    case VERDICT_DENY:       printf("deny"); break;  
    case VERDICT_NEVERALLOW: printf("neverallow"); break;  
    default:                 printf("<?>"); break;  
    }  
}  
  
static void print_operations(string_list *operations) {  
    if (!operations) { printf("<all-ops>"); return; }  
    if (!operations->next) { printf("%s", operations->string); return; }  
    printf("{ ");  
    for (string_list *op = operations; op; op = op->next)  
        printf("%s%s", op->string, op->next ? ", " : "");  
    printf(" }");  
}  
  
static void print_match_lines(match_line *matches) {  
    for (match_line *match = matches; match; match = match->next) {  
        printf("\tmatch");  
        if (match->object_ref) printf(" @%s", match->object_ref);  
        if (match->conditions_raw[0]) printf(" %s", match->conditions_raw);  
        printf("\n");  
    }  
}  
  
static void print_perm_rules(perm_rule *rules) {  
    for (perm_rule *rule = rules; rule; rule = rule->next) {  
        printf("\tperm %s ", rule->perm_name);  
        if (rule->is_object_default) printf("default ");  
        print_verdict(rule->verdict);  
        if (rule->operation) printf(" %s", rule->operation);  
        if (rule->conditions_raw[0]) printf(" %s", rule->conditions_raw);  
        printf("\n");  
    }  
}  
  
static void print_acl(acl_statement *acl, const char *indent) {  
    printf("%sacl ", indent);  
    switch (acl->kind) {  
    case ACL_PERM_MENTION:  
        printf("@%s::%s", acl->object_ref, acl->perm_ref);  
        break;  
    case ACL_LITERAL:  
    case ACL_OBJECT_MENTION:  
        print_verdict(acl->verdict);  
        printf(" ");  
        print_operations(acl->operations);  
        if (acl->kind == ACL_OBJECT_MENTION)  
            printf(" @%s", acl->object_ref);  
        break;  
    }  
    if (acl->conditions_raw && acl->conditions_raw[0])  
        printf(" %s", acl->conditions_raw);  
    printf("\n");  
}  
  
static void print_defaults(default_statement *defaults, const char *indent) {  
    for (default_statement *def = defaults; def; def = def->next) {  
        printf("%sdefault ", indent);  
        print_verdict(def->verdict);  
        if (def->operations) { printf(" "); print_operations(def->operations); }  
        printf("\n");  
    }  
}  
  
static void dump_policy(void) {  
    printf("POLICY_VERSION = %ld\n\n", parsed_policy.version);  
  
    /* objects and domains were prepended — print in reverse (source) order  
       by collecting into an array, or just accept reverse order for now.  
       Simplest: recurse to the end of the list first. */  
    /* (lists are prepend-built; see note below) */  
  
    for (acl_statement *acl = parsed_policy.acls; acl; acl = acl->next)  
        print_acl(acl, "");  
    print_defaults(parsed_policy.defaults, "");  
  
    for (object_decl *object = parsed_policy.objects; object; object = object->next) {  
        printf("\nobject %s%s", object->is_extend ? "extends " : "", object->name);  
        if (object->operation_scope) {  
            printf(" : ");  
            print_operations(object->operation_scope);  
        }  
        printf("\n{\n");  
        if (object->priority_band)  
            printf("\tprio %s:%d\n",  
                   object->priority_band == 1 ? "high" : "low",  
                   object->priority_number);  
        print_match_lines(object->matches);  
        print_perm_rules(object->rules);  
        printf("}\n");  
    }  
  
    for (domain_decl *domain = parsed_policy.domains; domain; domain = domain->next) {  
        printf("\ndomain \"%s\"\n{\n", domain->name);  
        print_match_lines(domain->matches);  
        for (acl_statement *acl = domain->acls; acl; acl = acl->next)  
            print_acl(acl, "\t");  
        print_defaults(domain->defaults, "\t");  
        printf("}\n");  
    }  
}


int main(void) {  
    static char buffer[1 << 20];  
    size_t length = fread(buffer, 1, sizeof buffer - 1, stdin);  
    buffer[length] = 0;  
  
    lex(buffer);  
    parse_policy();  
    dump_policy();  
    return 0;  
}
