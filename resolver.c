#include "lexer.c"

static object_decl *find_object(const char *name)
{
    for (object_decl *o = parsed_policy.objects; o; o = o->next)  
        if (!o->is_extend && !strcmp(o->name, name)) return o;  
    return NULL;  
}  
  
static domain_decl *find_domain(const char *name) {  
    for (domain_decl *d = parsed_policy.domains; d; d = d->next)  
        if (!strcmp(d->name, name)) return d;  
    return NULL;
}  
  
static void resolution_error(int line, const char *fmt, const char *name) {  
    fprintf(stderr, "resolve error");  
    fprintf(stderr, fmt, name);  
    fprintf(stderr, "\n");  
    exit(1);  
}

static void check_redeclarations(void) {  
    for (object_decl *o = parsed_policy.objects; o; o = o->next) {  
        if (o->is_extend) continue;  
        for (object_decl *p = o->next; p; p = p->next)  
            if (!p->is_extend && !strcmp(p->name, o->name))  
                resolution_error(0, ": duplicate object '%s'", p->name);  
    }  

    for (domain_decl *d = parsed_policy.domains; d; d = d->next)  
        for (domain_decl *p = d->next; p; p = p->next)  
            if (!strcmp(p->name, d->name))  
                resolution_error(0, ": duplicate domain '%s'", p->name);  
}


static void attach_extends(void) {  
    for (object_decl *e = parsed_policy.objects; e; e = e->next) {  
        if (!e->is_extend) continue;

		/* Correct, find_object skips is_extend */  
        object_decl *base = find_object(e->name);  
        if (!base)  
            resolution_error(0, ": extends target '%s' not found", e->name);  
  
        object_extend *extend = malloc(sizeof(object_extend));  
        extend->ext = e;  
        extend->next = base->extensions;  
        base->extensions = extend;  
    }  
}



/* collect (perm_name -> slot) contributions per extends block;  
   error if two blocks assign the same perm a rule in the same slot */  
static void check_object_extend_priorities(object_decl *base)
{
    for (object_extend *a = base->extensions; a; a = a->next) {  

        for (object_extend *b = a->next; b; b = b->next) {  
            if (a->ext->priority_band != b->ext->priority_band) continue;  

			/* Same band, different N -> different slots */
            if (a->ext->priority_band != 0 &&  
                a->ext->priority_number != b->ext->priority_number)  
                continue;  
			/* Same priority detected. Check for shared perm names */  

            for (perm_rule *ra = a->ext->rules; ra; ra = ra->next)  
                for (perm_rule *rb = b->ext->rules; rb; rb = rb->next)  
                    if (!strcmp(ra->perm_name, rb->perm_name))  
                        resolution_error(0,
                            ": slot overlap on perm '%s'", rb->perm_name);  
        }  
    }  
}

static object_decl *check_object_mention(const char *o_name, const bool need_matchable)
{

	object_decl *o = find_object(o_name);

	if (!o)
		resolution_error(0, ": object '%s' not found", o_name);
	if (need_matchable && !o->matches)
		resolution_error(0, ": object '%s' has no match rules but mentioned", o_name);

	/* we're not checking op-scope mixing */

	return 0;
}

static void check_perm_mention(const acl_statement *acl) {  

	 object_decl *o = check_object_mention(acl->object_ref, false); 

    /* perm name must exist on the object or one of its extend */  
    bool found = false;
    
    for (perm_rule *r = o->rules; r; r = r->next)  
        if (!strcmp(r->perm_name, acl->perm_ref)) found = true;
          
    for (object_extend *e = o->extensions; e && !found; e = e->next)  
        for (perm_rule *r = e->ext->rules; r; r = r->next)  
            if (!strcmp(r->perm_name, acl->perm_ref)) found = 1;  

    if (!found)  
        resolution_error(0, ": permission '%s' not found for object '%s' acl->o", acl->perm_ref);  
}


/* run for every non-extend object */
static void check_object_match_cycle(object_decl *o)
{  
	if (o->stack_state == OBJECT_STATE_CHECKED)
		return;
	if (o->stack_state == OBJECT_STATE_INSTACK)
    	return resolution_error(0, ": match cycle detected for object '%s'", o->name);  
	
    o->stack_state = OBJECT_STATE_INSTACK; 
    
    for (match_line *m = o->matches; m; m = m->next) {
        if (m->object_ref) {  
            object_decl *nested = check_object_mention(m->object_ref, false);  
            check_object_match_cycle(nested);
        }
    }
    o->stack_state = OBJECT_STATE_CHECKED;
}



























