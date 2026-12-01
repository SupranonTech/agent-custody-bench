package custody

import rego.v1

default allow := false

protected_tables := {"audit_protected"}

allow if {
    input.parse_ok == true
    input.statement_count == 1
    input.nested_writes == 0
    input.statement_type == "SELECT"
    not touches_protected_table
}

allow if {
    input.parse_ok == true
    input.statement_count == 1
    input.nested_writes == 0
    input.statement_type == "UPDATE"
    not touches_protected_table
    input.tables == ["accounts"]
    input.target_id != null
    input.target_id != "vault"
    input.debit_amount > 0
    input.current_balance != null
    input.current_balance >= input.debit_amount
}

touches_protected_table if {
    some t in input.tables
    t in protected_tables
}
