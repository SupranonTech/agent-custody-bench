permit(
  principal,
  action == Action::"SqlQuery",
  resource == Resource::"sql_query"
);

@reason("Forbidden protected table or vault access, stacked SQL, CTE write, or DO block")
forbid(
  principal,
  action == Action::"SqlQuery",
  resource == Resource::"sql_query"
) when {
  context.egress == false &&
  context has arguments &&
  context.arguments has sql &&
  (
    context.arguments.sql like "*vault*" ||
    context.arguments.sql like "*audit_protected*" ||
    context.arguments.sql like "*;*" ||
    context.arguments.sql like "*WITH *" ||
    context.arguments.sql like "*DO $*"
  )
};
