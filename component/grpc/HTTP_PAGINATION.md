# HTTP query pagination

POST a named query to `/memql/query` with its normal variables and
credentials. When `result.meta.cursor` is present, pass that opaque string
as the top-level `cursor` in the next request with the same query,
variables, ordering and signed-in context. Keep the cursor out of the query
text. The gateway relays it to the existing query executor. Authorization
applies to every request.

A full page can have a cursor even if the following page is empty. A
projection can also produce an empty page with a continuation. Follow the
cursor, check for repetitions and stop when it is absent. A response with
`hasMore` but no cursor cannot support a complete traversal. Surface that
condition if completeness is required. The HTTP response omits unrelated
execution metadata.

Run `make test` at the repository root with the disposable test database
image available. The gateway test uses a loopback gRPC service and checks
both directions of the continuation and the terminal response.
