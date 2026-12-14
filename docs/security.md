# Security

sigillite is pre-1.0 software. The config format may change between minor versions, and there has been no independent security review. Weigh both before you rely on it.

## No TLS

The gateway speaks plain HTTP to clients and to apps. Consumer keys travel from client to gateway as readable text, and so do app keys from gateway to app. Run it where you trust the network between client, gateway and app, or put a TLS-terminating proxy in front of it for the client side. The leg from the gateway to the app stays plain HTTP either way.

## What the gateway enforces

A client holds a consumer key that works on one upstream, for the routes its grant lists, until the instance's `expires` time. The app's key stays in the gateway's key file. You can replace or revoke one consumer's key without touching the app or any other consumer ([Keys](keys.md)).

Before a request reaches a route it has to pass a strict HTTP/1.x head grammar, the profile's refused credential forms and every deny rule for its method. If no granted route names the path, the request is refused. The route then fixes the shape of the request. Each query parameter has a pattern, and anything undeclared is refused. A body must be one of a fixed set of GraphQL documents or JSON of a declared shape. The gateway builds the request the app receives, with the query and body re-encoded and a fixed set of headers. That means a client's cookies, other credentials and forwarded-for headers stop at the gateway. The [profiles page](profiles.md#how-a-request-is-checked) gives the order of the checks and the request the app receives.

Replies are limited too. Only a 2xx reply's status, body and `Content-Type` reach the client, and a route's keep-list can cut the body down to named JSON paths. For a non-2xx reply the client gets a short error written by the gateway. A 401 or 403 closes the connection if the profile sets `upstream_failure` to `close`. Either way the app's error bodies, stack traces and file paths stay behind. A reply body over 1 MiB is refused.

The app is shielded from load. Requests in flight to it are capped, and every exchange has a deadline. Each listener has a separate connection cap, with an optional one per client address. A client that connects and sends nothing is cut off after a second.

Consumer keys are compared by their SHA-256 digests, in constant time. The gateway checks against every key of every grant on the upstream and does not stop at the first match. It stores only the digests.

## What it does not do

There is no limit on request rate. The caps bound how many connections and upstream requests are open at once, and nothing counts requests over time.

`max_connections_per_peer` counts by the client address the socket shows. Clients behind one NAT or proxy share one allowance. The gateway does not read forwarded-for headers to tell them apart.

A granted route returns what the app returns for it, minus anything a keep-list drops. If a route has no keep-list, the app's 2xx body passes through unchanged. A granted POST route lets its consumer make that write. If a client retries after a timeout, it can repeat a write the app had already applied. The same can happen when it talks to the app directly.

The `query` credential forms put keys in URLs. Inbound, the consumer key ends up in the logs of clients and any proxy in between. Outbound, the app's key ends up in the app's access log. The other forms avoid both.

Each shipped profile was checked against one release of its app. See [Shipped profiles](profiles.md#shipped-profiles) before you use one with another release.

## Secrets in files

`sigillite key new` writes each consumer key into a new file of mode 0600, in a directory no group or other user can write to. It prints only the key's digest. Nothing the gateway reads holds a consumer key. The app keys do sit in the gateway's key files, so give those files the same care as the apps' configuration. An app key must be printable ASCII without a space, `"` or `\`, so no key can break the header it is written into.

Every file the config names must be a regular file. The gateway opens them without waiting on a fifo, and refuses anything else. Errors about a key or digest file name the field at fault and do not quote the file (see [Secret files](configuration.md#secret-files)).

## Secrets in logs

Request lines carry no header values, no query values and no request or reply bodies. Query parameter names are logged only when they fit a short name grammar. The inbound `query` form's parameter is removed from the request before the gateway checks or forwards it. Every string field is also scrubbed of long letter and digit runs, which covers consumer keys, and of any piece of a loaded app key. [Scrubbing](operations.md#scrubbing-and-the-line-cap) gives the rules.
