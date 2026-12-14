# Profiles

The gateway has no knowledge of any particular app. Everything it knows about one comes from a profile, a JSON file that says how keys arrive from clients, how they go to the app, which paths are off limits, which routes exist and what their requests may look like. An instance loads profiles by path, and its upstreams refer to them by name (see [Configuration](configuration.md)).

The repository ships profiles for several apps, listed at the [end of this page](#shipped-profiles). You need to write or adapt one if your app has none, or if the shipped one was not checked against your release.

## A first example

This profile is for a made-up app. It is not one of the shipped profiles.

```json
{
  "name": "example-1.0",
  "path_case": "insensitive",
  "key_pattern": "[0-9a-f]{32}",
  "inbound": {"form": "header", "header": "X-Api-Key"},
  "refuse": {"headers": ["Authorization", "Cookie"], "query": ["apikey"]},
  "outbound": {"form": "header", "header": "X-Api-Key", "template": "{key}"},
  "deny": [
    "GET /api/v1/config/**",
    "GET /api/v1/item/*/download"
  ],
  "routes": {
    "status": {"method": "GET", "path": "/api/v1/status",
      "response": {"json_project": ["version"]}},
    "item": {"method": "GET", "path": "/api/v1/item/*"},
    "search": {"method": "GET", "path": "/api/v1/search",
      "query": {
        "term": {"re": "[a-z0-9 ]{1,64}", "required": true},
        "page": {"re": "[1-9][0-9]{0,2}", "required": false}
      },
      "response": {"json_project": ["[].id", "[].title"]}}
  }
}
```

Clients send their sigillite key in `X-Api-Key`, and the gateway sends the app's key to the app in the same header. A client that sends `Authorization` or `Cookie`, or an `apikey` query parameter, is refused. No grant can open anything under `/api/v1/config`. There are three routes, and a grant picks which of them a consumer may use.

## Top-level fields

| Field | Required | Meaning |
|---|---|---|
| `name` | yes | `[a-z0-9][a-z0-9.-]{0,63}`, shown in the gateway's `start` line. The shipped profiles use `<app>-<release>`. |
| `path_case` | yes | `sensitive` or `insensitive`. Sets how literal path segments compare, and should match how the app compares them. `insensitive` folds ASCII letters only. |
| `query_case` | no | The same choice for query parameter names. Defaults to `path_case`. |
| `key_pattern` | see meaning | A Go regular expression the app's key must match as a whole when its file loads. Required, unless `outbound` is `none`, which forbids it. |
| `auth_failure_statuses` | no | The app's statuses that mean it refused the key, as a list of `401`, `403` or both. Defaults to `[401]` and cannot be empty. Forbidden when `outbound` is `none`. |
| `upstream_failure` | no | `reply` (the default) or `close`. See [Upstream failures](#upstream-failures). |
| `inbound` | yes | How the client presents its key. |
| `outbound` | yes | How the app's key is sent. |
| `refuse` | yes | `{"headers": [...], "query": [...]}`. Both are lists and either may be empty. |
| `deny` | yes | One or more deny rules. |
| `routes` | yes | One or more routes. |

## How a request is checked

The checks run in a fixed order, and the first to fail decides the request. The order also decides the reason in the log line, so it helps when you read [the refusal reasons](operations.md#refusal-reasons).

1. The request head is read and checked against a strict HTTP/1.x grammar before Go's HTTP server sees it.
2. A listener refuses everything if its upstream was removed from the config or has no grants.
3. The method must be one the gateway knows: GET, HEAD, POST, PUT, DELETE, PATCH or OPTIONS.
4. A request carrying a header or query parameter from `refuse` is refused.
5. If no route of the profile takes a body, a request with a body is refused.
6. The key is read in the inbound form. Its SHA-256 digest is compared in constant time against every key of every grant on the upstream, including retired ones. In the `basic` form the user must then be the grant's `username`. The key must not be retired and the instance must not have expired.
7. If some route of the profile takes a body at the request's method and path, the body's framing is checked. Any other request must have no body.
8. The consumer's grant must hold a route with the request's method.
9. Every deny rule for that method is checked.
10. The grant's routes are tried in the grant's order. Only the first whose method and path match is used, and its query parameters are checked.
11. For a route with a body rule, the route's `max_bytes` is checked, then the body's `Content-Type`. Then the body is read and matched. If the match fails, the route's [answers](#answers) are tried.
12. The request is rebuilt and sent to the app. The reply is checked and, with a keep-list, trimmed.

The gateway builds the request to the app from scratch. It has the route's method and path, the rebuilt query, `Host` and the app's credential. The client's `Accept` is passed on if it sent exactly one, of printable ASCII and at most 256 bytes. Otherwise the app gets `application/json`. The gateway also sends `Accept-Encoding: identity`, `Connection: close` and, for a body, `Content-Type: application/json` and the body's `Content-Length`. Nothing else from the client's request is passed on.

## Keys in: the inbound form

The consumer key is always 64 lowercase hex characters. In every form, a credential header sent twice (or the query parameter given twice) is refused 400 `dup_auth`. A missing credential is refused 401 `no_token`, and one that does not fit the form's grammar is refused 401 `bad_token`.

| Form | Fields | What the client sends |
|---|---|---|
| `header` | `header`, optional `scheme` | `<header>: <key>`, or with a scheme `<header>: <scheme> <key>`. The scheme matches in any case, followed by exactly one space. |
| `scheme_params` | `header`, `scheme`, `param` | `<header>: <scheme> Name="value", Name="value"`. Names are ASCII letters and none may repeat in any case. Values are printable ASCII without `"` or `\`. Pairs are joined by a comma and one space, with nothing left over. Exactly one parameter, named `param` with the same case, holds the key. |
| `basic` | none | `Authorization: Basic <base64 of user:key>`, in canonical padded base64. The user must equal the grant's `username`, or the request is refused 401 `bad_username`. |
| `query` | `param` | The key as the value of the query parameter `param`, whose name matches in any case. |

`header` and `scheme` are HTTP tokens. The `param` of `scheme_params` is ASCII letters only, and the `param` of `query` is `[A-Za-z0-9_.-]+`. Some examples:

- `{"form": "header", "header": "Authorization", "scheme": "Bearer"}`
- `{"form": "scheme_params", "header": "Authorization", "scheme": "MediaBrowser", "param": "Token"}`
- `{"form": "query", "param": "apikey"}`

Only use the `query` form when a client has no other way to send its key. The key is then in the URL, and clients and proxies log URLs. The gateway removes the parameter before any rule sees the query and does not forward it. The gateway's log records only the parameter's name.

## Keys out: the outbound form

| Form | Fields | What the app receives |
|---|---|---|
| `header` | `header`, `template` | The header, with its value rendered from the template. |
| `query` | `param` | The key as the last query parameter, percent-encoded. |
| `none` | none | No credential. `key_pattern` and `auth_failure_statuses` must then be absent from the profile, and `key_file` and `previous_key_file` from the upstream. |

A template is printable ASCII. It has `{key}` exactly once and `{consumer}` any number of times, and they are replaced by the app's key and the consumer's id. Any other brace is an error. The header may not be one the gateway writes itself, and it may not be a hop-by-hop or framing header. That refuses `Host`, `Accept`, `Accept-Encoding`, `Connection`, `Content-Length`, `Content-Type`, `Keep-Alive`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade` and any `Proxy-` header.

`{"form": "header", "header": "Authorization", "template": "Bearer {key}"}` sends `Authorization: Bearer` and the app's key. The `query` form puts the app's key in the app's access logs, so prefer a header when the app takes one.

## Refused credential forms

The gateway drops every client header it does not use. `refuse` goes further. A request that carries one of the listed headers (with any value) or query parameters is refused 400 with the reason `credential_form:<name>`. List the places the app itself reads credentials from, so that a client sending the app's real key or a session cookie is turned away.

Names compare without ASCII case. Header names must be HTTP tokens and query names must be `[A-Za-z0-9_.-]+`, each listed once. `refuse.headers` may not list the inbound header, and `refuse.query` may not list the inbound query parameter.

## Deny rules

A deny rule is a method, one space and a path, like `GET /api/v1/config/**`. The method is one of GET, HEAD, POST, PUT, DELETE, PATCH and OPTIONS. Path segments are literals of `[A-Za-z0-9_-]+`, `*` for any one segment, or `**` as the last segment for zero or more segments. A rule has at most 16 segments, compares by `path_case` and may appear only once.

A rule only applies to requests with its method. Routes can only be GET or POST, and a method that none of the grant's routes use is refused first, so a rule for any other method never shows up in the log. Every rule for the request's method is checked before any route, and a match is refused 403 with the reason `deny:<rule>`. The profile does not load if a deny rule covers a route of the same method, meaning some path would match both. So a route you add later cannot open a path that a deny rule closes.

In the first example, `GET /api/v1/config/**` refuses `/api/v1/config` and everything below it. `GET /api/v1/item/*/download` refuses one subpath of items, while the `item` route still serves `/api/v1/item/<id>`.

## Routes

`routes` maps each route's name, `[a-z0-9-]{1,32}`, to an object:

| Field | Meaning |
|---|---|
| `method` | `GET`, or `POST` with a body rule. |
| `path` | Literal segments and `*`. Here `*` matches one segment of `[A-Za-z0-9-]{1,64}`, so no underscore. `**` is for deny rules only. |
| `query` | The [query parameters](#query-parameters) the route takes. Without it the route takes no query. It cannot be an empty object. |
| `response` | A [keep-list](#keep-lists) for the reply. |
| `body` | A [body rule](#request-bodies). |
| `answers` | [Replies the gateway gives itself](#answers). |

A grant's routes are tried in the order the grant lists them. The first whose method and path match decides the request, even if its query or body is then refused. If none match, the request is refused 403 `no_rule`. If none of the grant's routes use the request's method, it is refused 403 `method` before the deny rules run.

The gateway only accepts request paths made of segments of `[A-Za-z0-9_-]+`. Empty segments are not allowed, so there is no trailing slash and no bare `/`. Dots and percent signs are not allowed either. A path is at most 512 bytes and 16 segments. Any other path is refused at the head with 400 `syntax`, so you cannot route an app endpoint that has a dot in its path.

The path sent to the app uses the route's literal segments as the profile spells them, and the request's segments where the route has `*`. Under `insensitive`, a request for `/API/V1/STATUS` reaches the app as `/api/v1/status`.

A GET route with a body rule and a GET route without one may not overlap. If some path matches both, the profile does not load.

## Query parameters

A route's `query` maps each parameter name to `{"re": <pattern>, "required": <bool>}`, as in the first example's `search` route. A route without `query` refuses any query, even a bare `?`, with 403 `query`.

Names are `[A-Za-z0-9_.-]{1,64}`, at most 32 per route, and distinct under `query_case`. A name may not be one that `refuse.query` lists, or one that an inbound or outbound `query` form uses, in any case. A pattern is a Go regular expression of 1 to 256 bytes and at most 2048 nodes with its repetitions written out. It must compile by itself and is matched against the whole decoded value.

The query is split at `&`, and `;` is not a separator. Names compare as sent, without decoding, by `query_case`. Only declared values are decoded. `+` is a space and `%XX` is a byte. A `%` without two hex digits, invalid UTF-8 or a control character fails. The checks run in this order:

| Check | Status | Reason |
|---|---|---|
| An empty part, a part without `=`, or an empty name | 400 | `query_syntax` |
| A name sent twice | 400 | `query_dup` |
| A name the route does not declare | 403 | `query` |
| A value that does not decode | 400 | `query_encoding` |
| A value its pattern refuses | 403 | `query` |
| A required parameter missing | 403 | `query` |
| The rebuilt query longer than 512 bytes | 400 | `query_size` |

The app receives a rebuilt query. It has the declared parameters that were sent, sorted by name, each under the name the profile declares. Every byte of a value except `A-Z a-z 0-9 - . _ ~` is percent-encoded in upper-case hex. An app that turns `+` into a space after decoding would read an escaped `+` as a space. Keep `+` out of the patterns in a profile for such an app.

A `%` anywhere in a request's query is accepted only when some route of the profile declares a query. If no route does, a `%` in the request target is refused 400 `syntax`.

## Keep-lists

A route's `response` is `{"json_project": [<path>, ...]}`. Every 2xx reply of the route is projected through it, and only the listed paths reach the client. A path is a sequence of steps:

```
path = ( "[]" / name ) *( "[]" / "." name )    ; the last step is a name
name = 1*31( ALPHA / DIGIT / "_" / "-" )
```

`[]` takes every element of an array and a name takes one member of an object. So `version`, `data.version`, `[].id` and `items[].title` are all paths. A path has at most 8 steps. A keep-list holds 1 to 64 paths, and none may be listed twice. No path may be a step prefix of another. You cannot list `a` with `a.b`, since keeping `a` keeps `a.b`, but `a` with `ab` is fine. No two paths may need one value to be both an array and an object, like `a[].b` with `a.c`, or `[].a` with `b`. Names compare byte for byte, case included, and a reply's member names compare after unescaping.

The reply must carry `Content-Type: application/json` (any case, parameters allowed). It must also be one strict JSON document by the same rules as a [request body](#request-bodies), and each fault has a separate [reason](operations.md#refusal-reasons). Otherwise the reply is refused as an [upstream failure](#upstream-failures), which is 502 under the default mode. The output is compact. Arrays keep all their elements. Objects keep their listed members in the reply's order, each under the name its path spells. Kept values are copied whole and every scalar is unchanged, number text and string escapes included, so the output is never longer than the reply. If a path needs an array or an object and the value is another type, null included, the reply is refused the same way with the reason `projection_type`. A listed member that is absent is left out and the reply still goes through. It is logged with the reason `projection_missing:<paths>`, which names the member's path and every listed path below it, once per reply. The trimmed reply is sent as `application/json`.

## Request bodies

Only a route with a body rule takes a request body. A POST route must have one. A GET route may have a `json_shape` one, and then the app gets a GET with a body.

| Field | Meaning |
|---|---|
| `graphql_documents` or `json_shape` | Exactly one of the two matchers. |
| `max_bytes` | The largest body the route takes, 1 to 8192. Default 8192. |
| `retry` | Whether the request may be sent a second time with the other app key after the app refused the first (see [Keys](keys.md#changing-an-app-key)). Default `false`. |

A request to a body route must carry exactly one `Content-Length`, a plain decimal from 1 to 8192 with no sign, leading zero or whitespace. It may not carry `Transfer-Encoding` or `Expect`. A client waiting for `100 Continue` gets 417 at once. Any request that is not to a body route must have no body. There, a `Content-Length` other than a single `0`, or any `Transfer-Encoding`, is refused 400 `body`.

The body must have exactly one `Content-Type`, which is `application/json` in any case. It may be followed by `;` and `charset=utf-8` in any case, with spaces or tabs allowed around the `;`. Nothing may come after that. The body is read to its declared length within the same 5-second deadline as the head. It must be one strict JSON document in UTF-8, with no byte order mark, no lone surrogate escape, no NaN or Infinity, and nothing after it. No member name may repeat in an object, and names are compared after unescaping. Arrays and objects may nest at most 32 deep, with the outermost counted. The app receives a body the gateway encodes itself, and its strings have only the escapes JSON requires. `"` and `\` are written with a backslash. Control characters are written as `\b`, `\f`, `\n`, `\r` and `\t` or else `\u00xx` in lower-case hex, and every other character as itself. The client's bytes are not forwarded.

### graphql_documents

The matcher is `{"documents": [...]}`, a list of 1 to 64 distinct, non-empty GraphQL documents. The `stats` route in the [answers example](#answers) has one. The route takes a request that runs one of the documents. The body must be an object with one member, named `query` after unescaping, and its string value must equal one of the documents byte for byte after unescaping. Different whitespace, comments, aliases, a second operation, `operationName`, `variables` and `extensions` all make a different request and are refused. The app receives `{"query":<document>}` with no whitespace. Each document's forwarded body must fit within `max_bytes`.

A body that is not an object, or whose `query` is not a string, is refused 400 `body_type`. One with another member or no `query` is refused 403 `body_keys`. One whose query is none of the documents is refused 403 `body_document`.

### json_shape

A shape declares a JSON value, and the body must fit it. The app receives the gateway's encoding of the parsed value. It has no whitespace, object members in byte order of their unescaped names, integers in canonical decimal, and strings with only the escapes JSON requires. Every shape has a `type` and an optional `nullable`, which admits `null` when `true`.

| Type | Required fields | Optional fields | Rules |
|---|---|---|---|
| `object` | `members` | | `members` maps names to `{"shape": ..., "required": <bool>}`. Names compare byte for byte after unescaping. They are 1 to 128 bytes, at most 64 per object. A member the shape does not declare, or a required one missing, refuses the body. |
| `array` | `items`, `max_items` | `min_items` | `items` is the shape of every element. `max_items` is 1 to 4096 and `min_items` is 0 to `max_items`. |
| `string` | `max_bytes` | `min_bytes`, `enum`, `re` | Lengths count UTF-8 bytes after unescaping. `max_bytes` is 1 to 8192. `enum` is 1 to 64 distinct strings, each within the lengths and matching `re`. `re` has the same limits as a query pattern and must match the whole value. |
| `integer` | `min`, `max` | | 64-bit signed bounds written as canonical integers, with `min` at most `max`. A value must be a canonical integer, with no fraction, exponent or `-0`. |
| `boolean` | | | `true` or `false`. |

A shape nests at most 16 deep and holds at most 256 shapes in all. With nested objects the profile file's limit of 32 levels comes first. That allows 10 deep in a body rule (9 if the innermost shape has an `enum`) and 9 in an answer. Its shortest possible body, by the declared bounds, must fit within the route's `max_bytes`. The forwarded body is never longer than the body it came from, and matching it again gives the same body.

A body is refused 400 `body_type` for a value of the wrong JSON type, a `null` where the shape is not nullable, or a number that is not a canonical integer where an integer is wanted. An undeclared or missing member is refused 403 `body_keys`. A value outside its bounds is refused 403 `body_value`, and the bound can be a length, an enum, a pattern, a range or an item count. Members are checked before values, and values are checked in name order, so the reason does not depend on how the body is spelled.

## Answers

A route whose body rule is `json_shape` may list 1 to 8 answers. An answer is a reply the gateway gives itself to a body that the route's shape refuses. Use one for a client that expects a reply to requests the app should not see. When the route's shape refuses a body, the answers are tried in order. The first whose shape takes the body is used, and the client gets its status, content type and body. Nothing is sent to the app and no in-flight slot is used. So the answer is given even while the app is busy or down, under either `upstream_failure` mode. The log line has the decision `answer` and the reason `answer:<name>`.

A body the route's shape accepts is forwarded even when an answer would also take it. A refusal that comes before the shape is tried is not answered. Those are the size limit, the content type, a body cut short and a body that is not strict JSON.

| Field | Meaning |
|---|---|
| `name` | `[a-z0-9_]{1,24}`, unique in the route. |
| `when` | `{"json_shape": <shape>}`, a shape as above. Its shortest body must fit within the route's `max_bytes`. |
| `reply.status` | 200 to 203, or a 4xx status other than 401, 405, 407, 416 and 426. Those five need or call for a header an answer cannot send, and 204 is left out because every answer carries a `Content-Length`. |
| `reply.content_type` | Optional. A media type of at most 128 bytes. It is `type/subtype`, then any parameters. Each parameter comes after a `;`, with spaces or tabs allowed around it, and is written `token=token` or `token="quoted string"`. A quoted string holds no tab, and no parameter is empty. Without this field the reply has no `Content-Type`. |
| `reply.body` | A string of at most 4096 bytes, sent as written. When the media type is `application/json` or ends in `+json`, it must be one strict JSON document. |

This profile is also for a made-up app. It has a GraphQL route and a JSON route with one answer:

```json
{
  "name": "example-events-1.0",
  "path_case": "sensitive",
  "key_pattern": "[0-9a-f]{32}",
  "upstream_failure": "close",
  "inbound": {"form": "header", "header": "Authorization", "scheme": "Token"},
  "refuse": {"headers": ["Cookie"], "query": []},
  "outbound": {"form": "header", "header": "Authorization", "template": "Token {key}"},
  "deny": ["POST /api/admin/**"],
  "routes": {
    "stats": {"method": "POST", "path": "/api/graphql",
      "body": {"max_bytes": 512, "graphql_documents": {"documents": ["query { stats { total } }"]}}},
    "event": {"method": "POST", "path": "/api/events",
      "body": {"max_bytes": 2048, "json_shape": {"type": "object", "members": {
        "kind": {"required": true, "shape": {"type": "string", "max_bytes": 8, "enum": ["play", "stop"]}},
        "item": {"required": true, "shape": {"type": "integer", "min": 1, "max": 1000000}},
        "tags": {"required": false, "shape": {"type": "array", "max_items": 8,
          "items": {"type": "string", "max_bytes": 32, "re": "[a-z0-9-]+"}}},
        "note": {"required": false, "shape": {"type": "string", "max_bytes": 256, "nullable": true}}
      }}},
      "answers": [{"name": "ping",
        "when": {"json_shape": {"type": "object", "members": {
          "kind": {"required": true, "shape": {"type": "string", "max_bytes": 8, "enum": ["ping"]}}
        }}},
        "reply": {"status": 200, "content_type": "application/json", "body": "{\"ok\":true}"}}]
    }
  }
}
```

A body like `{"kind": "play", "item": 7}` is forwarded to the app as `{"item":7,"kind":"play"}`. The body `{"kind": "ping"}` fails the route's shape and fits the answer's, so it gets `{"ok":true}` from the gateway itself.

## Upstream failures

`upstream_failure` sets what a client sees when the app fails or the gateway is out of capacity. That covers an app that cannot be reached, a timeout, the app refusing its key (after any retry), a reply that is invalid or too large, a reply a keep-list refuses, and no free in-flight slot. With `reply`, the default, the client gets 502, 503 or 504 with a small JSON error body. With `close`, the connection is closed with nothing written, and the log line has status 0. A client that queues its requests and retries them on a transport error then sees the same thing it would see if it talked to the app directly while the app was down.

Refusals by the profile's rules are answered in both modes. So is a non-2xx status the app chose itself, other than 401 and 403. In both modes, a client that retries after a timeout can repeat a write that the app had already applied. The same can happen with no gateway in between.

## Shipped profiles

The repository's `profiles/` directory holds these profiles. Their routes admit what Homarr v2.13.1 calls, except Koito's, which admit what Navidrome 0.64.2's ListenBrainz agent calls. Each was checked against the app's source at the release shown. Before you use one with another release, check it against that release's API.

| File | Checked against | Routes | Client sends its key as |
|---|---|---|---|
| `bazarr.json` | Bazarr 1.6.0 | status, badges | `X-API-KEY` header |
| `jellyfin.json` | Jellyfin 12.2 | sessions, ping | `Authorization: MediaBrowser` with a `Token` parameter |
| `koito.json` | Koito 0.3.2 | submit, validate | `Authorization: Token <key>` |
| `lidarr.json` | Lidarr 3.1.0.4875 | api, status, calendar | `X-Api-Key` header |
| `prowlarr.json` | Prowlarr 2.6.5.5623 | api, status, indexer, indexerstatus | `X-Api-Key` header |
| `qbittorrent.json` | qBittorrent 5.2.3 | version, transfer, torrents | `Authorization: Bearer <key>` |
| `radarr.json` | Radarr 6.4.4.10685 | api, status, calendar, missing, queue | `X-Api-Key` header |
| `sonarr.json` | Sonarr 4.0.20.3014 | api, status, calendar, missing, queue | `X-Api-Key` header |

The Koito profile closes the connection on upstream failures. With its `now_playing` answer, the gateway replies to the client's now-playing submissions itself, so they cannot collide with the scrobbles Koito saves.
