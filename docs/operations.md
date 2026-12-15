# Operations

## Reload

Every 2 seconds while it serves, the gateway polls the config, its profiles and every key and digest file the config names. It compares file contents and ignores modification times. When anything differs, it loads the whole config again. The new set of files is applied only when two polls in a row read the same bytes and the set validates, so a file caught halfway through being written is not applied. An invalid set is logged once, as a `reload_error` line with the error and `"kept":"last_good"`. The gateway keeps serving the last config that loaded.

A request is judged by the config that was current when the blank line ending its head arrived. It finishes on that config even if a reload lands meanwhile.

Listeners are bound when the process starts, so a reload does not open, move or close them. Everything else is applied at once. You need to restart after these changes:

| Change | Until the next restart | Listed in `restart_needed` as |
|---|---|---|
| An upstream added | Not served. | `added:<id>` |
| An upstream's `listen_port` changed | Served on its old port, with its new config. | `moved:<id>` |
| An upstream removed | Its listener refuses every request with a 401 `upstream_removed`. | `removed:<id>` |
| `listen_host` changed | Listeners stay on the old address. | `listen_host` |

Renaming an upstream counts as removing one and adding another. The `reload_ok` line lists what still needs a restart in `restart_needed`. It also has the counts and labels of the loaded config: `upstreams`, `grants`, `keys`, `labels`, `retired` and `previous_upstream_keys`.

To see this before you apply a change, give `check` the config the process started with:

```sh
sigillite check --config /etc/sigillite/config.new.json --running /etc/sigillite/config.json
```

Only the listeners of the `--running` config are read, so it does not matter if its other files have changed or gone. The `config_ok` line then has `restart_needed`, exactly as a reload of the new config would report it. Going from the config in [Getting started](getting-started.md) to the two-upstream one in [Configuration](configuration.md) reports `"restart_needed":["added:qbittorrent"]`. A fault in what `check` reads from the `--running` file is a `config_error` too, with exit code 2 and an error that starts with `running config: `. Without `--running`, `check` cannot see what the process holds and says so in a `listeners` field.

## Starting and stopping

`serve` loads the config, binds one listener per upstream on `listen_host` and logs a `start` line for each. On SIGTERM or SIGINT it stops accepting connections and waits for the open ones to finish. It then logs a `stop` line with the number still open, and exits. The longest it waits is twice the 5-second client timeout, plus the longest `timeout_s` of any upstream, plus one second.

| Exit code | Meaning |
|---|---|
| 0 | Stopped by SIGTERM or SIGINT. |
| 1 | A listener could not be bound at start (`listen_error` on stderr), or a listener's accept failed for 30 seconds in a row (`listener_failed`). |
| 2 | Bad arguments, or the config did not load (`config_error` on stderr). |

A failed accept is retried after 5 ms. The wait doubles each time, up to 1 second, and each retry logs an `accept_error` line. Once the waits since the listener's last accepted connection add up to 30 seconds, the listener stops and logs `listener_failed`. The process then shuts down as it does on a signal and exits 1, so a supervisor can restart it.

## Logs

The gateway writes one JSON object per line on stdout. The command's startup errors (`config_error`, `listen_error`) go to stderr, and so do the `key_written` and `key_error` lines of `key new`.

### Request lines

Every request gets one line, within the [cap on keyless lines](#scrubbing-and-the-line-cap). Request lines are the ones without an `event` field:

```
{"ts":"2030-06-01T12:00:00.000Z","upstream":"sonarr","consumer":"dashboard","key":"dashboard/sonarr#1","method":"GET","path":"/api/v3/system/status","query_keys":[],"decision":"allow","reason":null,"status":200,"upstream_status":200,"upstream_key":"current","upstream_retry":null,"bytes":25,"ms":14.2}
```

| Field | Value |
|---|---|
| `ts` | UTC time, to the millisecond. |
| `upstream` | The id of the upstream whose listener took the request. |
| `consumer` | The consumer, once a key has matched; `null` before that. |
| `key` | The matched key's label; `null` before a key has matched. |
| `method` | The request method; `null` when no method of 1 to 16 capital letters could be read. |
| `path` | The request path, without the query. Empty when the request line never arrived in full. |
| `query_keys` | The names of the query parameters as sent, with the values left out; `null` when the request line did not parse, or when the request was refused or cut off before the whole head arrived. A name is shown only when it matches `[A-Za-z][A-Za-z0-9_]{0,30}` and holds no piece of an app key. Any other name is `<redacted>`. |
| `decision` | `allow`, `deny`, `answer` or `error`, explained below the table. |
| `reason` | Why the request ended as it did; `null` for a plain allowed request. |
| `status` | The status sent to the client; `null` when no reply was written, and `0` when the connection was closed under `upstream_failure: close`. |
| `upstream_status` | The app's status, when one was read and matters; `null` otherwise. |
| `upstream_key` | `current` or `previous`, for the app key the gateway used last, even if the app could not be reached; `null` when the request was never forwarded or the profile sends no key. |
| `upstream_retry` | The app key refused before `upstream_key`, when the request was retried; `null` otherwise. |
| `bytes` | Bytes of the reply body the client acknowledged. |
| `ms` | Milliseconds from the connection's start, with one decimal. |

The decision follows from the status. It is `allow` for a 2xx, `deny` for 400, 401, 403, 417, 431 and 501, and `error` for anything else. That includes a 502, 503 or 504, a closed connection and no reply at all. A reply the gateway gave from a route's [answers](profiles.md#answers) is always `answer`, for any status.

### Refusal reasons

These reasons appear in `reason`. They are listed roughly in the order the checks run (see [How a request is checked](profiles.md#how-a-request-is-checked)). "None" in the status column means the connection was closed without a reply. Every refusal with a status has a small JSON body, except the reply to a HEAD request. It is `{"error":"bad_request"}` for 400, 417 and 431. The error is `unauthorized` for 401, `forbidden` for 403 and 501, `bad_gateway` for 502, `busy` for 503 and `timeout` for 504.

| Reason | Status | Meaning |
|---|---|---|
| `quiet_close` | none | The client closed the connection before sending anything, as a TCP probe does. |
| `first_byte_timeout` | none | Nothing arrived within 1 second of connecting. |
| `client_timeout` | none | The head was not complete 5 seconds after connecting. |
| `client_closed` | none | The connection failed partway through the head. |
| `syntax` | 400 | The head does not fit the grammar, or the connection ended inside it. |
| `headers_too_large` | 431 | The head is over 8192 bytes, or has more than 100 lines after the request line. The blank line that ends the head counts. |
| `host` | 400 | `Host` is missing from an HTTP/1.1 request, is sent twice, or holds a character that is not allowed. |
| `expect` | 417 | An `Expect` other than `100-continue`, or any `Expect` on a request to a body route. |
| `upstream_removed` | 401 | The listener's upstream has been removed from the config. |
| `no_grants` | 401 | The upstream has no grants. |
| `method` | 501 | A method other than GET, HEAD, POST, PUT, DELETE, PATCH and OPTIONS. |
| `credential_form:<name>` | 400 | The request carries a header or query parameter the profile's `refuse` lists. |
| `body` | 400 | A body on a request that takes none. On any request, before the key is read: a `Content-Length` that is not a number below 2^63, two that differ, or, under HTTP/1.1, a `Transfer-Encoding` other than a single `chunked` or one sent with a `Trailer` field. |
| `dup_auth` | 400 | The credential was sent twice. |
| `no_token` | 401 | No credential in the inbound form. |
| `bad_token` | 401 | A credential that does not fit the inbound form's grammar. |
| `unknown_token` | 401 | No key on this upstream has the presented key's digest. |
| `bad_username` | 401 | The basic form's user is not the grant's `username`. |
| `retired` | 401 | The key is marked retired. |
| `expired` | 401 | The instance's `expires` time has passed. |
| `body_framing` | 400 | The same `Content-Length` sent more than once, `Transfer-Encoding: chunked`, or any `Transfer-Encoding` under HTTP/1.0, on a request to a body route. |
| `body_length` | 400 | `Content-Length` is missing or zero, or has a leading zero or trailing whitespace. |
| `body_too_large` | 400 | `Content-Length` is over 8192, or, once the route is known, over its `max_bytes`. |
| `method` | 403 | None of the grant's routes uses the request's method. |
| `deny:<rule>` | 403 | The deny rule, as written in the profile, matched. |
| `query` | 403 | A query on a route that takes none, an undeclared parameter, a value its pattern refuses, or a required parameter missing. |
| `query_syntax` | 400 | An empty query part, a part without `=`, or an empty name. |
| `query_dup` | 400 | A parameter sent twice. |
| `query_encoding` | 400 | A value that does not decode. |
| `query_size` | 400 | The rebuilt query is over 512 bytes. |
| `no_rule` | 403 | No route of the grant matches the method and path. |
| `body_content_type` | 400 | The body's `Content-Type` is not `application/json`. |
| `body_short` | 400 | The connection ended before the declared length arrived. |
| `body_timeout` | none | The declared length had not arrived 5 seconds after connecting. |
| `body_syntax`, `body_bom`, `body_utf8`, `body_surrogate`, `body_non_finite`, `body_trailing_data`, `body_depth`, `body_duplicate_key` | 400 | The body is not one strict JSON document. The suffix names the fault. |
| `body_type` | 400 | A value of the wrong JSON type for the route's body rule. |
| `body_keys` | 403 | A member is missing or not declared. |
| `body_document` | 403 | The GraphQL query is not one of the route's documents. |
| `body_value` | 403 | A value outside its shape's bounds. |
| `busy` | 503 | The upstream already has `in_flight` requests out. |
| `upstream_timeout` | 504 | The exchange with the app took longer than `timeout_s`. |
| `upstream_error` | 502 | The connection to the app failed, or its reply was malformed. |
| `upstream_auth` | 502 | The app answered 401 or 403. |
| `upstream_encoding` | 502 | A 2xx reply in a content coding other than identity. |
| `upstream_too_large` | 502 | The reply's body is over 1 MiB. |
| `upstream_status` | 502 | The app answered another non-2xx status. |
| `projection_content_type` | 502 | The route has a keep-list and the reply is not `application/json`. |
| `projection_syntax`, `projection_bom`, `projection_utf8`, `projection_surrogate`, `projection_non_finite`, `projection_trailing_data`, `projection_depth`, `projection_duplicate_key` | 502 | The reply is not one strict JSON document. |
| `projection_type` | 502 | A value of the wrong type where a keep-list path needs an array or an object. |

Under `upstream_failure: close`, the reasons from `busy` to `projection_type` close the connection with status 0. The exception is `upstream_status`, which is always answered with a 502.

A request that went through has the reason `null`, or `projection_missing:<paths>` when paths of the route's keep-list were absent from the reply. A reply from an answer has `answer:<name>`. If the client did not take the whole reply, the reason of an allowed or answered request becomes `client_write_timeout` (not acknowledged within 5 seconds) or `client_write_error`. A refusal keeps the reason it had.

### Other lines

Every other line has `ts` and an `event` field that names it.

| Event | Fields | Written when |
|---|---|---|
| `start` | `upstream`, `listen`, `target`, `profile`, `max_connections`, `consumers`, `expired`, `deny_rules`, `granted_routes`, `keys`, `retired`, `upstream_keys` | Once per upstream as `serve` starts. `expired` lists the consumers when the instance has already expired. `keys` and `retired` hold labels, and `upstream_keys` counts the app keys. |
| `stop` | `open` | At shutdown, with the number of connections still open. |
| `reload_ok` | See [Reload](#reload). | A changed config was applied. |
| `reload_error` | `error`, `kept` | A changed config did not load. Written once per set of files. |
| `connection_refused`, `peer_refused` | `upstream`, `peer`, `refused` | A connection was closed unread because it was over the listener's cap or its address's share. `refused` counts these refusals so far. |
| `log_suppressed` | `upstream`, `suppressed`, `reasons` | Lines were held back by the cap below. They are counted by reason. |
| `accept_error` | `upstream`, `error`, `retry_ms` | Accepting a connection failed. |
| `listener_failed` | `upstream`, `error` | A listener stopped. |
| `server_error` | `message` | Go's HTTP server reported an error. |
| `handler_error` | `upstream`, `error`, `peer` | Handling a request failed unexpectedly. |
| `config_ok` | `upstreams`, `grants`, `keys`, `labels`, `retired`, `previous_upstream_keys`, `expires`, then `listeners` or `restart_needed` | `check` passed (stdout). |
| `config_error` | `error` | The config did not load (stderr). |
| `listen_error` | `error` | A listener could not be bound (stderr). |
| `key_written` | `out` | `key new` wrote the key file at the path `out` (stderr). |
| `key_error` | `error` | `key new` refused or failed (stderr). |

### Scrubbing and the line cap

Every string in every line is scrubbed before it is written. Runs of 32 or more ASCII letters and digits become `<redacted>`, which covers consumer keys (64 characters). In the lines `serve` writes to stdout, any 8-byte piece of any app key the process has loaded since it started is redacted the same way. Lines on stderr and the output of `check` do not get that second rule, and none of them quotes a key file. Bytes outside printable ASCII, and the backslash, are written as `\xNN`, so no field can break the line. Each string is cut at 256 bytes. Upstream and consumer ids are at most 24 characters, so the 32-character rule never redacts a key label.

A client without a valid key can cause lines for refused connections, quiet closes and requests refused before a consumer is known. These lines are capped at 20 per second on each listener, with all reasons counted together. The rest of that second's lines are counted by reason into one `log_suppressed` line. Lines for requests with a known consumer are always written.

## Limits and timeouts

You cannot configure any of these unless the table says so.

| What | Limit |
|---|---|
| Wait for a connection's first byte | 1 second from connecting. |
| Request head, and any request body | Complete within 5 seconds of connecting. |
| Writing a reply | Acknowledged by the client within 5 seconds of starting the write. Past that, the connection is reset. |
| Exchange with the app | `timeout_s`, default 5 seconds, 0.001 to 300. |
| Requests to the app at once | `in_flight`, default 8, 1 to 1024. |
| Client connections | `max_connections`, default 16 for the process, 1 to 4096. |
| Request head | 8192 bytes, at most 100 lines after the request line, blank line included. |
| Request path | 512 bytes, 16 segments. |
| Request query | 512 bytes as sent, and 512 bytes rebuilt. |
| Request body | 8192 bytes, or a route's lower `max_bytes`. |
| Reply from the app | 1 MiB of body, and a head of at most 64 KiB and 100 lines after the status line, blank line included. At most ten `100 Continue` replies can come before it. In a chunked reply, the chunk-size lines, the line break after each chunk and the trailers share 64 KiB, and the trailers take at most 100 lines, blank line included. A reply over any of these except the body limit is an `upstream_error`. On a route without a keep-list, a `Content-Type` that is empty, over 128 bytes or not printable ASCII is dropped. |
| Config, profile and secret files | 1 MiB each. |
| Log lines without a known consumer | 20 per second per listener. |
| Config polling | Every 2 seconds. |

Each connection carries one request. Replies are HTTP/1.0 with `Connection: close` and `Cache-Control: no-store`.

## Containers and Kubernetes

Every release from v0.4.1 on has an image at `ghcr.io/jamesearl/sigillite`, tagged with the release's version. You can also [build one yourself](getting-started.md#build-the-container-image). The image runs as user and group 65534 and starts `serve --config /etc/sigillite/config.json`. Mount the config and the files it names at the paths the config uses, and make them readable by that user. Publish each upstream's `listen_port` too:

```sh
docker run -d --name sigillite -p 8989:8989 \
  -v /etc/sigillite:/etc/sigillite:ro ghcr.io/jamesearl/sigillite:v0.4.1
```

`listen_host` must be an address inside the container. `0.0.0.0` binds every IPv4 interface the container has.

There is no health endpoint. Every request on a listener needs a key. A TCP connection probe works, and each probe is logged as a `quiet_close`, within the cap on keyless lines.

Both examples below limit the container to 128 MiB of memory and set `GOMEMLIMIT` to 80 MiB. The limit also counts memory the Go runtime does not manage, such as socket buffers.

### Docker Compose

[examples/compose](https://github.com/jamesearl/sigillite/tree/master/examples/compose) runs the gateway in front of Sonarr. Its `instance/` directory is mounted at `/etc/sigillite` and holds only the config. From the repository's root, copy the example and add the Sonarr profile:

```sh
cp -r examples/compose "$HOME/sigillite-compose"
cp profiles/sonarr.json "$HOME/sigillite-compose/instance/"
cd "$HOME/sigillite-compose"
```

In `instance/config.json`, set `target.host` to the address of the machine Sonarr runs on. `localhost` there is the gateway's own container. Sonarr's service name works only once the gateway is on Sonarr's Docker network, which you add under `networks` in `compose.yaml`. Put Sonarr's API key in `instance/sonarr.key` and make it readable by group 65534, which the image runs as:

```sh
sudo chgrp 65534 instance/sonarr.key
chmod 640 instance/sonarr.key
```

Make the dashboard's key with the same image, check the config, then start the gateway:

```sh
mkdir -m 700 client-keys
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD/client-keys:/keys" \
  ghcr.io/jamesearl/sigillite:v0.4.1 key new --out /keys/dashboard.sonarr.key \
  --consumer dashboard --upstream sonarr \
  | sed -n 1p > instance/dashboard.sonarr.1.sha256
docker compose run --rm sigillite check --config /etc/sigillite/config.json
docker compose up -d
```

Point the dashboard at port 8989 of this machine. Its API key is the contents of `client-keys/dashboard.sonarr.key`. If Sonarr already publishes port 8989 on the same machine, change the first number under `ports` in `compose.yaml` and use that port. With no address before that number, Docker publishes the port on every address of the machine, past the host firewall's rules. To publish it on one address only, write it as `192.0.2.10:8989:8989`, with the machine's own address in place of `192.0.2.10`.

### Kubernetes

[examples/kubernetes](https://github.com/jamesearl/sigillite/tree/master/examples/kubernetes) has plain manifests for the same setup: a ConfigMap, a Secret, a Deployment, a Service and a NetworkPolicy. They use only standard Kubernetes APIs. From the repository's root, copy them out of it first, so the Secret you fill in is never inside the repository:

```sh
cp -r examples/kubernetes "$HOME/sigillite-kubernetes"
cd "$HOME/sigillite-kubernetes"
```

Then edit three of them:

- `configmap.yaml`: set `target.host` to Sonarr's Service, such as `sonarr.apps` for one in the namespace `apps`.
- `secret.yaml`: fill in Sonarr's API key and the digest of a key for the dashboard, which is the first line [`sigillite key new`](keys.md#making-a-key) prints. The gateway does not start until both placeholders are replaced. Keep the filled-in file out of version control.
- `networkpolicy.yaml`: set the namespace and labels of your client's pods. The policy only works if the cluster's network plugin enforces it.

The manifests do not set a namespace, so give one when you apply them:

```sh
kubectl create namespace sigillite
kubectl apply -n sigillite -f .
```

The Deployment mounts the whole ConfigMap and the whole Secret as one projected volume at `/etc/sigillite`, with one file per key. A key you add to either, such as a second digest file during a [rotation](keys.md#rotating-a-consumer-key), appears without a change to the Deployment. Kubernetes updates the volume by writing every file into a new directory and switching a `..data` symlink to it. The gateway compares contents, so it picks the update up like any other edit. You only need to restart the pod for the changes in the [Reload](#reload) table. If a listener stops for good, the process exits 1 so that the pod is restarted.
