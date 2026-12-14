# Configuration

An instance is one JSON file. You pass it to `serve` and `check` with `--config`. It names the profiles it uses, the upstreams (one per app) and the consumers allowed to use each upstream. Profiles are separate files, described in [Profiles](profiles.md).

This instance fronts two apps. The tables below refer to it.

```json
{
  "listen_host": "0.0.0.0",
  "expires": "2031-01-01T00:00:00Z",
  "max_connections": 32,
  "profiles": {
    "sonarr": "/etc/sigillite/profiles/sonarr.json",
    "qbittorrent": "/etc/sigillite/profiles/qbittorrent.json"
  },
  "upstreams": [
    {
      "id": "sonarr",
      "profile": "sonarr",
      "listen_port": 8989,
      "target": {"host": "sonarr.internal", "port": 8989},
      "timeout_s": 10,
      "key_file": "/etc/sigillite/keys/sonarr.key",
      "grants": [
        {
          "consumer": "dashboard",
          "routes": ["api", "status", "calendar", "missing", "queue"],
          "keys": [
            {"n": 1, "digest_file": "/etc/sigillite/digests/dashboard.sonarr.1.sha256", "retired": true},
            {"n": 2, "digest_file": "/etc/sigillite/digests/dashboard.sonarr.2.sha256"}
          ]
        },
        {
          "consumer": "phone",
          "routes": ["status", "queue"],
          "digest_file": "/etc/sigillite/digests/phone.sonarr.1.sha256"
        }
      ]
    },
    {
      "id": "qbittorrent",
      "profile": "qbittorrent",
      "listen_port": 8080,
      "target": {"host": "qbittorrent.internal", "port": 8080},
      "in_flight": 4,
      "max_connections": 8,
      "max_connections_per_peer": 4,
      "key_file": "/etc/sigillite/keys/qbittorrent.key",
      "previous_key_file": "/etc/sigillite/keys/qbittorrent.previous.key",
      "grants": [
        {
          "consumer": "dashboard",
          "routes": ["version", "transfer", "torrents"],
          "digest_file": "/etc/sigillite/digests/dashboard.qbittorrent.1.sha256"
        }
      ]
    }
  ]
}
```

## Top level

| Field | Type | Default | Meaning |
|---|---|---|---|
| `listen_host` | string, required | | The IPv4 address every listener binds, in dotted decimal, such as `0.0.0.0` or `127.0.0.1`. IPv6 addresses are not accepted. |
| `expires` | string, required | | UTC time written `YYYY-MM-DDTHH:MM:SSZ`, optionally with 1 to 6 digits of fractional seconds before the `Z`. Every key in the instance stops working at this time, and a request with an otherwise valid key gets 401 `expired`. |
| `max_connections` | integer | 16 | 1 to 4096. How many client connections the whole process holds at once, shared between the listeners (see [Connection caps](#connection-caps)). A reload that removes an upstream leaves its listener open with its old cap, so the process can hold more until it restarts. |
| `profiles` | object, required | | At least one entry. Each name, `[a-z0-9-]{1,32}`, maps to the absolute path of a profile file. Every profile listed is loaded and checked, even if no upstream uses it. |
| `upstreams` | list, required | | At least one upstream. |

## Upstreams

| Field | Type | Default | Meaning |
|---|---|---|---|
| `id` | string, required | | `[a-z0-9-]{1,24}`, unique in the instance. It names the upstream in log lines and key labels. |
| `profile` | string, required | | A name from `profiles`. |
| `listen_port` | integer, required | | 1 to 65535, unique in the instance. The port of the upstream's listener. |
| `target` | object, required | | `{"host": ..., "port": ...}`, where the app answers. `host` is a lowercase host name or IPv4 address (labels of `a-z`, `0-9` and inner hyphens, at most 253 characters). `port` is 1 to 65535. |
| `host_header` | string | `<host>:<port>` | The `Host` header sent to the app. Write it as `host` or `host:port`, with the same grammar as `target`. |
| `in_flight` | integer | 8 | 1 to 1024. How many requests are sent to the app at once. A request over this limit gets 503 `busy`, or its connection is closed if the profile's `upstream_failure` is `close`. |
| `timeout_s` | number | 5 | 0.001 to 300 seconds, written as a plain decimal with at most 9 decimal places. One deadline covers the connect, the request and the whole reply. |
| `max_connections` | integer | a share | 1 to 4096. The connection cap for this listener. |
| `max_connections_per_peer` | integer | off | 1 to the listener's cap. How many of the listener's connections one client IP address can hold at once. |
| `key_file` | string | | Absolute path of the app's API key. Required unless the profile's outbound form is `none`. In that case it must be absent. |
| `previous_key_file` | string | | Absolute path of the key being replaced while you change the app's key (see [Keys](keys.md#changing-an-app-key)). It must hold a different key from `key_file`. It must be absent when the profile sends no key. |
| `grants` | list, required | | The consumers of this upstream. The list can be empty. An upstream with no grants refuses every request with 401 `no_grants`. |

## Grants

A grant gives one consumer a list of routes on one upstream.

| Field | Type | Meaning |
|---|---|---|
| `consumer` | string, required | `[a-z0-9-]{1,24}`. A consumer has at most one grant per upstream and can have grants on several upstreams. |
| `routes` | list, required | One or more route names from the upstream's profile, each listed once. The order matters. The first route whose method and path match a request decides it. |
| `digest_file` | string | Absolute path of the digest of the grant's only key, which is numbered 1. |
| `keys` | list | One or two numbered key entries. A grant needs this form to hold two keys at once, such as during a rotation. |
| `username` | string | Required when the profile's inbound form is `basic`, and refused otherwise. 1 to 64 bytes of printable ASCII without `:`. |

A grant has exactly one of `digest_file` and `keys`. A key entry has these fields:

| Field | Type | Meaning |
|---|---|---|
| `n` | integer, required | 1 to 9999. It must differ from the grant's other entry. |
| `digest_file` | string, required | Absolute path of the key's digest file. |
| `retired` | boolean | `true` refuses the key with 401 `retired`. Default `false`. |

Log lines name a key by its label, such as `dashboard/sonarr#2`. The [Keys](keys.md) page covers how to make, replace and revoke keys.

## Secret files

An upstream key file holds the app's key, optionally followed by one newline. The key must be 16 to 4096 bytes, and the whole key must match the profile's `key_pattern`. It must also be printable ASCII with no space, `"` or `\`.

A digest file holds 64 lowercase hex characters, optionally followed by one newline. This is the SHA-256 digest of a [consumer key](keys.md#consumer-keys-and-digests). Every key in the instance must have a different digest, across all upstreams and grants.

The config and every file it names must be regular files of at most 1 MiB. A fifo, device or directory is an error. A config that names a missing file does not load. This matters when you are [revoking a key](keys.md#revoking-a-key).

When a secret file is at fault, the error names the field and says `unreadable` or `malformed`. It does not show the file's contents.

## Connection caps

The instance's `max_connections` is shared between the listeners. A listener that sets `max_connections` takes that many. The caps you set cannot add up to more than the instance's total. Listeners without a cap split what is left into equal shares, rounded down, and that share must be at least 1. In the example, qBittorrent takes 8 of the 32 connections and Sonarr gets the other 24. Since the caps cannot add up to more than the total, a client that fills one listener takes no connections from another.

`max_connections_per_peer` limits what one client address can hold on a listener. If you set it, a client that holds connections open without a key cannot fill the listener's share by itself. Clients behind one address (a NAT, a proxy) do share the allowance. A connection over either cap is closed unread and logged as `connection_refused` or `peer_refused`.

## JSON rules

The config and the profiles are read strictly. Each file must be a single JSON document in UTF-8, with no byte order mark and nothing after the document. A member name cannot repeat within an object, and a value cannot be nested more than 32 levels below the top-level one. A `\u` escape of a lone surrogate is refused. Every member must be one the format knows, and every required member must be present. Integers in the instance config are written plainly, with no sign, fraction, exponent or leading zero.

Most of the instance can change while the gateway runs. [Reload](operations.md#reload) lists the few changes that need a restart.
