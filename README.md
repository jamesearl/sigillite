# sigillite

sigillite is a small HTTP gateway that lets a client use a self-hosted app's API without holding the app's API key. The client gets a separate key that only works for a few named routes. Each request is checked against deny rules and that client's allowlist, rebuilt from scratch, and sent to the app with the app's real key.

Everything app-specific is data. A profile, one JSON file per app, says how keys travel, which paths are denied and which routes exist. The gateway holds no app names. It is one static binary and uses only Go's standard library.

It was built for dashboards like Homarr, which need read access to Sonarr, Radarr, qBittorrent, Jellyfin and similar apps. The API keys for those apps can do anything the app can. With sigillite in between, the dashboard's keys reach only what its widgets read.

![sigillite between Homarr and Sonarr](docs/dataflow.svg)

## Why use it

Many self-hosted apps have one API key that can do everything, and you can't narrow it. sigillite enforces the limits the app can't:

- Each client gets a separate key that only works for the routes its grant lists. The app's key stays in the gateway. You can rotate or revoke one client's key without touching the app or any other client. Every grant stops at the instance's expiry date.
- Deny rules cover an app's dangerous paths (settings, logs, backups, the lists that hold third-party credentials). They are checked before any route, so a route you add later still can't open them. A path that no route names is refused.
- Requests take a shape you declare. Each query parameter a route takes has a pattern and is required or optional. Any other parameter is refused, and the query is re-encoded canonically. A body is one of a fixed set of GraphQL documents, or JSON of a declared shape with no undeclared members and bounded strings, integers and array sizes. The app gets the gateway's re-encoding of it. Headers are rebuilt from scratch, so a client's cookies, other credentials and forwarded-for headers stay at the gateway.
- Replies can be trimmed to what the client needs, since a route can keep only named JSON paths. The shipped profiles use this to drop install paths, OS and auth details from the Servarr status reply, tracker passkeys from qBittorrent's torrent list, and qBittorrent's external IP addresses from its transfer info. An error reply from the app becomes a short error from the gateway, so stack traces and file paths stay behind. Replies are capped at 1 MiB.
- The gateway can answer requests of a declared shape without calling the app. The Koito profile answers its client's now-playing pings this way so that they can't collide with the scrobbles the app saves.
- The client presents its key in one form and the app gets its key in another. That can be a header in and a header with a different scheme out, or a key moved out of the URL.
- The app is shielded from load and malformed input. Requests in flight to the app are capped, and each exchange has a deadline. Each listener has a separate connection cap, optionally per client address. Malformed or ambiguous requests are refused before they reach the app.
- Every request with a known key gets one JSON log line that records which consumer and key asked for what, and what was decided and why. Lines for requests refused before a key has matched are capped per second on each listener. Secrets are scrubbed.

## The name

A nod to Malcador the Sigillite of Warhammer 40,000. *Sigillum* is Latin for seal, and a gateway that keeps each app's key and puts it only on the requests it allows is close enough to a keeper of seals.

## Status

Pre-1.0. The config format may change between minor versions. There has been no independent security review.

Both sides are plain HTTP, with no TLS. You need to run sigillite where the network between client, gateway and app is trusted, or put a TLS-terminating proxy in front of it.

## How a request is handled

Each upstream (one app) has a dedicated listener. A request on it goes through these steps, in order:

1. The head: read against a strict HTTP/1.x grammar before Go's HTTP server sees it. Anything off the grammar is refused with a fixed reply.
2. The key: read in the profile's inbound form, hashed with SHA-256 and compared in constant time against the digests of the upstream's grants. The instance stores only digests. Credential forms the profile refuses (a cookie, a key in the query) are refused outright.
3. The grant: the key's grant must be live. It can't be retired or past the instance's `expires`.
4. The method: one of the grant's routes must use it.
5. Deny rules: every deny rule the profile has for that method is checked before any route.
6. Routes: the grant's routes are matched in order, and only the first one whose method and path match is tried. Its declared query parameters are checked one by one against their patterns and re-encoded. A route with none takes no query. If the query check fails, later routes are not tried.
7. The body, for a route with a body rule: it has to be an exact GraphQL document or fit a JSON shape. The upstream gets the matcher's re-encoding of the body.

The request sent upstream is rebuilt from the route's method and path, the canonical query and a fixed header set (Host, the upstream credential, a sanitized Accept, `Accept-Encoding: identity`, `Connection: close`, and a body's Content-Type and Content-Length). Nothing else from the client's request is forwarded.

A 2xx reply comes back with its body. If the route has a keep-list (`json_project`), only the named JSON paths survive. A non-2xx reply becomes a 502 with a JSON error body from the gateway, or a closed connection for a 401 or 403 if the profile asks for that. The upstream's body isn't passed on. Every reply is HTTP/1.0 with `Connection: close`, one request per connection.

A refusal is a fixed status with a small JSON body (`{"error":"forbidden"}` and the like), and the reason goes in the log. An upstream failure (unreachable, timeout, a 401 or 403 for the app's key, an oversized or malformed reply) is a 502, 503 or 504. With the profile's `upstream_failure: close` it is a closed connection, so a client that retries on transport errors queues the request as it would for a down app.

## Build

You need Go 1.27 or later. The gateway builds for Linux only.

```sh
CGO_ENABLED=0 go build -trimpath -o sigillite ./cmd/sigillite
```

The Dockerfile copies a static binary into a scratch image and runs it as user 65534. The build context is a directory that holds only that binary:

```sh
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o build/sigillite ./cmd/sigillite
docker build -f Dockerfile -t sigillite build
```

The image runs `sigillite serve --config /etc/sigillite/config.json`. Every release from v0.4.1 on has a published image for amd64 and arm64, such as `ghcr.io/jamesearl/sigillite:v0.4.1`. [examples](examples) holds a Docker Compose file and Kubernetes manifests that use it.

## Quick start

This example fronts [Sonarr](https://sonarr.tv) for [Homarr](https://homarr.dev) with the shipped profile. Run it from the repo root with `sigillite` on your `PATH`. [Getting started](docs/getting-started.md) has the same steps in more detail.

1. Lay out the directories, copy the profile and make the consumer's key. The key goes into a new file of mode 0600 and is not printed. Stdout gets its SHA-256 digest and a `keys` entry for the grant. With `--config` the entry is numbered for the grant. Without it, the entry has placeholders for you to fill in.

   ```sh
   mkdir -p /etc/sigillite/profiles /etc/sigillite/keys /etc/sigillite/digests
   cp profiles/sonarr.json /etc/sigillite/profiles/
   mkdir -m 700 -p "$HOME/sigillite-keys"
   sigillite key new --out "$HOME/sigillite-keys/dashboard.sonarr.key" --consumer dashboard --upstream sonarr
   ```

   Write the first line, the digest, into `/etc/sigillite/digests/dashboard.sonarr.1.sha256`.

2. Put Sonarr's API key in `/etc/sigillite/keys/sonarr.key` and write the instance config to `/etc/sigillite/config.json`:

```json
{
  "listen_host": "0.0.0.0",
  "expires": "2031-01-01T00:00:00Z",
  "profiles": {
    "sonarr": "/etc/sigillite/profiles/sonarr.json"
  },
  "upstreams": [
    {
      "id": "sonarr",
      "profile": "sonarr",
      "listen_port": 8989,
      "target": {"host": "sonarr.internal", "port": 8989},
      "key_file": "/etc/sigillite/keys/sonarr.key",
      "grants": [
        {
          "consumer": "dashboard",
          "digest_file": "/etc/sigillite/digests/dashboard.sonarr.1.sha256",
          "routes": ["api", "status", "calendar", "missing", "queue"]
        }
      ]
    }
  ]
}
```

3. Check it without serving. A fault prints one JSON line on stderr and exits 2:

   ```sh
   sigillite check --config /etc/sigillite/config.json
   ```

4. Serve it:

   ```sh
   sigillite serve --config /etc/sigillite/config.json
   ```

5. Point Homarr's Sonarr integration at the gateway's port 8989. Use the consumer key (the contents of `dashboard.sonarr.key`) as its API key.

## Profiles

`profiles/` holds profiles for these releases. Their routes admit what Homarr v2.13.1 calls, except for Koito's, which admit what Navidrome 0.64.2's ListenBrainz agent calls. Each one was checked against the app's source at that release. Before you use one with another release, check that release's API against it.

| File | Checked against | Routes |
|---|---|---|
| `bazarr.json` | Bazarr 1.6.0 | status, badges |
| `jellyfin.json` | Jellyfin 12.2 | sessions, ping |
| `koito.json` | Koito 0.3.2 | submit, validate |
| `lidarr.json` | Lidarr 3.1.0.4875 | api, status, calendar |
| `prowlarr.json` | Prowlarr 2.6.5.5623 | api, status, indexer, indexerstatus |
| `qbittorrent.json` | qBittorrent 5.2.3 | version, transfer, torrents |
| `radarr.json` | Radarr 6.4.4.10685 | api, status, calendar, missing, queue |
| `sonarr.json` | Sonarr 4.0.20.3014 | api, status, calendar, missing, queue |

See [Profiles](docs/profiles.md) for the profile format.

## Docs

- [Getting started](docs/getting-started.md): build it, make a key, write a config, serve it
- [Configuration](docs/configuration.md): every field of the instance config, secret files, connection caps
- [Profiles](docs/profiles.md): the profile format, how a request is checked, the shipped profiles
- [Keys](docs/keys.md): making, rotating and revoking consumer keys, changing the app's key
- [Operations](docs/operations.md): reload, logs, refusal reasons, limits, containers and Kubernetes
- [Security](docs/security.md): what the gateway protects against and what it leaves to you

## License

GNU Affero General Public License, version 3 or (at your option) any later version (AGPL-3.0-or-later). See [LICENSE](LICENSE).
