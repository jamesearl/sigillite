# Getting started

This page puts sigillite in front of one app, Sonarr, using the profile that ships in the repository's `profiles/` directory. The steps are the same for any app that has a profile. The [shipped profiles](profiles.md#shipped-profiles) are listed on the profiles page.

## Build the binary

You need Go 1.27 or later. sigillite uses only the standard library, so a build fetches nothing. It builds for Linux only, because the gateway uses a Linux socket call to wait for the client to acknowledge each reply. Clone the repository and build from its root:

```sh
git clone https://github.com/jamesearl/sigillite
cd sigillite
CGO_ENABLED=0 go build -trimpath -o sigillite ./cmd/sigillite
```

The rest of this page runs the binary as `sigillite`, so put it on your `PATH`. Run the `cp` and `docker` commands from the repository's root.

## Build the container image

Every release from v0.4.1 on has a published image for amd64 and arm64, such as `ghcr.io/jamesearl/sigillite:v0.4.1`. You only need this section to build your own.

The Dockerfile copies a static binary into an empty `scratch` image and runs it as user and group 65534. The build context is a directory that holds only that binary:

```sh
mkdir -p build
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o build/sigillite ./cmd/sigillite
docker build -f Dockerfile -t sigillite build
```

The image runs `sigillite serve --config /etc/sigillite/config.json` by default. See [Operations](operations.md#containers-and-kubernetes) for how to run it.

## Lay out the files

The examples on these pages use this layout. Only the config's location is given on the command line. Every path inside the config must be absolute.

| File | Holds |
|---|---|
| `/etc/sigillite/config.json` | the instance config |
| `/etc/sigillite/profiles/sonarr.json` | the Sonarr profile, copied from the repository |
| `/etc/sigillite/keys/sonarr.key` | Sonarr's API key |
| `/etc/sigillite/digests/dashboard.sonarr.1.sha256` | the digest of the key the dashboard will use |

```sh
mkdir -p /etc/sigillite/profiles /etc/sigillite/keys /etc/sigillite/digests
cp profiles/sonarr.json /etc/sigillite/profiles/
```

Write Sonarr's API key into `/etc/sigillite/keys/sonarr.key`, alone on one line. The Sonarr profile's `key_pattern` is 32 lowercase hex characters. If a key file does not match its profile's pattern, the config does not load.

## Make a key for the client

A client of the gateway is called a consumer, and each consumer gets a separate key. `key new` writes a fresh key into a new file and prints the key's SHA-256 digest on its first line of output. The gateway keeps only the digest.

```sh
mkdir -m 700 -p "$HOME/sigillite-keys"
sigillite key new --out "$HOME/sigillite-keys/dashboard.sonarr.key" \
  --consumer dashboard --upstream sonarr \
  | sed -n 1p > /etc/sigillite/digests/dashboard.sonarr.1.sha256
```

The directory that holds the `--out` file must not be writable by group or others, and the file must not exist yet. The second line of output is dropped here. It is the entry a grant needs once it holds two keys, and [Keys](keys.md) explains when that happens.

## Write the config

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
          "routes": ["api", "status", "calendar", "queue"],
          "digest_file": "/etc/sigillite/digests/dashboard.sonarr.1.sha256"
        }
      ]
    }
  ]
}
```

Each upstream is one app with a separate listener, here port 8989 on every IPv4 address of the host. `target` is where the app itself answers. The grant lets the `dashboard` consumer use four of the routes the Sonarr profile defines and nothing else. At the `expires` time every key in the instance stops working, so pick a date you will revisit. [Configuration](configuration.md) describes every field.

## Check it

```sh
sigillite check --config /etc/sigillite/config.json
```

`check` loads the config and every file it names exactly as the running gateway would, then exits. If the config is good, it prints one `config_ok` line on stdout and exits 0:

```
{"ts":"2030-06-01T12:00:00.000Z","event":"config_ok","upstreams":["sonarr"],"grants":1,"keys":1,"labels":["dashboard/sonarr#1"],"retired":[],"previous_upstream_keys":[],"expires":"2031-01-01T00:00:00Z","listeners":"not compared; check --running PATH lists what a reload leaves for a restart"}
```

If there is a fault, it prints one `config_error` line on stderr that says what is at fault, and exits 2.

## Serve it

```sh
sigillite serve --config /etc/sigillite/config.json
```

The gateway logs to stdout. You get a `start` line for each upstream and then one JSON line per request. It keeps watching the config and the files it names, and applies valid changes without a restart (see [Reload](operations.md#reload)). SIGTERM or SIGINT stops it once the open connections finish.

To try it, send a request with the consumer key in the header the profile reads, `X-Api-Key`:

```sh
key=$(cat "$HOME/sigillite-keys/dashboard.sonarr.key")
curl -i -H "X-Api-Key: $key" http://127.0.0.1:8989/api/v3/system/status
```

The reply is Sonarr's status with everything but its `version` member removed, because the profile's `status` route keeps only that path. If you request a path the grant does not cover, such as `/api/v3/config/host`, you get `403` and `{"error":"forbidden"}`. The log line for that request gives the reason, here `deny:GET /api/v3/config/**`.

Last, point the client at the gateway. In the dashboard's Sonarr settings, use the gateway's address and port 8989, and the contents of `dashboard.sonarr.key` as the API key.
