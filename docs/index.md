# sigillite

sigillite is a small HTTP gateway. It lets a client use a self-hosted app's API without holding the app's key. The client gets a separate key that is good for a few named routes on that one app. The gateway checks each request against the app's deny rules and the client's grant. If the request passes, the gateway builds a new one from it and sends that to the app with the app's real key.

![sigillite between Homarr and Sonarr](dataflow.svg)

Many self-hosted apps have a single API key that can do anything the app can, and you cannot narrow it. A dashboard that shows a download queue or an upcoming calendar needs that key. So does every other tool you connect. With sigillite in between, each tool gets a key that reaches only the routes it reads. You can revoke that key without touching the app or the other tools, and every request made with it leaves a log line.

Everything specific to an app lives in a profile. There is one JSON file per app, and it says how keys travel, which paths are denied and which routes exist. The gateway itself holds no app names. It is written in Go with only the standard library and builds into one static binary. Profiles for Bazarr, Jellyfin, Koito, Lidarr, Prowlarr, qBittorrent, Radarr and Sonarr ship with it.

The gateway fits a narrow job. It runs on Linux, listens on IPv4 and speaks plain HTTP/1.x with one request per connection. Only GET and POST are routed. It takes JSON request bodies of up to 8 KiB and refuses app replies over 1 MiB. sigillite is pre-1.0 and has had no independent security review. Read [Security](security.md) before you expose it.

## Pages

- [Getting started](getting-started.md): build it, make a key, write and check a config, and serve it.
- [Configuration](configuration.md): the instance config, field by field.
- [Profiles](profiles.md): the profile format, how a request is checked, and the shipped profiles.
- [Keys](keys.md): making, rotating and revoking consumer keys, and changing an app's key.
- [Operations](operations.md): reload, logs and refusal reasons, limits, containers and Kubernetes.
- [Security](security.md): what the gateway protects against and what it leaves to you.

sigillite is licensed under the GNU Affero General Public License, version 3 or (at your option) any later version.
