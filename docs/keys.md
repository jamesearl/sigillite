# Keys

Two kinds of key pass through the gateway. You make consumer keys with sigillite and give them to clients. Each one is good for one grant on one upstream. App keys belong to the apps. They stay in the gateway's key files and are sent only to the app they belong to. Most of this page is about consumer keys. The last section covers changing an app key.

## Consumer keys and digests

A consumer key is 32 random bytes written as 64 lowercase hex characters. The gateway does not store consumer keys. Each grant names a digest file, which holds the SHA-256 digest of its key, also as 64 lowercase hex characters. On each request the gateway hashes the presented key and compares the result with the digest of every key on the upstream.

Each key has a label, `<consumer>/<upstream>#<n>`, and log lines name keys by label. The number `n` comes from the grant. A grant written with `digest_file` holds key 1. A grant written with `keys` gives each of its one or two keys an explicit `n`.

## Making a key

```
sigillite key new --out PATH [--consumer ID --upstream ID] [--config PATH]
```

`--out` is required. The key goes into a new file at that path, created with mode 0600. The command refuses a path that already exists, including a symlink. It refuses `-`, because the key is never written to stdout. It also refuses a directory that group or other users can write to, so nobody else can swap the file before you read it.

Give `--consumer` and `--upstream` together or leave both out. Each is an id of `[a-z0-9-]{1,24}`. They fill in the digest file name the command suggests. `--config` needs both. With it, the command reads the config, checks that the grant exists and numbers the new key one past the grant's highest `n`. It reads only the config file, so it works where the profiles and secret files are absent. The suggested digest file goes beside the digest file of the key the new one follows. The command refuses when the grant already holds two keys, which is the most a grant takes, or when its highest `n` is 9999. A grant written before its first key, with an empty `keys` list, gets `n` 1 and a digest file under the `DIR` placeholder, since there is no key to put it beside. The config does not load until you add that entry.

Stdout gets two lines. The first is the digest, which is the whole content of the digest file. The second is the `keys` entry for the new key. With `--config`, for the grant from [Getting started](getting-started.md):

```sh
sigillite key new --out "$HOME/sigillite-keys/dashboard.sonarr.2.key" \
  --consumer dashboard --upstream sonarr --config /etc/sigillite/config.json
```

```
d50c3558714fe8620cbfb6efb77e2b17bdcce1c01fc572ab05ba33fbbec5eb5a
{"n": 2, "digest_file": "/etc/sigillite/digests/dashboard.sonarr.2.sha256"}
```

Without `--config` the entry holds placeholders, `{"n": N, "digest_file": "DIR/CONSUMER.UPSTREAM.N.sha256"}`. `CONSUMER` and `UPSTREAM` are filled in when you give those flags. If you leave a placeholder in the entry, the config does not load.

A `key_written` line on stderr confirms the file. A refusal prints a `key_error` line on stderr and exits 2 before any file exists. Flags that do not fit the synopsis print the usage text and exit 2. If writing the key fails after the file was created, the command removes the file and exits 1.

The key file holds the 64 characters and nothing else. Give its contents to the consumer.

## Rotating a consumer key

A grant can hold two keys at once, so a consumer can move to a new key without a moment when neither works.

1. Make the new key with `key new --config`, as above.
2. Write the first output line into the digest file the entry names, and add the entry beside the old key. A grant written with `digest_file` holds key 1, and you have to rewrite it in the `keys` form first.
3. Run `sigillite check`, put the new config in place and wait for a `reload_ok` line in the log.
4. Give the consumer the new key. Once requests show up in the log with the new label, mark the old entry `"retired": true`.
5. Later, remove the retired entry. Delete its digest file once that edit is applied.

After step 2, the config from Getting started looks like this:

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
          "keys": [
            {"n": 1, "digest_file": "/etc/sigillite/digests/dashboard.sonarr.1.sha256"},
            {"n": 2, "digest_file": "/etc/sigillite/digests/dashboard.sonarr.2.sha256"}
          ]
        }
      ]
    }
  ]
}
```

Both keys work until key 1 is marked retired. Labels only grow. Once key 1 is gone, the next rotation makes key 3.

## Revoking a key

Any of these edits revokes a key once the gateway applies it:

| Edit | What the key's requests get |
|---|---|
| Mark its entry `"retired": true` | 401 `retired`, logged with the consumer and label so you can see who still uses it |
| Remove its grant | 401 `unknown_token`, or 401 `no_grants` if that was the upstream's last grant |
| Remove its upstream | 401 `upstream_removed` for every request on that listener until the next restart |

Delete the digest file only after the edit is applied. A config that names a missing file does not load, so if you delete it too early the gateway logs a `reload_error` and keeps serving its last good config. The key still works in that config, and a restart in that state fails.

Every key in an instance stops working at the instance's `expires` time and gets 401 `expired`. Moving `expires` later is an ordinary config change.

## Changing an app key

An upstream can hold two app keys while you change the app's key. `key_file` is for the new key and `previous_key_file` is for the one it replaces. The gateway sends the key that last worked. After each start or reload it starts again from the one in `key_file`. When the app answers with one of the profile's `auth_failure_statuses`, the gateway sends the request once more with the other key, within the same `timeout_s` deadline. If that request gets a 2xx reply that the gateway accepts, the gateway sends that key first from then on. A request with a body is sent again only when its route's body rule has `"retry": true`. Any other request with a body goes out once, with the key the gateway sends first. If the app refuses it, the request fails with the reason `upstream_auth`.

1. Write the new key to a new file. Point `key_file` at it and `previous_key_file` at the old key's file, run `check` and apply the config. The `reload_ok` line lists the upstream under `previous_upstream_keys`. While the app still holds the old key, allowed requests are logged with `upstream_key` `"previous"`.
2. Change the key in the app. The app then refuses requests sent with the old key, and the gateway sends them again with the new one under the rule above.
3. Once allowed requests are logged with `upstream_key` `"current"` (see [Request lines](operations.md#request-lines)), remove `previous_key_file`. Delete the old key's file after that change is applied.

Between steps 1 and 3, a request to a body route without `retry` fails with `upstream_auth` whenever the key the gateway sends first is one the app does not take at that moment. Both routes of the shipped Koito profile are like that, and `previous_key_file` does nothing for them. Koito can hold several keys at once, so make a new one there, point `key_file` at it, and delete the old one in Koito once the `reload_ok` line is logged.

If the app makes the new key itself and drops the old one at once, the two keys never work together and `previous_key_file` does not help. Change the key in the app, then point `key_file` at the new key. Requests fail with `upstream_auth` until that change is applied.
