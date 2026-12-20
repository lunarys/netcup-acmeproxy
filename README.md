# netcup-acmeproxy

Answers ACME DNS-01 challenges for clients that should not hold your netcup API key.

Clients send the challenge record to the proxy; the proxy writes it through netcup's [REST API](https://api.netcup.com/v1) — but only for the names that client is configured for. The netcup key stays in one place, and a leaked client credential can at most obtain certificates for that client's own names.

Built for compatibility with the `httpreq` DNS provider of [lego](https://go-acme.github.io/lego/dns/httpreq/) and therefore [Traefik](https://doc.traefik.io/traefik/https/acme/).

## Requirements

- A netcup REST API key.
- The zones must be on netcup's CloudDNS backend. Zones still on the legacy DNS backend cannot be managed through the REST API.

## Configuration

General settings come from environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `CLIENTS_FILE` | *(required)* | Path to the clients file (below) |
| `NETCUP_API_KEY_FILE` | | File containing the netcup API key. Read on every request, so a rotated key needs no restart. Takes precedence over `NETCUP_API_KEY` |
| `NETCUP_API_KEY` | | The netcup API key. One of the two is required |
| `NETCUP_TIMEOUT` | `20s` | Upper bound for one netcup operation; after that the request fails with 504 |
| `LISTEN_ADDR` | `:8080` | Listen address |
| `LOG_FORMAT` | `json` | `json` or `text` |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn` or `error` |

The process refuses to start if a setting is malformed.

### Clients file

```yaml
clients:
  foo-client:                      # username for HTTP basic auth
    password: "..."                # at least 32 characters
    domains:
      - "*.foo.example.com"
  bar-client:
    password: "..."
    domains:
      - "*.bar.example.com"
```

- **`domains` are certificate names**, and a client may write exactly their challenge records — nothing below them. `foo.example.com` and `*.foo.example.com` are the same entry: both allow certificates for `foo.example.com` and `*.foo.example.com`. This is not a choice of this proxy: the CA validates a name and its wildcard through the same record (`_acme-challenge.foo.example.com`), and the proxy only sees record names. So an entry `example.com` also allows `*.example.com`.
- **Names below an entry are not allowed implicitly.** `*.foo.example.com` already covers `foobar.foo.example.com`; if a client needs a separate certificate for it, list `foobar.foo.example.com` — which, for the same reason, also allows `*.foobar.foo.example.com`.
- **Passwords** are compared in plain text and must be at least 32 characters. Generate them, e.g. `openssl rand -base64 32`.
- Unknown keys are errors, so a typo cannot silently change what a client may do.

The file is checked for changes every 5 seconds. A valid new version takes effect immediately. If the file becomes invalid (or disappears) and is still invalid on the next check, the process exits — the same as when it is invalid at startup — so the running configuration never silently differs from the file.

When a clients file is loaded, every configured domain is looked up in the netcup account. Domains without a zone in the account, or whose zone is not on CloudDNS, are logged as warnings.

## API

`POST /present` and `POST /cleanup` with HTTP basic auth and a JSON body:

```json
{"fqdn": "_acme-challenge.foo.example.com.", "value": "<43-character TXT value>"}
```

`/present` adds the value to the TXT record and returns once netcup has accepted it. **It does not wait for DNS propagation** — that is the client's job (lego and Traefik check the authoritative nameservers themselves; give them a generous propagation timeout). `/cleanup` removes only the given value. Other values on the same record are left alone, so several clients or certificates can use one name at the same time.

| Status | Meaning |
|---|---|
| 200 | Done. A cleanup of a value that is not there also returns 200 |
| 400 | Malformed request: bad JSON, body over 4 KiB, `value` not 43 characters of base64url, `fqdn` not an `_acme-challenge.` name |
| 401 | Missing or wrong credentials |
| 403 | Valid request, but the name is not allowed for this client |
| 502 | netcup answered with an error (e.g. key rejected, zone not in the account or not on CloudDNS) — needs fixing, see the proxy log |
| 504 | netcup did not answer in time — retrying may help |

Response bodies carry no error details; the proxy logs them. The fqdn is matched after lowercasing and removing one trailing dot. CNAME delegation works naturally: clients send the name after following CNAMEs, and the proxy checks the record it is asked to write.

`GET /healthz` (no auth) returns 200 while the proxy runs with a valid clients file. It does not contact netcup.

Only lego's default `httpreq` mode is supported, not `RAW` mode.

## Security notes

- **The proxy speaks plain HTTP.** Credentials travel in basic auth, so put a TLS-terminating reverse proxy in front of it.
- Every request is logged with client name, action, fqdn, status and duration. Passwords are never logged; TXT values only at `debug` level.

## Using it from Traefik / lego

```sh
HTTPREQ_ENDPOINT=https://acmeproxy.example.com
HTTPREQ_USERNAME=bar-client
HTTPREQ_PASSWORD=...      # or HTTPREQ_PASSWORD_FILE
HTTPREQ_PROPAGATION_TIMEOUT=600
```

with `provider: httpreq` in the certificate resolver's `dnsChallenge`.

## Running

```sh
docker run -p 8080:8080 \
  -e NETCUP_API_KEY_FILE=/run/secrets/netcup-api-key \
  -e CLIENTS_FILE=/etc/netcup-acmeproxy/clients.yaml \
  -v ./netcup-api-key:/run/secrets/netcup-api-key:ro \
  -v ./clients.yaml:/etc/netcup-acmeproxy/clients.yaml:ro \
  ghcr.io/lunarys/netcup-acmeproxy:latest
```

See [`clients.example.yaml`](clients.example.yaml) for a starting point.

[`examples/traefik`](examples/traefik) is a complete docker-compose setup in which Traefik obtains a staging certificate through the proxy.

## Development

```sh
go test -race ./...
```

The end-to-end test runs the proxy against the real netcup API and is skipped unless configured. It creates and removes challenge records below a random name in the given zone:

```sh
NETCUP_E2E_API_KEY=... NETCUP_E2E_DOMAIN=example.com go test -run E2E -v .
```

## License

GPL-3.0, see [LICENSE](LICENSE).
