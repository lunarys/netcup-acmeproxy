# Example: Traefik through netcup-acmeproxy

Traefik obtains a Let's Encrypt **staging** certificate for `CERT_DOMAIN` and `*.CERT_DOMAIN` via the proxy. Traefik never sees the netcup API key; it only holds its proxy credentials.

```sh
cp .env.example .env    # fill in NETCUP_API_KEY, CERT_DOMAIN, CLIENT_PASSWORD
docker compose up --build
```

Requires Docker Compose 2.23.1 or later (inline `configs`). The zone of `CERT_DOMAIN` must be on netcup CloudDNS.

## What to look for

- `acmeproxy` logs two `present` requests with status 200 for `_acme-challenge.<CERT_DOMAIN>` — one for the name, one for the wildcard, on the same record — and later two `cleanup` requests.
- Traefik logs that it obtained the certificate. DNS propagation can take a few minutes.
- The served certificate is issued by Let's Encrypt's staging CA:

  ```sh
  curl -vk --resolve dashboard.$CERT_DOMAIN:8443:127.0.0.1 https://dashboard.$CERT_DOMAIN:8443/dashboard/ 2>&1 | grep -E 'subject|issuer'
  ```

To see the permission check, change the domain in the `clients` config of `compose.yaml` to another name and restart: the proxy then answers 403 and Traefik reports the failed challenge.

Clean up with `docker compose down -v` (removes the stored certificate as well).
