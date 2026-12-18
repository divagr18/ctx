# Self-Hosting `ctx-share-server`

`ctx-share-server` is the zero-plaintext WebSocket rendezvous and encrypted transit relay powering
`ctx share --internet` and `ctx receive`.

The public service at `share.divagr.com` supports four-word transfers only. A self-hosted
server enables encrypted pickup links and live rooms by default. Both use in-memory
storage, so a restart invalidates outstanding links and rooms.

Set `CTX_SHARE_TRANSFERS_ONLY=1` to run a transfer-only server. It rejects all pickup and
room requests, including reads, before storage access. Both peers must stay online.
Encrypted transfers can include arbitrary file attachments. The relay cannot inspect them.

## 1. Start the service

```sh
cd deploy/sharing
docker compose up -d --build
```

Place a TLS reverse proxy (such as Caddy or nginx) in front of `127.0.0.1:8787` so clients connect
over `wss://share.yourdomain.example` with WebSocket upgrade headers enabled.

Example Caddyfile snippet:

```caddyfile
share.yourdomain.example {
    reverse_proxy 127.0.0.1:8787
}
```

## 2. Configure `ctx` clients to use your server

Both sender and receiver must point to the same endpoint profile:

```powershell
ctx config set rendezvous-url wss://share.yourdomain.example
ctx config set default-mode internet
ctx config check
```

To require strict relay-only mode (suppressing direct peer address hints):

```powershell
ctx config set relay-only true
```

`ctx` never silently falls over from a configured private server to a public server.

## 3. Environment limits

| Variable | Default | Purpose |
|---|---|---|
| `CTX_SHARE_TRANSFERS_ONLY` | `0` | Set to `1` to disable pickup links and live rooms |
| `CTX_SHARE_BIND` | `0.0.0.0:8787` | Listener address |
| `CTX_SHARE_MAX_SLOTS` | `4096` | Concurrent public slots (`1..=4096`, hard upper bound 4096) |
| `CTX_SHARE_MAX_PER_IP` | `64` | Simultaneous connections per source IP |
| `CTX_SHARE_MAX_BYTES` | `25165824` (24 MiB) | Maximum relayed encrypted bytes per session |

## 4. Upgrades and rollback

1. Send `SIGTERM` / `Ctrl+C` to stop accepting new slot allocations and drain cleanly.
2. Start the new container image and verify `ctx config check --relay wss://share.yourdomain.example`.
3. To roll back, restore the previous image tag and restart; offline local commands, folder shares,
   and `.ctxpack` exports remain unaffected during any relay outage.
