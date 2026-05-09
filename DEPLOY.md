# Deploy

This server supports three deployment shapes:

1. **Same-host reverse proxy / tunnel** (cloudflared, nginx, Caddy,
   Traefik, HAProxy) — recommended; the proxy connects to the backend
   over loopback and the backend trusts proxy headers
   (`cf-connecting-ip`, `x-forwarded-for`) only for loopback peers.
   Covered in detail below.
2. **Direct public bind** (`HOST=0.0.0.0`) — works; the backend reads
   the real socket peer as the client IP and ignores any spoofed
   proxy headers. You take on TLS, DDoS, and OS-level firewalling.
   Covered at the bottom.
3. **Off-host proxy** (AWS ALB, k8s ingress on a different node) —
   **not supported** by the IP-derivation path: the proxy's IP becomes
   the "client IP" and per-IP rate limits collapse to one bucket. Run
   the proxy on the same host or fork `clientIp()` in
   `src/rate-limit.ts`.

The default bind is `127.0.0.1:42069`, so a fresh `bun run src/server.ts`
is only reachable from the same host — set `HOST=0.0.0.0` to opt into
shape 2.

The reference deployment below uses **Cloudflare Tunnel** (`cloudflared`).
It's the simplest "no public IP, no firewall rules" path: the tunnel
terminates locally and rewrites `cf-connecting-ip` to the real source,
which the backend trusts only because the connecting peer is loopback.
nginx / Caddy / Traefik on the same host work identically — just set
`X-Forwarded-For` in the proxy config and the same loopback-trust path
applies.

---

## Recipe: Cloudflare Tunnel

Prereqs:

- A Cloudflare account
- A domain on Cloudflare (any plan; tunnels work on the free tier)
- `cloudflared` installed (`brew install cloudflared` on macOS,
  package available for Linux distros)

### 1. Authenticate cloudflared

```sh
cloudflared tunnel login
```

Browser opens, pick the zone you want to use.

### 2. Create a named tunnel

```sh
cloudflared tunnel create dogeshit-mcp
# → Created tunnel dogeshit-mcp with id <UUID>
# → Credentials written to /Users/<you>/.cloudflared/<UUID>.json
```

Save the UUID.

### 3. Route a hostname to the tunnel

```sh
cloudflared tunnel route dns dogeshit-mcp api.example.com
```

This adds a CNAME in your zone pointing `api.example.com` at
`<UUID>.cfargotunnel.com`.

### 4. Write the tunnel config

`~/.cloudflared/config.yml`:

```yaml
tunnel: <UUID>
credentials-file: /Users/<you>/.cloudflared/<UUID>.json
ingress:
  - hostname: api.example.com
    service: http://127.0.0.1:42069
  - service: http_status:404
```

### 5. Start the backend + tunnel

In one terminal:

```sh
cd backend
cp .env.example .env
# fill in: TOKEN_ADDRESS, MINT_DELEGATE_ADDRESS, RELAYER_PRIVATE_KEY,
#          BASE_URL=https://api.example.com, FRONTEND_URL=https://app.example.com
bun run src/server.ts
# server listening on 127.0.0.1:42069
```

In another:

```sh
cloudflared tunnel run dogeshit-mcp
```

For long-running deployments, install cloudflared as a systemd service
(`cloudflared service install`) and supervise the backend with systemd
or PM2.

### 6. Verify

```sh
curl https://api.example.com/health
# → {"ok":true,"checks":{"rpc":...,"sqlite":...,"relayer_balance":...}}
```

If you get `403 endpoint restricted to allowlisted IP ranges` on
`/mcp` from a browser, that's correct — only IPs in
`MCP_ALLOWED_IP_CIDRS` (default `160.79.104.0/21` = anthropic outbound)
can hit `/mcp`. claude.ai itself will work.

---

## Health monitoring

Wire upstream monitoring to `GET /health`:

| Upstream | Notes |
|---|---|
| Cloudflare Health Check | Free tier; configure on the domain in CF dashboard |
| UptimeRobot | Public probe; HTTP keyword check on `"ok":true` |
| Kubernetes liveness | `httpGet: { path: /health, port: 42069 }` |
| PagerDuty / OpsGenie | Wire to either of the above |

Set `RELAYER_MIN_BALANCE_ETH` in `.env` (e.g., `0.05`) so `/health`
returns `503` when the relayer wallet runs low on ETH — gives you a
warning before mints start failing.

The endpoint result is cached 5 seconds, so polling at any rate caps
RPC cost at 12 calls/minute.

---

## Scaling beyond one process

**Run exactly one backend process per relayer key.** The PipelineQueue
holds nonce state in memory and assumes it is the only thing using
that EOA. Two processes sharing the same `RELAYER_PRIVATE_KEY` will
race for nonces — both fetch `pending+1` from chain at startup, both
submit at nonce N, the loser hits `nonce_too_low` until the chain
re-syncs. Result: one of every two mints fails until the operator
notices.

To increase mint throughput beyond what one relayer can sustain:

1. **Provision N relayer EOAs** (each its own private key, each
   pre-funded with ETH).
2. **Run N independent backend processes**, each with its own
   `RELAYER_PRIVATE_KEY` env. Front them with the same domain via
   reverse proxy load-balancing (round-robin or least-conn).
3. Each process maintains its own queue and nonce stream
   independently — no cross-process coordination needed because the
   keys are disjoint.

This is the OSS reference impl's deliberate "shared-nothing" stance:
the codebase doesn't bring in Redis, Postgres, or any other
coordination layer just to enable horizontal scaling. If you genuinely
need it, fork and add a shared nonce store (or use the multi-key
pattern above, which scales linearly without new infrastructure).

For most operators **one process is enough**: a single mainnet relayer
can sustain ~1 tx per submission round-trip (~50ms) thanks to the
pipelined queue, which is more than the per-wallet rate limit (60/min
× number of distinct callers) typically demands.

---

## Production hardening checklist

- [ ] `RELAYER_PRIVATE_KEY` stored in a secret manager (1Password,
      AWS Secrets Manager, Vault), not in `.env` on disk
- [ ] `RPC_URL` set to a comma-separated fallback list:
      `RPC_URL=https://primary-rpc.example.com,https://backup-rpc.example.com`
- [ ] `MCP_ALLOWED_IP_CIDRS=160.79.104.0/21` (anthropic outbound, per
      <https://platform.claude.com/docs/en/api/ip-addresses>)
- [ ] `BASE_URL` and `FRONTEND_URL` are the public HTTPS URLs (no
      trailing slash)
- [ ] `RELAYER_MIN_BALANCE_ETH` set so `/health` alerts on low gas
- [ ] Backend bound to `127.0.0.1` (the default — don't override `HOST`
      unless you intend to expose directly)
- [ ] cloudflared running as a service, not in a tmux session
- [ ] `.data/` directory backed up (contains OAuth state — sessions,
      issued refresh tokens, registered DCR clients)
- [ ] `logs/mcp.log` and `logs/oauth.log` rotated by logrotate or
      shipped to a log aggregator
- [ ] Pre-fund the relayer wallet with enough ETH for expected mint
      volume × gas (each `batchMint(N)` costs ~50k + N × ~30k gas)

---

## Alternative: nginx / Caddy on the same host

If you can't use Cloudflare for some reason, any same-host reverse
proxy works because `clientIp()` trusts proxy headers when the peer
is loopback.

nginx snippet:

```nginx
server {
    listen 443 ssl http2;
    server_name api.example.com;
    # ssl_certificate / ssl_certificate_key here

    location / {
        proxy_pass http://127.0.0.1:42069;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header Host $host;
    }
}
```

The X-Forwarded-For header is what the backend reads (since there's
no `cf-connecting-ip`). It's trusted because nginx connects from
loopback.

**Off-host proxies (AWS ALB, k8s ingress on a different node) are not
supported** by the IP-derivation path — the proxy's IP becomes the
"client IP" and per-IP rate limits collapse. If you must run that
shape, fork `clientIp()` in `src/rate-limit.ts` to handle your specific
proxy IP allowlist.

---

## Direct public bind (not recommended)

If you really want to bind directly to the public internet without any
proxy:

```sh
HOST=0.0.0.0 bun run src/server.ts
```

Risks you accept:

- TLS termination is on you — Bun has no built-in HTTPS in this server
- DDoS absorption is on you — no Cloudflare in front
- The IP-allowlist gate (`MCP_ALLOWED_IP_CIDRS`) is your only barrier
  between the public internet and `/mcp` — keep it set
- `cf-connecting-ip` and `x-forwarded-for` are both ignored when the
  socket peer is public, so the per-IP rate limiter sees real source
  IPs (correct), but you have no DDoS mitigation layer
