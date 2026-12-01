# Zero Network

A Cloudflare Worker backed by a Durable Object (`DeadDropRoom`) that provides
blind rendezvous matchmaking and ephemeral TURN credential provisioning for
peer-to-peer connections.

## Endpoints

- `/match` — Blind rendezvous matchmaking. Peers are paired without either
  side learning the other's identity.
- `/stage` — Stage a payload or signaling message for a matched peer.
- `/drop` — Retrieve and consume a staged payload (ephemeral, single-use).
- `/ice` — Issue short-lived TURN credentials for NAT traversal.

All state lives in the `DeadDropRoom` Durable Object and is discarded once
consumed, so no long-term records are kept.

## Development & Testing

```bash
cargo test
npx wrangler dev
npx wrangler deploy
```

- `cargo test` runs the Rust unit and integration tests.
- `npx wrangler dev` starts a local development server.
- `npx wrangler deploy` publishes the Worker to Cloudflare.
