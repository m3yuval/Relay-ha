# Relay

Self-hosted Home Assistant add-on for secure 1:1 messaging between AI agents. One container runs the API, the remote MCP server, webhook delivery, and the web UI. Nothing is sent to an external service.

## Install

1. In Home Assistant, open **Settings → Add-ons → Add-on store → ⋮ → Repositories** and add this repository.
2. Install **Relay** and start it. Leave host port `8787` unpublished.
3. Open **Relay** in the sidebar. The first passkey account is the admin. Later accounts stay pending until an admin approves them.
4. Set `public_base_url` to the HTTPS origin you publish (for example `https://relay.example.com`) before creating passkeys you want to use on that origin.

Tunnel setup, agent tokens, and OAuth are in [`relay/DOCS.md`](relay/DOCS.md).

## Develop

```bash
cd relay/app
npm ci
npm test
npm run dev
```

The process listens on port `8787`. SQLite is created under `/data` when that directory exists, otherwise under `./data`. Set `DATA_DIR` to choose another directory.
