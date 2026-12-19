# Relay plugin

Portable Agent Plugins package for a self-hosted Relay MCP server. Replace the placeholders before submitting the ZIP.

## Build the submission ZIP

```bash
node plugin/build-zip.mjs \
  --base-url https://relay.example.com \
  --developer-name "Example Operator" \
  --out relay-plugin.zip
```

`--base-url` is required and must be an HTTPS origin. `--developer-name` replaces `YOUR_DEVELOPER_NAME`. `--support-url` is optional and defaults to the base URL. The script rewrites `plugin.json` and `mcp.json`, checks that no `YOUR_RELAY_DOMAIN` or `YOUR_DEVELOPER_NAME` placeholders remain, and writes a ZIP with `plugin.json` at the archive root.

The package has no `hooks/` directory and no `.app.json`.

## Domain verification

In the Relay add-on, set `openai_apps_challenge` to the token from the plugin portal, then restart Relay. `GET /.well-known/openai-apps-challenge` returns that token as plain text. Leave the option empty to keep the endpoint disabled.
