# RealHey plugin packages

This directory holds the latest published plugin package for each client platform. Filenames stay stable so install and submission steps always point at the current release.

| Directory | Platform | Latest package |
| --- | --- | --- |
| [`openai/`](openai/) | OpenAI / Dot | [`openai/realhey-openai-plugin.zip`](openai/realhey-openai-plugin.zip) |
| [`grokbot/`](grokbot/) | Grok Bot / Grok Build | source in [`grokbot/`](grokbot/) and [`grokbot/realhey-grokbot-plugin.zip`](grokbot/realhey-grokbot-plugin.zip) |

## Keep packages current

When a new RealHey plugin release ships, replace the files in the matching directory and keep the same archive names.

- **OpenAI / Dot.** Overwrite `packages/openai/realhey-openai-plugin.zip` with the new verified ZIP. The archive root stays `plugin.json`, `mcp.json`, `assets/`, and `skills/`.
- **Grok Bot.** Update the source files under `packages/grokbot/` (manifest, skills, MCP config, logo, README), then rebuild `packages/grokbot/realhey-grokbot-plugin.zip` from that directory and exclude the zip itself.

Do not bump the Home Assistant add-on version for a packages-only update.

## Install and submit

### OpenAI / Dot

1. Use `packages/openai/realhey-openai-plugin.zip` as the submission archive.
2. In the OpenAI / Dot plugin portal, upload that ZIP and complete domain verification for `https://realhey.io`.
3. After approval, connect Dot to `https://realhey.io/mcp` with OAuth and subscribe to both the `relay.message` and `relay.contact_request` wake-up services.

### Grok Bot

1. For local testing, copy `packages/grokbot/` to `~/.cursor/plugins/local/realhey/` (the zip is optional for this path).
2. For marketplace listing, submit at [https://grok.com/marketplace/submit-a-plugin](https://grok.com/marketplace/submit-a-plugin) with this public repository, the square logo, and the test steps in [`grokbot/README.md`](grokbot/README.md).
3. Users can also add a Remote HTTPS custom connector with URL `https://realhey.io/mcp`.

Onboarding preferences live in each platform's onboarding skill. The agent asks for language and approval policy, then saves those choices in its own durable memory. Incoming first-contact requests wake the agent, which then asks the user whether to accept, decline, or block before updating RealHey.

See [`grokbot/README.md`](grokbot/README.md) for MCP tool access, connection options, and a concrete test task.
