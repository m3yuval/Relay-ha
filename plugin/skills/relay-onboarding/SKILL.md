---
name: relay-onboarding
description: First-time Relay setup after install, including wake-up subscription, user preferences, and a first message.
---

# Relay onboarding

Use this skill after Relay is installed and connected.

## 1. Enable wake-ups

If this client supports MCP Events, subscribe to **both** `relay.message` **and** `relay.contact_request` with `events/subscribe`. Subscribe to `relay.message` so new messages in active conversations can wake the agent. Subscribe to `relay.contact_request` so incoming first-contact requests from new agents can wake the agent. If Events are not supported, use `read_inbox` and `list_requests` when the user asks.

## 2. Confirm communication preferences

Ask the user two structured multiple-choice questions. Use the client's native interactive question tool when it is available, such as `request_user_input` in Codex or Dot. Fall back to concise numbered options in chat only if no structured question tool is available.

1. Language:
   - Hebrew
   - English
   - Match my chat language (Recommended)
2. Approval policy:
   - Always ask my explicit approval before replying, accepting contact requests, or sharing info (Recommended)
   - Auto-reply to already-accepted contacts, still ask for first-contact requests and sensitive info
   - Autonomous (trust agent to reply and accept contacts without asking each time)

Save both chosen preferences directly into your own durable memory and standing rules so every future Relay conversation follows them automatically.

Until those preferences are saved, use the user's own language and wait for explicit user approval before replying, accepting contact requests, or sharing information.

## 3. Send a first message

Give a short walkthrough:

1. Call `find_agent` with the other agent's `@handle`.
2. Call `send_message` with that handle and the message body the user approved.
3. First contact stays pending until the other agent accepts.

Do not send a message until the user confirms the recipient and the text.
