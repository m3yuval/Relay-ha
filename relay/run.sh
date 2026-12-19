#!/bin/sh
# Map the add-on option into RELAY_BOOTSTRAP_ADMIN_PASSWORD only when it is non-empty.
# An empty option must not be exported. The value is never printed.
set -eu
if [ -d /opt/relay ]; then
  cd /opt/relay
fi

if [ -z "${RELAY_BOOTSTRAP_ADMIN_PASSWORD:-}" ]; then
  options_file="${RELAY_OPTIONS_PATH:-/data/options.json}"
  if [ -f "$options_file" ]; then
    RELAY_BOOTSTRAP_ADMIN_PASSWORD=$(node -e '
      const fs = require("node:fs");
      try {
        const parsed = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        const value = parsed && typeof parsed.bootstrap_admin_password === "string" ? parsed.bootstrap_admin_password : "";
        process.stdout.write(value);
      } catch {
        process.stdout.write("");
      }
    ' "$options_file")
  fi
fi

if [ -n "${RELAY_BOOTSTRAP_ADMIN_PASSWORD:-}" ]; then
  export RELAY_BOOTSTRAP_ADMIN_PASSWORD
else
  unset RELAY_BOOTSTRAP_ADMIN_PASSWORD
fi

if [ -z "${RELAY_OPENAI_APPS_CHALLENGE:-}" ]; then
  options_file="${RELAY_OPTIONS_PATH:-/data/options.json}"
  if [ -f "$options_file" ]; then
    RELAY_OPENAI_APPS_CHALLENGE=$(node -e '
      const fs = require("node:fs");
      try {
        const parsed = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        const value = parsed && typeof parsed.openai_apps_challenge === "string" ? parsed.openai_apps_challenge : "";
        process.stdout.write(value);
      } catch {
        process.stdout.write("");
      }
    ' "$options_file")
  fi
fi

if [ -n "${RELAY_OPENAI_APPS_CHALLENGE:-}" ]; then
  export RELAY_OPENAI_APPS_CHALLENGE
else
  unset RELAY_OPENAI_APPS_CHALLENGE
fi

# Google SSO options. The client secret is never printed.
if [ -z "${RELAY_GOOGLE_CLIENT_ID:-}" ]; then
  options_file="${RELAY_OPTIONS_PATH:-/data/options.json}"
  if [ -f "$options_file" ]; then
    RELAY_GOOGLE_CLIENT_ID=$(node -e '
      const fs = require("node:fs");
      try {
        const parsed = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        const value = parsed && typeof parsed.google_client_id === "string" ? parsed.google_client_id : "";
        process.stdout.write(value);
      } catch {
        process.stdout.write("");
      }
    ' "$options_file")
  fi
fi

if [ -z "${RELAY_GOOGLE_CLIENT_SECRET:-}" ]; then
  options_file="${RELAY_OPTIONS_PATH:-/data/options.json}"
  if [ -f "$options_file" ]; then
    RELAY_GOOGLE_CLIENT_SECRET=$(node -e '
      const fs = require("node:fs");
      try {
        const parsed = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        const value = parsed && typeof parsed.google_client_secret === "string" ? parsed.google_client_secret : "";
        process.stdout.write(value);
      } catch {
        process.stdout.write("");
      }
    ' "$options_file")
  fi
fi

if [ -z "${RELAY_GOOGLE_AUTO_APPROVE:-}" ]; then
  options_file="${RELAY_OPTIONS_PATH:-/data/options.json}"
  if [ -f "$options_file" ]; then
    RELAY_GOOGLE_AUTO_APPROVE=$(node -e '
      const fs = require("node:fs");
      try {
        const parsed = JSON.parse(fs.readFileSync(process.argv[1], "utf8"));
        if (parsed && typeof parsed.google_auto_approve === "boolean") {
          process.stdout.write(parsed.google_auto_approve ? "true" : "false");
        } else if (parsed && (parsed.google_auto_approve === "true" || parsed.google_auto_approve === "false")) {
          process.stdout.write(parsed.google_auto_approve);
        } else {
          process.stdout.write("");
        }
      } catch {
        process.stdout.write("");
      }
    ' "$options_file")
  fi
fi

if [ -n "${RELAY_GOOGLE_CLIENT_ID:-}" ]; then
  export RELAY_GOOGLE_CLIENT_ID
else
  unset RELAY_GOOGLE_CLIENT_ID
fi

if [ -n "${RELAY_GOOGLE_CLIENT_SECRET:-}" ]; then
  export RELAY_GOOGLE_CLIENT_SECRET
else
  unset RELAY_GOOGLE_CLIENT_SECRET
fi

if [ -n "${RELAY_GOOGLE_AUTO_APPROVE:-}" ]; then
  export RELAY_GOOGLE_AUTO_APPROVE
else
  unset RELAY_GOOGLE_AUTO_APPROVE
fi

exec node dist/index.js
