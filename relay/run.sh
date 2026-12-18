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

exec node dist/index.js
