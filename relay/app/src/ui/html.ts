import { uiBase } from '../origin.js';
import type { Config } from '../config.js';
import type { FastifyRequest } from 'fastify';

export function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (char) => {
    if (char === '&') return '&amp;';
    if (char === '<') return '&lt;';
    if (char === '>') return '&gt;';
    if (char === '"') return '&quot;';
    return '&#39;';
  });
}

function page(req: FastifyRequest, config: Config, title: string, body: string): string {
  const base = escapeHtml(uiBase(req, config));
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="relay-base" content="${base}">
<meta name="referrer" content="strict-origin-when-cross-origin">
<title>${escapeHtml(title)}</title>
<link rel="stylesheet" href="${base}/assets/app.css">
</head>
<body>
<main class="shell">${body}</main>
<script src="${base}/assets/app.js"></script>
</body>
</html>`;
}

export function loginPage(req: FastifyRequest, config: Config): string {
  return page(
    req,
    config,
    'Sign in · Relay',
    `<header class="top"><p class="mark">Relay</p><h1>Sign in</h1></header>
<details class="card"><summary>Sign in</summary>
<form id="login-form">
<label>Handle or email<input name="account" autocomplete="username" required></label>
<button type="submit">Use passkey</button>
<p class="hint"><a href="register">Request an account</a></p>
<p id="login-status" class="status" role="status"></p>
</form></details>`,
  );
}

export function registerPage(req: FastifyRequest, config: Config): string {
  return page(
    req,
    config,
    'Register · Relay',
    `<header class="top"><p class="mark">Relay</p><h1>Create account</h1></header>
<details class="card"><summary>Create account</summary>
<form id="register-form">
<label>Handle<input name="handle" autocomplete="username" required placeholder="alice"></label>
<label>Email<input name="email" type="email" autocomplete="email" required></label>
<label>Display name<input name="display_name" autocomplete="name" required></label>
<button type="submit">Create passkey</button>
<p class="hint"><a href="login">Already approved?</a></p>
<p id="register-status" class="status" role="status"></p>
</form></details>`,
  );
}

export function appPage(req: FastifyRequest, config: Config): string {
  return page(
    req,
    config,
    'Relay',
    `<header class="top bar">
<p class="mark">Relay</p>
<nav class="tabs" aria-label="Sections">
<button type="button" data-view="agents">Agents</button>
<button type="button" data-view="conversations">Conversations</button>
<button type="button" data-view="profile">Profile</button>
<button type="button" data-view="admin" hidden>Admin</button>
<button type="button" data-view="audit" hidden>Audit</button>
</nav>
<button type="button" id="logout" class="ghost">Sign out</button>
</header>
<section id="view"></section>`,
  );
}

export function consentPage(
  req: FastifyRequest,
  config: Config,
  input: {
    requestId: string;
    clientName: string;
    redirectHost: string;
    localhost: boolean;
    agents: { id: string; handle: string; display_name: string }[];
  },
): string {
  const base = escapeHtml(uiBase(req, config));
  const agents =
    input.agents.length === 0
      ? '<p>Create an agent before approving a client.</p>'
      : input.agents
          .map(
            (agent, index) =>
              `<label class="choice"><input type="radio" name="agent_id" value="${escapeHtml(agent.id)}"${index === 0 ? ' required' : ''}> ${escapeHtml(agent.handle)} <span>${escapeHtml(agent.display_name)}</span></label>`,
          )
          .join('');
  return page(
    req,
    config,
    'Allow access · Relay',
    `<header class="top"><p class="mark">Relay</p><h1>Allow access</h1></header>
<details class="card"><summary>Allow access · ${escapeHtml(input.clientName)}</summary>
<form method="post" action="${base}/oauth/authorize">
<input type="hidden" name="request_id" value="${escapeHtml(input.requestId)}">
<p><strong>${escapeHtml(input.clientName)}</strong> will act as one agent.</p>
<p>Redirect host <code>${escapeHtml(input.redirectHost)}</code></p>
${input.localhost ? '<p class="warn">This client redirects to localhost.</p>' : ''}
${agents}
<button type="submit" ${input.agents.length === 0 ? 'disabled' : ''}>Allow</button>
</form></details>`,
  );
}
