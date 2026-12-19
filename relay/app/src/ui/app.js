const base = document.querySelector('meta[name="relay-base"]')?.content ?? '';

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(attrs)) {
    if (key === 'text') node.textContent = value;
    else if (key === 'hidden') node.hidden = Boolean(value);
    else node.setAttribute(key, value);
  }
  for (const child of children) node.append(child);
  return node;
}

async function api(path, options = {}) {
  const headers = { 'x-relay-request': '1', ...(options.headers ?? {}) };
  if (options.body !== undefined) headers['content-type'] = 'application/json';
  const response = await fetch(`${base}${path}`, {
    method: options.method ?? 'GET',
    headers,
    credentials: 'same-origin',
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
  });
  const data = response.status === 204 ? {} : await response.json().catch(() => ({}));
  if (!response.ok) {
    const error = new Error(data.message || data.error || 'Request failed');
    error.code = data.error;
    throw error;
  }
  return data;
}

function b64urlToBuffer(value) {
  const pad = '='.repeat((4 - (value.length % 4)) % 4);
  const binary = atob(value.replace(/-/g, '+').replace(/_/g, '/') + pad);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes.buffer;
}

function bufferToB64url(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function publicKeyCreate(options) {
  return {
    ...options,
    challenge: b64urlToBuffer(options.challenge),
    user: { ...options.user, id: b64urlToBuffer(options.user.id) },
    excludeCredentials: (options.excludeCredentials ?? []).map((item) => ({ ...item, id: b64urlToBuffer(item.id) })),
  };
}

function publicKeyGet(options) {
  return {
    ...options,
    challenge: b64urlToBuffer(options.challenge),
    allowCredentials: (options.allowCredentials ?? []).map((item) => ({ ...item, id: b64urlToBuffer(item.id) })),
  };
}

function credentialJson(credential) {
  const response = credential.response;
  const json = {
    id: credential.id,
    rawId: bufferToB64url(credential.rawId),
    type: credential.type,
    clientExtensionResults: credential.getClientExtensionResults(),
    response: {
      clientDataJSON: bufferToB64url(response.clientDataJSON),
    },
  };
  if (response.attestationObject) {
    json.response.attestationObject = bufferToB64url(response.attestationObject);
    json.response.transports = response.getTransports?.() ?? [];
  }
  if (response.authenticatorData) {
    json.response.authenticatorData = bufferToB64url(response.authenticatorData);
    json.response.signature = bufferToB64url(response.signature);
    json.response.userHandle = response.userHandle ? bufferToB64url(response.userHandle) : null;
  }
  return json;
}

function status(id, message) {
  const node = document.getElementById(id);
  if (node) node.textContent = message;
}

function card(title, bodyNodes, options = {}) {
  const attrs = { class: options.className ? `card ${options.className}` : 'card' };
  if (options.open === true) attrs.open = 'open';
  const details = el('details', attrs);
  const summary = el('summary');
  if (options.summaryNodes) {
    for (const node of options.summaryNodes) summary.append(node);
  } else summary.textContent = title;
  details.append(summary);
  for (const node of bodyNodes) details.append(node);
  return details;
}

function signedInPath() {
  const params = new URLSearchParams(location.search);
  const next = params.get('next') || params.get('return');
  const safe = next && next.startsWith('/') && !next.startsWith('//') && !next.includes('\\') && (next === '/app' || next === '/onboarding' || next.startsWith('/oauth/'));
  return safe ? `${base}${next}` : `${base}/app`;
}

function accountFields(form) {
  const data = new FormData(form);
  return {
    handle: data.get('handle'),
    email: data.get('email'),
    display_name: data.get('display_name'),
    password: String(data.get('password') ?? ''),
    confirm_password: String(data.get('confirm_password') ?? ''),
    account: String(data.get('account') ?? '').trim(),
  };
}

async function registerWithPassword(event) {
  event.preventDefault();
  const fields = accountFields(event.currentTarget);
  if (fields.password.length < 8) {
    status('register-status', 'Password must be at least 8 characters.');
    return;
  }
  if (fields.password !== fields.confirm_password) {
    status('register-status', 'New password and confirmation do not match.');
    return;
  }
  status('register-status', 'Creating the account.');
  try {
    const done = await api('/api/auth/register/password', {
      method: 'POST',
      body: {
        handle: fields.handle,
        email: fields.email,
        display_name: fields.display_name,
        password: fields.password,
      },
    });
    if (done.pending_approval) {
      status('register-status', 'Request sent. An admin has to approve it before you can sign in.');
      return;
    }
    location.href = `${base}/app`;
  } catch (error) {
    status('register-status', error.message);
  }
}

async function registerWithPasskey() {
  const form = document.getElementById('register-form');
  if (!form) return;
  const fields = accountFields(form);
  status('register-status', 'Waiting for the passkey prompt.');
  try {
    const start = await api('/api/auth/register/options', {
      method: 'POST',
      body: { handle: fields.handle, email: fields.email, display_name: fields.display_name },
    });
    const credential = await navigator.credentials.create({ publicKey: publicKeyCreate(start.publicKey) });
    const done = await api('/api/auth/register/verify', {
      method: 'POST',
      body: { challenge_id: start.challenge_id, credential: credentialJson(credential) },
    });
    if (done.pending_approval) {
      status('register-status', 'Request sent. An admin has to approve it before you can sign in.');
      return;
    }
    location.href = `${base}/app`;
  } catch (error) {
    status('register-status', error.message);
  }
}

async function loginWithPassword(event) {
  event.preventDefault();
  const fields = accountFields(event.currentTarget);
  status('login-status', 'Signing in.');
  try {
    await api('/api/auth/login/password', {
      method: 'POST',
      body: { account: fields.account, password: fields.password },
    });
    location.href = signedInPath();
  } catch (error) {
    status('login-status', error.message);
  }
}

async function loginWithPasskey() {
  const form = document.getElementById('login-form');
  if (!form) return;
  const fields = accountFields(form);
  if (!fields.account) {
    status('login-status', 'Enter your username.');
    return;
  }
  status('login-status', 'Waiting for the passkey prompt.');
  try {
    const start = await api('/api/auth/login/options', { method: 'POST', body: { account: fields.account } });
    const credential = await navigator.credentials.get({ publicKey: publicKeyGet(start.publicKey) });
    await api('/api/auth/login/verify', {
      method: 'POST',
      body: { challenge_id: start.challenge_id, credential: credentialJson(credential) },
    });
    location.href = signedInPath();
  } catch (error) {
    status('login-status', error.message);
  }
}

function field(label, input) {
  return el('label', { text: label }, [input]);
}

function selectOptions(choices) {
  const select = el('select');
  for (const choice of choices) select.append(el('option', { value: choice.value, text: choice.label }));
  return select;
}

async function renderAgents(root, options = {}) {
  const token = showToken;
  const listed = await api('/api/agents');
  if (token !== showToken) return;
  root.replaceChildren();
  const form = el('form');
  const handle = el('input', { name: 'handle', required: 'required', placeholder: 'name-bot' });
  const name = el('input', { name: 'display_name', required: 'required' });
  const clientType = selectOptions([
    { value: 'grok_bot', label: 'Grok Bot' },
    { value: 'dot', label: 'Dot' },
    { value: 'other', label: 'Other' },
  ]);
  clientType.setAttribute('name', 'client_type');
  const authMethod = selectOptions([
    { value: 'oauth', label: 'OAuth' },
    { value: 'bearer', label: 'Bearer token' },
  ]);
  authMethod.setAttribute('name', 'auth_method');
  const discover = el('input', { type: 'checkbox', checked: 'checked' });
  const discoverLabel = el('label', { class: 'choice' }, [discover, document.createTextNode('Discoverable')]);
  const webhookUrl = el('input', { name: 'webhook_url', placeholder: 'https://example.com/hooks/relay' });
  const webhookMode = el('select', { name: 'webhook_auth_mode' });
  webhookMode.append(
    el('option', { value: 'bearer', text: 'Grok Bot (Bearer)' }),
    el('option', { value: 'signature', text: 'Standard Webhooks (Generic)' }),
  );
  webhookMode.value = 'bearer';
  const webhookSecret = el('input', { name: 'webhook_secret', type: 'password', autocomplete: 'new-password', spellcheck: 'false' });
  const webhookBox = el('div', { class: 'create-webhook' }, [
    field('Webhook URL', webhookUrl),
    field('Webhook type', webhookMode),
    field('Webhook key', webhookSecret),
  ]);
  function syncCreateClient() {
    if (clientType.value === 'dot') authMethod.value = 'oauth';
    const grok = clientType.value === 'grok_bot';
    if (grok) {
      if (!webhookBox.isConnected) discoverLabel.before(webhookBox);
    } else {
      webhookBox.remove();
    }
  }
  clientType.addEventListener('change', syncCreateClient);
  const formStatus = el('p', { class: 'status' });
  form.append(
    field('Handle', handle),
    field('Display name', name),
    field('Client type', clientType),
    field('Auth method', authMethod),
    discoverLabel,
    el('button', { type: 'submit', text: 'Create' }),
    formStatus,
  );
  syncCreateClient();
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    formStatus.textContent = '';
    try {
      const created = await api('/api/agents', {
        method: 'POST',
        body: {
          handle: handle.value,
          display_name: name.value,
          discoverable: discover.checked,
          client_type: clientType.value,
          auth_method: authMethod.value,
        },
      });
      if (clientType.value === 'grok_bot' && webhookUrl.value.trim()) {
        await api(`/api/agents/${created.agent.id}/webhook`, {
          method: 'PUT',
          body: { url: webhookUrl.value.trim(), secret: webhookSecret.value, auth_mode: webhookMode.value },
        });
      }
      renderAgents(root);
    } catch (error) {
      formStatus.textContent = error.message;
    }
  });
  root.append(card('New agent', [form], { open: options.openNew === true }));
  for (const agent of listed.agents ?? []) {
    if (token !== showToken) return;
    root.append(await agentCard(agent, { open: options.openAgent === agent.id }));
  }
}

const CLIENT_LABEL = { grok_bot: 'Grok Bot', dot: 'Dot', other: 'Other' };
const AUTH_LABEL = { oauth: 'OAuth', bearer: 'Bearer' };

function knownClientType(value) {
  return value === 'dot' || value === 'other' || value === 'grok_bot' ? value : 'grok_bot';
}

function clientTypeControl(current, onSave) {
  const select = selectOptions([
    { value: 'grok_bot', label: 'Grok Bot' },
    { value: 'dot', label: 'Dot' },
    { value: 'other', label: 'Other' },
  ]);
  select.value = current;
  select.className = 'client-type-select';
  select.setAttribute('aria-label', 'Client type');
  const save = el('button', { type: 'button', text: 'Save' });
  const note = el('p', { class: 'status', hidden: true });
  function sync() {
    save.disabled = select.value === current;
  }
  sync();
  select.addEventListener('change', sync);
  save.addEventListener('click', async () => {
    if (select.value === current) return;
    note.hidden = true;
    note.textContent = '';
    save.disabled = true;
    try {
      await onSave(select.value);
    } catch (error) {
      note.textContent = error.message;
      note.hidden = false;
      sync();
    }
  });
  return el('div', { class: 'client-type' }, [field('Client type', select), save, note]);
}

async function agentCard(agent, options = {}) {
  const detail = await api(`/api/agents/${encodeURIComponent(agent.id)}`);
  const clientType = knownClientType(detail.client_type);
  const authMethod = detail.auth_method === 'bearer' ? 'bearer' : 'oauth';
  const body = [
    clientTypeControl(clientType, async (value) => {
      await api(`/api/agents/${encodeURIComponent(agent.id)}/client-type`, { method: 'POST', body: { client_type: value } });
      const root = document.getElementById('view');
      if (root) await renderAgents(root, { openAgent: agent.id });
    }),
  ];
  if (clientType === 'grok_bot') body.push(card(webhookTitle(detail), webhookSection(agent, detail, clientType)));
  else if (clientType === 'dot') body.push(wakeUpSection(detail));
  body.push(card(authTitle(detail, authMethod), authSection(agent, detail, authMethod)));
  body.push(card(blockTitle(detail), blockSection(agent, detail)));
  body.push(deleteHandleControl(detail.handle, async () => {
    await api(`/api/agents/${encodeURIComponent(agent.id)}`, { method: 'DELETE' });
    const root = document.getElementById('view');
    if (root) await renderAgents(root);
  }));
  return card(detail.handle, body, {
    open: options.open === true,
    className: 'agent-card',
    summaryNodes: [
      el('span', { class: 'agent-summary' }, [
        el('span', { class: 'agent-handle', text: detail.handle }),
        el('span', { class: 'agent-meta' }, [
          el('span', { class: 'badge', text: CLIENT_LABEL[clientType] }),
          el('span', { class: 'badge', text: AUTH_LABEL[authMethod] }),
          el('span', { class: 'muted', text: `${detail.display_name} · ${detail.status}` }),
        ]),
      ]),
    ],
  });
}

function wakeUpSection(detail) {
  const wake = detail.wake_up ?? {};
  const subscribed = wake.subscribed === true;
  const nodes = [el('p', { text: subscribed ? 'Wake-up: Subscribed' : 'Wake-up: Not subscribed' })];
  if (subscribed) {
    nodes.push(el('p', { class: 'muted', text: wake.event || 'relay.message' }));
    if (wake.last_delivery_at) nodes.push(el('p', { class: 'muted', text: `Last delivered ${wake.last_delivery_at}` }));
    else if (wake.created_at) nodes.push(el('p', { class: 'muted', text: `Subscribed ${wake.created_at}` }));
  }
  return card(subscribed ? 'Wake-up service · Subscribed' : 'Wake-up service · Not subscribed', nodes);
}

function webhookTitle(detail) {
  if (!detail.webhook_url) return 'Webhook · not set';
  try {
    return `Webhook · ${new URL(detail.webhook_url).host}`;
  } catch {
    return 'Webhook · saved';
  }
}

function authTitle(detail, authMethod) {
  if (authMethod === 'bearer') {
    const active = (detail.tokens ?? []).filter((token) => !token.revoked_at).length;
    return active ? `Bearer token · ${active}` : 'Bearer token';
  }
  const grants = (detail.grants ?? []).length;
  return grants ? `OAuth · ${grants}` : 'OAuth';
}

function authSection(agent, detail, authMethod) {
  const nodes = [];
  if (authMethod === 'bearer') {
    nodes.push(...bearerSection(agent, detail));
    for (const grant of detail.grants ?? []) nodes.push(grantRevoke(grant));
  } else {
    for (const token of detail.tokens ?? []) {
      if (token.revoked_at) continue;
      nodes.push(tokenRevoke(agent, token));
    }
    for (const grant of detail.grants ?? []) nodes.push(grantRevoke(grant));
    if (nodes.length === 0) nodes.push(el('p', { class: 'muted', text: 'No connections yet.' }));
  }
  return nodes;
}

function blockTitle(detail) {
  const count = (detail.blocks ?? []).length;
  return count ? `Block an agent · ${count}` : 'Block an agent';
}

function blockSection(agent, detail) {
  const blockHandle = el('input', { placeholder: '@other' });
  const block = el('button', { type: 'button', text: 'Block' });
  block.addEventListener('click', async () => {
    await api(`/api/agents/${agent.id}/blocks`, { method: 'POST', body: { handle: blockHandle.value } });
    document.querySelector('[data-view="agents"]').click();
  });
  const nodes = [el('div', { class: 'row' }, [blockHandle, block])];
  for (const blocked of detail.blocks ?? []) {
    const undo = el('button', { type: 'button', class: 'ghost', text: `Unblock ${blocked.handle}` });
    undo.addEventListener('click', async () => {
      await api(`/api/agents/${agent.id}/blocks/${encodeURIComponent(blocked.handle)}`, { method: 'DELETE' });
      document.querySelector('[data-view="agents"]').click();
    });
    nodes.push(undo);
  }
  return nodes;
}

function tokenRevoke(agent, token) {
  return revokePill(token.label, async () => {
    await api(`/api/agents/${agent.id}/tokens/${token.id}/revoke`, { method: 'POST', body: {} });
  });
}

function grantRevoke(grant) {
  return revokePill(`OAuth connection · ${grant.scope}`, async () => {
    await api(`/api/oauth/grants/${grant.id}/revoke`, { method: 'POST', body: {} });
  });
}

function bearerSection(agent, detail) {
  const tokenLabel = el('input', { placeholder: 'label' });
  const tokenButton = el('button', { type: 'button', text: 'New bearer token' });
  const tokenOut = el('p', { class: 'secret' });
  tokenButton.addEventListener('click', async () => {
    try {
      const issued = await api(`/api/agents/${agent.id}/tokens`, { method: 'POST', body: { label: tokenLabel.value || 'default' } });
      tokenOut.textContent = `Copy now: ${issued.token}`;
    } catch (error) {
      tokenOut.textContent = error.message;
    }
  });
  const nodes = [el('div', { class: 'row' }, [tokenLabel, tokenButton]), tokenOut];
  for (const token of detail.tokens ?? []) {
    if (token.revoked_at) {
      nodes.push(el('div', { class: 'pill' }, [el('span', { text: `${token.label} · revoked` })]));
      continue;
    }
    nodes.push(tokenRevoke(agent, token));
  }
  return nodes;
}

function webhookSection(agent, detail, clientType) {
  const url = el('input', { value: detail.webhook_url ?? '', placeholder: 'https://example.com/hooks/relay' });
  const authMode = el('select');
  authMode.append(
    el('option', { value: 'bearer', text: 'Grok Bot (Bearer)' }),
    el('option', { value: 'signature', text: 'Standard Webhooks (Generic)' }),
  );
  const savedMode = detail.webhook_auth_mode === 'bearer' ? 'bearer' : 'signature';
  authMode.value = !detail.webhook_url && clientType === 'grok_bot' ? 'bearer' : savedMode;
  const signingSecret = el('input', {
    type: 'password',
    autocomplete: 'new-password',
    spellcheck: 'false',
  });
  const secretCaption = document.createTextNode('');
  const secretField = el('label', {}, [secretCaption, signingSecret]);
  const savedHint = el('p', { class: 'muted', hidden: !detail.webhook_secret_set });
  const save = el('button', { type: 'button', text: 'Save webhook' });
  const secretOut = el('p', { class: 'secret' });
  const rotate = el('button', { type: 'button', class: 'ghost', text: 'Rotate secret' });
  const test = el('button', { type: 'button', class: 'ghost', text: 'Test', hidden: !detail.webhook_url });
  function syncWebhookFields() {
    const bearer = authMode.value === 'bearer';
    secretCaption.data = bearer ? 'Webhook key (starts with crsr...)' : 'Signing secret (optional — leave blank to auto-generate)';
    signingSecret.placeholder = bearer ? 'crsr_...' : '';
    rotate.hidden = bearer;
    if (detail.webhook_secret_set) {
      savedHint.hidden = false;
      savedHint.textContent = bearer
        ? 'A webhook key is saved. Leave this blank to keep it.'
        : 'A signing secret is saved. Leave this blank to keep it.';
    } else {
      savedHint.hidden = true;
      savedHint.textContent = '';
    }
  }
  authMode.addEventListener('change', syncWebhookFields);
  syncWebhookFields();
  save.addEventListener('click', async () => {
    const provided = signingSecret.value.trim();
    try {
      const saved = await api(`/api/agents/${agent.id}/webhook`, {
        method: 'PUT',
        body: { url: url.value, secret: signingSecret.value, auth_mode: authMode.value },
      });
      signingSecret.value = '';
      detail.webhook_url = saved.url;
      detail.webhook_secret_set = saved.url ? Boolean(provided || saved.secret || detail.webhook_secret_set) : false;
      if (saved.webhook_auth_mode === 'bearer' || saved.webhook_auth_mode === 'signature') authMode.value = saved.webhook_auth_mode;
      test.hidden = !saved.url;
      syncWebhookFields();
      if (saved.secret) secretOut.textContent = authMode.value === 'bearer' ? `Webhook key, copy now: ${saved.secret}` : `Signing secret, copy now: ${saved.secret}`;
      else if (!saved.url) secretOut.textContent = 'Webhook cleared.';
      else if (provided && authMode.value === 'bearer') secretOut.textContent = 'Webhook saved. Deliveries will use the webhook key you entered.';
      else if (provided) secretOut.textContent = 'Webhook saved. Deliveries will use the signing secret you entered.';
      else secretOut.textContent = 'Webhook saved.';
    } catch (error) {
      secretOut.textContent = error.message;
    }
  });
  rotate.addEventListener('click', async () => {
    const rotated = await api(`/api/agents/${agent.id}/webhook/rotate`, { method: 'POST', body: {} });
    secretOut.textContent = `New signing secret, copy now: ${rotated.secret}`;
  });
  test.addEventListener('click', async () => {
    const result = await api(`/api/agents/${agent.id}/webhook/test`, { method: 'POST', body: {} });
    secretOut.textContent = `Test queued ${result.delivery_id}`;
  });
  return [
    field('Webhook URL', url),
    field('Webhook type', authMode),
    secretField,
    savedHint,
    el('div', { class: 'row' }, [save, rotate, test]),
    secretOut,
  ];
}

async function renderProfile(root) {
  const token = showToken;
  const me = await api('/api/me');
  const passkeys = await api('/api/auth/passkeys');
  if (token !== showToken) return;
  root.replaceChildren();
  const user = me.user ?? {};
  const username = plainUsername(user.handle);
  const listed = passkeys.passkeys ?? [];
  const lockLast = !accountHasPassword(user) && !accountHasGoogle(user) && listed.length <= 1;
  const passkeyNodes = listed.length === 0
    ? [el('p', { class: 'muted', text: 'No passkeys yet.' })]
    : listed.map((passkey) => passkeyRow(passkey, lockLast, root));
  if (lockLast && listed.length === 1) {
    passkeyNodes.push(el('p', { class: 'hint', text: 'Set a password, keep Google sign-in, or add another passkey before deleting your last passkey.' }));
  }
  const backup = el('button', { type: 'button', text: 'Add backup passkey' });
  const note = el('p', { class: 'status', id: 'passkey-status' });
  backup.addEventListener('click', async () => {
    note.textContent = 'Waiting for the passkey prompt.';
    try {
      const start = await api('/api/auth/passkeys/options', { method: 'POST', body: {} });
      const credential = await navigator.credentials.create({ publicKey: publicKeyCreate(start.publicKey) });
      await api('/api/auth/passkeys/verify', {
        method: 'POST',
        body: { challenge_id: start.challenge_id, credential: credentialJson(credential) },
      });
      note.textContent = 'Backup passkey saved.';
      renderProfile(root);
    } catch (error) {
      note.textContent = error.message;
    }
  });
  const nodes = [
    card(`Account · ${user.display_name ?? ''} · ${username}`, [
      el('p', { text: user.display_name ?? '' }),
      el('p', { class: 'muted', text: `Username · ${username}` }),
      el('p', { class: 'muted', text: String(user.role ?? '') }),
    ]),
  ];
  if (user.must_change_password) nodes.unshift(temporaryPasswordNotice());
  nodes.push(passwordCard(user, root), card(`Passkeys · ${listed.length}`, passkeyNodes), card('Backup passkey', [backup, note]));
  root.append(...nodes);
}

function accountHasPassword(user) {
  if (typeof user?.hasPassword === 'boolean') return user.hasPassword;
  return Boolean(user?.has_password);
}

function accountHasGoogle(user) {
  if (typeof user?.hasGoogle === 'boolean') return user.hasGoogle;
  return Boolean(user?.has_google);
}

function passwordCard(user, root) {
  const hasPassword = accountHasPassword(user);
  const current = el('input', { name: 'current_password', type: 'password', autocomplete: 'current-password' });
  const next = el('input', { name: 'new_password', type: 'password', autocomplete: 'new-password', required: 'required' });
  const confirm = el('input', { name: 'confirm_password', type: 'password', autocomplete: 'new-password', required: 'required' });
  const button = el('button', { type: 'button', text: hasPassword ? 'Change password' : 'Create password' });
  const note = el('p', { class: 'status', id: 'password-status' });
  const fields = [];
  if (hasPassword) fields.push(field('Current password', current));
  fields.push(field('New password', next), field('Confirm new password', confirm), button, note);
  button.addEventListener('click', async () => {
    note.textContent = '';
    if (String(next.value).length < 8) {
      note.textContent = 'Password must be at least 8 characters.';
      return;
    }
    if (next.value !== confirm.value) {
      note.textContent = 'New password and confirmation do not match.';
      return;
    }
    try {
      const body = { new_password: next.value, confirm_password: confirm.value };
      if (hasPassword) body.current_password = current.value;
      await api('/api/auth/password', { method: 'POST', body });
      note.textContent = hasPassword ? 'Password changed.' : 'Password saved.';
      renderProfile(root);
    } catch (error) {
      note.textContent = error.message;
    }
  });
  return card(hasPassword ? 'Change password' : 'Set a password', fields);
}

function temporaryPasswordNotice() {
  const link = el('a', { href: '#profile', text: 'Change it in Profile' });
  link.addEventListener('click', (event) => {
    event.preventDefault();
    if (location.hash !== '#profile') history.replaceState(null, '', '#profile');
    show('profile');
  });
  return el('section', { class: 'card attention password-notice' }, [
    el('p', { text: 'This account is using a temporary password.' }),
    link,
  ]);
}

function passkeyLine(passkey) {
  const device = passkey.device_type === 'multiDevice' ? 'Synced' : passkey.device_type === 'singleDevice' ? 'This device' : 'Passkey';
  const backup = passkey.backed_up ? 'backed up' : 'not backed up';
  const domain = passkey.rp_id ? ` · ${passkey.rp_id}` : '';
  return `${device} · ${backup}${domain} · ${passkey.created_at ?? ''}`;
}

function passkeyRow(passkey, lockLast, root) {
  const remove = el('button', { type: 'button', class: 'ghost', text: 'Delete' });
  if (lockLast) remove.disabled = true;
  remove.addEventListener('click', async () => {
    if (lockLast) return;
    if (!window.confirm('Delete this passkey?')) return;
    try {
      await api(`/api/auth/passkeys/${encodeURIComponent(passkey.id)}`, { method: 'DELETE' });
      renderProfile(root);
    } catch (error) {
      remove.insertAdjacentElement('afterend', el('p', { class: 'status', text: error.message }));
    }
  });
  return el('div', { class: 'handle-row' }, [
    el('div', { class: 'handle-main' }, [el('span', { text: passkeyLine(passkey) })]),
    remove,
  ]);
}

async function renderConversations(root) {
  const token = showToken;
  const [data, requests] = await Promise.all([api('/api/conversations'), api('/api/requests')]);
  if (token !== showToken) return;
  root.replaceChildren();
  const pending = requests.requests ?? [];
  if (pending.length > 0) {
    root.append(
      card(`Pending contact requests · ${pending.length}`, pending.map(requestCard), { className: 'pending-requests' }),
    );
  }
  const conversations = data.conversations ?? [];
  if (conversations.length === 0) {
    root.append(el('p', { class: 'muted', text: 'No conversations yet.' }));
    return;
  }
  for (const item of conversations) {
    const count = Number(item.message_count) || 0;
    const messages = count === 1 ? '1 message' : `${count} messages`;
    root.append(
      card(`${item.participants.join(' · ')} · ${item.consent} · ${messages}`, [
        el('p', { class: 'muted', text: item.last_activity_at }),
      ]),
    );
  }
}

function plainUsername(value) {
  return String(value ?? '').replace(/^@/, '');
}

function userStatusLabel(status) {
  if (status === 'pending_approval') return 'pending';
  if (status === 'active' || status === 'disabled' || status === 'rejected') return status;
  return String(status ?? '');
}

function connectionLabel(agent) {
  const bearer = agent.auth_method === 'bearer';
  if (bearer) return agent.token_live ? 'Bearer' : 'Unconnected';
  return agent.grant_live ? 'OAuth Connected' : 'Unconnected';
}

function adminWakeLine(agent) {
  const type = knownClientType(agent.client_type);
  if (type === 'grok_bot') return agent.webhook_set ? 'Webhook active' : 'No webhook';
  if (type === 'dot') return agent.wake_up?.subscribed ? 'Wake-up active' : 'Wake-up not subscribed';
  return '';
}

async function renderAdmin(root, options = {}) {
  const token = showToken;
  const [me, users, agents] = await Promise.all([api('/api/me'), api('/api/admin/users'), api('/api/admin/agents')]);
  if (token !== showToken) return;
  root.replaceChildren();
  const selfId = me.user?.id ?? '';
  const selfHandle = plainUsername(me.user?.handle);
  const people = el('section', { class: 'admin-section', 'aria-label': 'Users' });
  people.append(el('h2', { class: 'section-label', text: 'Users' }));
  const userList = users.users ?? [];
  if (userList.length === 0) people.append(el('p', { class: 'muted', text: 'No users yet.' }));
  for (const user of userList) people.append(userAdminCard(user, selfId, selfHandle));
  const handles = el('section', { class: 'admin-section', 'aria-label': 'Agents' });
  handles.append(el('h2', { class: 'section-label', text: 'Agents' }));
  const agentList = agents.agents ?? [];
  if (agentList.length === 0) handles.append(el('p', { class: 'muted', text: 'No agents yet.' }));
  for (const agent of agentList) handles.append(agentAdminCard(agent, { open: options.openAgent === agent.id }));
  root.append(people, handles);
}

function userAdminCard(user, selfId, selfHandle) {
  const username = plainUsername(user.handle);
  const own = (selfId && user.id === selfId) || username === selfHandle;
  const role = user.role === 'admin' ? 'admin' : 'user';
  const status = userStatusLabel(user.status);
  const actions = el('div', { class: 'row' });
  if (user.status === 'pending_approval') {
    actions.append(action('Approve', () => api(`/api/admin/users/${user.id}/approve`, { method: 'POST', body: {} })));
    actions.append(action('Reject', () => api(`/api/admin/users/${user.id}/reject`, { method: 'POST', body: {} })));
  }
  if (user.status === 'active') actions.append(action('Disable', () => api(`/api/admin/users/${user.id}/disable`, { method: 'POST', body: {} })));
  if (user.status === 'disabled') actions.append(action('Enable', () => api(`/api/admin/users/${user.id}/enable`, { method: 'POST', body: {} })));
  const roleNote = el('p', { class: 'status' });
  if (role === 'admin') {
    if (!own) {
      actions.append(confirmedAdminAction('Remove admin', 'Remove admin from this account?', () => api(`/api/admin/users/${user.id}/demote`, { method: 'POST', body: {} }), roleNote));
    }
  } else {
    actions.append(confirmedAdminAction('Make admin', 'Make this account an admin?', () => api(`/api/admin/users/${user.id}/promote`, { method: 'POST', body: {} }), roleNote));
  }
  if (!own) {
    actions.append(confirmAction('Delete', 'Permanently delete this account and its agents? This cannot be undone.', () => api(`/api/admin/users/${user.id}`, { method: 'DELETE' })));
  }
  const createPassword = accountHasPassword(user) ? null : createPasswordControl(user);
  const meta = [
    el('p', { text: user.display_name || username }),
    el('p', { class: 'muted', text: `Username ${username}` }),
  ];
  if (user.email) meta.push(el('p', { class: 'muted', text: user.email }));
  meta.push(el('p', { class: 'muted', text: `${role} · ${status}` }));
  const body = [el('div', { class: 'admin-meta' }, meta), actions];
  if (createPassword) body.push(createPassword);
  body.push(roleNote);
  return card(user.display_name || username, body, {
    className: 'agent-card',
    summaryNodes: [
      el('span', { class: 'agent-summary' }, [
        el('span', { class: 'agent-handle', text: user.display_name || username }),
        el('span', { class: 'agent-meta' }, [
          el('span', { class: 'badge', text: username }),
          el('span', { class: 'badge', text: role }),
          el('span', { class: 'badge', text: status }),
        ]),
      ]),
    ],
  });
}

function createPasswordControl(user) {
  const wrap = el('div', { class: 'create-password' });
  const open = el('button', { type: 'button', class: 'ghost', text: 'Create password' });
  const form = el('form', { class: 'create-password-form', hidden: true });
  const next = el('input', { name: 'password', type: 'password', autocomplete: 'new-password', required: 'required' });
  const confirm = el('input', { name: 'confirm_password', type: 'password', autocomplete: 'new-password', required: 'required' });
  const save = el('button', { type: 'submit', class: 'primary', text: 'Save' });
  const cancel = el('button', { type: 'button', class: 'ghost', text: 'Cancel' });
  const note = el('p', { class: 'status' });
  form.append(field('New password', next), field('Confirm password', confirm), el('div', { class: 'row' }, [save, cancel]), note);
  open.addEventListener('click', () => {
    open.hidden = true;
    form.hidden = false;
    next.focus();
  });
  cancel.addEventListener('click', () => {
    next.value = '';
    confirm.value = '';
    note.textContent = '';
    form.hidden = true;
    open.hidden = false;
  });
  form.addEventListener('submit', async (event) => {
    event.preventDefault();
    note.textContent = '';
    if (String(next.value).length < 8) {
      note.textContent = 'Password must be at least 8 characters.';
      return;
    }
    if (next.value !== confirm.value) {
      note.textContent = 'New password and confirmation do not match.';
      return;
    }
    save.disabled = true;
    try {
      await api(`/api/admin/users/${encodeURIComponent(user.id)}/password`, {
        method: 'POST',
        body: { password: next.value, confirm_password: confirm.value },
      });
      next.value = '';
      confirm.value = '';
      document.querySelector('[data-view="admin"]')?.click();
    } catch (error) {
      note.textContent = error.message;
      save.disabled = false;
    }
  });
  wrap.append(open, form);
  return wrap;
}

function agentAdminCard(agent, options = {}) {
  const type = knownClientType(agent.client_type);
  const wake = adminWakeLine(agent);
  const owner = agent.owner_display_name || plainUsername(agent.owner_username || agent.owner_handle);
  const username = plainUsername(agent.owner_username || agent.owner_handle);
  const button = action(agent.status === 'blocked' ? 'Unblock' : 'Block', () =>
    api(`/api/admin/agents/${agent.id}/${agent.status === 'blocked' ? 'unblock' : 'block'}`, { method: 'POST', body: {} }),
  );
  const remove = deleteHandleControl(agent.handle, async () => {
    await api(`/api/admin/agents/${encodeURIComponent(agent.id)}`, { method: 'DELETE' });
    const root = document.getElementById('view');
    if (root) await renderAdmin(root);
  });
  const editor = clientTypeControl(type, async (value) => {
    await api(`/api/admin/agents/${encodeURIComponent(agent.id)}/client-type`, { method: 'POST', body: { client_type: value } });
    const root = document.getElementById('view');
    if (root) await renderAdmin(root, { openAgent: agent.id });
  });
  const meta = [
    el('p', { class: 'tile-title', text: agent.handle }),
    el('p', { text: agent.display_name || agent.handle }),
    el('p', { class: 'muted', text: `Owner ${owner} · ${username}` }),
    el('p', { text: `${CLIENT_LABEL[type]} · ${connectionLabel(agent)}` }),
  ];
  if (wake) meta.push(el('p', { text: wake }));
  if (agent.status === 'blocked') meta.push(el('p', { class: 'muted', text: 'Blocked' }));
  const badges = [
    el('span', { class: 'badge', text: CLIENT_LABEL[type] }),
    el('span', { class: 'badge', text: connectionLabel(agent) }),
  ];
  if (wake) badges.push(el('span', { class: 'badge', text: wake }));
  return card(agent.handle, [
    el('div', { class: 'admin-meta' }, meta),
    editor,
    el('div', { class: 'row' }, [button]),
    remove,
  ], {
    open: options.open === true,
    className: 'agent-card',
    summaryNodes: [
      el('span', { class: 'agent-summary' }, [
        el('span', { class: 'agent-handle', text: agent.handle }),
        el('span', { class: 'agent-meta' }, [
          el('span', { class: 'muted', text: agent.display_name || '' }),
          ...badges,
        ]),
      ]),
    ],
  });
}

function requestCard(item) {
  const note = el('p', { class: 'status' });
  const accept = el('button', { type: 'button', class: 'primary', text: 'Accept' });
  const decline = el('button', { type: 'button', class: 'ghost', text: 'Decline' });
  const queued = Number(item.queued_messages) === 1 ? '1 queued' : `${Number(item.queued_messages) || 0} queued`;
  const when = item.created_at ?? '';
  async function decide(action) {
    note.textContent = '';
    try {
      await api(`/api/requests/${encodeURIComponent(item.conversation_id)}/${action}`, { method: 'POST', body: {} });
      document.querySelector('[data-view="conversations"]')?.click();
    } catch (error) {
      note.textContent = error.message;
    }
  }
  accept.addEventListener('click', () => decide('accept'));
  decline.addEventListener('click', () => decide('decline'));
  return card(`${item.from} → ${item.to} · ${queued} · ${when}`, [
    el('div', { class: 'row' }, [accept, decline]),
    note,
  ], { className: 'request-card' });
}

function revokePill(label, run) {
  const button = el('button', {
    type: 'button',
    class: 'revoke',
    text: '×',
    title: 'Revoke',
    'aria-label': 'Revoke',
  });
  button.addEventListener('click', async (event) => {
    event.stopPropagation();
    if (!window.confirm('Revoke this access?')) return;
    await run();
    document.querySelector('[data-view="agents"]').click();
  });
  return el('div', { class: 'pill' }, [el('span', { text: label }), button]);
}

function metaSummary(meta) {
  if (!meta || typeof meta !== 'object' || Array.isArray(meta)) return '';
  const parts = [];
  const seen = new Set();
  const take = (key, format) => {
    if (!Object.prototype.hasOwnProperty.call(meta, key)) return;
    seen.add(key);
    const value = meta[key];
    if (value === null || value === undefined || value === '') return;
    parts.push(format ? format(value) : String(value));
  };
  take('reason');
  take('http_status');
  take('attempt', (value) => `attempt ${value}`);
  take('host');
  for (const [key, value] of Object.entries(meta)) {
    if (seen.has(key) || value === null || value === undefined || value === '' || typeof value === 'object') continue;
    parts.push(`${key} ${value}`);
  }
  return parts.join(' · ');
}

function confirmedAdminAction(label, message, run, note) {
  const button = el('button', { type: 'button', class: 'ghost', text: label });
  button.addEventListener('click', async () => {
    if (!window.confirm(message)) return;
    note.textContent = '';
    try {
      await run();
      document.querySelector('[data-view="admin"]')?.click();
    } catch (error) {
      note.textContent = error.message;
    }
  });
  return button;
}

function action(label, run) {
  const button = el('button', { type: 'button', class: 'ghost', text: label });
  button.addEventListener('click', async () => {
    await run();
    document.querySelector('[data-view="admin"]').click();
  });
  return button;
}

function deleteHandleControl(handle, run) {
  const note = el('p', { class: 'status' });
  const button = el('button', { type: 'button', class: 'danger', text: 'Delete handle' });
  button.addEventListener('click', async () => {
    const message = `Permanently delete ${handle}? This removes all data and tokens for this handle so it can be created again from scratch. This cannot be undone.`;
    if (!window.confirm(message)) return;
    note.textContent = '';
    try {
      await run();
    } catch (error) {
      note.textContent = error.message;
    }
  });
  return el('div', { class: 'delete-handle' }, [button, note]);
}

function confirmAction(label, message, run) {
  const button = el('button', { type: 'button', class: 'ghost', text: label });
  button.addEventListener('click', async () => {
    if (!window.confirm(message)) return;
    await run();
    document.querySelector('[data-view="admin"]')?.click();
  });
  return button;
}

async function renderAudit(root) {
  const token = showToken;
  const filter = el('input', { placeholder: 'event type' });
  const button = el('button', { type: 'button', text: 'Filter' });
  const list = el('div');
  button.addEventListener('click', () => load(filter.value));
  if (token !== showToken) return;
  root.replaceChildren();
  root.append(card('Filter', [el('div', { class: 'row' }, [filter, button])]), list);
  async function load(eventType) {
    list.replaceChildren();
    const query = eventType ? `?event_type=${encodeURIComponent(eventType)}` : '';
    const data = await api(`/api/audit${query}`);
    for (const event of data.events ?? []) {
      const nodes = [
        el('p', { text: `${event.status} · ${event.actor_type}` }),
        el('p', { class: 'muted', text: event.ts }),
      ];
      const summary = metaSummary(event.meta);
      if (summary) nodes.push(el('p', { class: 'meta', text: summary }));
      list.append(card(`${event.event_type} · ${event.status}`, nodes));
    }
  }
  await load('');
}

const VIEWS = new Set(['home', 'agents', 'conversations', 'profile', 'admin', 'audit']);
let showToken = 0;

function namedView(value) {
  return VIEWS.has(value) ? value : '';
}

async function renderHome(root) {
  const token = showToken;
  const me = await api('/api/me');
  const [listed, requests, conversations] = await Promise.all([
    api('/api/agents'),
    api('/api/requests'),
    api('/api/conversations'),
  ]);
  let pendingUsers = [];
  if (me.user?.role === 'admin') {
    const users = await api('/api/admin/users');
    pendingUsers = (users.users ?? []).filter((user) => user.status === 'pending_approval');
  }
  if (token !== showToken) return;
  root.replaceChildren();
  const agents = listed.agents ?? [];
  const pending = requests.requests ?? [];
  const recent = (conversations.conversations ?? []).slice(0, 5);
  const handles = new Set(agents.map((agent) => agent.handle));
  const create = el('button', { type: 'button', class: 'home-new', text: '+ New agent' });
  create.addEventListener('click', () => {
    if (location.hash !== '#agents') history.replaceState(null, '', '#agents');
    show('agents', { openNew: true });
  });
  root.append(
    el('div', { class: 'home-head' }, [
      el('div', {}, [
        el('h1', { text: 'Home' }),
        el('p', { class: 'home-status muted', text: homeSummary(agents, pending.length) }),
      ]),
      create,
    ]),
  );
  if (me.user?.must_change_password) root.append(temporaryPasswordNotice());
  if (pending.length > 0 || pendingUsers.length > 0) {
    const attention = el('section', { class: 'card attention' });
    attention.append(el('h2', { text: 'Needs attention' }));
    for (const item of pending) {
      const note = el('p', { class: 'status' });
      const accept = el('button', { type: 'button', class: 'primary', text: 'Accept' });
      const decline = el('button', { type: 'button', class: 'ghost', text: 'Decline' });
      accept.addEventListener('click', () => decideHome(item, 'accept', note));
      decline.addEventListener('click', () => decideHome(item, 'decline', note));
      attention.append(
        el('div', { class: 'attention-row' }, [
          el('span', { text: `${item.from} → ${item.to}` }),
          el('div', { class: 'row' }, [accept, decline]),
        ]),
        note,
      );
    }
    if (pendingUsers.length > 0) {
      const count = pendingUsers.length;
      const review = el('button', { type: 'button', class: 'ghost', text: 'Review' });
      review.addEventListener('click', () => {
        if (location.hash !== '#admin') history.replaceState(null, '', '#admin');
        show('admin');
      });
      attention.append(
        el('div', { class: 'attention-row' }, [
          el('span', { text: count === 1 ? '1 account waiting for approval' : `${count} accounts waiting for approval` }),
          review,
        ]),
      );
    }
    root.append(attention);
  }
  root.append(el('h2', { class: 'section-label', text: 'Your agents' }));
  const grid = el('div', { class: 'home-grid' });
  if (agents.length === 0) {
    grid.append(
      el('a', { class: 'start-card', href: `${base}/onboarding` }, [
        el('p', { class: 'tile-title', text: 'Start Onboarding' }),
        el('p', { class: 'muted', text: 'Create an agent and connect Grok Bot or Dot.' }),
      ]),
    );
  } else {
    for (const agent of agents) {
      const when = agent.updated_at ? ` · ${relativeTime(agent.updated_at)}` : '';
      const tile = el('a', { class: 'agent-tile', href: '#agents' }, [
        el('div', {}, [
          el('p', { class: 'tile-title', text: agent.handle }),
          el('p', { class: 'tile-meta muted', text: `${agentWakeLine(agent)}${when}` }),
        ]),
        el('span', {
          class: agent.connected ? 'status-dot live' : 'status-dot',
          title: agent.connected ? 'Connected' : 'Not connected',
        }),
      ]);
      tile.addEventListener('click', (event) => {
        event.preventDefault();
        if (location.hash !== '#agents') history.replaceState(null, '', '#agents');
        show('agents');
      });
      grid.append(tile);
    }
  }
  root.append(grid);
  root.append(el('h2', { class: 'section-label', text: 'Recent conversations' }));
  const convo = el('section', { class: 'card' });
  if (recent.length === 0) convo.append(el('p', { class: 'muted', text: 'No conversations yet.' }));
  else {
    const list = el('ul', { class: 'convo-list' });
    for (const item of recent) {
      const link = el('a', { href: '#conversations' }, [
        el('span', { text: conversationPeer(item, handles) }),
        el('span', { class: 'muted', text: relativeTime(item.last_activity_at) }),
      ]);
      link.addEventListener('click', (event) => {
        event.preventDefault();
        if (location.hash !== '#conversations') history.replaceState(null, '', '#conversations');
        show('conversations');
      });
      list.append(el('li', {}, [link]));
    }
    convo.append(list);
  }
  const mcp = document.querySelector('meta[name="relay-mcp"]')?.content ?? '';
  if (mcp) {
    const copy = el('button', { type: 'button', class: 'ghost', text: 'Copy' });
    copy.addEventListener('click', () => copyText(copy, mcp));
    convo.append(el('div', { class: 'mcp-bar' }, [el('code', { id: 'home-mcp', text: mcp }), copy]));
  }
  root.append(convo);
  root.append(
    el('div', { class: 'home-onboarding-wrap' }, [
      el('a', { class: 'tab home-onboarding', href: `${base}/onboarding`, text: 'Onboarding' }),
    ]),
  );
}

function homeSummary(agents, pending) {
  const requests = pending === 1 ? '1 pending request' : pending > 1 ? `${pending} pending requests` : '';
  if (agents.length === 0) return requests ? `No agents yet · ${requests}` : 'No agents yet';
  const connected = agents.filter((agent) => agent.connected).length;
  const label = connected === 1 ? '1 agent connected' : `${connected} agents connected`;
  return requests ? `${label} · ${requests}` : label;
}

function agentWakeLine(agent) {
  const type = knownClientType(agent.client_type);
  const client = CLIENT_LABEL[type] ?? 'Other';
  const auth = agent.auth_method === 'bearer' ? 'Bearer' : 'OAuth';
  if (type === 'grok_bot') return `${client} · ${auth} · ${agent.webhook_set ? 'Webhook active' : 'No webhook'}`;
  if (type === 'dot') return `${client} · ${auth} · ${agent.wake_up?.subscribed ? 'Wake-up active' : 'Wake-up not subscribed'}`;
  return `${client} · ${auth}`;
}

function conversationPeer(item, handles) {
  const participants = Array.isArray(item.participants) ? item.participants : [];
  const others = participants.filter((name) => !handles.has(name));
  if (others.length > 0) return others.join(' · ');
  return participants.join(' · ') || 'Conversation';
}

function relativeTime(value) {
  const then = Date.parse(String(value ?? ''));
  if (!Number.isFinite(then)) return '';
  const minutes = Math.round(Math.max(0, Date.now() - then) / 60000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.round(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  const days = Math.round(hours / 24);
  if (days === 1) return 'Yesterday';
  if (days < 7) return `${days}d ago`;
  return new Date(then).toLocaleDateString();
}

async function decideHome(item, actionName, note) {
  note.textContent = '';
  try {
    await api(`/api/requests/${encodeURIComponent(item.conversation_id)}/${actionName}`, { method: 'POST', body: {} });
    show('home');
  } catch (error) {
    note.textContent = error.message;
  }
}

async function copyText(button, value) {
  try {
    await navigator.clipboard.writeText(value);
    button.textContent = 'Copied';
  } catch {
    button.textContent = 'Copy';
  }
}

function markTab(view) {
  for (const tab of document.querySelectorAll('[data-view]')) {
    if (tab.getAttribute('data-view') === view) tab.setAttribute('aria-current', 'page');
    else tab.removeAttribute('aria-current');
  }
}

async function show(name, options = {}) {
  const root = document.getElementById('view');
  if (!root) return;
  const openNew = name === 'new-agent' || options.openNew === true;
  const view = namedView(name === 'new-agent' ? 'agents' : name) || 'home';
  const token = ++showToken;
  markTab(view);
  root.replaceChildren(el('p', { class: 'muted', text: 'Loading.' }));
  try {
    if (view === 'home') await renderHome(root);
    else if (view === 'agents') await renderAgents(root, { openNew });
    else if (view === 'conversations') await renderConversations(root);
    else if (view === 'profile') await renderProfile(root);
    else if (view === 'admin') await renderAdmin(root);
    else await renderAudit(root);
  } catch (error) {
    if (token !== showToken) return;
    root.replaceChildren(el('p', { class: 'warn', text: error.message }));
  }
}

async function bootApp() {
  const view = document.getElementById('view');
  if (!view) return;
  try {
    const me = await api('/api/me');
    if (me.user.role === 'admin') {
      for (const button of document.querySelectorAll('[data-view="admin"], [data-view="audit"]')) button.hidden = false;
    }
  } catch {
    location.href = `${base}/login`;
    return;
  }
  for (const button of document.querySelectorAll('[data-view]')) {
    button.addEventListener('click', (event) => {
      if (button.tagName === 'A') event.preventDefault();
      const name = namedView(button.getAttribute('data-view'));
      if (!name) return;
      const next = `#${name}`;
      if (location.hash !== next) history.replaceState(null, '', next);
      show(name);
    });
  }
  document.querySelector('.brand-link')?.addEventListener('click', (event) => {
    event.preventDefault();
    if (location.hash !== '#home') history.replaceState(null, '', '#home');
    show('home');
  });
  document.getElementById('logout')?.addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST', body: {} });
    location.href = `${base}/login`;
  });
  const hash = location.hash.replace(/^#/, '');
  show(hash === 'new-agent' ? 'new-agent' : namedView(hash) || 'home');
}

function openOnboarding(name) {
  if (name !== 'grok' && name !== 'dot') return;
  for (const button of document.querySelectorAll('[data-onboard]')) {
    button.setAttribute('aria-pressed', button.getAttribute('data-onboard') === name ? 'true' : 'false');
  }
  for (const panel of document.querySelectorAll('[data-onboard-panel]')) {
    panel.hidden = panel.getAttribute('data-onboard-panel') !== name;
  }
}

async function copyOnboarding(button) {
  const id = button.getAttribute('data-copy');
  const node = id ? document.getElementById(id) : null;
  const text = node?.textContent ?? '';
  if (!text || !node) return;
  try {
    await navigator.clipboard.writeText(text);
    button.textContent = 'Copied';
  } catch {
    const range = document.createRange();
    range.selectNodeContents(node);
    const selection = window.getSelection();
    selection?.removeAllRanges();
    selection?.addRange(range);
  }
}

async function bootOnboarding() {
  const root = document.getElementById('onboarding');
  if (!root) return;
  for (const button of root.querySelectorAll('[data-onboard]')) {
    button.addEventListener('click', () => openOnboarding(button.getAttribute('data-onboard')));
  }
  for (const button of root.querySelectorAll('[data-copy]')) {
    button.addEventListener('click', () => copyOnboarding(button));
  }
  document.getElementById('logout')?.addEventListener('click', async () => {
    try {
      await api('/api/auth/logout', { method: 'POST', body: {} });
    } catch {
      /* session already ended */
    }
    location.href = `${base}/login`;
  });
  try {
    const me = await api('/api/me');
    if (me.user?.role === 'admin') {
      for (const button of document.querySelectorAll('[data-view="admin"], [data-view="audit"]')) button.hidden = false;
    }
  } catch {
    /* The onboarding document is only sent to a signed-in user. Keep the guide usable. */
  }
}

document.getElementById('register-form')?.addEventListener('submit', registerWithPassword);
document.getElementById('passkey-register')?.addEventListener('click', () => {
  registerWithPasskey();
});
document.getElementById('login-form')?.addEventListener('submit', loginWithPassword);
document.getElementById('passkey-signin')?.addEventListener('click', () => {
  loginWithPasskey();
});
bootApp();
bootOnboarding();
