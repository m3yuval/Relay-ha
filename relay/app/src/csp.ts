// Chrome enforces form-action on every hop of the redirect chain after a form
// POST. An OAuth redirect_uri often continues to another host or a custom
// scheme, and naming only the first origin blocks that later hop. GET and POST
// /oauth/authorize therefore omit form-action. Every other response keeps
// form-action 'self'.

const DIRECTIVES_BEFORE_FORM_ACTION = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self'",
  "connect-src 'self'",
] as const;

const DIRECTIVES_AFTER_FORM_ACTION = ["frame-ancestors 'self'", "base-uri 'self'"] as const;

function policy(includeFormAction: boolean): string {
  const directives: string[] = [...DIRECTIVES_BEFORE_FORM_ACTION];
  if (includeFormAction) directives.push("form-action 'self'");
  directives.push(...DIRECTIVES_AFTER_FORM_ACTION);
  return directives.join('; ');
}

export const CONTENT_SECURITY_POLICY = policy(true);
export const AUTHORIZE_CONTENT_SECURITY_POLICY = policy(false);

export function contentSecurityPolicyForRequest(url: string): string {
  const path = new URL(url, 'http://relay.local').pathname;
  return path === '/oauth/authorize' ? AUTHORIZE_CONTENT_SECURITY_POLICY : CONTENT_SECURITY_POLICY;
}
