// Chrome and Safari apply CSP form-action to the redirect that follows a form POST.
// The consent page and the approval response must name that validated target,
// or the browser drops the 302 and the Approve button appears to do nothing.

const BLOCKED_SCHEMES = new Set(['javascript:', 'data:', 'blob:', 'file:', 'filesystem:', 'vbscript:', 'about:']);
const HTTPS_ORIGIN = /^https:\/\/[A-Za-z0-9.-]+(?::[0-9]{1,5})?$/;
const HTTP_LOOPBACK_ORIGIN = /^http:\/\/(?:127\.0\.0\.1|localhost)(?::[0-9]{1,5})?$/;
const CUSTOM_SCHEME = /^[a-z][a-z0-9+.-]*:$/;

export function contentSecurityPolicy(formAction = "'self'"): string {
  return `default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; form-action ${formAction}; frame-ancestors 'self'; base-uri 'self'`;
}

export const CONTENT_SECURITY_POLICY = contentSecurityPolicy();

/**
 * CSP source for a redirect URI that OAuth has already accepted and stored.
 * http(s) contributes its origin; any other scheme contributes `scheme:` only.
 * Returns undefined when the extracted token contains whitespace or `;`, or
 * does not match an allowlisted origin or scheme, so it is never copied into
 * the header.
 */
export function formActionSource(redirectUri: string): string | undefined {
  let url: URL;
  try {
    url = new URL(redirectUri);
  } catch {
    return undefined;
  }
  if (url.username || url.password) return undefined;

  if (url.protocol === 'https:' || url.protocol === 'http:') {
    const source = url.origin;
    if (!safeCspToken(source)) return undefined;
    if (url.protocol === 'https:' && HTTPS_ORIGIN.test(source)) return source;
    if (url.protocol === 'http:' && HTTP_LOOPBACK_ORIGIN.test(source)) return source;
    return undefined;
  }

  const source = url.protocol;
  if (!safeCspToken(source) || BLOCKED_SCHEMES.has(source) || !CUSTOM_SCHEME.test(source)) return undefined;
  return source;
}

export function contentSecurityPolicyForRedirect(redirectUri: string): string | undefined {
  const source = formActionSource(redirectUri);
  if (!source) return undefined;
  return contentSecurityPolicy(`'self' ${source}`);
}

function safeCspToken(source: string): boolean {
  return source.length > 0 && source !== 'null' && !/[\s;]/.test(source);
}
