import { request as httpRequest, type IncomingMessage, Agent as HttpAgent } from 'node:http';
import { request as httpsRequest, Agent as HttpsAgent } from 'node:https';
import { assessDestination, type FailureReason, type PinnedAddress } from './ssrf.js';

export type PostResult =
  | { ok: true; status: number; body: string }
  | { ok: false; reason: FailureReason | 'redirect_blocked' | 'timeout' | 'connection_refused' | 'tls_error' | 'http_4xx' | 'http_5xx' | 'response_too_large'; status?: number };

const MAX_BODY = 65_536;

export async function postJson(
  rawUrl: string,
  body: string,
  headers: Record<string, string>,
  options: { allowPrivate: boolean; requireHttps: boolean },
): Promise<PostResult> {
  return sendOutbound('POST', rawUrl, body, headers, options);
}

export async function getLimited(
  rawUrl: string,
  options: { allowPrivate: boolean; requireHttps: boolean },
): Promise<PostResult> {
  return sendOutbound('GET', rawUrl, '', { accept: 'application/json', 'user-agent': 'Relay/1.0' }, options);
}

async function sendOutbound(
  method: 'GET' | 'POST',
  rawUrl: string,
  body: string,
  headers: Record<string, string>,
  options: { allowPrivate: boolean; requireHttps: boolean },
): Promise<PostResult> {
  const assessment = await assessDestination(rawUrl, options);
  if (!assessment.ok) return assessment;
  return connect(method, assessment.url, assessment.pinned, Buffer.from(body, 'utf8'), headers);
}

function connect(method: 'GET' | 'POST', url: URL, pinned: PinnedAddress, body: Buffer, headers: Record<string, string>): Promise<PostResult> {
  const secure = url.protocol === 'https:';
  const agent = secure ? new HttpsAgent({ keepAlive: false, maxSockets: 1 }) : new HttpAgent({ keepAlive: false, maxSockets: 1 });
  const request = secure ? httpsRequest : httpRequest;
  return new Promise((resolve) => {
    let settled = false;
    const finish = (result: PostResult) => {
      if (settled) return;
      settled = true;
      agent.destroy();
      resolve(result);
    };
    const req = request(
      {
        protocol: url.protocol,
        hostname: url.hostname,
        port: url.port || (secure ? 443 : 80),
        path: `${url.pathname}${url.search}`,
        method,
        agent,
        headers: {
          ...headers,
          ...(method === 'POST' ? { 'content-length': String(body.length) } : {}),
        },
        servername: url.hostname,
        timeout: 5000,
        lookup: (hostname, options, callback) => {
          const cb = typeof options === 'function' ? options : callback;
          if (hostname !== url.hostname && hostname !== pinned.address) {
            const error = new Error('ssrf_blocked') as NodeJS.ErrnoException;
            error.code = 'SSRF';
            cb(error, '', 4);
            return;
          }
          if (typeof options === 'object' && options && 'all' in options && options.all) {
            cb(null, [{ address: pinned.address, family: pinned.family }]);
            return;
          }
          cb(null, pinned.address, pinned.family);
        },
      },
      (res) => collect(req, res, finish),
    );
    req.on('timeout', () => {
      req.destroy();
      finish({ ok: false, reason: 'timeout' });
    });
    req.on('error', (error: NodeJS.ErrnoException) => {
      finish({ ok: false, reason: classify(error) });
    });
    if (method === 'POST') req.write(body);
    req.end();
  });
}

function collect(
  req: { destroy: () => void },
  res: IncomingMessage,
  finish: (result: PostResult) => void,
): void {
  const chunks: Buffer[] = [];
  let received = 0;
  res.on('data', (chunk: Buffer) => {
    received += chunk.length;
    if (received > MAX_BODY) {
      req.destroy();
      finish({ ok: false, reason: 'response_too_large', status: res.statusCode });
      return;
    }
    chunks.push(chunk);
  });
  res.on('end', () => {
    const status = res.statusCode ?? 0;
    const responseBody = Buffer.concat(chunks).toString('utf8');
    if (status >= 300 && status < 400) {
      finish({ ok: false, reason: 'redirect_blocked', status });
      return;
    }
    if (status >= 500) {
      finish({ ok: false, reason: 'http_5xx', status });
      return;
    }
    if (status >= 400 || status < 200) {
      finish({ ok: false, reason: 'http_4xx', status });
      return;
    }
    finish({ ok: true, status, body: responseBody });
  });
  res.on('error', () => finish({ ok: false, reason: 'connection_refused', status: res.statusCode }));
}

function classify(error: NodeJS.ErrnoException): Exclude<PostResult, { ok: true }>['reason'] {
  const code = error.code ?? '';
  if (code === 'SSRF') return 'ssrf_blocked';
  if (code === 'ECONNREFUSED' || code === 'EHOSTUNREACH' || code === 'ENETUNREACH') return 'connection_refused';
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') return 'dns_failed';
  if (code === 'ETIMEDOUT' || code === 'ESOCKETTIMEDOUT' || error.message === 'timeout') return 'timeout';
  if (code.startsWith('ERR_TLS') || code.includes('CERT') || code === 'UNABLE_TO_VERIFY_LEAF_SIGNATURE') return 'tls_error';
  return 'connection_refused';
}
