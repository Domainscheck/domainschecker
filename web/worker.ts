interface WorkerEnv {
  ASSETS: {
    fetch(request: Request): Promise<Response>;
  };
  API_ORIGIN?: string;
  ORIGIN_SECRET?: string;
}

const DEFAULT_API_ORIGIN = 'https://domainschecker.onrender.com';

export default {
  async fetch(request: Request, env: WorkerEnv): Promise<Response> {
    const url = new URL(request.url);

    // Static pages, assets, guides, and sitemap are served directly by Cloudflare Static Assets.
    if (!url.pathname.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, Accept, X-Turnstile-Token',
          'Access-Control-Max-Age': '86400',
        },
      });
    }

    const originSecret = (env.ORIGIN_SECRET ?? '').trim();
    if (!originSecret) {
      return new Response(
        JSON.stringify({
          error: 'PROXY_MISCONFIGURED',
          message: 'API proxy secret is not configured.',
        }),
        {
          status: 503,
          headers: { 'Content-Type': 'application/json; charset=utf-8' },
        }
      );
    }

    const apiOrigin = (env.API_ORIGIN ?? DEFAULT_API_ORIGIN).trim().replace(/\/+$/, '');
    const upstreamUrl = `${apiOrigin}${url.pathname}${url.search}`;

    // Build clean zero-trust upstream headers:
    // - Inject X-Origin-Secret from Worker secret
    // - Forward authentic Cloudflare edge CF-Connecting-IP
    // - Strip spoofable X-Forwarded-For and client Cache-Control / Pragma
    const headers = new Headers();
    const contentType = request.headers.get('Content-Type');
    if (contentType) headers.set('Content-Type', contentType);
    const accept = request.headers.get('Accept');
    if (accept) headers.set('Accept', accept);
    const turnstileToken = request.headers.get('X-Turnstile-Token');
    if (turnstileToken) headers.set('X-Turnstile-Token', turnstileToken);
    const origin = request.headers.get('Origin');
    if (origin) headers.set('Origin', origin);

    const clientIp = request.headers.get('CF-Connecting-IP');
    if (clientIp) headers.set('CF-Connecting-IP', clientIp);

    headers.set('X-Origin-Secret', originSecret);

    const hasBody = request.method !== 'GET' && request.method !== 'HEAD';
    const upstreamResponse = await fetch(upstreamUrl, {
      method: request.method,
      headers,
      body: hasBody ? request.body : undefined,
    });

    // Stream NDJSON / JSON response directly back to client without buffering
    const responseHeaders = new Headers(upstreamResponse.headers);
    responseHeaders.set('X-Content-Type-Options', 'nosniff');

    return new Response(upstreamResponse.body, {
      status: upstreamResponse.status,
      statusText: upstreamResponse.statusText,
      headers: responseHeaders,
    });
  },
};
