# domainschecker.net

High-speed, deterministic **Bulk Domain Health & Technical Diagnostics Suite** for agencies, DevOps engineers, and IT administrators.

Paste up to **25 domains** at once and stream live open-protocol diagnostics across **6 modules**:
1. **DNS + Reverse DNS (`PTR`)** — `A`, `AAAA`, `MX` (with O(1) mail provider auto-detection), `NS`, `TXT`, `SOA`, `PTR`.
2. **Email Auth** — Recursive SPF DFS graph resolver (RFC 7208 10-lookup hard cap & cycle detection), `_dmarc` policy audit, honest DKIM `INFO` ("Requires selector").
3. **Deep Web SSL/TLS** — Native TLS socket on port 443 with SNI, full certificate chain verification, TLS protocol & cipher suite, and exact OpenSSL error codes.
4. **Domain Security** — `DNSSEC` (`DS`), `CAA`, `HSTS`, `_mta-sts`, and O(1) URLhaus / OpenPhish threat list checks.
5. **Domain Expiry & Age** — Pre-indexed IANA RDAP `Map` + raw TCP Port 43 WHOIS fallback.
6. **HTTP Redirect Chain** — Iterative `http://` → `https://` manual hop tracer (max 5 hops) with O(H) loop detection.

---

## Architecture

- **`api/`** — Node.js `>=22.12.0` + TypeScript (`strict: true`), Fastify + `@fastify/cors` + `undici`. In-memory O(1) LRU cache (2,000 domains, 30-min TTL), bounded 5-worker concurrency pool, 4,000 ms per-module `AbortController` timeouts, per-IP O(1) sliding-window rate limiter, and `application/x-ndjson` streaming. Ready for Render Free Tier via [render.yaml](render.yaml).
- **`web/`** — Astro 7.4+ (`output: 'static'`, `trailingSlash: 'never'`), Tailwind CSS v4 (`@tailwindcss/vite`), `@astrojs/react` + `lucide-react` ONLY for `<BulkScanner client:load />`, self-hosted `@fontsource` fonts (`Space Grotesk`, `IBM Plex Sans`, `IBM Plex Mono`), and 8 cross-linked static SEO/AEO routes. Ready for Cloudflare Workers Static Assets via [web/wrangler.jsonc](web/wrangler.jsonc) (no SSR adapter, no `main` field).

---

## Local Development

### 1. Run the Backend API (`http://localhost:8787`)
```bash
cd api
npm install
npm test
npm run dev
```

### 2. Run the Static Frontend (`http://localhost:4321`)
```bash
cd web
npm install
npm run dev
```

### 3. Production Builds
```bash
# Backend
cd api && npm run typecheck && npm run build

# Frontend (static ./dist for Cloudflare Workers Static Assets)
cd web && npm run build
```

---

## API Endpoints

- `GET /health` — Service uptime, memory RSS, LRU cache stats, RDAP index & threat-intel status.
- `GET /api/v1/check?domain=example.com` — Single-domain deterministic JSON diagnostic (20 req/hr per IP).
- `POST /api/v1/scan` — Bulk NDJSON streaming scan for up to 25 domains (`{ "domains": "example.com\ncloudflare.com" }`, 5 scans / 15 min per IP).
