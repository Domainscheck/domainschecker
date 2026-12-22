# AGENTS.md — domainschecker.net Engineering Constitution

You are a Principal Full-Stack Systems Engineer and Technical SEO Architect building **domainschecker.net**—a high-speed, deterministic **Bulk Domain Health & Technical Diagnostics Suite** for agencies, developers, and IT admins.

Read this entire specification before writing any code. Never deviate from these constraints unless explicitly instructed.

---

## 1. Product Goal & Scope (Phase 1 MVP)
- **Core Wedge:** Paste up to 25 domains at once → get instant, 100% deterministic technical diagnostics across 6 open-protocol modules (DNS/rDNS, SPF/DMARC, Deep Web SSL/TLS, Domain Security, RDAP/WHOIS Expiry, HTTP Redirect Chains), plus 1-click CSV and Markdown/Slack export.
- **No Auth, No Database, No Billing in Phase 1:** Validate demand via a **Waitlist CTA Bar** (`$9/mo Daily Automated Monitoring — Early Access`) posting directly to a webhook (Pabbly / Formspree / Google Sheets).
- **Zero Paid APIs & Zero Guessing:** Every check uses free, native protocols. If a registry or host blocks/times out, return `status: "UNAVAILABLE"` with an honest reason. NEVER fabricate, mock, or guess data.

---

## 2. Locked Tech Stack & Free-Tier Guardrails
### Backend (`api/`) — Render Free Tier (750 hrs/mo, No Card)
- **Runtime:** Node.js `>=22.12.0` + TypeScript (`strict: true`, zero `any`).
- **Framework:** Fastify + `@fastify/cors` + `undici`.
- **Persistence:** In-memory **LRU Cache** ONLY (30-min TTL). NEVER add Render's free Postgres (it wipes after 30 days).
- **Platform Constraints:**
  - Outbound SMTP ports (`25`, `465`, `587`) are blocked on Render Free Tier → **DO NOT** build live Mail-SSL STARTTLS checks in Phase 1 (deferred to Phase 2 VPS).
  - **DO NOT** query live Spamhaus/URIBL from Render's shared IP (triggers false-positive blocks) and **NEVER** check website `A`-record IPs against email RBLs.
  - Keep JSON payloads compact (5 GB/month free bandwidth limit).

### Frontend (`web/`) — Cloudflare Workers Static Assets (Free, Unlimited)
- **Framework:** **Astro 7.4+** (`output: 'static'`).
- **CRITICAL:** **DO NOT** install `@astrojs/cloudflare` SSR adapter. Deploy static `./dist` via `wrangler.jsonc` with `"assets": { "directory": "./dist", "not_found_handling": "404-page" }` and **NO `main` field**.
- **Styling:** **Tailwind CSS v4** via `@tailwindcss/vite` (`@import "tailwindcss";` + `@theme` tokens in `src/styles/global.css` — no legacy `tailwind.config.js`).
- **Interactivity:** `@astrojs/react` + `lucide-react` ONLY for the `<BulkScanner client:load />` island. Every heading, comparison table, RFC reference table, and FAQ MUST be pure static `.astro` HTML (0 KB JS).

---

## 3. Strict DSA & Systems Engineering Mandates
Every core utility must be implemented cleanly with explicit time/space complexity awareness:
1. **O(1) LRU Cache with TTL (`api/src/dsa/lruCache.ts`):** Custom or verified Doubly-Linked List + Hash Map structure supporting `O(1)` `get`/`set`, strict max capacity (2,000 domains), and lazy + periodic TTL eviction (30 minutes) to prevent memory leaks on Render's 512 MB RAM limit.
2. **Bounded Concurrency Semaphore / Worker Pool (`api/src/dsa/workerPool.ts`):** Process max `5` domains concurrently per scan (`O(N)` scheduling, bounded memory) with a strict `4,000 ms` `AbortController` timeout per diagnostic module so one dead domain never blocks the stream.
3. **SPF Recursive Resolver — DFS with Cycle Detection (`api/src/checks/emailAuth.ts`):** Treat SPF `include:` and `redirect=` chains as a Directed Graph. Use DFS with a `visited: Set<string>` to detect circular loops (`O(V + E)`), short-circuit immediately if DNS lookups exceed the **RFC 7208 hard limit of 10**, and flag `FAIL`.
4. **Redirect Chain Tracer — Iterative Cycle Detection (`api/src/checks/redirect.ts`):** Start at `http://{domain}` with `redirect: "manual"`, max `5` hops. Track visited URLs in a `Set<string>` (`O(H)`) to explicitly flag redirect loops and missing HTTP→HTTPS upgrades.
5. **O(1) Indexed Lookups:**
   - Pre-index IANA's `dns.json` RDAP bootstrap file into a `Map<tld, rdapUrl>` on startup (`O(1)` lookup).
   - Pre-load URLhaus / OpenPhish domain threat lists into a `Set<string>` on startup (`O(1)` lookup, refreshed every 12h).
   - Map MX suffixes to providers (Google Workspace, Microsoft 365, Zoho, Proton, Fastmail) via an indexed suffix lookup map.
6. **Sliding-Window / Token-Bucket Rate Limiter (`api/src/dsa/rateLimiter.ts`):** Per-IP `O(1)` rate limiting (`5 bulk scans / 15 min` on `POST /api/v1/scan`; `20 requests / hour` on `GET /api/v1/check`) with automatic stale-bucket pruning.
7. **Single-Pass Input Sanitizer (`O(N)`):** Strip protocols/paths/ports, normalize Unicode/IDN to ASCII Punycode (`url.domainToASCII`), validate against RFC 1035 hostname rules, deduplicate via `Set`, and hard-cap at `25` domains.
8. **NDJSON Streaming (`application/x-ndjson`):** Stream each domain result immediately upon completion for perceived zero-latency UX.

---

## 4. The 6 Deterministic Diagnostic Modules
1. **DNS + Reverse DNS (`dns.ts`):** `A`, `AAAA`, `MX` (+ mail provider auto-detect), `NS`, `TXT`, `SOA`, and `PTR` (`dns.reverse()`) on resolved `A` IPs.
2. **Email Auth (`emailAuth.ts`):** Recursive SPF (`<=10` lookups) + `_dmarc.{domain}` policy (`p=none` = `WARN`, missing = `FAIL`). NEVER guess DKIM selectors—return `status: "INFO", note: "Requires selector"`.
3. **Deep Web SSL/TLS (`ssl.ts`):** Native `tls.connect()` on port `443` with SNI (`rejectUnauthorized: false` to inspect broken certs). Return validity, days remaining, issuer, TLS protocol, **certificate chain verification**, **cipher suite**, and exact error codes (`CERT_HAS_EXPIRED`, `ERR_TLS_CERT_ALTNAME_INVALID`, `ECONNREFUSED`).
4. **Domain Security (`security.ts`):** `DNSSEC` (`DS` record), `CAA`, `HSTS` header, `_mta-sts` TXT record, and `O(1)` URLhaus/OpenPhish `Set` match.
5. **Domain Expiry & Age (`rdap.ts`):** Cached IANA RDAP `Map` + raw TCP Port 43 WHOIS fallback. Return creation date, expiry date, age in years, registrar, EPP status, or `UNAVAILABLE` if blocked.
6. **Redirect Chain (`redirect.ts`):** `http://` → `https://` hop-by-hop status codes (`301`/`302`/`307`/`308`/`200`), final URL, loop detection.

---

## 5. Neo-Brutalist Developer UI/UX Design System
This must feel like a **precision, high-craft developer instrument**—never generic SaaS or low-effort AI output.
- **Aesthetic:** Editorial / Industrial Neo-Brutalism.
  - Canvas: Warm Paper `#F7F6F2` | Card Surface: Pure White `#FFFFFF` | Dark Inspector/Code Blocks: Matte Charcoal `#111111`.
  - Borders: Crisp `2px solid #111111` everywhere (cards, inputs, pills, table frames).
  - Shadows: Hard zero-blur offset shadows (`4px 4px 0px #111111` on cards/buttons; `2px 2px 0px #111111` on badges).
  - Primary Accent: Electric Lime `#B7F52A` (black text `#111111` for high WCAG AAA contrast).
  - Semantic Status Pills (2px black border, uppercase mono): `PASS` (`#B7F52A` bg / `#111111` text), `WARN` (`#FFD026` bg / `#111111` text), `FAIL` (`#FF4D4D` bg / `#FFFFFF` text), `UNAVAILABLE` (`#E5E5E0` bg / `#111111` text).
- **Trending Technical Typography (Self-hosted via `@fontsource` to eliminate CLS):**
  - Display / Headings: **`Space Grotesk`** (700, tight `-0.03em` tracking).
  - UI / Body: **`IBM Plex Sans`** (400/500/600).
  - Technical Data (domains, IPs, TTLs, SPF counts, status codes): **`IBM Plex Mono`** (`font-variant-numeric: tabular-nums`).
- **Top UX Principles:**
  - Scanner input is **immediately above the fold** on every tool page.
  - Tactile micro-interactions: primary buttons physically depress on `:active` (`translate(2px, 2px)` + shadow reduces to `2px 2px 0px`).
  - Keyboard-first: `Cmd/Ctrl + Enter` triggers scan.
  - Cold-start transparency: If first byte > 3s, show an explicit Neo-Brutalist status banner: *"WAKING DIAGNOSTIC ENGINE (~30–50s ON COLD START)..."*.
  - Slide-over `ResultDrawer` for raw DNS/SPF/SSL/Chain inspection without cluttering the bulk table.
  - Client-side **CSV Export** + **1-Click Copy Markdown/Slack Report** (with subtle `Checked via domainschecker.net` footer).

---

## 6. Non-Negotiable 2026 SEO, AEO & Performance Rules
- **Routes (9 Cross-Linked Static Pages):**
  1. `/` (`domain checker`, `check domain availability`, `check domain history before buying`)
  2. `/domain-health-checker` (`domain health checker`, `full dns check`)
  3. `/bulk-dns-checker` (`bulk dns check`, `bulk mx lookup`, `full dns lookup`)
  4. `/bulk-ssl-checker` (`bulk ssl checker`, `ssl certificate chain checker`, `ssl cipher checker`)
  5. `/bulk-spf-dmarc-checker` (`bulk spf check`, `spf validation tool`, `dmarc syntax check`)
  6. `/reverse-dns-lookup` (`rdns check`, `bulk reverse dns lookup`, `check ptr online`)
  7. `/domain-redirect-checker` (`domain redirect checker`, `redirect checker tool`)
  8. `/mxtoolbox-alternative` (`mxtoolbox alternative`)
  9. `/domain-monitoring` (`domain monitoring service`, `domain monitoring tool`, dedicated waitlist page)
- **Technical SEO Checklist:**
  - `trailingSlash: 'never'` in `astro.config.mjs`.
  - `<SEOHead.astro>` enforces exact `<link rel="canonical">` and `og:url` parity (stripping `?domains=`, `?domain=`, `?query=` query params). Inject `<meta name="robots" content="noindex, follow">` if query params exist.
  - Stackable JSON-LD on every tool page: `SoftwareApplication` + `FAQPage` (matching visible Q&As) + `BreadcrumbList`.
  - Static content below the fold (400-600 words per page): Answer-first troubleshooting H2s + concrete reference tables, strictly inside `.astro` HTML.
  - Auto-generated sitemap via `@astrojs/sitemap`, edge 301s via `public/_redirects`, `public/robots.txt`, and `public/llms.txt` documenting all routes plus `GET /api/v1/availability?query=example.com` and `GET /api/v1/check?domain=example.com`.
  - **Core Web Vitals Targets:** LCP < 1.2s, CLS = 0, **INP < 200ms**. Use **Cloudflare Web Analytics** only (no heavy third-party tag bloat).

---

## 7. Copywriting & Editorial Rules
1. **Direct, factual copy only:** Cut marketing fluff and AI buzzwords (never use *comprehensive, seamless, powerful, next-gen, cutting-edge, empower, elevate, leverage, robust, actionable insights*).
2. **Zero em dashes:** Never use em dashes in copy, headings, page titles, meta descriptions, JSON-LD, or UI strings. Use periods, commas, colons, or parentheses instead.
3. **State exact facts and limits bluntly:** Report what was checked and what came back. Never guess or imply checks we did not run (for example, state clearly when RDAP hides status or when Wayback has no archived pages).
4. **Literal UI labels:** Buttons say what clicking them does (`Check domain`, `View Wayback snapshots`, `Check Google index`). Statuses stay blunt and consistent (`Available`, `Taken`, `Verify at registrar`, `No Wayback history`, `Past site found`, `Flagged`).
5. **One search intent per URL:** Keep `<title>` tags at 50-60 characters, `<meta name="description">` at 140-155 characters, exactly one `<h1>` per page, and matching FAQs in visible HTML and JSON-LD. Always sync `routes.ts`, `_redirects`, `robots.txt`, and `llms.txt` when adding or moving routes.
