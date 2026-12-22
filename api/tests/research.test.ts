import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  computeDomainNameScore,
  generateAlternativeCandidates,
  normalizeResearchQuery,
  parseHtmlPreviewMetadata,
  researchCache,
} from '../src/checks/research.js';
import { buildServer } from '../src/server.js';

describe('Domain Research Engine', () => {
  it('parses Open Graph tags, HTML entities, relative URLs, and fallbacks', () => {
    const html = `
      <!doctype html>
      <html>
        <head>
          <title>Fallback Title &amp; More</title>
          <meta property="og:title" content="Love.com: Clean &amp; Green Store" />
          <meta property="og:site_name" content="Love.com" />
          <meta name="description" content="Shop eco-friendly &#39;wellness&#39; products." />
          <meta property="og:image" content="/assets/og-card.png" />
          <link rel="icon" href="/icons/fav.svg" />
        </head>
        <body>Hello</body>
      </html>
    `;
    const meta = parseHtmlPreviewMetadata(html, 'https://love.com/');
    assert.equal(meta.title, 'Love.com: Clean & Green Store');
    assert.equal(meta.siteName, 'Love.com');
    assert.equal(meta.description, "Shop eco-friendly 'wellness' products.");
    assert.equal(meta.image, 'https://love.com/assets/og-card.png');
    assert.equal(meta.favicon, 'https://love.com/icons/fav.svg');

    const bare = parseHtmlPreviewMetadata('<html><head></head></html>', 'https://example.org/test');
    assert.equal(bare.title, null);
    assert.equal(bare.siteName, 'example.org');
    assert.equal(bare.image, null);
    assert.equal(bare.favicon, 'https://example.org/favicon.ico');
  });

  it('scores short clean .com higher than hyphenated, digit-heavy, or flagged domains', () => {
    const clean = computeDomainNameScore('love.com', 'clean');
    const messy = computeDomainNameScore('my-123-super-long-test-99.xyz', 'clean');
    const flagged = computeDomainNameScore('love.com', 'flagged');

    assert.equal(clean.label, 'Strong');
    assert.ok(clean.overall > messy.overall);
    assert.equal(clean.breakdown.extension, 100);
    assert.equal(flagged.label, 'Weak');
    assert.ok(flagged.overall <= 35);
    assert.match(clean.note, /Not a price appraisal/i);
  });

  it('generates 8 valid unique alternative candidates excluding the original domain', () => {
    const alts = generateAlternativeCandidates('love.com');
    assert.equal(alts.length, 8);
    assert.equal(new Set(alts).size, 8);
    assert.equal(alts.includes('love.com'), false);
    assert.ok(alts.every((d) => d.endsWith('.com')));

    const prefixed = generateAlternativeCandidates('getacme.io');
    assert.equal(prefixed.length, 8);
    assert.equal(prefixed.includes('getacme.io'), false);
    assert.ok(prefixed.every((d) => d.endsWith('.io')));
  });

  it('normalizes brand names and full URLs for research queries', () => {
    assert.deepEqual(normalizeResearchQuery('love'), { ok: true, domain: 'love.com' });
    assert.deepEqual(normalizeResearchQuery('https://www.cloudflare.com/dns/?ref=1'), {
      ok: true,
      domain: 'cloudflare.com',
    });
    assert.equal(normalizeResearchQuery('').ok, false);
    assert.equal(normalizeResearchQuery('192.168.1.1').ok, false);
  });

  it('validates /api/v1/research bad requests with HTTP 400', async () => {
    researchCache.clear();
    const app = await buildServer({ skipRemoteBootstrap: true, logger: false });
    try {
      const missing = await app.inject({ method: 'GET', url: '/api/v1/research' });
      assert.equal(missing.statusCode, 400);

      const invalid = await app.inject({
        method: 'GET',
        url: '/api/v1/research?domain=not%20valid!!!',
      });
      assert.equal(invalid.statusCode, 400);
    } finally {
      await app.close();
    }
  });
});
