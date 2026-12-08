import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import {
  evaluateDanglingCname,
  evaluateDnsSnapshot,
  evaluateMxReadiness,
  normalizeIpForCompare,
  verifyFcrdns,
  type DnsSnapshotInput,
} from '../src/checks/dns.js';
import {
  checkDkim,
  evaluateMtaSts,
  parseBimiRecord,
  parseDkimRecord,
  parseDmarcRecord,
  parseTlsRptRecord,
  resolveSpfGraph,
  type TxtLookupFn,
} from '../src/checks/emailAuth.js';
import {
  checkDnsblForIps,
  computeDnskeyTag,
  evaluateCaaRecords,
  evaluateDnssecEvidence,
  parseSecurityHeadersFromResponse,
} from '../src/checks/security.js';
import { evaluateSslInspection, type SslEvaluationInput } from '../src/checks/ssl.js';
import { traceRedirectChain, type HopFetcherFn } from '../src/checks/redirect.js';
import { evaluateRdapStatus, parseRegistrationDate } from '../src/checks/rdap.js';
import {
  evaluateDomainScoring,
  buildDiagnosticFindings,
  type DiagnosticModulesBundle,
} from '../src/scoring.js';
import {
  isPrivateOrReservedIp,
  sanitizePublicErrorMessage,
} from '../src/utils/networkGuard.js';
import { sanitizeDkimSelector } from '../src/dsa/sanitizer.js';
import { threatIntel } from '../src/data/threatIntel.js';
import { buildServer } from '../src/server.js';

function baseDnsSnapshot(overrides?: Partial<DnsSnapshotInput>): DnsSnapshotInput {
  return {
    domain: 'example.com',
    observedAt: '2026-12-08T00:00:00.000Z',
    resolversUsed: ['1.1.1.1', '8.8.8.8'],
    a: ['93.184.216.34'],
    aErrorClass: 'OK',
    aaaa: ['2606:2800:220:1:248:1893:25c8:1946'],
    aaaaErrorClass: 'OK',
    cname: [],
    cnameErrorClass: 'NODATA',
    mx: [
      {
        exchange: 'mail.example.com',
        priority: 10,
        provider: null,
        resolvedIps: ['93.184.216.35'],
        resolvable: true,
        tested: true,
        errorClass: 'OK',
      },
    ],
    mxErrorClass: 'OK',
    ns: ['ns1.example.com', 'ns2.example.com'],
    nsErrorClass: 'OK',
    txt: ['v=spf1 -all'],
    txtErrorClass: 'OK',
    soa: {
      nsname: 'ns1.example.com',
      hostmaster: 'hostmaster.example.com',
      serial: 2026120801,
      refresh: 7200,
      retry: 3600,
      expire: 1209600,
      minttl: 300,
    },
    soaErrorClass: 'OK',
    ptr: [{ ip: '93.184.216.34', hostnames: ['web.example.com'], status: 'PASS' }],
    durationMs: 25,
    ...overrides,
  };
}

describe('DNS Diagnostics Overhaul', () => {
  it('validates IPv4 and IPv6 independently and does not fail on missing AAAA or IPv6-only', () => {
    const dualStack = evaluateDnsSnapshot(baseDnsSnapshot());
    assert.equal(dualStack.status, 'PASS');
    assert.equal(dualStack.ipv4Status, 'PASS');
    assert.equal(dualStack.ipv6Status, 'PASS');
    assert.equal(dualStack.domainAvailability, 'PASS');

    // Missing AAAA is NOT_CONFIGURED, never FAIL
    const ipv4Only = evaluateDnsSnapshot(
      baseDnsSnapshot({ aaaa: [], aaaaErrorClass: 'NODATA' })
    );
    assert.equal(ipv4Only.status, 'PASS');
    assert.equal(ipv4Only.ipv4Status, 'PASS');
    assert.equal(ipv4Only.ipv6Status, 'NOT_CONFIGURED');

    // Missing A when AAAA is valid is NOT a DNS failure
    const ipv6Only = evaluateDnsSnapshot(
      baseDnsSnapshot({ a: [], aErrorClass: 'NODATA', ptr: [] })
    );
    assert.equal(ipv6Only.status, 'PASS');
    assert.equal(ipv6Only.domainAvailability, 'PASS');
    assert.equal(ipv6Only.ipv4Status, 'NOT_CONFIGURED');
    assert.equal(ipv6Only.ipv6Status, 'PASS');

    // Missing A + AAAA with valid CNAME is still valid DNS
    const cnameOnly = evaluateDnsSnapshot(
      baseDnsSnapshot({
        a: [],
        aErrorClass: 'NODATA',
        aaaa: [],
        aaaaErrorClass: 'NODATA',
        cname: ['cdn.provider.net'],
        cnameErrorClass: 'OK',
        ptr: [],
      })
    );
    assert.equal(cnameOnly.status, 'PASS');
    assert.equal(cnameOnly.domainAvailability, 'PASS');
  });

  it('handles Null MX, Missing MX, Invalid MX target, and Partial MX resolution accurately', () => {
    // Null MX (0 .)
    const nullMx = evaluateMxReadiness([
      { exchange: '', priority: 0, provider: null, resolvedIps: [], resolvable: false, tested: true },
    ]);
    assert.equal(nullMx.status, 'INFO');
    assert.equal(nullMx.isNullMx, true);

    // Missing MX -> NOT_CONFIGURED, domain not broken
    const missingMxSnap = evaluateDnsSnapshot(
      baseDnsSnapshot({ mx: [], mxErrorClass: 'NODATA' })
    );
    assert.equal(missingMxSnap.mxReadiness.status, 'NOT_CONFIGURED');
    assert.equal(missingMxSnap.domainAvailability, 'PASS');
    assert.equal(missingMxSnap.status, 'PASS');

    // Invalid bare IP MX target -> FAIL on email availability, domain still available
    const invalidMxSnap = evaluateDnsSnapshot(
      baseDnsSnapshot({
        mx: [
          {
            exchange: '93.184.216.35',
            priority: 10,
            provider: null,
            resolvedIps: [],
            resolvable: false,
            tested: true,
          },
        ],
      })
    );
    assert.equal(invalidMxSnap.mxReadiness.status, 'FAIL');
    assert.equal(invalidMxSnap.emailAvailability, 'FAIL');
    assert.equal(invalidMxSnap.domainAvailability, 'PASS');

    // Partial MX resolution -> WARN with accurate testedCount
    const partialMx = evaluateMxReadiness([
      {
        exchange: 'mx1.example.com',
        priority: 10,
        provider: null,
        resolvedIps: ['93.184.216.35'],
        resolvable: true,
        tested: true,
      },
      {
        exchange: 'mx2.dead.example',
        priority: 20,
        provider: null,
        resolvedIps: [],
        resolvable: false,
        tested: true,
      },
    ]);
    assert.equal(partialMx.status, 'WARN');
    assert.equal(partialMx.resolvableCount, 1);
    assert.equal(partialMx.testedCount, 2);
    assert.deepEqual(partialMx.unresolvableHosts, ['mx2.dead.example']);
  });

  it('differentiates NXDOMAIN, SERVFAIL, Timeout, and Single Nameserver', () => {
    // NXDOMAIN -> FAIL
    const nx = evaluateDnsSnapshot(
      baseDnsSnapshot({
        a: [],
        aErrorClass: 'NXDOMAIN',
        aaaa: [],
        aaaaErrorClass: 'NXDOMAIN',
        cname: [],
        cnameErrorClass: 'NXDOMAIN',
        mx: [],
        mxErrorClass: 'NXDOMAIN',
        ns: [],
        nsErrorClass: 'NXDOMAIN',
        txt: [],
        txtErrorClass: 'NXDOMAIN',
        soa: null,
        soaErrorClass: 'NXDOMAIN',
        ptr: [],
      })
    );
    assert.equal(nx.status, 'FAIL');
    assert.equal(nx.domainAvailability, 'FAIL');

    // SERVFAIL -> UNAVAILABLE (never inferred as missing)
    const servfail = evaluateDnsSnapshot(
      baseDnsSnapshot({
        a: [],
        aErrorClass: 'SERVFAIL',
        aaaa: [],
        aaaaErrorClass: 'SERVFAIL',
        mx: [],
        mxErrorClass: 'SERVFAIL',
        ns: [],
        nsErrorClass: 'SERVFAIL',
        txt: [],
        txtErrorClass: 'SERVFAIL',
        soa: null,
        soaErrorClass: 'SERVFAIL',
        ptr: [],
      })
    );
    assert.equal(servfail.status, 'UNAVAILABLE');
    assert.equal(servfail.domainAvailability, 'UNAVAILABLE');

    // Timeout -> UNAVAILABLE
    const timeout = evaluateDnsSnapshot(
      baseDnsSnapshot({
        a: [],
        aErrorClass: 'TIMEOUT',
        aaaa: [],
        aaaaErrorClass: 'TIMEOUT',
        mx: [],
        mxErrorClass: 'TIMEOUT',
        ns: [],
        nsErrorClass: 'TIMEOUT',
        txt: [],
        txtErrorClass: 'TIMEOUT',
        soa: null,
        soaErrorClass: 'TIMEOUT',
        ptr: [],
      })
    );
    assert.equal(timeout.status, 'UNAVAILABLE');

    // Single nameserver -> WARN redundancy, domainAvailability remains PASS
    const singleNs = evaluateDnsSnapshot(
      baseDnsSnapshot({ ns: ['ns1.example.com'] })
    );
    assert.equal(singleNs.domainAvailability, 'PASS');
    assert.equal(singleNs.nsRedundancyStatus, 'WARN');
    assert.equal(singleNs.status, 'WARN');
  });
});

describe('SPF RFC 7208 Complete Matrix', () => {
  it('handles missing, multiple, +all, ~all, ?all, missing all, and invalid mechanisms', async () => {
    const missing = await resolveSpfGraph('none.example', async () => []);
    assert.equal(missing.status, 'NOT_CONFIGURED');

    const multi = await resolveSpfGraph('multi.example', async () => [
      'v=spf1 -all',
      'v=spf1 ~all',
    ]);
    assert.equal(multi.status, 'FAIL');
    assert.equal(multi.syntaxValid, false);

    // +all is syntactically valid but dangerously permissive
    const plusAll = await resolveSpfGraph('open.example', async () => ['v=spf1 +all']);
    assert.equal(plusAll.status, 'FAIL');
    assert.equal(plusAll.syntaxValid, true);
    assert.equal(plusAll.allQualifier, '+all');

    const softFail = await resolveSpfGraph('soft.example', async () => ['v=spf1 ip4:93.184.216.34 ~all']);
    assert.equal(softFail.status, 'PASS');
    assert.equal(softFail.allQualifier, '~all');

    const neutral = await resolveSpfGraph('neutral.example', async () => ['v=spf1 ip4:93.184.216.34 ?all']);
    assert.equal(neutral.status, 'WARN');

    const noAll = await resolveSpfGraph('noall.example', async () => ['v=spf1 ip4:93.184.216.34']);
    assert.equal(noAll.status, 'WARN');
    assert.equal(noAll.allQualifier, 'none');

    const invalidMech = await resolveSpfGraph('badmech.example', async () => [
      'v=spf1 bogusmech:123 ip4:999.999.999.999 -all',
    ]);
    assert.equal(invalidMech.status, 'FAIL');
    assert.equal(invalidMech.syntaxValid, false);
    assert.equal(invalidMech.invalidMechanisms.length, 2);
  });

  it('distinguishes 8 lookups (WARN), 10 lookups (WARN), >10 lookups (FAIL), recursive redirect, void lookups, and DNS timeout', async () => {
    // 8 lookups -> preventative WARN
    const eight = await resolveSpfGraph('eight.example', async (h) => {
      if (h === 'eight.example') {
        return ['v=spf1 a mx include:s1.ex include:s2.ex include:s3.ex include:s4.ex include:s5.ex include:s6.ex -all'];
      }
      return ['v=spf1 ip4:93.184.216.34 ~all'];
    });
    assert.equal(eight.lookupCount, 8);
    assert.equal(eight.status, 'WARN');

    // 10 lookups -> preventative WARN (still compliant with RFC 7208 <= 10!)
    const ten = await resolveSpfGraph('ten.example', async (h) => {
      if (h === 'ten.example') {
        return ['v=spf1 include:s1.ex include:s2.ex include:s3.ex include:s4.ex include:s5.ex include:s6.ex include:s7.ex include:s8.ex include:s9.ex include:s10.ex -all'];
      }
      return ['v=spf1 ip4:93.184.216.34 ~all'];
    });
    assert.equal(ten.lookupCount, 10);
    assert.equal(ten.status, 'WARN');

    // 11 lookups -> FAIL
    const eleven = await resolveSpfGraph('eleven.example', async (h) => {
      if (h === 'eleven.example') {
        return ['v=spf1 a include:s1.ex include:s2.ex include:s3.ex include:s4.ex include:s5.ex include:s6.ex include:s7.ex include:s8.ex include:s9.ex include:s10.ex -all'];
      }
      return ['v=spf1 ip4:93.184.216.34 ~all'];
    });
    assert.equal(eleven.status, 'FAIL');
    assert.ok(eleven.lookupCount > 10);

    // Recursive redirect inherits -all cleanly -> PASS
    const redir = await resolveSpfGraph('redir.example', async (h) => {
      if (h === 'redir.example') return ['v=spf1 redirect=_spf.provider.example'];
      if (h === '_spf.provider.example') return ['v=spf1 ip4:93.184.216.34 -all'];
      return [];
    });
    assert.equal(redir.status, 'PASS');
    assert.equal(redir.hasRedirect, true);
    assert.equal(redir.allQualifier, '-all');

    // >2 void lookups -> WARN
    const voidSpf = await resolveSpfGraph('void.example', async (h) => {
      if (h === 'void.example') return ['v=spf1 include:missing1.ex include:missing2.ex include:missing3.ex -all'];
      throw Object.assign(new Error('NXDOMAIN'), { code: 'ENOTFOUND' });
    });
    assert.equal(voidSpf.voidLookupCount, 3);
    assert.equal(voidSpf.status, 'WARN');

    // DNS timeout -> UNAVAILABLE
    const timedOut = await resolveSpfGraph('timeout.example', async () => {
      throw Object.assign(new Error('ETIMEOUT'), { code: 'ETIMEOUT' });
    });
    assert.equal(timedOut.status, 'UNAVAILABLE');
  });
});

describe('DMARC, DKIM, MTA-STS, and TLS-RPT', () => {
  it('validates all DMARC scenarios including partial pct, sp, duplicate, invalid, and external rua', () => {
    assert.equal(parseDmarcRecord([]).status, 'FAIL');
    assert.equal(parseDmarcRecord([]).hasRua, false);

    const pNone = parseDmarcRecord(['v=DMARC1; p=none; rua=mailto:d@example.com'], {
      domain: 'example.com',
    });
    assert.equal(pNone.status, 'WARN');
    assert.equal(pNone.syntaxValid, true);
    assert.equal(pNone.policy, 'none');

    const pQuar = parseDmarcRecord(['v=DMARC1; p=quarantine; sp=reject; rua=mailto:d@example.com'], {
      domain: 'example.com',
    });
    assert.equal(pQuar.status, 'PASS');
    assert.equal(pQuar.subdomainPolicy, 'reject');

    const partialPct = parseDmarcRecord(['v=DMARC1; p=reject; pct=25; rua=mailto:d@example.com'], {
      domain: 'example.com',
    });
    assert.equal(partialPct.status, 'WARN');
    assert.equal(partialPct.pct, 25);

    const invalidPol = parseDmarcRecord(['v=DMARC1; p=block']);
    assert.equal(invalidPol.status, 'FAIL');

    const dup = parseDmarcRecord(['v=DMARC1; p=reject', 'v=DMARC1; p=none']);
    assert.equal(dup.status, 'FAIL');

    const badUri = parseDmarcRecord(['v=DMARC1; p=reject; rua=http://not-mailto.example'], {
      domain: 'example.com',
    });
    assert.equal(badUri.status, 'WARN');
    assert.equal(badUri.invalidReportingUris.length, 1);

    const extRua = parseDmarcRecord(['v=DMARC1; p=reject; rua=mailto:reports@dmarc-vendor.net'], {
      domain: 'example.com',
    });
    assert.deepEqual(extRua.externalReportingDomains, ['dmarc-vendor.net']);
  });

  it('validates DKIM: missing selector, valid 2048-bit RSA, CNAME selector, missing record, malformed, revoked, invalid key', async () => {
    // Missing selector -> NOT_TESTED
    const untested = await checkDkim('example.com', undefined, async () => []);
    assert.equal(untested.status, 'NOT_TESTED');
    assert.equal(untested.tested, false);

    // Valid 2048-bit RSA public key
    const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
    const spkiB64 = publicKey.export({ type: 'spki', format: 'der' }).toString('base64');

    const validDkim = await checkDkim(
      'example.com',
      'selector1',
      async (host) =>
        host === 'selector1.dkim.provider.net' ? [`v=DKIM1; k=rsa; p=${spkiB64}`] : [],
      async (host) =>
        host === 'selector1._domainkey.example.com' ? ['selector1.dkim.provider.net'] : []
    );
    assert.equal(validDkim.status, 'PASS');
    assert.equal(validDkim.keyType, 'rsa');
    assert.equal(validDkim.keyBits, 2048);
    assert.equal(validDkim.cnameTarget, 'selector1.dkim.provider.net');

    // Missing record -> NOT_CONFIGURED
    const missingRec = parseDkimRecord('s1', 'example.com', []);
    assert.equal(missingRec.status, 'NOT_CONFIGURED');

    // Malformed record -> FAIL
    const malformed = parseDkimRecord('s1', 'example.com', ['v=DKIM1; k=rsa']);
    assert.equal(malformed.status, 'FAIL');

    // Revoked key (empty p=) -> FAIL + revoked: true
    const revoked = parseDkimRecord('s1', 'example.com', ['v=DKIM1; k=rsa; p=']);
    assert.equal(revoked.status, 'FAIL');
    assert.equal(revoked.revoked, true);

    // Invalid public key -> FAIL + publicKeyValid: false
    const badKey = parseDkimRecord('s1', 'example.com', ['v=DKIM1; k=rsa; p=AAAA']);
    assert.equal(badKey.status, 'FAIL');
    assert.equal(badKey.publicKeyValid, false);
  });

  it('validates MTA-STS DNS+HTTPS consistency and TLS-RPT', () => {
    const unconfigured = evaluateMtaSts('example.com', [], null);
    assert.equal(unconfigured.status, 'NOT_CONFIGURED');

    const dnsOnlyBroken = evaluateMtaSts('example.com', ['v=STSv1; id=20261208'], null);
    assert.equal(dnsOnlyBroken.status, 'FAIL');
    assert.equal(dnsOnlyBroken.consistent, false);

    const enforceOk = evaluateMtaSts('example.com', ['v=STSv1; id=20261208'], {
      statusCode: 200,
      body: 'version: STSv1\nmode: enforce\nmx: *.mail.example.com\nmax_age: 604800\n',
    });
    assert.equal(enforceOk.status, 'PASS');
    assert.equal(enforceOk.mode, 'enforce');
    assert.equal(enforceOk.consistent, true);

    const testingMode = evaluateMtaSts('example.com', ['v=STSv1; id=20261208'], {
      statusCode: 200,
      body: 'version: STSv1\nmode: testing\nmx: mail.example.com\nmax_age: 86400\n',
    });
    assert.equal(testingMode.status, 'WARN');

    assert.equal(parseTlsRptRecord([]).status, 'NOT_CONFIGURED');
    assert.equal(
      parseTlsRptRecord(['v=TLSRPTv1; rua=mailto:tls@example.com']).status,
      'PASS'
    );
    assert.equal(parseTlsRptRecord(['v=TLSRPTv1; rua=ftp://bad']).status, 'WARN');
  });
});

describe('DNSSEC Cryptographic & Resolver Validation', () => {
  function makeValidDnssecFixture(domain: string) {
    // Deterministic synthetic DNSKEY rdata: flags=257 (KSK), proto=3, alg=13, 64-byte key
    const pubBytes = Buffer.alloc(64, 0xab);
    const header = Buffer.from([0x01, 0x01, 0x03, 0x0d]);
    const rdata = Buffer.concat([header, pubBytes]);
    const keyTag = computeDnskeyTag(rdata);
    const dnskeyStr = `257 3 13 ${pubBytes.toString('base64')}`;

    // Wire-format owner name
    const wireChunks = [
      ...domain.split('.').flatMap((lbl) => [Buffer.from([lbl.length]), Buffer.from(lbl, 'ascii')]),
      Buffer.from([0]),
    ];
    const digestHex = crypto
      .createHash('sha256')
      .update(Buffer.concat(wireChunks))
      .update(rdata)
      .digest('hex');
    const dsStr = `${keyTag} 13 2 ${digestHex}`;
    return { dsStr, dnskeyStr, keyTag };
  }

  it('handles valid signed zone, unsigned, missing DNSKEY, mismatched DS, invalid/expired RRSIG, and timeout', () => {
    const { dsStr, dnskeyStr, keyTag } = makeValidDnssecFixture('signed.example');
    const nowMs = Date.UTC(2026, 11, 8, 12, 0, 0);
    const validRrsig = `SOA 13 2 300 20270101000000 20261101000000 ${keyTag} signed.example. AAAA`;
    const expiredRrsig = `SOA 13 2 300 20250101000000 20241101000000 ${keyTag} signed.example. AAAA`;

    // Valid signed zone
    const valid = evaluateDnssecEvidence({
      domain: 'signed.example',
      dsRecords: [dsStr],
      dnskeyRecords: [dnskeyStr],
      rrsigRecords: [validRrsig],
      validatingAdFlag: true,
      validatingServfail: false,
      nowMs,
    });
    assert.equal(valid.status, 'PASS');
    assert.equal(valid.validationState, 'signed_validated');
    assert.equal(valid.dsMatchesDnskey, true);

    // Unsigned zone -> NOT_CONFIGURED (never FAIL)
    const unsigned = evaluateDnssecEvidence({
      domain: 'unsigned.example',
      dsRecords: [],
      dnskeyRecords: [],
      rrsigRecords: [],
      validatingAdFlag: false,
      validatingServfail: false,
      nowMs,
    });
    assert.equal(unsigned.status, 'NOT_CONFIGURED');
    assert.equal(unsigned.validationState, 'unsigned');

    // Missing DNSKEY when DS exists -> FAIL
    const missingKey = evaluateDnssecEvidence({
      domain: 'signed.example',
      dsRecords: [dsStr],
      dnskeyRecords: [],
      rrsigRecords: [],
      validatingAdFlag: false,
      validatingServfail: false,
      nowMs,
    });
    assert.equal(missingKey.status, 'FAIL');
    assert.equal(missingKey.validationState, 'signed_invalid');

    // Mismatched DS -> FAIL
    const mismatch = evaluateDnssecEvidence({
      domain: 'signed.example',
      dsRecords: [`${keyTag} 13 2 ${'00'.repeat(32)}`],
      dnskeyRecords: [dnskeyStr],
      rrsigRecords: [validRrsig],
      validatingAdFlag: false,
      validatingServfail: false,
      nowMs,
    });
    assert.equal(mismatch.status, 'FAIL');
    assert.equal(mismatch.dsMatchesDnskey, false);

    // Invalid signature (AD=false / validating SERVFAIL with CD=1 success) -> FAIL
    const invalidSig = evaluateDnssecEvidence({
      domain: 'signed.example',
      dsRecords: [dsStr],
      dnskeyRecords: [dnskeyStr],
      rrsigRecords: [validRrsig],
      validatingAdFlag: false,
      validatingServfail: true,
      cdFallbackSucceeded: true,
      nowMs,
    });
    assert.equal(invalidSig.status, 'FAIL');
    assert.equal(invalidSig.validationState, 'signed_invalid');

    // Expired signature -> FAIL
    const expired = evaluateDnssecEvidence({
      domain: 'signed.example',
      dsRecords: [dsStr],
      dnskeyRecords: [dnskeyStr],
      rrsigRecords: [expiredRrsig],
      validatingAdFlag: true,
      validatingServfail: false,
      nowMs,
    });
    assert.equal(expired.status, 'FAIL');
    assert.equal(expired.rrsigExpired, true);

    // Timeout / lookup failure -> UNAVAILABLE
    const timeout = evaluateDnssecEvidence({
      domain: 'signed.example',
      dsRecords: [],
      dnskeyRecords: [],
      rrsigRecords: [],
      validatingAdFlag: null,
      validatingServfail: false,
      lookupFailed: true,
      nowMs,
    });
    assert.equal(timeout.status, 'UNAVAILABLE');
    assert.equal(timeout.validationState, 'indeterminate');
  });
});

describe('SSL/TLS Inspection Overhaul', () => {
  function baseSsl(overrides?: Partial<SslEvaluationInput>): SslEvaluationInput {
    return {
      connectionState: 'connected',
      authorized: true,
      authorizationError: null,
      identityErrorCode: null,
      subject: 'CN=example.com',
      issuer: 'CN=WE1, O=Google Trust Services',
      validFrom: '2026-10-01T00:00:00.000Z',
      validTo: '2027-06-01T00:00:00.000Z',
      daysRemaining: 175,
      protocol: 'TLSv1.3',
      supportedProtocols: { tls13: 'supported', tls12: 'supported', tls11: 'untested', tls10: 'untested' },
      cipherName: 'TLS_AES_256_GCM_SHA384',
      cipherStandardName: 'TLS_AES_256_GCM_SHA384',
      cipherVersion: 'TLSv1.3',
      sans: ['example.com', 'www.example.com'],
      chain: [],
      durationMs: 85,
      ...overrides,
    };
  }

  it('covers valid TLS 1.2/1.3, expired, hostname mismatch, invalid chain, deprecated TLS, and connection/DNS/SSRF separation', () => {
    assert.equal(evaluateSslInspection(baseSsl({ protocol: 'TLSv1.3' })).status, 'PASS');
    assert.equal(evaluateSslInspection(baseSsl({ protocol: 'TLSv1.2' })).status, 'PASS');

    const expired = evaluateSslInspection(baseSsl({ daysRemaining: -3, authorized: false, authorizationError: 'CERT_HAS_EXPIRED' }));
    assert.equal(expired.status, 'FAIL');
    assert.equal(expired.errorCode, 'CERT_HAS_EXPIRED');

    const mismatch = evaluateSslInspection(baseSsl({ identityErrorCode: 'ERR_TLS_CERT_ALTNAME_INVALID' }));
    assert.equal(mismatch.status, 'FAIL');
    assert.equal(mismatch.errorCode, 'ERR_TLS_CERT_ALTNAME_INVALID');

    const invalidChain = evaluateSslInspection(baseSsl({ authorized: false, authorizationError: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE' }));
    assert.equal(invalidChain.status, 'FAIL');

    const deprecatedTls = evaluateSslInspection(baseSsl({ protocol: 'TLSv1.1' }));
    assert.equal(deprecatedTls.status, 'FAIL');

    // Connection refused -> UNAVAILABLE (not invalid cert)
    const refused = evaluateSslInspection(baseSsl({ connectionState: 'connection_refused', errorCode: 'ECONNREFUSED' }));
    assert.equal(refused.status, 'UNAVAILABLE');
    assert.equal(refused.connectionState, 'connection_refused');

    // DNS failure -> UNAVAILABLE (not SSL error)
    const dnsFail = evaluateSslInspection(baseSsl({ connectionState: 'dns_failed', errorCode: 'ENOTFOUND' }));
    assert.equal(dnsFail.status, 'UNAVAILABLE');
    assert.equal(dnsFail.connectionState, 'dns_failed');

    // Timeout -> UNAVAILABLE
    const timeout = evaluateSslInspection(baseSsl({ connectionState: 'timeout', errorCode: 'ETIMEDOUT', timedOut: true }));
    assert.equal(timeout.status, 'UNAVAILABLE');

    // Private IP block -> UNAVAILABLE (safety restriction, not invalid SSL)
    const priv = evaluateSslInspection(baseSsl({ connectionState: 'blocked_private_ip' }));
    assert.equal(priv.status, 'UNAVAILABLE');
    assert.equal(priv.connectionState, 'blocked_private_ip');
  });
});

describe('Redirect & HTTP Availability Separation', () => {
  it('separates HTTPS enforcement (PASS) from final HTTP 404 (WARN), detects downgrade, cross-domain, and fixes hop counting', async () => {
    const ctrl = new AbortController();

    // HTTP -> HTTPS 301 -> 404
    const fetcher404: HopFetcherFn = async (url) =>
      url.startsWith('http://')
        ? { statusCode: 301, location: 'https://example.com/', durationMs: 10 }
        : { statusCode: 404, location: null, durationMs: 15 };
    const res404 = await traceRedirectChain('example.com', fetcher404, ctrl.signal);
    assert.equal(res404.redirectConfig.httpsEnforcement, 'PASS');
    assert.equal(res404.redirectConfig.status, 'PASS');
    assert.equal(res404.siteAvailability.finalStatusCode, 404);
    assert.equal(res404.siteAvailability.status, 'WARN');
    assert.equal(res404.status, 'WARN');

    // HTTPS downgrade -> FAIL
    const downgradeFetcher: HopFetcherFn = async (url) => {
      if (url === 'http://example.com/') return { statusCode: 301, location: 'https://example.com/', durationMs: 5 };
      if (url === 'https://example.com/') return { statusCode: 302, location: 'http://www.example.com/', durationMs: 5 };
      return { statusCode: 200, location: null, durationMs: 5 };
    };
    const resDown = await traceRedirectChain('example.com', downgradeFetcher, ctrl.signal);
    assert.equal(resDown.httpsDowngrade, true);
    assert.equal(resDown.redirectConfig.httpsEnforcement, 'FAIL');
    assert.equal(resDown.status, 'FAIL');

    // 2 redirects (http -> https apex -> https www -> 200) must PASS (off-by-one fixed!)
    const twoRedirects: HopFetcherFn = async (url) => {
      if (url === 'http://example.com/') return { statusCode: 301, location: 'https://example.com/', durationMs: 5 };
      if (url === 'https://example.com/') return { statusCode: 301, location: 'https://www.example.com/', durationMs: 5 };
      return { statusCode: 200, location: null, durationMs: 5 };
    };
    const resTwo = await traceRedirectChain('example.com', twoRedirects, ctrl.signal);
    assert.equal(resTwo.hopCount, 2);
    assert.equal(resTwo.redirectConfig.status, 'PASS');
    assert.equal(resTwo.status, 'PASS');

    // 3 redirects -> WARN (excessive chain)
    const threeRedirects: HopFetcherFn = async (url) => {
      if (url === 'http://example.com/') return { statusCode: 301, location: 'https://example.com/', durationMs: 5 };
      if (url === 'https://example.com/') return { statusCode: 301, location: 'https://www.example.com/', durationMs: 5 };
      if (url === 'https://www.example.com/') return { statusCode: 301, location: 'https://www.example.com/en/', durationMs: 5 };
      return { statusCode: 200, location: null, durationMs: 5 };
    };
    const resThree = await traceRedirectChain('example.com', threeRedirects, ctrl.signal);
    assert.equal(resThree.hopCount, 3);
    assert.equal(resThree.redirectConfig.status, 'WARN');

    // Cross-domain redirect detected
    const crossFetcher: HopFetcherFn = async (url) =>
      url.startsWith('http://')
        ? { statusCode: 301, location: 'https://otherbrand.org/', durationMs: 5 }
        : { statusCode: 200, location: null, durationMs: 5 };
    const resCross = await traceRedirectChain('example.com', crossFetcher, ctrl.signal);
    assert.equal(resCross.crossDomainRedirect, true);
  });
});

describe('RDAP, Headers, CAA, Threat Intel, SSRF, and Category Scoring', () => {
  it('never marks missing RDAP expiry as PASS and parses multiple WHOIS/RDAP date formats', () => {
    assert.equal(parseRegistrationDate('2028-08-14'), '2028-08-14T00:00:00.000Z');
    assert.equal(parseRegistrationDate('14-Aug-2028'), '2028-08-14T00:00:00.000Z');
    assert.equal(parseRegistrationDate('2028.08.14 12:30:00'), '2028-08-14T12:30:00.000Z');

    const missingExpiry = evaluateRdapStatus(null, null, '2015-01-01T00:00:00.000Z', 'Example Registrar');
    assert.equal(missingExpiry.expiryStatus, 'UNAVAILABLE');
    assert.notEqual(missingExpiry.status, 'PASS');

    const expiringSoon = evaluateRdapStatus(15, '2026-12-23T00:00:00.000Z', '2015-01-01T00:00:00.000Z', 'Registrar');
    assert.equal(expiringSoon.expiryStatus, 'WARN');

    const expired = evaluateRdapStatus(-5, '2026-12-03T00:00:00.000Z', '2015-01-01T00:00:00.000Z', 'Registrar');
    assert.equal(expired.expiryStatus, 'FAIL');
  });

  it('recognizes CSP frame-ancestors, weak CSP, Referrer-Policy, Permissions-Policy, and HTTPS-only HSTS', () => {
    const httpOnly = parseSecurityHeadersFromResponse(
      { 'strict-transport-security': 'max-age=31536000' },
      false
    );
    assert.equal(httpOnly.hsts.status, 'NOT_TESTED');

    const cspFrame = parseSecurityHeadersFromResponse(
      {
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'strict-origin-when-cross-origin',
        'permissions-policy': 'geolocation=()',
      },
      true
    );
    assert.equal(cspFrame.httpHeaders.xFrameOptions.satisfiedByCsp, true);
    assert.equal(cspFrame.httpHeaders.missing.length, 0);
    assert.equal(cspFrame.httpHeaders.status, 'PASS');

    const weakCsp = parseSecurityHeadersFromResponse(
      {
        'content-security-policy': "default-src * 'unsafe-inline' 'unsafe-eval'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
      },
      true
    );
    assert.equal(weakCsp.httpHeaders.csp.strength, 'weak');
    assert.equal(weakCsp.httpHeaders.status, 'WARN');

    assert.equal(evaluateCaaRecords([]).status, 'NOT_CONFIGURED');
    const caaIssueOnly = evaluateCaaRecords([{ critical: 0, issue: 'letsencrypt.org' }]);
    assert.equal(caaIssueOnly.status, 'WARN');
    assert.equal(caaIssueOnly.missingIssuewildWarning, true);
    const caaFull = evaluateCaaRecords([
      { critical: 0, issue: 'letsencrypt.org' },
      { critical: 0, issuewild: 'letsencrypt.org' },
      { critical: 0, iodef: 'mailto:sec@example.com' },
    ]);
    assert.equal(caaFull.status, 'PASS');
    assert.equal(caaFull.missingIssuewildWarning, false);
    assert.deepEqual(caaFull.iodef, ['mailto:sec@example.com']);
  });

  it('blocks extended SSRF vectors (IPv4-mapped hex, NAT64, 6to4 private, cloud metadata) and sanitizes errors', () => {
    assert.equal(isPrivateOrReservedIp('169.254.169.254'), true);
    assert.equal(isPrivateOrReservedIp('100.100.100.200'), true);
    assert.equal(isPrivateOrReservedIp('::ffff:127.0.0.1'), true);
    assert.equal(isPrivateOrReservedIp('::ffff:7f00:0001'), true);
    assert.equal(isPrivateOrReservedIp('64:ff9b::169.254.169.254'), true);
    assert.equal(isPrivateOrReservedIp('2002:0a00:0001::1'), true);
    assert.equal(isPrivateOrReservedIp('fd00:ec2::254'), true);
    assert.equal(isPrivateOrReservedIp('2606:4700:4700::1111'), false);

    assert.equal(
      sanitizePublicErrorMessage('connect ECONNREFUSED 10.0.0.5:443\n  at Socket.onError'),
      'connect ECONNREFUSED [redacted-private-ip]:443'
    );

    assert.equal(sanitizeDkimSelector('google').selector, 'google');
    assert.equal(sanitizeDkimSelector('selector1._domainkey.example.com').selector, 'selector1');
    assert.equal(sanitizeDkimSelector('bad selector!').ok, false);
  });

  it('distinguishes exact vs parent-domain threat matches and contextualizes shared mail providers in DNSBL', async () => {
    threatIntel.seedForTest(['evil.example'], ['https://phish.example/login']);
    const exactHost = threatIntel.check('evil.example');
    assert.equal(exactHost.listed, true);
    assert.equal(exactHost.matches[0]?.matchType, 'exact_host');

    const parentMatch = threatIntel.check('sub.evil.example');
    assert.equal(parentMatch.listed, true);
    assert.equal(parentMatch.matches[0]?.matchType, 'parent_domain');

    const exactUrl = threatIntel.check('phish.example');
    assert.equal(exactUrl.listed, true);
    assert.equal(exactUrl.matches[0]?.matchType, 'exact_url');

    // Shared mail provider hit on 1 list -> WARN (not FAIL), with sharedInfrastructure flag
    const sharedProviders = new Map<string, string | null>([['203.0.113.88', 'Google Workspace']]);
    const sharedHit = await checkDnsblForIps(
      ['203.0.113.88'],
      async (q) => {
        if (q.endsWith('bl.spamcop.net')) return ['127.0.0.2'];
        throw Object.assign(new Error('NXDOMAIN'), { code: 'ENOTFOUND' });
      },
      undefined,
      { ipProviders: sharedProviders }
    );
    assert.equal(sharedHit.status, 'WARN');
    assert.equal(sharedHit.sharedMailProvider, 'Google Workspace');
    assert.equal(sharedHit.hits[0]?.sharedInfrastructure, true);
  });

  it('isolates RDAP expiry warning from connectionSecurity, excludes UNAVAILABLE/NOT_TESTED, and prevents misleading PASS', () => {
    const dns = evaluateDnsSnapshot(baseDnsSnapshot());
    const ssl = evaluateSslInspection({
      connectionState: 'connected',
      authorized: true,
      authorizationError: null,
      identityErrorCode: null,
      subject: 'CN=example.com',
      issuer: 'CN=R10, O=Let\'s Encrypt',
      validFrom: '2026-10-01T00:00:00.000Z',
      validTo: '2027-06-01T00:00:00.000Z',
      daysRemaining: 175,
      protocol: 'TLSv1.3',
      supportedProtocols: { tls13: 'supported', tls12: 'supported', tls11: 'untested', tls10: 'untested' },
      cipherName: 'TLS_AES_256_GCM_SHA384',
      cipherStandardName: 'TLS_AES_256_GCM_SHA384',
      cipherVersion: 'TLSv1.3',
      sans: ['example.com'],
      chain: [],
      durationMs: 50,
    });

    const bundle: DiagnosticModulesBundle = {
      domain: 'example.com',
      checkedAt: '2026-12-08T00:00:00.000Z',
      dns,
      emailAuth: {
        status: 'PASS',
        durationMs: 40,
        spf: {
          status: 'PASS',
          record: 'v=spf1 -all',
          syntaxValid: true,
          invalidMechanisms: [],
          lookupCount: 1,
          maxLookups: 10,
          voidLookupCount: 0,
          maxVoidLookups: 2,
          allQualifier: '-all',
          hasRedirect: false,
          loopDetected: false,
          chain: [],
          notes: [],
          limitations: [],
        },
        dmarc: {
          status: 'PASS',
          record: 'v=DMARC1; p=reject; rua=mailto:d@example.com',
          discoveredAt: '_dmarc.example.com',
          inheritedFromOrgDomain: false,
          syntaxValid: true,
          policy: 'reject',
          subdomainPolicy: null,
          pct: 100,
          adkim: null,
          aspf: null,
          rua: ['mailto:d@example.com'],
          ruf: [],
          invalidReportingUris: [],
          externalReportingDomains: [],
          notes: [],
          limitations: [],
        },
        dkim: {
          status: 'NOT_TESTED',
          tested: false,
          selector: null,
          queryDomain: null,
          cnameTarget: null,
          record: null,
          keyType: null,
          keyBits: null,
          revoked: false,
          publicKeyValid: null,
          note: 'Not tested',
          notes: [],
          limitations: [],
        },
        mtaSts: evaluateMtaSts('example.com', [], null),
        tlsRpt: parseTlsRptRecord([]),
      },
      ssl,
      security: {
        status: 'PASS',
        durationMs: 60,
        dnssec: evaluateDnssecEvidence({
          domain: 'example.com',
          dsRecords: [],
          dnskeyRecords: [],
          rrsigRecords: [],
          validatingAdFlag: false,
          validatingServfail: false,
        }),
        caa: evaluateCaaRecords([]),
        hsts: {
          status: 'PASS',
          httpsConfirmed: true,
          present: true,
          header: 'max-age=31536000; includeSubDomains',
          maxAge: 31536000,
          includeSubDomains: true,
          preload: false,
          notes: [],
        },
        httpHeaders: parseSecurityHeadersFromResponse(
          {
            'strict-transport-security': 'max-age=31536000; includeSubDomains',
            'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
            'x-content-type-options': 'nosniff',
            'referrer-policy': 'strict-origin-when-cross-origin',
            'permissions-policy': 'camera=()',
          },
          true
        ).httpHeaders,
        mtaSts: { status: 'NOT_CONFIGURED', present: false, record: null },
        dnsbl: {
          status: 'PASS',
          checkedIps: ['93.184.216.35'],
          listsChecked: ['bl.spamcop.net'],
          hits: [],
          lookupErrors: [],
          sharedMailProvider: null,
          note: 'Clean',
          limitations: [],
        },
        mailReputation: {
          status: 'PASS',
          checkedIps: ['93.184.216.35'],
          listsChecked: ['bl.spamcop.net'],
          hits: [],
          lookupErrors: [],
          sharedMailProvider: null,
          note: 'Clean',
          limitations: [],
        },
        threatIntel: {
          status: 'PASS',
          listed: false,
          sources: [],
          matches: [],
          feedsChecked: ['URLhaus', 'OpenPhish'],
          feedLastUpdated: '2026-12-08T00:00:00.000Z',
          feedAgeMinutes: 0,
          checkedAt: '2026-12-08T00:00:00.000Z',
          note: 'Not listed',
          limitations: [],
        },
        notes: [],
        limitations: [],
      },
      rdap: {
        status: 'WARN',
        expiryStatus: 'WARN',
        registrationStatus: 'PASS',
        durationMs: 90,
        source: 'RDAP',
        createdAt: '2015-01-01T00:00:00.000Z',
        expiresAt: '2026-12-20T00:00:00.000Z',
        updatedAt: null,
        ageYears: 11.9,
        daysUntilExpiry: 12,
        registrar: 'Example Registrar',
        eppStatus: ['clientTransferProhibited'],
        notes: ['Operational renewal warning'],
        limitations: [],
      },
      redirect: {
        status: 'PASS',
        durationMs: 45,
        startUrl: 'http://example.com/',
        finalUrl: 'https://example.com/',
        finalStatusCode: 200,
        hopCount: 1,
        hops: [
          { url: 'http://example.com/', statusCode: 301, location: 'https://example.com/', durationMs: 20 },
          { url: 'https://example.com/', statusCode: 200, location: null, durationMs: 25 },
        ],
        upgradesToHttps: true,
        httpsDowngrade: false,
        crossDomainRedirect: false,
        loopDetected: false,
        maxHopsExceeded: false,
        redirectConfig: {
          status: 'PASS',
          httpsEnforcement: 'PASS',
          upgradesToHttps: true,
          httpsDowngrade: false,
          crossDomainRedirect: false,
          wwwConsistency: 'canonical_apex',
          redirectCount: 1,
          loopDetected: false,
          maxHopsExceeded: false,
          statusCodesUsed: [301],
          notes: [],
        },
        siteAvailability: {
          status: 'PASS',
          reachable: true,
          finalUrl: 'https://example.com/',
          finalStatusCode: 200,
          notes: [],
        },
        notes: [],
        limitations: [],
      },
    };

    const scoring = evaluateDomainScoring(bundle);
    // RDAP expiry warning affects availabilityAndOperations ONLY, never connectionSecurity or securityIntelligence!
    assert.equal(scoring.categories.connectionSecurity.score, 100);
    assert.equal(scoring.categories.connectionSecurity.status, 'PASS');
    assert.equal(scoring.categories.securityIntelligence.score, 100);
    assert.equal(scoring.categories.availabilityAndOperations.status, 'WARN');
    assert.ok((scoring.categories.availabilityAndOperations.score ?? 100) < 100);
    // Optional NOT_CONFIGURED controls (DNSSEC, CAA, MTA-STS, TLS-RPT) and NOT_TESTED DKIM caused 0 deductions!
    assert.equal(scoring.categories.domainConfiguration.score, 100);
    assert.equal(scoring.categories.emailAuthentication.score, 100);
    assert.equal(scoring.deductions.length, 1);
    assert.equal(scoring.deductions[0]?.checkName, 'Domain Registration Expiry');

    const findings = buildDiagnosticFindings(bundle);
    assert.ok(findings.length >= 10);
    assert.ok(findings.every((f) => Boolean(f.checkName && f.testedAt && f.shortExplanation)));
  });

  it('rejects invalid dkimSelector on API endpoints cleanly with 400', async () => {
    const app = await buildServer({ skipRemoteBootstrap: true, logger: false });
    try {
      const badGet = await app.inject({
        method: 'GET',
        url: '/api/v1/check?domain=example.com&dkimSelector=bad%20selector!',
      });
      assert.equal(badGet.statusCode, 400);

      const badPost = await app.inject({
        method: 'POST',
        url: '/api/v1/scan',
        payload: { domains: 'example.com', dkimSelector: 'bad;selector' },
      });
      assert.equal(badPost.statusCode, 400);
    } finally {
      await app.close();
    }
  });
});


describe('Stage 2 Upgrades: FCrDNS, Dangling CNAME, DMARC rua, DKIM bits, BIMI & SSL urgency', () => {
  it('verifies IPv4 and IPv6 FCrDNS including compressed IPv6 normalization and mismatch detection', async () => {
    assert.equal(
      normalizeIpForCompare('2606:2800:0220:0001:0248:1893:25c8:1946'),
      normalizeIpForCompare('2606:2800:220:1:248:1893:25c8:1946')
    );

    const v4Pass = await verifyFcrdns('203.0.113.10', ['mail.example.com'], async (host, fam) => {
      assert.equal(host, 'mail.example.com');
      assert.equal(fam, 'IPv4');
      return ['203.0.113.10'];
    });
    assert.equal(v4Pass.fcrdnsValid, true);
    assert.equal(v4Pass.fcrdnsMatchedHost, 'mail.example.com');

    const v6Pass = await verifyFcrdns(
      '2606:2800:220:1:248:1893:25c8:1946',
      ['v6.example.com'],
      async (_host, fam) => {
        assert.equal(fam, 'IPv6');
        return ['2606:2800:0220:0001:0248:1893:25c8:1946'];
      }
    );
    assert.equal(v6Pass.fcrdnsValid, true);

    const mismatch = await verifyFcrdns('203.0.113.10', ['other.example.com'], async () => [
      '198.51.100.77',
    ]);
    assert.equal(mismatch.fcrdnsValid, false);
    assert.equal(mismatch.fcrdnsMatchedHost, null);
  });

  it('flags dangling CNAME returning NXDOMAIN as FAIL and escalates DNS snapshot status', () => {
    const dangling = evaluateDanglingCname(['orphan-app.azurewebsites.net'], false, 'NXDOMAIN');
    assert.equal(dangling.detected, true);
    assert.equal(dangling.status, 'FAIL');

    const healthy = evaluateDanglingCname(['edge.cloudflare.net'], true, 'OK');
    assert.equal(healthy.detected, false);
    assert.equal(healthy.status, 'PASS');

    const snap = evaluateDnsSnapshot(
      baseDnsSnapshot({
        a: [],
        aErrorClass: 'NODATA',
        aaaa: [],
        aaaaErrorClass: 'NODATA',
        cname: ['orphan-app.azurewebsites.net'],
        cnameErrorClass: 'OK',
        danglingCname: dangling,
      })
    );
    assert.equal(snap.status, 'FAIL');
    assert.equal(snap.danglingCname?.detected, true);
  });

  it('distinguishes missing DMARC (FAIL), p=none without rua, and p=none with rua', () => {
    const missing = parseDmarcRecord([]);
    assert.equal(missing.status, 'FAIL');
    assert.equal(missing.policy, 'missing');
    assert.equal(missing.hasRua, false);

    const noRua = parseDmarcRecord(['v=DMARC1; p=none;']);
    assert.equal(noRua.status, 'WARN');
    assert.equal(noRua.hasRua, false);
    assert.equal(noRua.monitoringWithoutRua, true);
    assert.match(noRua.notes[0] ?? '', /zero spoofing protection and zero visibility/i);

    const withRua = parseDmarcRecord(['v=DMARC1; p=none; rua=mailto:dmarc@example.com']);
    assert.equal(withRua.status, 'WARN');
    assert.equal(withRua.hasRua, true);
    assert.equal(withRua.monitoringWithoutRua, false);
  });

  it('parses DKIM RSA key bit length (1024-bit WARN, 2048-bit PASS) and revoked keys', () => {
    const k1024 = crypto
      .generateKeyPairSync('rsa', { modulusLength: 1024 })
      .publicKey.export({ type: 'spki', format: 'der' })
      .toString('base64');
    const k2048 = crypto
      .generateKeyPairSync('rsa', { modulusLength: 2048 })
      .publicKey.export({ type: 'spki', format: 'der' })
      .toString('base64');

    const weak = parseDkimRecord('s1', 'example.com', [`v=DKIM1; k=rsa; p=${k1024}`]);
    assert.equal(weak.status, 'WARN');
    assert.equal(weak.keyBits, 1024);

    const strong = parseDkimRecord('s2', 'example.com', [`v=DKIM1; k=rsa; p=${k2048}`]);
    assert.equal(strong.status, 'PASS');
    assert.equal(strong.keyBits, 2048);

    const revoked = parseDkimRecord('old', 'example.com', ['v=DKIM1; k=rsa; p=']);
    assert.equal(revoked.status, 'FAIL');
    assert.equal(revoked.revoked, true);
  });

  it('evaluates BIMI records and DMARC enforcement eligibility', () => {
    const missing = parseBimiRecord('example.com', [], 'reject', 100);
    assert.equal(missing.status, 'NOT_CONFIGURED');
    assert.equal(missing.dmarcEligible, true);

    const valid = parseBimiRecord(
      'example.com',
      ['v=BIMI1; l=https://example.com/logo.svg; a=https://example.com/vmc.pem'],
      'reject',
      100
    );
    assert.equal(valid.status, 'PASS');
    assert.equal(valid.logoUrl, 'https://example.com/logo.svg');
    assert.equal(valid.authorityUrl, 'https://example.com/vmc.pem');
    assert.equal(valid.dmarcEligible, true);

    const weakDmarc = parseBimiRecord(
      'example.com',
      ['v=BIMI1; l=https://example.com/logo.svg;'],
      'none',
      100
    );
    assert.equal(weakDmarc.status, 'WARN');
    assert.equal(weakDmarc.dmarcEligible, false);
  });

  it('sets SSL renewalUrgency tiers for expired, <=14d critical, <=30d warning, and >30d ok', () => {
    const mk = (daysRemaining: number, authorized = true) =>
      evaluateSslInspection({
        connectionState: 'connected',
        authorized,
        authorizationError: authorized ? null : 'CERT_HAS_EXPIRED',
        identityErrorCode: null,
        subject: 'CN=example.com',
        issuer: "O=Let's Encrypt",
        validFrom: '2026-10-01T00:00:00.000Z',
        validTo: '2026-12-20T00:00:00.000Z',
        daysRemaining,
        protocol: 'TLSv1.3',
        supportedProtocols: { tls13: 'supported', tls12: 'supported', tls11: 'untested', tls10: 'untested' },
        cipherName: 'TLS_AES_256_GCM_SHA384',
        cipherStandardName: 'TLS_AES_256_GCM_SHA384',
        cipherVersion: 'TLSv1.3',
        sans: ['example.com'],
        chain: [],
        durationMs: 40,
      });

    assert.equal(mk(-1, false).renewalUrgency, 'expired');
    const crit = mk(10);
    assert.equal(crit.status, 'WARN');
    assert.equal(crit.renewalUrgency, 'critical');
    const warn = mk(25);
    assert.equal(warn.status, 'WARN');
    assert.equal(warn.renewalUrgency, 'warning');
    assert.equal(mk(90).renewalUrgency, 'ok');
  });
});
