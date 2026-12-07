/**
 * O(1) Indexed MX Suffix Lookup Map.
 * Walks domain suffixes (bounded by max DNS labels, typically <= 4 lookups)
 * against a pre-indexed Hash Map.
 */

const MX_SUFFIX_MAP = new Map<string, string>([
  // Google Workspace
  ['google.com', 'Google Workspace'],
  ['googlemail.com', 'Google Workspace'],
  ['smtp.google.com', 'Google Workspace'],
  ['aspmx.l.google.com', 'Google Workspace'],

  // Microsoft 365
  ['protection.outlook.com', 'Microsoft 365'],
  ['mail.protection.outlook.com', 'Microsoft 365'],
  ['eo.outlook.com', 'Microsoft 365'],
  ['outlook.com', 'Microsoft 365'],
  ['hotmail.com', 'Microsoft 365'],

  // Zoho Mail
  ['zoho.com', 'Zoho Mail'],
  ['zoho.eu', 'Zoho Mail'],
  ['zoho.in', 'Zoho Mail'],
  ['zoho.com.au', 'Zoho Mail'],
  ['zohomail.com', 'Zoho Mail'],

  // Proton Mail
  ['protonmail.ch', 'Proton Mail'],
  ['proton.me', 'Proton Mail'],

  // Fastmail
  ['messagingengine.com', 'Fastmail'],
  ['fastmail.com', 'Fastmail'],

  // Cloudflare Email Routing
  ['mx.cloudflare.net', 'Cloudflare Email Routing'],

  // Apple iCloud
  ['mail.icloud.com', 'Apple iCloud Mail'],

  // Amazon SES / WorkMail
  ['amazonaws.com', 'Amazon SES / WorkMail'],

  // Mimecast & Proofpoint & Barracuda (Enterprise Gateways)
  ['mimecast.com', 'Mimecast'],
  ['pphosted.com', 'Proofpoint'],
  ['ppe-hosted.com', 'Proofpoint Essentials'],
  ['barracudanetworks.com', 'Barracuda'],

  // Transactional / SMB Hosts
  ['mailgun.org', 'Mailgun'],
  ['sendgrid.net', 'SendGrid'],
  ['postmarkapp.com', 'Postmark'],
  ['secureserver.net', 'GoDaddy'],
  ['emailsrvr.com', 'Rackspace'],
  ['registrar-servers.com', 'Namecheap'],
  ['privateemail.com', 'Namecheap Private Email'],
  ['migadu.com', 'Migadu'],
  ['tutanota.de', 'Tuta'],
  ['improvmx.com', 'ImprovMX'],
  ['forwardemail.net', 'Forward Email'],
  ['yandex.net', 'Yandex Mail'],
  ['yandex.ru', 'Yandex Mail'],
  ['ovh.net', 'OVHcloud Mail'],
  ['ionos.com', 'IONOS Mail'],
  ['1and1.com', 'IONOS Mail'],
  ['titan.email', 'Titan Email'],
  ['mxroute.com', 'MXroute'],
]);

export function detectMailProvider(exchange: string): string | null {
  const normalized = exchange.trim().toLowerCase().replace(/\.+$/, '');
  if (!normalized) return null;

  // Check exact match, then walk suffixes label by label (max ~4 iterations -> O(1))
  let current = normalized;
  while (current.includes('.')) {
    const provider = MX_SUFFIX_MAP.get(current);
    if (provider) return provider;
    const dotIdx = current.indexOf('.');
    if (dotIdx === -1) break;
    current = current.slice(dotIdx + 1);
  }

  return null;
}

export function detectPrimaryMailProvider(exchanges: readonly string[]): string | null {
  for (const ex of exchanges) {
    const provider = detectMailProvider(ex);
    if (provider) return provider;
  }
  return null;
}
