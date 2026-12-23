export interface KnownBrandInfo {
  domain: string;
  brand: string;
  category: string;
}

type BrandEntry = readonly [domain: string, brand: string, category: string];

const KNOWN_BRAND_ENTRIES: readonly BrandEntry[] = [
  // Search, email, productivity & big tech
  ['google.com', 'Google', 'Search & cloud'],
  ['google.co.uk', 'Google', 'Search & cloud'],
  ['google.in', 'Google', 'Search & cloud'],
  ['google.de', 'Google', 'Search & cloud'],
  ['google.ca', 'Google', 'Search & cloud'],
  ['google.com.au', 'Google', 'Search & cloud'],
  ['google.fr', 'Google', 'Search & cloud'],
  ['google.co.jp', 'Google', 'Search & cloud'],
  ['google.com.br', 'Google', 'Search & cloud'],
  ['youtube.com', 'YouTube (Google)', 'Video streaming'],
  ['gmail.com', 'Gmail (Google)', 'Email service'],
  ['apple.com', 'Apple', 'Consumer tech'],
  ['icloud.com', 'iCloud (Apple)', 'Cloud storage & email'],
  ['microsoft.com', 'Microsoft', 'Software & cloud'],
  ['outlook.com', 'Outlook (Microsoft)', 'Email service'],
  ['live.com', 'Microsoft', 'Email & identity'],
  ['hotmail.com', 'Outlook (Microsoft)', 'Email service'],
  ['office.com', 'Microsoft 365', 'Productivity suite'],
  ['azure.com', 'Microsoft Azure', 'Cloud infrastructure'],
  ['bing.com', 'Bing (Microsoft)', 'Search engine'],
  ['github.com', 'GitHub (Microsoft)', 'Developer platform'],
  ['linkedin.com', 'LinkedIn (Microsoft)', 'Professional network'],
  ['amazon.com', 'Amazon', 'E-commerce & cloud'],
  ['amazon.co.uk', 'Amazon', 'E-commerce & cloud'],
  ['amazon.in', 'Amazon', 'E-commerce & cloud'],
  ['amazon.de', 'Amazon', 'E-commerce & cloud'],
  ['amazon.ca', 'Amazon', 'E-commerce & cloud'],
  ['amazon.co.jp', 'Amazon', 'E-commerce & cloud'],
  ['amazon.com.au', 'Amazon', 'E-commerce & cloud'],
  ['aws.amazon.com', 'Amazon Web Services', 'Cloud infrastructure'],
  ['twitch.tv', 'Twitch (Amazon)', 'Live streaming'],

  // Streaming & entertainment
  ['netflix.com', 'Netflix', 'Streaming media'],
  ['spotify.com', 'Spotify', 'Music streaming'],
  ['disneyplus.com', 'Disney+', 'Streaming media'],
  ['hulu.com', 'Hulu', 'Streaming media'],
  ['max.com', 'Max (Warner Bros. Discovery)', 'Streaming media'],
  ['primevideo.com', 'Prime Video (Amazon)', 'Streaming media'],

  // Social & messaging
  ['meta.com', 'Meta', 'Social platforms'],
  ['facebook.com', 'Facebook (Meta)', 'Social network'],
  ['instagram.com', 'Instagram (Meta)', 'Social network'],
  ['whatsapp.com', 'WhatsApp (Meta)', 'Messaging'],
  ['threads.net', 'Threads (Meta)', 'Social network'],
  ['x.com', 'X', 'Social network'],
  ['twitter.com', 'X (formerly Twitter)', 'Social network'],
  ['tiktok.com', 'TikTok', 'Social video'],
  ['reddit.com', 'Reddit', 'Online communities'],
  ['pinterest.com', 'Pinterest', 'Visual discovery'],
  ['snapchat.com', 'Snapchat (Snap)', 'Messaging & social'],
  ['discord.com', 'Discord', 'Chat & communities'],
  ['telegram.org', 'Telegram', 'Messaging'],

  // AI platforms
  ['openai.com', 'OpenAI', 'AI research & platform'],
  ['chatgpt.com', 'ChatGPT (OpenAI)', 'AI assistant'],
  ['anthropic.com', 'Anthropic', 'AI research & platform'],
  ['claude.ai', 'Claude (Anthropic)', 'AI assistant'],
  ['perplexity.ai', 'Perplexity', 'AI search'],

  // Developer, hosting & cloud infrastructure
  ['gitlab.com', 'GitLab', 'Developer platform'],
  ['bitbucket.org', 'Bitbucket (Atlassian)', 'Developer platform'],
  ['stackoverflow.com', 'Stack Overflow', 'Developer community'],
  ['cloudflare.com', 'Cloudflare', 'DNS & web infrastructure'],
  ['vercel.com', 'Vercel', 'Web hosting platform'],
  ['netlify.com', 'Netlify', 'Web hosting platform'],
  ['heroku.com', 'Heroku (Salesforce)', 'Cloud hosting'],
  ['digitalocean.com', 'DigitalOcean', 'Cloud hosting'],
  ['render.com', 'Render', 'Cloud hosting'],
  ['supabase.com', 'Supabase', 'Database & backend'],
  ['datadoghq.com', 'Datadog', 'Cloud monitoring'],
  ['sentry.io', 'Sentry', 'Error monitoring'],
  ['twilio.com', 'Twilio', 'Communications API'],
  ['sendgrid.com', 'SendGrid (Twilio)', 'Email delivery'],
  ['godaddy.com', 'GoDaddy', 'Domain registrar'],
  ['namecheap.com', 'Namecheap', 'Domain registrar'],
  ['squarespace.com', 'Squarespace', 'Website builder'],
  ['wix.com', 'Wix', 'Website builder'],
  ['wordpress.com', 'WordPress.com (Automattic)', 'Website platform'],
  ['wordpress.org', 'WordPress.org', 'Open-source software'],

  // Payments, banking & fintech
  ['stripe.com', 'Stripe', 'Payments platform'],
  ['paypal.com', 'PayPal', 'Payments platform'],
  ['shopify.com', 'Shopify', 'E-commerce platform'],
  ['squareup.com', 'Square (Block)', 'Payments platform'],
  ['square.com', 'Square (Block)', 'Payments platform'],
  ['wise.com', 'Wise', 'International transfers'],
  ['revolut.com', 'Revolut', 'Digital banking'],
  ['coinbase.com', 'Coinbase', 'Crypto exchange'],
  ['binance.com', 'Binance', 'Crypto exchange'],
  ['visa.com', 'Visa', 'Card network'],
  ['mastercard.com', 'Mastercard', 'Card network'],
  ['americanexpress.com', 'American Express', 'Card network & bank'],
  ['chase.com', 'Chase (JPMorgan)', 'Banking'],
  ['bankofamerica.com', 'Bank of America', 'Banking'],
  ['wellsfargo.com', 'Wells Fargo', 'Banking'],
  ['citi.com', 'Citibank', 'Banking'],
  ['goldmansachs.com', 'Goldman Sachs', 'Investment banking'],
  ['jpmorgan.com', 'JPMorgan Chase', 'Investment banking'],

  // Enterprise software & hardware
  ['ibm.com', 'IBM', 'Enterprise tech'],
  ['oracle.com', 'Oracle', 'Enterprise software'],
  ['salesforce.com', 'Salesforce', 'Enterprise CRM'],
  ['adobe.com', 'Adobe', 'Creative & document software'],
  ['sap.com', 'SAP', 'Enterprise software'],
  ['cisco.com', 'Cisco', 'Networking hardware'],
  ['intel.com', 'Intel', 'Semiconductors'],
  ['amd.com', 'AMD', 'Semiconductors'],
  ['nvidia.com', 'NVIDIA', 'Semiconductors & AI'],
  ['samsung.com', 'Samsung', 'Consumer electronics'],
  ['sony.com', 'Sony', 'Consumer electronics & media'],

  // Automotive & mobility
  ['tesla.com', 'Tesla', 'Automotive & energy'],
  ['spacex.com', 'SpaceX', 'Aerospace'],
  ['uber.com', 'Uber', 'Mobility & delivery'],
  ['lyft.com', 'Lyft', 'Mobility'],
  ['airbnb.com', 'Airbnb', 'Travel & lodging'],
  ['booking.com', 'Booking.com', 'Travel & lodging'],
  ['expedia.com', 'Expedia', 'Travel booking'],
  ['doordash.com', 'DoorDash', 'Food delivery'],
  ['instacart.com', 'Instacart', 'Grocery delivery'],

  // Retail & consumer brands
  ['walmart.com', 'Walmart', 'Retail'],
  ['target.com', 'Target', 'Retail'],
  ['costco.com', 'Costco', 'Wholesale retail'],
  ['ebay.com', 'eBay', 'Online marketplace'],
  ['ebay.co.uk', 'eBay', 'Online marketplace'],
  ['etsy.com', 'Etsy', 'Online marketplace'],
  ['alibaba.com', 'Alibaba', 'Global marketplace'],
  ['aliexpress.com', 'AliExpress', 'Online marketplace'],
  ['temu.com', 'Temu', 'Online marketplace'],
  ['shein.com', 'SHEIN', 'Apparel retail'],
  ['nike.com', 'Nike', 'Apparel & footwear'],
  ['adidas.com', 'Adidas', 'Apparel & footwear'],
  ['zara.com', 'Zara (Inditex)', 'Apparel retail'],
  ['hm.com', 'H&M', 'Apparel retail'],
  ['ikea.com', 'IKEA', 'Home furnishings'],
  ['starbucks.com', 'Starbucks', 'Coffee & retail'],
  ['mcdonalds.com', "McDonald's", 'Restaurants'],
  ['coca-cola.com', 'Coca-Cola', 'Beverages'],
  ['cocacola.com', 'Coca-Cola', 'Beverages'],
  ['pepsi.com', 'PepsiCo', 'Beverages & snacks'],

  // Gaming
  ['nintendo.com', 'Nintendo', 'Gaming'],
  ['playstation.com', 'PlayStation (Sony)', 'Gaming'],
  ['xbox.com', 'Xbox (Microsoft)', 'Gaming'],
  ['steampowered.com', 'Steam (Valve)', 'Gaming platform'],
  ['epicgames.com', 'Epic Games', 'Gaming'],
  ['roblox.com', 'Roblox', 'Gaming platform'],

  // Workplace & SaaS
  ['zoom.us', 'Zoom', 'Video conferencing'],
  ['slack.com', 'Slack (Salesforce)', 'Workplace chat'],
  ['notion.so', 'Notion', 'Workspace software'],
  ['figma.com', 'Figma', 'Design software'],
  ['canva.com', 'Canva', 'Design software'],
  ['atlassian.com', 'Atlassian', 'Collaboration software'],
  ['dropbox.com', 'Dropbox', 'Cloud storage'],
  ['box.com', 'Box', 'Cloud storage'],
  ['hubspot.com', 'HubSpot', 'Marketing & CRM'],
  ['mailchimp.com', 'Mailchimp (Intuit)', 'Email marketing'],

  // Publishing, knowledge & reference
  ['medium.com', 'Medium', 'Publishing platform'],
  ['substack.com', 'Substack', 'Newsletter platform'],
  ['wikipedia.org', 'Wikipedia (Wikimedia)', 'Online encyclopedia'],
  ['wikimedia.org', 'Wikimedia Foundation', 'Nonprofit knowledge'],
  ['mozilla.org', 'Mozilla', 'Open-source browser'],
  ['bbc.com', 'BBC', 'News media'],
  ['bbc.co.uk', 'BBC', 'News media'],
  ['cnn.com', 'CNN', 'News media'],
  ['nytimes.com', 'The New York Times', 'News media'],
  ['washingtonpost.com', 'The Washington Post', 'News media'],
  ['theguardian.com', 'The Guardian', 'News media'],
  ['reuters.com', 'Reuters', 'News wire'],
  ['bloomberg.com', 'Bloomberg', 'Financial news'],
  ['forbes.com', 'Forbes', 'Business media'],
  ['wsj.com', 'The Wall Street Journal', 'Financial news'],
  ['espn.com', 'ESPN', 'Sports media'],

  // Search & privacy email
  ['yahoo.com', 'Yahoo', 'Web portal & email'],
  ['yahoo.co.jp', 'Yahoo Japan', 'Web portal & email'],
  ['duckduckgo.com', 'DuckDuckGo', 'Privacy search'],
  ['proton.me', 'Proton', 'Encrypted email & VPN'],
  ['protonmail.com', 'Proton Mail', 'Encrypted email'],
  ['fastmail.com', 'Fastmail', 'Email service'],
  ['zoho.com', 'Zoho', 'Business software & email'],

  // Shipping & airlines
  ['fedex.com', 'FedEx', 'Shipping & logistics'],
  ['ups.com', 'UPS', 'Shipping & logistics'],
  ['usps.com', 'USPS', 'Postal service'],
  ['dhl.com', 'DHL', 'Shipping & logistics'],
  ['delta.com', 'Delta Air Lines', 'Airline'],
  ['united.com', 'United Airlines', 'Airline'],
  ['aa.com', 'American Airlines', 'Airline'],
];

const KNOWN_BRAND_MAP = new Map<string, KnownBrandInfo>(
  KNOWN_BRAND_ENTRIES.map(([domain, brand, category]) => [domain, { domain, brand, category }])
);

function normalizeHost(rawDomain: string): string {
  let host = rawDomain.trim().toLowerCase();
  host = host.replace(/^https?:\/\//, '');
  host = host.split(/[/?#]/)[0] ?? '';
  host = host.replace(/:\d+$/, '');
  host = host.replace(/^www\./, '');
  host = host.replace(/\.+$/, '');
  return host;
}

/**
 * O(1) exact lookup (with subdomain label walk) for well-known corporate domains.
 * Never fuzzy-matches arbitrary TLDs for dictionary words (e.g. apple.studio -> null).
 */
export function lookupKnownBrand(rawDomain: string): KnownBrandInfo | null {
  const host = normalizeHost(rawDomain);
  if (!host || !host.includes('.')) return null;

  const exact = KNOWN_BRAND_MAP.get(host);
  if (exact) return exact;

  const labels = host.split('.');
  while (labels.length > 2) {
    labels.shift();
    const candidate = labels.join('.');
    const match = KNOWN_BRAND_MAP.get(candidate);
    if (match) return match;
  }

  return null;
}
