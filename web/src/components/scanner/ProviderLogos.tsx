export type ProviderId =
  | 'google'
  | 'cloudflare'
  | 'quad9'
  | 'adguard'
  | 'wayback'
  | 'urlhaus'
  | 'openphish'
  | 'phishing_army'
  | 'cert_transparency'
  | 'virustotal';

export function ProviderLogo({
  provider,
  className = 'h-5 w-5',
}: {
  provider: ProviderId;
  className?: string;
}) {
  switch (provider) {
    case 'google':
      return (
        <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
          <path
            fill="#4285F4"
            d="M23.52 12.27c0-.85-.08-1.68-.22-2.48H12v4.69h6.46a5.52 5.52 0 0 1-2.4 3.62v3h3.88c2.27-2.09 3.58-5.17 3.58-8.83Z"
          />
          <path
            fill="#34A853"
            d="M12 24c3.24 0 5.95-1.07 7.94-2.9l-3.88-3c-1.07.72-2.45 1.14-4.06 1.14-3.12 0-5.77-2.11-6.72-4.95H1.27v3.1A12 12 0 0 0 12 24Z"
          />
          <path
            fill="#FBBC05"
            d="M5.28 14.29A7.2 7.2 0 0 1 4.9 12c0-.8.14-1.57.38-2.29v-3.1H1.27A12 12 0 0 0 0 12c0 1.94.46 3.77 1.27 5.39l4.01-3.1Z"
          />
          <path
            fill="#EA4335"
            d="M12 4.76c1.76 0 3.34.6 4.59 1.8l3.44-3.44C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.27 6.61l4.01 3.1c.95-2.84 3.6-4.95 6.72-4.95Z"
          />
        </svg>
      );

    case 'cloudflare':
      return (
        <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
          <path
            fill="#F38020"
            d="M16.65 17.5H5.2a3.7 3.7 0 0 1-.4-7.38A5.2 5.2 0 0 1 14.8 8.7a3.6 3.6 0 0 1 1.85 6.8"
          />
          <path
            fill="#FAAD3F"
            d="M18.65 17.5h-2.5a3.2 3.2 0 0 0-.2-6.38 2.85 2.85 0 0 1 4.5 2.13 2.75 2.75 0 0 1-1.8 4.25Z"
          />
          <path
            fill="#F38020"
            d="M5.4 17.5h13.2a2.6 2.6 0 0 0 .48-5.15 2.8 2.8 0 0 0-3.36-1.92 4.95 4.95 0 0 0-9.66.76 3.35 3.35 0 0 0-.66 6.31Z"
          />
        </svg>
      );

    case 'quad9':
      return (
        <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
          <path
            fill="#2563EB"
            d="M12 1.5 3.5 5v6.2c0 5.3 3.6 10.1 8.5 11.3 4.9-1.2 8.5-6 8.5-11.3V5L12 1.5Z"
          />
          <circle cx="12" cy="9.8" r="3" fill="none" stroke="#FFFFFF" strokeWidth="2.1" />
          <path
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="2.1"
            strokeLinecap="round"
            d="M15 9.8v2.6c0 2.2-1.4 3.8-3.6 3.8-.9 0-1.7-.2-2.3-.7"
          />
        </svg>
      );

    case 'adguard':
      return (
        <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
          <path
            fill="#68BC71"
            d="M12 2C8.3 2 5 2.9 3 4v6.7c0 5.4 3.7 9.9 9 11.3 5.3-1.4 9-5.9 9-11.3V4c-2-1.1-5.3-2-9-2Z"
          />
          <path
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="2.2"
            strokeLinecap="round"
            strokeLinejoin="round"
            d="m8 12.2 2.9 2.9 5.3-5.9"
          />
        </svg>
      );

    case 'wayback':
      return (
        <svg
          viewBox="0 0 24 24"
          className={`${className} text-[#111111] dark:text-[#F5F4EF]`}
          aria-hidden="true"
        >
          <path fill="currentColor" d="M12 2 2 6.8V8.5h20V6.8L12 2Z" />
          <rect x="4" y="10" width="2.5" height="8" fill="currentColor" />
          <rect x="8.5" y="10" width="2.5" height="8" fill="currentColor" />
          <rect x="13" y="10" width="2.5" height="8" fill="currentColor" />
          <rect x="17.5" y="10" width="2.5" height="8" fill="currentColor" />
          <rect x="2" y="19.5" width="20" height="2.3" fill="currentColor" />
        </svg>
      );

    case 'urlhaus':
      return (
        <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
          <path
            fill="#DC2626"
            d="M12 2 3.5 5.5v6c0 5.2 3.5 9.8 8.5 11 5-1.2 8.5-5.8 8.5-11v-6L12 2Z"
          />
          <path
            fill="#FFFFFF"
            d="M11 7h2v6.5h-2V7Zm0 8h2v2.2h-2V15Z"
          />
        </svg>
      );

    case 'openphish':
      return (
        <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
          <path
            fill="#0284C7"
            d="M12 2 3.5 5.5v6c0 5.2 3.5 9.8 8.5 11 5-1.2 8.5-5.8 8.5-11v-6L12 2Z"
          />
          <path
            fill="none"
            stroke="#FFFFFF"
            strokeWidth="2"
            strokeLinecap="round"
            strokeLinejoin="round"
            d="M13 6.5v6.8a2.6 2.6 0 1 1-5.2 0v-.9"
          />
          <circle cx="13" cy="6.5" r="1.4" fill="#FFFFFF" />
        </svg>
      );

    case 'phishing_army':
      return (
        <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
          <path
            fill="#D97706"
            d="M12 2 3.5 5.5v6c0 5.2 3.5 9.8 8.5 11 5-1.2 8.5-5.8 8.5-11v-6L12 2Z"
          />
          <path
            fill="#FFFFFF"
            d="M7.5 9h9v1.8h-9V9Zm1.2 3.4h6.6v1.8H8.7v-1.8Zm1.6 3.4h3.4v1.8h-3.4v-1.8Z"
          />
        </svg>
      );

    case 'cert_transparency':
      return (
        <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
          <rect x="4" y="10.5" width="16" height="11" rx="2" fill="#2563EB" />
          <path
            fill="none"
            stroke="#2563EB"
            strokeWidth="2.3"
            strokeLinecap="round"
            d="M7.5 10.5V7.8a4.5 4.5 0 0 1 9 0v2.7"
          />
          <circle cx="12" cy="15.2" r="1.7" fill="#FFFFFF" />
          <path fill="#FFFFFF" d="M11.2 16h1.6v2.8h-1.6V16Z" />
        </svg>
      );

    case 'virustotal':
      return (
        <svg viewBox="0 0 24 24" className={className} aria-hidden="true">
          <path
            fill="#394EFF"
            d="M2.5 4h19v16h-19l7.7-8L2.5 4Zm4 2.2 6 5.8-6 5.8h12.8V6.2H6.5Z"
          />
        </svg>
      );
  }
}

export function ProviderLogoBadge({
  provider,
  label,
}: {
  provider: ProviderId;
  label?: string;
}) {
  return (
    <span
      title={label}
      className="inline-flex h-8 w-8 shrink-0 items-center justify-center border border-[#111111]/20 bg-white dark:border-[#353530] dark:bg-[#141412]"
    >
      <ProviderLogo provider={provider} className="h-5 w-5" />
    </span>
  );
}
