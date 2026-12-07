import { useState, type SyntheticEvent } from 'react';
import { BellRing, Check, Loader2 } from 'lucide-react';

interface WaitlistBarProps {
  webhookUrl?: string;
  source?: string;
  compact?: boolean;
}

export function WaitlistBar({
  webhookUrl,
  source = 'scanner-bar',
  compact = false,
}: WaitlistBarProps) {
  const [email, setEmail] = useState('');
  const [domainsCount, setDomainsCount] = useState('11-50');
  const [state, setState] = useState<'idle' | 'submitting' | 'success' | 'error'>('idle');
  const [message, setMessage] = useState('');

  async function handleSubmit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    const trimmed = email.trim();
    if (!trimmed || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      setState('error');
      setMessage('Enter a valid work email address.');
      return;
    }

    const endpoint = (webhookUrl ?? '').trim();
    if (!endpoint) {
      setState('error');
      setMessage(
        'Waitlist webhook is not configured (set PUBLIC_WAITLIST_WEBHOOK_URL before deploying).'
      );
      return;
    }

    setState('submitting');
    setMessage('');

    try {
      const res = await fetch(endpoint, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Accept: 'application/json',
        },
        body: JSON.stringify({
          email: trimmed,
          domainsCount,
          plan: '$9/mo Daily Automated Monitoring — Early Access',
          source,
          submittedAt: new Date().toISOString(),
        }),
      });

      if (!res.ok) {
        throw new Error(`Webhook returned HTTP ${res.status}`);
      }

      setState('success');
      setMessage('You are on the Early Access list. We will notify you before launch.');
      setEmail('');
    } catch (err) {
      setState('error');
      setMessage(
        err instanceof Error
          ? `Submission failed (${err.message}). Please retry.`
          : 'Submission failed. Please retry.'
      );
    }
  }

  return (
    <div
      className={`border-2 border-[#111111] bg-[#111111] text-[#F7F6F2] shadow-[4px_4px_0px_#111111] ${
        compact ? 'p-4' : 'p-5 sm:p-6'
      }`}
    >
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center border-2 border-[#B7F52A] bg-[#B7F52A] text-[#111111]">
            <BellRing className="h-4 w-4" aria-hidden="true" />
          </span>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <span className="border border-[#B7F52A] bg-[#B7F52A] px-1.5 py-0.5 font-mono text-[10px] font-bold uppercase text-[#111111]">
                $9/MO EARLY ACCESS
              </span>
              <span className="font-mono text-xs uppercase tracking-wider text-[#E5E5E0]/75">
                ZERO-NOISE ALERTS
              </span>
            </div>
            <p className="mt-1 font-display text-base font-bold text-white sm:text-lg">
              Daily Automated Monitoring — SSL, DNS Drift, SPF/DMARC &amp; Domain Expiry
            </p>
            <p className="mt-0.5 text-xs text-[#E5E5E0]/80">
              Monitor up to 50 client domains with Slack, webhook, and email alerts. Lock in $9/mo founding pricing.
            </p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="flex w-full flex-col gap-2 sm:flex-row lg:w-auto">
          <label className="sr-only" htmlFor={`waitlist-email-${source}`}>
            Work email for Early Access
          </label>
          <input
            id={`waitlist-email-${source}`}
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="devops@agency.com"
            required
            className="w-full border-2 border-[#B7F52A] bg-white px-3 py-2 font-mono text-xs text-[#111111] placeholder:text-[#52524E] focus:outline-none sm:w-52"
          />
          <label className="sr-only" htmlFor={`waitlist-count-${source}`}>
            Number of domains managed
          </label>
          <select
            id={`waitlist-count-${source}`}
            value={domainsCount}
            onChange={(e) => setDomainsCount(e.target.value)}
            className="border-2 border-[#E5E5E0]/60 bg-black px-2.5 py-2 font-mono text-xs text-white focus:border-[#B7F52A] focus:outline-none"
          >
            <option value="1-10">1–10 domains</option>
            <option value="11-50">11–50 domains</option>
            <option value="51-200">51–200 domains</option>
            <option value="200+">200+ domains</option>
          </select>
          <button
            type="submit"
            disabled={state === 'submitting'}
            className="brutal-btn brutal-btn-primary shrink-0 px-4 py-2 text-xs uppercase tracking-wide"
          >
            {state === 'submitting' ? (
              <>
                <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
                JOINING...
              </>
            ) : state === 'success' ? (
              <>
                <Check className="h-3.5 w-3.5" aria-hidden="true" />
                JOINED
              </>
            ) : (
              'JOIN WAITLIST'
            )}
          </button>
        </form>
      </div>

      {message && (
        <p
          role="status"
          className={`mt-3 font-mono text-xs ${
            state === 'error' ? 'text-[#FF4D4D]' : 'text-[#B7F52A]'
          }`}
        >
          {message}
        </p>
      )}
    </div>
  );
}
