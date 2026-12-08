import { memo, useState, type SyntheticEvent } from 'react';
import { BellRing, Check, Loader2 } from 'lucide-react';

export type WaitlistPlanId = 'starter_9' | 'agency_29';

interface WaitlistBarProps {
  webhookUrl?: string;
  source?: string;
  compact?: boolean;
  defaultPlan?: WaitlistPlanId;
}

const PLANS: Record<
  WaitlistPlanId,
  { id: WaitlistPlanId; badge: string; name: string; price: string; summary: string }
> = {
  starter_9: {
    id: 'starter_9',
    badge: 'STARTER $9/MO',
    name: 'Starter ($9/mo)',
    price: '$9/mo',
    summary: '25 monitored domains, daily checks, Email/Slack/Webhook alerts, 90-day Before-and-After Diff History.',
  },
  agency_29: {
    id: 'agency_29',
    badge: 'AGENCY $29/MO',
    name: 'Agency ($29/mo)',
    price: '$29/mo',
    summary: '150 domains, Client Folders, Unbranded White-Label PDFs (custom logo), Shareable Client Links, 100-domain Prospect Mode.',
  },
};

export const WaitlistBar = memo(function WaitlistBar({
  webhookUrl,
  source = 'scanner-bar',
  compact = false,
  defaultPlan = 'agency_29',
}: WaitlistBarProps) {
  const [selectedPlan, setSelectedPlan] = useState<WaitlistPlanId>(defaultPlan);
  const [email, setEmail] = useState('');
  const [state, setState] = useState<'idle' | 'submitting' | 'success' | 'error'>('idle');
  const [message, setMessage] = useState('');

  const activePlan = PLANS[selectedPlan];

  async function handleSubmit(e: SyntheticEvent<HTMLFormElement>) {
    e.preventDefault();
    const trimmed = email.trim();
    if (!trimmed || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(trimmed)) {
      setState('error');
      setMessage('Please enter a valid email address.');
      return;
    }

    const endpoint = (webhookUrl ?? '').trim();
    if (!endpoint) {
      setState('error');
      setMessage('Early access signups are temporarily unavailable. Please try again later.');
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
          planId: selectedPlan,
          plan: activePlan.name,
          source,
          submittedAt: new Date().toISOString(),
        }),
      });

      if (!res.ok) {
        throw new Error('Request failed');
      }

      setState('success');
      setMessage(`Spot reserved for ${activePlan.name}. We will email you with early access.`);
      setEmail('');
    } catch {
      setState('error');
      setMessage('Could not save your signup right now. Please try again.');
    }
  }

  return (
    <div
      id="pricing-waitlist"
      className={`border-2 border-[#111111] bg-[#111111] text-[#F7F6F2] shadow-[4px_4px_0px_#111111] dark:border-[#2C3240] dark:bg-[#0D0F14] dark:shadow-[4px_4px_0px_#000000] ${
        compact ? 'p-4 sm:p-5' : 'p-5 sm:p-6'
      }`}
    >
      <div className="flex flex-col gap-4 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-start gap-3">
          <span className="mt-0.5 flex h-9 w-9 shrink-0 items-center justify-center border-2 border-[#B7F52A] bg-[#B7F52A] text-[#111111]">
            <BellRing className="h-4 w-4" aria-hidden="true" />
          </span>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-1.5">
              {(['starter_9', 'agency_29'] as const).map((planKey) => {
                const p = PLANS[planKey];
                const active = selectedPlan === planKey;
                return (
                  <button
                    key={planKey}
                    type="button"
                    onClick={() => setSelectedPlan(planKey)}
                    className={`inline-flex h-6 cursor-pointer items-center border px-2 font-mono text-[10px] font-bold uppercase leading-none transition-colors ${
                      active
                        ? 'border-[#B7F52A] bg-[#B7F52A] text-[#111111]'
                        : 'border-[#E5E5E0]/40 bg-black text-[#E5E5E0] hover:border-[#B7F52A]'
                    }`}
                  >
                    {p.badge}
                  </button>
                );
              })}
              <a
                href="/domain-monitoring"
                className="ml-1 font-mono text-[10px] uppercase tracking-wider text-[#B7F52A] underline underline-offset-4 hover:text-white"
              >
                Compare plans &rarr;
              </a>
            </div>
            <p className="mt-2 font-display text-base font-bold leading-snug text-white sm:text-lg">
              {selectedPlan === 'agency_29'
                ? 'Agency Plan ($29/mo): White-Label PDF Audits, 150 Domains & Client Folders'
                : 'Starter Plan ($9/mo): Daily Diff Alerts & 90-Day Change History for 25 Domains'}
            </p>
            <p className="mt-0.5 text-xs text-[#E5E5E0]/80">{activePlan.summary}</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="flex w-full flex-col gap-2 sm:flex-row lg:w-auto">
          <label className="sr-only" htmlFor={`waitlist-email-${source}`}>
            Work email for {activePlan.name}
          </label>
          <input
            id={`waitlist-email-${source}`}
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            placeholder="you@agency.com"
            required
            className="h-10 w-full border-2 border-[#B7F52A] bg-white px-3 font-mono text-xs text-[#111111] placeholder:text-[#52524E] dark:border-[#2C3240] dark:bg-[#13161D] dark:text-[#F3F5F8] dark:focus:border-[#FF7A2F] sm:w-56"
          />
          <button
            type="submit"
            disabled={state === 'submitting'}
            className="brutal-btn brutal-btn-primary h-10 shrink-0 px-4 text-xs uppercase tracking-wide"
          >
            {state === 'submitting' ? (
              <>
                <Loader2 className="h-3.5 w-3.5 shrink-0 animate-spin" aria-hidden="true" />
                <span>SAVING...</span>
              </>
            ) : state === 'success' ? (
              <>
                <Check className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
                <span>RESERVED</span>
              </>
            ) : (
              <span>JOIN {activePlan.price} WAITLIST</span>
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
});
