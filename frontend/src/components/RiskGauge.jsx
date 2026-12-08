import React from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  CheckCircle2,
  Link2,
  Phone,
  QrCode,
  ShieldAlert,
  ShieldCheck,
  Wallet,
} from 'lucide-react';

const LEVEL_STYLES = {
  CRITICAL: {
    ring: '#ef4444',
    badge: 'bg-red-500/20 text-red-300 border-red-500/40',
    panel: 'border-red-500/30 bg-red-950/20',
    Icon: AlertOctagon,
  },
  HIGH: {
    ring: '#f97316',
    badge: 'bg-orange-500/20 text-orange-300 border-orange-500/40',
    panel: 'border-orange-500/30 bg-orange-950/20',
    Icon: ShieldAlert,
  },
  MEDIUM: {
    ring: '#eab308',
    badge: 'bg-yellow-500/20 text-yellow-300 border-yellow-500/40',
    panel: 'border-yellow-500/30 bg-yellow-950/20',
    Icon: AlertTriangle,
  },
  LOW: {
    ring: '#10b981',
    badge: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40',
    panel: 'border-emerald-500/30 bg-emerald-950/20',
    Icon: ShieldCheck,
  },
};

export default function RiskGauge({ result, onReportClick }) {
  if (!result) return null;

  const score = result.risk_score ?? 0;
  const level = result.risk_level || 'LOW';
  const style = LEVEL_STYLES[level] || LEVEL_STYLES.LOW;
  const LevelIcon = style.Icon;

  const radius = 52;
  const circumference = 2 * Math.PI * radius;
  const offset = circumference - (Math.min(100, Math.max(0, score)) / 100) * circumference;

  const breakdown = result.breakdown || {};
  const breakdownItems = [
    { label: 'Domain & Lexical (D · 25%)', val: breakdown.domain_score_d ?? 0 },
    { label: 'Threat Feeds (F · 25%)', val: breakdown.threat_feed_score_f ?? 0 },
    { label: 'NLP Classifier (N · 20%)', val: breakdown.nlp_score_n ?? 0 },
    { label: 'Community Score (C · 15%)', val: breakdown.community_score_c ?? 0 },
    { label: 'QR Payload Risk (Q · 10%)', val: breakdown.qr_score_q ?? 0 },
    { label: 'Correlation (M · 5%)', val: breakdown.correlation_score_m ?? 0 },
  ];

  const entities = result.extracted_entities || {};

  return (
    <div className={`rounded-2xl border p-6 transition-all ${style.panel}`}>
      <div className="flex flex-col gap-6 lg:flex-row lg:items-center lg:justify-between">
        <div className="flex items-center gap-6">
          <div className="relative flex h-32 w-32 shrink-0 items-center justify-center">
            <svg className="h-32 w-32 -rotate-90" viewBox="0 0 120 120">
              <circle
                cx="60"
                cy="60"
                r={radius}
                fill="none"
                stroke="#1e293b"
                strokeWidth="10"
              />
              <circle
                cx="60"
                cy="60"
                r={radius}
                fill="none"
                stroke={style.ring}
                strokeWidth="10"
                strokeLinecap="round"
                strokeDasharray={circumference}
                strokeDashoffset={offset}
              />
            </svg>
            <div className="absolute flex flex-col items-center">
              <span className="text-3xl font-extrabold text-white">{score}</span>
              <span className="text-[11px] uppercase tracking-wider text-slate-400">of 100</span>
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-bold ${style.badge}`}>
                <LevelIcon className="h-3.5 w-3.5" />
                {level} RISK
              </span>
              {result.predicted_category && (
                <span className="rounded-full border border-slate-700 bg-slate-800/80 px-3 py-1 text-xs font-medium text-slate-200">
                  Category: {result.predicted_category.replace('_', ' ')}
                </span>
              )}
              {result.correlated_entities_count > 0 && (
                <span className="rounded-full border border-cyan-500/30 bg-cyan-500/10 px-3 py-1 text-xs font-medium text-cyan-300">
                  {result.correlated_entities_count} Correlated Signals
                </span>
              )}
            </div>
            <h3 className="text-lg font-semibold text-white">{result.verdict}</h3>
            <p className="text-sm text-slate-300">{result.recommendation}</p>
          </div>
        </div>

        {onReportClick && (
          <button
            type="button"
            onClick={() => onReportClick(result)}
            className="shrink-0 rounded-xl border border-slate-700 bg-slate-900/90 px-4 py-2.5 text-sm font-semibold text-slate-100 hover:border-cyan-500/50 hover:bg-slate-800"
          >
            Report to Community
          </button>
        )}
      </div>

      {/* Extracted Entities */}
      {(entities.urls?.length > 0 ||
        entities.upi_ids?.length > 0 ||
        entities.phone_numbers?.length > 0 ||
        entities.qr_payloads?.length > 0) && (
        <div className="mt-5 flex flex-wrap gap-2 border-t border-slate-800/80 pt-4">
          {entities.urls?.map((u) => (
            <span key={u} className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900/90 px-2.5 py-1 text-xs text-sky-300 border border-slate-800">
              <Link2 className="h-3.5 w-3.5" /> {u}
            </span>
          ))}
          {entities.upi_ids?.map((upi) => (
            <span key={upi} className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900/90 px-2.5 py-1 text-xs text-amber-300 border border-slate-800">
              <Wallet className="h-3.5 w-3.5" /> {upi}
            </span>
          ))}
          {entities.phone_numbers?.map((ph) => (
            <span key={ph} className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900/90 px-2.5 py-1 text-xs text-purple-300 border border-slate-800">
              <Phone className="h-3.5 w-3.5" /> {ph}
            </span>
          ))}
          {entities.qr_payloads?.map((qr, i) => (
            <span key={`${qr}-${i}`} className="inline-flex items-center gap-1.5 rounded-lg bg-slate-900/90 px-2.5 py-1 text-xs text-emerald-300 border border-slate-800">
              <QrCode className="h-3.5 w-3.5" /> {qr}
            </span>
          ))}
        </div>
      )}

      {result.ocr_text && (
        <div className="mt-4 rounded-xl border border-slate-800 bg-slate-950/60 p-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-slate-400">
            Extracted Screenshot OCR Text
          </div>
          <p className="mt-1 whitespace-pre-wrap text-xs text-slate-300">{result.ocr_text}</p>
        </div>
      )}

      {/* Breakdown & Explainable Signals */}
      <div className="mt-6 grid gap-6 md:grid-cols-2">
        <div className="rounded-xl border border-slate-800/90 bg-slate-950/60 p-4">
          <h4 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Multi-Modal Component Breakdown
          </h4>
          <div className="space-y-2.5">
            {breakdownItems.map((item) => (
              <div key={item.label}>
                <div className="mb-1 flex justify-between text-xs">
                  <span className="text-slate-300">{item.label}</span>
                  <span className="font-mono font-semibold text-slate-200">{Math.round(item.val)}/100</span>
                </div>
                <div className="h-1.5 w-full overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-cyan-400 transition-all"
                    style={{ width: `${Math.min(100, Math.max(0, item.val))}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="rounded-xl border border-slate-800/90 bg-slate-950/60 p-4">
          <h4 className="mb-3 text-xs font-semibold uppercase tracking-wider text-slate-400">
            Explainable Risk Signals
          </h4>
          {result.signals?.length ? (
            <ul className="space-y-2.5">
              {result.signals.map((sig, idx) => (
                <li
                  key={`${sig.signal}-${idx}`}
                  className="rounded-lg border border-slate-800 bg-slate-900/70 p-2.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-white">{sig.signal}</span>
                    <span className="font-mono text-[11px] font-bold text-cyan-300">
                      {sig.points >= 0 ? `+${sig.points}` : sig.points}
                    </span>
                  </div>
                  <p className="mt-1 text-xs text-slate-400">{sig.explanation}</p>
                </li>
              ))}
            </ul>
          ) : (
            <div className="flex items-center gap-2 text-sm text-emerald-300">
              <CheckCircle2 className="h-4 w-4" />
              No suspicious patterns triggered across URL, NLP, or community checks.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

