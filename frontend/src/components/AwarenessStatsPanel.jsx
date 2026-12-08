import React, { useEffect, useState } from 'react';
import { Activity, AlertTriangle, CheckCircle, Cpu, Shield } from 'lucide-react';
import { api } from '../api/client';

const SAFETY_TIPS = [
  {
    title: 'Never Pay for an Internship or Job',
    body: 'Legitimate companies (TCS, Infosys, Wipro, Google) never charge registration, laptop, ID-card, or refundable security fees via UPI.',
  },
  {
    title: 'Receiving Money Never Needs a QR Scan or UPI PIN',
    body: 'Entering your 4/6-digit UPI PIN ALWAYS debits money from your account. Decline collect requests from unknown OLX buyers or "refund desks."',
  },
  {
    title: 'Watch Lookalike Domains (.xyz, .top, .cfd)',
    body: 'Scammers register domains like sbi-yono-kyc-update.xyz hours before sending SMS phishing links. Always check the root domain.',
  },
  {
    title: 'Report Financial Cyber Fraud Immediately (1930)',
    body: 'Call the National Cybercrime Helpline 1930 or file on cybercrime.gov.in within the golden hour to freeze fraudulent transfers.',
  },
];

export default function AwarenessStatsPanel() {
  const [stats, setStats] = useState(null);
  const [caps, setCaps] = useState(null);

  useEffect(() => {
    Promise.all([api.stats(), api.capabilities()])
      .then(([s, c]) => {
        setStats(s);
        setCaps(c);
      })
      .catch(() => {});
  }, []);

  if (!stats) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/60 p-8 text-center text-sm text-slate-400">
        Loading threat intelligence trends...
      </div>
    );
  }

  const maxCatCount = Math.max(1, ...Object.values(stats.reports_by_category || {}));

  return (
    <div className="space-y-6">
      {/* KPI Cards */}
      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Community Reports</span>
            <AlertTriangle className="h-4 w-4 text-amber-400" />
          </div>
          <div className="mt-2 text-3xl font-extrabold text-white">{stats.total_reports}</div>
          <div className="mt-1 text-xs text-slate-400">{stats.under_review_reports} under review</div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Verified Scam Indicators</span>
            <CheckCircle className="h-4 w-4 text-red-400" />
          </div>
          <div className="mt-2 text-3xl font-extrabold text-white">{stats.verified_reports}</div>
          <div className="mt-1 text-xs text-slate-400">{stats.total_indicators} unique indicators</div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Total Multi-Modal Scans</span>
            <Activity className="h-4 w-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-3xl font-extrabold text-white">{stats.total_scans}</div>
          <div className="mt-1 text-xs text-slate-400">Web, API, Bot & Extension</div>
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Threat Feed Indicators</span>
            <Shield className="h-4 w-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-3xl font-extrabold text-white">{stats.threat_feed_indicators}</div>
          <div className="mt-1 text-xs text-slate-400">OpenPhish + URLhaus cache</div>
        </div>
      </div>

      {/* Category Trends & NLP Metrics */}
      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
          <h3 className="text-base font-bold text-white">Most Reported Scam Categories</h3>
          <div className="mt-4 space-y-3">
            {Object.entries(stats.reports_by_category || {}).map(([cat, count]) => (
              <div key={cat}>
                <div className="mb-1 flex justify-between text-xs">
                  <span className="capitalize text-slate-200">{cat.replace('_', ' ')}</span>
                  <span className="font-mono font-semibold text-cyan-300">{count}</span>
                </div>
                <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500"
                    style={{ width: `${(count / maxCatCount) * 100}%` }}
                  />
                </div>
              </div>
            ))}
          </div>

          {Object.keys(stats.reports_by_city || {}).length > 0 && (
            <div className="mt-6 border-t border-slate-800 pt-4">
              <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
                Reports by City
              </h4>
              <div className="flex flex-wrap gap-2">
                {Object.entries(stats.reports_by_city).map(([city, cnt]) => (
                  <span
                    key={city}
                    className="rounded-lg border border-slate-700 bg-slate-950 px-2.5 py-1 text-xs text-slate-200"
                  >
                    {city}: <strong className="text-cyan-300">{cnt}</strong>
                  </span>
                ))}
              </div>
            </div>
          )}
        </div>

        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
          <div className="flex items-center gap-2">
            <Cpu className="h-4 w-4 text-cyan-400" />
            <h3 className="text-base font-bold text-white">NLP Model & Engine Evaluation</h3>
          </div>
          {caps?.nlp_metrics && (
            <div className="mt-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-3">
                <div className="text-[11px] text-slate-400">Precision</div>
                <div className="text-lg font-bold text-emerald-300">
                  {(caps.nlp_metrics.precision * 100).toFixed(1)}%
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-3">
                <div className="text-[11px] text-slate-400">Recall</div>
                <div className="text-lg font-bold text-cyan-300">
                  {(caps.nlp_metrics.recall * 100).toFixed(1)}%
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-3">
                <div className="text-[11px] text-slate-400">F1-Score</div>
                <div className="text-lg font-bold text-sky-300">
                  {(caps.nlp_metrics.f1_score * 100).toFixed(1)}%
                </div>
              </div>
              <div className="rounded-xl border border-slate-800 bg-slate-950 p-3">
                <div className="text-[11px] text-slate-400">Accuracy</div>
                <div className="text-lg font-bold text-white">
                  {(caps.nlp_metrics.accuracy * 100).toFixed(1)}%
                </div>
              </div>
            </div>
          )}

          <div className="mt-5">
            <h4 className="mb-2 text-xs font-semibold uppercase tracking-wider text-slate-400">
              Recent Verified / High-Risk Indicators
            </h4>
            <div className="space-y-2">
              {(stats.recent_verified_indicators || []).map((ind) => (
                <div
                  key={ind.id}
                  className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-950/70 px-3 py-2 text-xs"
                >
                  <span className="truncate font-mono text-slate-200">{ind.value}</span>
                  <span className="ml-2 shrink-0 rounded-full bg-red-500/20 px-2 py-0.5 font-bold text-red-300">
                    {ind.risk_level} ({ind.total_reports})
                  </span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Educational Safety Tips */}
      <div className="grid gap-4 md:grid-cols-2">
        {SAFETY_TIPS.map((tip) => (
          <div key={tip.title} className="rounded-2xl border border-slate-800 bg-slate-900/60 p-5">
            <h4 className="text-sm font-bold text-cyan-300">{tip.title}</h4>
            <p className="mt-1.5 text-xs leading-relaxed text-slate-300">{tip.body}</p>
          </div>
        ))}
      </div>
    </div>
  );
}

