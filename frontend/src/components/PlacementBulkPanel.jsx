import React, { useState } from 'react';
import { ClipboardCheck, Download, Loader2 } from 'lucide-react';
import { api } from '../api/client';

const SAMPLE_BATCH = [
  'Infosys WFH Drive | https://infosys-careers-portal.xyz/apply | Congratulations selected! Pay Rs 499 refundable registration fee to hr.onboarding@ybl',
  'Campus Placement Cell | https://www.tcs.com | TCS Ninja campus interview scheduled Monday on MS Teams. No fee charged.',
  'Captcha Daily Job | https://captcha-earn-daily.top/register | Earn Rs 2000 daily typing captcha! Deposit Rs 350 activation fee today.',
  'IIT Bombay Hackathon | https://www.iitb.ac.in | Free registration open for annual coding hackathon.',
].join('\n');

export default function PlacementBulkPanel() {
  const [batchText, setBatchText] = useState(SAMPLE_BATCH);
  const [loading, setLoading] = useState(false);
  const [output, setOutput] = useState(null);
  const [error, setError] = useState('');

  const handleBulkCheck = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const lines = batchText
        .split('\n')
        .map((l) => l.trim())
        .filter(Boolean);
      const items = lines.map((line, i) => {
        const parts = line.split('|').map((p) => p.trim());
        if (parts.length >= 3) {
          return { label: parts[0], url: parts[1] || null, message: parts.slice(2).join(' ') };
        }
        if (parts.length === 2) {
          return { label: parts[0], message: parts[1] };
        }
        return { label: `Offer #${i + 1}`, message: line };
      });
      const res = await api.analyzeBulk(items);
      setOutput(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const downloadCsv = () => {
    if (!output) return;
    const rows = [
      ['Label', 'Risk Score', 'Risk Level', 'Category', 'Top Reasons'],
      ...output.results.map((r) => [
        r.label || '',
        r.risk_score,
        r.risk_level,
        r.predicted_category,
        r.top_reasons.join('; '),
      ]),
    ];
    const csv = rows.map((row) => row.map((v) => `"${String(v).replace(/"/g, '""')}"`).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'scamshield-placement-screening.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
        <h2 className="text-xl font-bold text-white">College Placement-Cell Bulk Screening</h2>
        <p className="mt-1 text-sm text-slate-400">
          Screen multiple internship & recruitment broadcasts at once before sharing them with students. Format one per line:{' '}
          <code className="text-cyan-300">Label | URL | Message</code>.
        </p>

        <form onSubmit={handleBulkCheck} className="mt-4 space-y-4">
          <textarea
            rows={6}
            value={batchText}
            onChange={(e) => setBatchText(e.target.value)}
            className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 font-mono text-xs text-slate-100 focus:border-cyan-500 focus:outline-none"
          />
          {error && (
            <div className="rounded-xl border border-red-500/40 bg-red-950/40 px-4 py-2 text-sm text-red-300">
              {error}
            </div>
          )}
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-5 py-2.5 text-sm font-bold text-slate-950 hover:bg-cyan-400 disabled:opacity-60"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <ClipboardCheck className="h-4 w-4" />}
              Screen All Offers
            </button>
          </div>
        </form>
      </div>

      {output && (
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="text-lg font-bold text-white">
                Screening Report: {output.total_checked} Items Checked
              </h3>
              <p className="text-xs text-slate-400">
                {output.high_or_critical_count} item(s) flagged as HIGH or CRITICAL risk.
              </p>
            </div>
            <button
              type="button"
              onClick={downloadCsv}
              className="inline-flex items-center gap-1.5 rounded-xl border border-slate-700 bg-slate-800 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-700"
            >
              <Download className="h-3.5 w-3.5" /> Export CSV Report
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-sm">
              <thead className="border-b border-slate-800 text-xs uppercase text-slate-400">
                <tr>
                  <th className="py-2 pr-4">Campaign / Label</th>
                  <th className="py-2 pr-4">Score</th>
                  <th className="py-2 pr-4">Risk Level</th>
                  <th className="py-2 pr-4">Category</th>
                  <th className="py-2">Top Reasons</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {output.results.map((r, idx) => (
                  <tr key={idx}>
                    <td className="py-3 pr-4 font-semibold text-white">{r.label}</td>
                    <td className="py-3 pr-4 font-mono font-bold text-cyan-300">{r.risk_score}/100</td>
                    <td className="py-3 pr-4">
                      <span
                        className={`rounded-full px-2.5 py-0.5 text-xs font-bold ${
                          r.risk_level === 'CRITICAL'
                            ? 'bg-red-500/20 text-red-300'
                            : r.risk_level === 'HIGH'
                            ? 'bg-orange-500/20 text-orange-300'
                            : r.risk_level === 'MEDIUM'
                            ? 'bg-yellow-500/20 text-yellow-300'
                            : 'bg-emerald-500/20 text-emerald-300'
                        }`}
                      >
                        {r.risk_level}
                      </span>
                    </td>
                    <td className="py-3 pr-4 text-xs text-slate-300">{r.predicted_category}</td>
                    <td className="py-3 text-xs text-slate-400">{r.top_reasons.join(' · ')}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

