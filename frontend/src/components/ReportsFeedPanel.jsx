import React, { useEffect, useState } from 'react';
import { Flag, Search, ShieldAlert, ThumbsDown, ThumbsUp } from 'lucide-react';
import { api } from '../api/client';

const CATEGORIES = [
  'fake_job',
  'upi_fraud',
  'phishing',
  'delivery_kyc',
  'loan_fraud',
  'lottery_scam',
  'rental_scam',
  'other',
];

const STATUS_BADGE = {
  verified: 'bg-red-500/20 text-red-300 border-red-500/40',
  under_review: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  reported: 'bg-sky-500/20 text-sky-300 border-sky-500/40',
  disputed: 'bg-purple-500/20 text-purple-300 border-purple-500/40',
  rejected: 'bg-slate-700/40 text-slate-400 border-slate-600/40',
};

export default function ReportsFeedPanel({ auth, prefillReport, onOpenAuth }) {
  const [reports, setReports] = useState([]);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchResults, setSearchResults] = useState(null);
  const [categoryFilter, setCategoryFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [notice, setNotice] = useState('');

  // Submit report form state
  const [indicatorType, setIndicatorType] = useState(prefillReport?.indicator_type || 'url');
  const [indicatorValue, setIndicatorValue] = useState(prefillReport?.indicator_value || '');
  const [category, setCategory] = useState(prefillReport?.category || 'fake_job');
  const [description, setDescription] = useState(prefillReport?.description || '');
  const [city, setCity] = useState('');
  const [related, setRelated] = useState(prefillReport?.related || '');
  const [anonymous, setAnonymous] = useState(true);
  const [submitting, setSubmitting] = useState(false);

  // Dispute modal state
  const [disputeTargetId, setDisputeTargetId] = useState(null);
  const [disputeReason, setDisputeReason] = useState('');

  useEffect(() => {
    if (prefillReport) {
      setIndicatorType(prefillReport.indicator_type || 'url');
      setIndicatorValue(prefillReport.indicator_value || '');
      setCategory(prefillReport.category || 'fake_job');
      setDescription(prefillReport.description || '');
      setRelated(prefillReport.related || '');
    }
  }, [prefillReport]);

  const loadReports = async () => {
    setLoading(true);
    try {
      const data = await api.listReports({ category: categoryFilter });
      setReports(data);
    } catch (err) {
      setNotice(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadReports();
  }, [categoryFilter]);

  const handleSearch = async (e) => {
    e.preventDefault();
    if (!searchQuery.trim()) {
      setSearchResults(null);
      return;
    }
    try {
      const res = await api.searchIndicators(searchQuery.trim());
      setSearchResults(res);
    } catch (err) {
      setNotice(err.message);
    }
  };

  const handleSubmit = async (e) => {
    e.preventDefault();
    setSubmitting(true);
    setNotice('');
    try {
      await api.submitReport({
        indicator_type: indicatorType,
        indicator_value: indicatorValue.trim(),
        category,
        description: description.trim(),
        city: city.trim() || null,
        related_indicators: related
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        anonymous,
      });
      setIndicatorValue('');
      setDescription('');
      setRelated('');
      setNotice('Report submitted with cautious "reported" status pending community & moderator review.');
      await loadReports();
    } catch (err) {
      setNotice(err.message);
    } finally {
      setSubmitting(false);
    }
  };

  const handleVote = async (reportId, vote) => {
    if (!auth) {
      onOpenAuth();
      return;
    }
    try {
      const updated = await api.voteReport(reportId, vote);
      setReports((prev) => prev.map((r) => (r.id === reportId ? updated : r)));
    } catch (err) {
      setNotice(err.message);
    }
  };

  const handleDisputeSubmit = async (e) => {
    e.preventDefault();
    try {
      await api.disputeReport(disputeTargetId, disputeReason.trim(), null);
      setDisputeTargetId(null);
      setDisputeReason('');
      setNotice('Dispute logged. A moderator will review this indicator.');
      await loadReports();
    } catch (err) {
      setNotice(err.message);
    }
  };

  return (
    <div className="grid gap-6 lg:grid-cols-12">
      {/* Left: Submit Report */}
      <div className="lg:col-span-5">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
          <h2 className="text-lg font-bold text-white">Report Suspicious Indicator</h2>
          <p className="mt-1 text-xs text-slate-400">
            Reporter identity is pseudonymized. Unverified reports are labeled “reported” or “under review” until verified by moderators.
          </p>

          <form onSubmit={handleSubmit} className="mt-4 space-y-3.5">
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-400">Indicator Type</label>
                <select
                  value={indicatorType}
                  onChange={(e) => setIndicatorType(e.target.value)}
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
                >
                  <option value="url">URL</option>
                  <option value="upi_id">UPI ID</option>
                  <option value="phone">Phone Number</option>
                  <option value="domain">Domain</option>
                  <option value="email">Email</option>
                  <option value="message">Scam Message</option>
                </select>
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-400">Scam Category</label>
                <select
                  value={category}
                  onChange={(e) => setCategory(e.target.value)}
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
                >
                  {CATEGORIES.map((c) => (
                    <option key={c} value={c}>
                      {c.replace('_', ' ')}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-400">Indicator Value</label>
              <input
                type="text"
                required
                value={indicatorValue}
                onChange={(e) => setIndicatorValue(e.target.value)}
                placeholder="https://fake-job.xyz or scam@ybl or +91 9876543210"
                className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
              />
            </div>

            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-400">What happened? (Evidence)</label>
              <textarea
                rows={3}
                required
                minLength={10}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Describe the scam request (e.g., asked Rs 499 registration fee on Telegram)..."
                className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3 text-sm text-slate-100"
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-400">City (Optional)</label>
                <input
                  type="text"
                  value={city}
                  onChange={(e) => setCity(e.target.value)}
                  placeholder="Bengaluru"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
                />
              </div>
              <div>
                <label className="mb-1 block text-xs font-semibold text-slate-400">Linked Indicators</label>
                <input
                  type="text"
                  value={related}
                  onChange={(e) => setRelated(e.target.value)}
                  placeholder="hr@ybl, +919876543210"
                  className="w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100"
                />
              </div>
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-300">
              <input
                type="checkbox"
                checked={anonymous}
                onChange={(e) => setAnonymous(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950"
              />
              Submit pseudonymously (hide my username in public feed)
            </label>

            <button
              type="submit"
              disabled={submitting}
              className="w-full rounded-xl bg-cyan-500 py-2.5 text-sm font-bold text-slate-950 hover:bg-cyan-400 disabled:opacity-60"
            >
              {submitting ? 'Submitting...' : 'Submit Community Report'}
            </button>
          </form>
        </div>
      </div>

      {/* Right: Indicator Search & Community Reports */}
      <div className="space-y-4 lg:col-span-7">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <form onSubmit={handleSearch} className="flex flex-col gap-3 sm:flex-row">
            <div className="relative flex-1">
              <Search className="absolute left-3 top-2.5 h-4 w-4 text-slate-400" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search known URLs, domains, UPI IDs, or phone numbers..."
                className="w-full rounded-xl border border-slate-700 bg-slate-950 py-2 pl-9 pr-3 text-sm text-slate-100"
              />
            </div>
            <button
              type="submit"
              className="rounded-xl border border-slate-700 bg-slate-800 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-700"
            >
              Search
            </button>
            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value)}
              className="rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-200"
            >
              <option value="">All Categories</option>
              {CATEGORIES.map((c) => (
                <option key={c} value={c}>
                  {c.replace('_', ' ')}
                </option>
              ))}
            </select>
          </form>

          {searchResults && (
            <div className="mt-4 rounded-xl border border-cyan-500/30 bg-slate-950/70 p-3">
              <div className="mb-2 flex items-center justify-between text-xs font-semibold text-cyan-300">
                <span>Indicator Search Matches ({searchResults.length})</span>
                <button
                  type="button"
                  onClick={() => setSearchResults(null)}
                  className="text-slate-400 hover:text-white"
                >
                  Clear
                </button>
              </div>
              {searchResults.length === 0 ? (
                <p className="text-xs text-slate-400">No matching community indicators found.</p>
              ) : (
                <div className="space-y-2">
                  {searchResults.map((ind) => (
                    <div
                      key={ind.id}
                      className="flex items-center justify-between rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 text-xs"
                    >
                      <div>
                        <span className="font-mono font-semibold text-white">{ind.display_value}</span>
                        <span className="ml-2 text-slate-400">({ind.indicator_type})</span>
                      </div>
                      <span className="font-semibold text-amber-300">
                        {ind.total_reports} reports · {ind.status.replace('_', ' ')}
                      </span>
                    </div>
                  ))}
                </div>
              )}
            </div>
          )}

          {notice && (
            <div className="mt-3 rounded-xl border border-cyan-500/30 bg-cyan-950/30 px-4 py-2 text-xs text-cyan-200">
              {notice}
            </div>
          )}
        </div>

        {/* Reports List */}
        <div className="space-y-3">
          {loading ? (
            <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-6 text-center text-sm text-slate-400">
              Loading community reports...
            </div>
          ) : (
            reports.map((rep) => (
              <div
                key={rep.id}
                className="rounded-2xl border border-slate-800 bg-slate-900/70 p-4 transition hover:border-slate-700"
              >
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`rounded-full border px-2.5 py-0.5 text-[11px] font-bold uppercase ${
                          STATUS_BADGE[rep.status] || STATUS_BADGE.reported
                        }`}
                      >
                        {rep.status.replace('_', ' ')}
                      </span>
                      <span className="rounded-full bg-slate-800 px-2.5 py-0.5 text-[11px] font-medium text-slate-300">
                        {rep.indicator_type} · {rep.category.replace('_', ' ')}
                      </span>
                      {rep.city && (
                        <span className="text-[11px] text-slate-400">{rep.city}</span>
                      )}
                    </div>
                    <div className="mt-2 font-mono text-sm font-semibold text-cyan-300 break-all">
                      {rep.indicator_value}
                    </div>
                  </div>
                  <span className="text-[11px] text-slate-500">
                    by {rep.reporter_pseudonym}
                  </span>
                </div>

                <p className="mt-2 text-sm text-slate-300">{rep.description}</p>

                <div className="mt-3 flex flex-wrap items-center justify-between gap-2 border-t border-slate-800/80 pt-3">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleVote(rep.id, 'upvote')}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs text-slate-200 hover:border-emerald-500/40"
                    >
                      <ThumbsUp className="h-3.5 w-3.5 text-emerald-400" />
                      {rep.upvotes}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleVote(rep.id, 'downvote')}
                      className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs text-slate-200 hover:border-rose-500/40"
                    >
                      <ThumbsDown className="h-3.5 w-3.5 text-rose-400" />
                      {rep.downvotes}
                    </button>
                  </div>
                  <button
                    type="button"
                    onClick={() => setDisputeTargetId(rep.id)}
                    className="inline-flex items-center gap-1 text-xs text-slate-400 hover:text-amber-300"
                  >
                    <Flag className="h-3.5 w-3.5" /> Dispute / Appeal
                  </button>
                </div>

                {disputeTargetId === rep.id && (
                  <form onSubmit={handleDisputeSubmit} className="mt-3 space-y-2 rounded-xl border border-amber-500/30 bg-slate-950/90 p-3">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-amber-300">
                      <ShieldAlert className="h-3.5 w-3.5" /> File Dispute for Report #{rep.id}
                    </div>
                    <input
                      type="text"
                      required
                      minLength={10}
                      value={disputeReason}
                      onChange={(e) => setDisputeReason(e.target.value)}
                      placeholder="Explain why this indicator is legitimate or misreported..."
                      className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs text-white"
                    />
                    <div className="flex justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => setDisputeTargetId(null)}
                        className="rounded-lg px-3 py-1 text-xs text-slate-400 hover:text-white"
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        className="rounded-lg bg-amber-500 px-3 py-1 text-xs font-bold text-slate-950"
                      >
                        Submit Dispute
                      </button>
                    </div>
                  </form>
                )}
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
}

