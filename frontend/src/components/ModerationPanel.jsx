import React, { useEffect, useState } from 'react';
import { Check, RefreshCw, Shield, X } from 'lucide-react';
import { api } from '../api/client';

export default function ModerationPanel({ auth, onOpenAuth }) {
  const [queue, setQueue] = useState([]);
  const [disputes, setDisputes] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);
  const [notice, setNotice] = useState('');
  const [loading, setLoading] = useState(false);

  const isModerator = auth?.user?.role === 'moderator' || auth?.user?.role === 'admin';

  const loadData = async () => {
    if (!isModerator) return;
    setLoading(true);
    try {
      const [q, d, logs] = await Promise.all([
        api.moderationQueue(),
        api.listDisputes(),
        api.auditLogs(),
      ]);
      setQueue(q);
      setDisputes(d);
      setAuditLogs(logs);
    } catch (err) {
      setNotice(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
  }, [auth?.user?.role]);

  if (!isModerator) {
    return (
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 text-center">
        <Shield className="mx-auto h-10 w-10 text-cyan-400" />
        <h2 className="mt-3 text-lg font-bold text-white">Moderator & Admin Workspace</h2>
        <p className="mt-1 text-sm text-slate-400">
          Sign in with a Moderator or Administrator account to verify reports, resolve disputes, refresh OpenPhish/URLhaus feeds, and inspect audit logs.
        </p>
        <button
          type="button"
          onClick={onOpenAuth}
          className="mt-4 rounded-xl bg-cyan-500 px-5 py-2 text-sm font-bold text-slate-950 hover:bg-cyan-400"
        >
          Sign In as Moderator
        </button>
      </div>
    );
  }

  const handleReview = async (reportId, action) => {
    try {
      await api.moderateReport(reportId, action, `Reviewed via dashboard (${action})`);
      setNotice(`Report #${reportId} updated (${action}).`);
      await loadData();
    } catch (err) {
      setNotice(err.message);
    }
  };

  const handleDispute = async (disputeId, resolution) => {
    try {
      await api.resolveDispute(disputeId, resolution, `Resolved via dashboard (${resolution})`);
      setNotice(`Dispute #${disputeId} ${resolution}ed.`);
      await loadData();
    } catch (err) {
      setNotice(err.message);
    }
  };

  const handleRefreshFeeds = async () => {
    try {
      const res = await api.refreshFeeds();
      setNotice(`Threat feeds refreshed: ${JSON.stringify(res.counts)}`);
    } catch (err) {
      setNotice(err.message);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <div>
          <h2 className="text-lg font-bold text-white">Moderation & Governance Queue</h2>
          <p className="text-xs text-slate-400">
            Verify community reports before public threat-feed inclusion and adjudicate false-report appeals.
          </p>
        </div>
        <button
          type="button"
          onClick={handleRefreshFeeds}
          className="inline-flex items-center gap-2 rounded-xl border border-slate-700 bg-slate-800 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-700"
        >
          <RefreshCw className="h-3.5 w-3.5 text-cyan-400" />
          Sync OpenPhish & URLhaus Feeds
        </button>
      </div>

      {notice && (
        <div className="rounded-xl border border-cyan-500/30 bg-cyan-950/30 px-4 py-2 text-xs text-cyan-200">
          {notice}
        </div>
      )}

      <div className="grid gap-6 lg:grid-cols-2">
        <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
          <h3 className="mb-3 text-sm font-bold text-white">Pending Reports ({queue.length})</h3>
          {loading ? (
            <p className="text-xs text-slate-400">Loading queue...</p>
          ) : queue.length === 0 ? (
            <p className="text-xs text-slate-400">Queue is clear.</p>
          ) : (
            <div className="space-y-3">
              {queue.map((rep) => (
                <div key={rep.id} className="rounded-xl border border-slate-800 bg-slate-950/80 p-3">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono font-semibold text-cyan-300">{rep.indicator_value}</span>
                    <span className="rounded bg-slate-800 px-2 py-0.5 text-[11px] text-slate-300">
                      {rep.status} · ▲{rep.upvotes}
                    </span>
                  </div>
                  <p className="mt-1.5 text-xs text-slate-300">{rep.description}</p>
                  <div className="mt-3 flex gap-2">
                    <button
                      type="button"
                      onClick={() => handleReview(rep.id, 'approve')}
                      className="inline-flex items-center gap-1 rounded-lg bg-emerald-500/20 px-3 py-1 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/30"
                    >
                      <Check className="h-3.5 w-3.5" /> Verify Scam
                    </button>
                    <button
                      type="button"
                      onClick={() => handleReview(rep.id, 'reject')}
                      className="inline-flex items-center gap-1 rounded-lg bg-red-500/20 px-3 py-1 text-xs font-semibold text-red-300 hover:bg-red-500/30"
                    >
                      <X className="h-3.5 w-3.5" /> Reject
                    </button>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="space-y-6">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <h3 className="mb-3 text-sm font-bold text-white">Open & Recent Disputes ({disputes.length})</h3>
            {disputes.length === 0 ? (
              <p className="text-xs text-slate-400">No disputes filed.</p>
            ) : (
              <div className="space-y-3">
                {disputes.map((d) => (
                  <div key={d.id} className="rounded-xl border border-slate-800 bg-slate-950/80 p-3 text-xs">
                    <div className="flex justify-between">
                      <span className="font-semibold text-amber-300">Report #{d.report_id}</span>
                      <span className="uppercase text-slate-400">{d.status}</span>
                    </div>
                    <p className="mt-1 text-slate-300">{d.reason}</p>
                    {d.status === 'open' && (
                      <div className="mt-2 flex gap-2">
                        <button
                          type="button"
                          onClick={() => handleDispute(d.id, 'accept')}
                          className="rounded-lg bg-emerald-500/20 px-2.5 py-1 font-semibold text-emerald-300"
                        >
                          Accept Appeal (Mark Safe)
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDispute(d.id, 'dismiss')}
                          className="rounded-lg bg-slate-800 px-2.5 py-1 font-semibold text-slate-300"
                        >
                          Dismiss
                        </button>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
            <h3 className="mb-3 text-sm font-bold text-white">Security Audit Logs</h3>
            <div className="max-h-64 space-y-1.5 overflow-y-auto font-mono text-[11px]">
              {auditLogs.map((log) => (
                <div key={log.id} className="flex justify-between rounded bg-slate-950/70 px-2.5 py-1.5 text-slate-300">
                  <span>
                    <strong className="text-cyan-400">{log.action}</strong> ({log.entity_type} #{log.entity_id})
                  </span>
                  <span className="text-slate-500">{new Date(log.created_at).toLocaleTimeString()}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

