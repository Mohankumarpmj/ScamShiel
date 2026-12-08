import React, { useEffect, useState } from 'react';
import {
  BarChart3,
  Briefcase,
  Flag,
  LogOut,
  Search,
  Shield,
  ShieldCheck,
  UserCircle2,
} from 'lucide-react';
import { api, getStoredAuth, setStoredAuth } from './api/client';
import AnalyzerPanel from './components/AnalyzerPanel';
import AuthModal from './components/AuthModal';
import AwarenessStatsPanel from './components/AwarenessStatsPanel';
import ModerationPanel from './components/ModerationPanel';
import PlacementBulkPanel from './components/PlacementBulkPanel';
import ReportsFeedPanel from './components/ReportsFeedPanel';

const TABS = [
  { id: 'analyze', label: 'Multi-Modal Scanner', Icon: Search },
  { id: 'reports', label: 'Community Reports', Icon: Flag },
  { id: 'bulk', label: 'Placement Cell Bulk', Icon: Briefcase },
  { id: 'awareness', label: 'Awareness & Trends', Icon: BarChart3 },
  { id: 'moderation', label: 'Moderation', Icon: ShieldCheck },
];

export default function App() {
  const [activeTab, setActiveTab] = useState('analyze');
  const [auth, setAuth] = useState(getStoredAuth);
  const [authOpen, setAuthOpen] = useState(false);
  const [health, setHealth] = useState(null);
  const [prefillReport, setPrefillReport] = useState(null);

  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth({ status: 'offline' }));
  }, []);

  const handleAuthSuccess = (res) => {
    setStoredAuth(res);
    setAuth(res);
  };

  const handleLogout = () => {
    setStoredAuth(null);
    setAuth(null);
  };

  const handlePrefillReport = (scanResult) => {
    const ents = scanResult.extracted_entities || {};
    const firstUrl = ents.urls?.[0];
    const firstUpi = ents.upi_ids?.[0];
    const firstPhone = ents.phone_numbers?.[0];
    setPrefillReport({
      indicator_type: firstUrl ? 'url' : firstUpi ? 'upi_id' : firstPhone ? 'phone' : 'message',
      indicator_value: firstUrl || firstUpi || firstPhone || '',
      category: scanResult.predicted_category === 'legitimate' ? 'other' : scanResult.predicted_category || 'other',
      description: `Flagged at ${scanResult.risk_score}/100 (${scanResult.risk_level}): ${scanResult.verdict}`,
      related: [...(ents.upi_ids || []), ...(ents.phone_numbers || [])].join(', '),
    });
    setActiveTab('reports');
  };

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="sticky top-0 z-30 border-b border-slate-800/90 bg-slate-950/90 backdrop-blur-md">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-4 py-3.5 sm:px-6">
          <div className="flex items-center gap-3">
            <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-400 to-blue-600 text-slate-950 shadow-lg shadow-cyan-500/20">
              <Shield className="h-6 w-6" />
            </div>
            <div>
              <h1 className="text-lg font-extrabold tracking-tight text-white">ScamShield</h1>
              <p className="text-xs text-slate-400">
                Multi-Modal Phishing, Fake-Job & UPI Scam Defense
              </p>
            </div>
          </div>

          <div className="flex items-center gap-3">
            <span
              className={`hidden items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium sm:inline-flex ${
                health?.status === 'healthy'
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300'
                  : 'border-amber-500/30 bg-amber-500/10 text-amber-300'
              }`}
            >
              <span className="h-2 w-2 rounded-full bg-current" />
              {health?.status === 'healthy' ? 'API Online' : 'Connecting...'}
            </span>

            {auth ? (
              <div className="flex items-center gap-2">
                <div className="flex items-center gap-1.5 rounded-xl border border-slate-800 bg-slate-900 px-3 py-1.5 text-xs">
                  <UserCircle2 className="h-4 w-4 text-cyan-400" />
                  <span className="font-semibold text-white">{auth.user?.username}</span>
                  <span className="rounded bg-cyan-500/15 px-1.5 py-0.5 text-[10px] uppercase text-cyan-300">
                    {auth.user?.role}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={handleLogout}
                  title="Sign out"
                  className="rounded-xl border border-slate-800 bg-slate-900 p-2 text-slate-400 hover:text-white"
                >
                  <LogOut className="h-4 w-4" />
                </button>
              </div>
            ) : (
              <button
                type="button"
                onClick={() => setAuthOpen(true)}
                className="rounded-xl bg-slate-800 px-4 py-2 text-xs font-semibold text-white hover:bg-slate-700"
              >
                Sign In
              </button>
            )}
          </div>
        </div>

        <nav className="mx-auto flex max-w-7xl gap-1 overflow-x-auto px-4 pb-2 sm:px-6">
          {TABS.map(({ id, label, Icon }) => {
            const active = activeTab === id;
            return (
              <button
                key={id}
                type="button"
                onClick={() => setActiveTab(id)}
                className={`inline-flex shrink-0 items-center gap-2 rounded-xl px-3.5 py-2 text-xs font-semibold transition ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                    : 'text-slate-400 hover:bg-slate-900 hover:text-slate-200'
                }`}
              >
                <Icon className="h-4 w-4" />
                {label}
              </button>
            );
          })}
        </nav>
      </header>

      <main className="mx-auto max-w-7xl px-4 py-6 sm:px-6">
        {activeTab === 'analyze' && <AnalyzerPanel onPrefillReport={handlePrefillReport} />}
        {activeTab === 'reports' && (
          <ReportsFeedPanel
            auth={auth}
            prefillReport={prefillReport}
            onOpenAuth={() => setAuthOpen(true)}
          />
        )}
        {activeTab === 'bulk' && <PlacementBulkPanel />}
        {activeTab === 'awareness' && <AwarenessStatsPanel />}
        {activeTab === 'moderation' && (
          <ModerationPanel auth={auth} onOpenAuth={() => setAuthOpen(true)} />
        )}
      </main>

      <AuthModal
        isOpen={authOpen}
        onClose={() => setAuthOpen(false)}
        onSuccess={handleAuthSuccess}
      />
    </div>
  );
}

