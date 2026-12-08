const API_BASE = import.meta.env.VITE_API_BASE || '';

export function getStoredAuth() {
  try {
    const raw = localStorage.getItem('scamshield_auth');
    return raw ? JSON.parse(raw) : null;
  } catch {
    return null;
  }
}

export function setStoredAuth(auth) {
  if (!auth) {
    localStorage.removeItem('scamshield_auth');
  } else {
    localStorage.setItem('scamshield_auth', JSON.stringify(auth));
  }
}

async function request(path, options = {}) {
  const auth = getStoredAuth();
  const headers = new Headers(options.headers || {});
  if (!(options.body instanceof FormData) && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (auth?.access_token) {
    headers.set('Authorization', `Bearer ${auth.access_token}`);
  }

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    headers,
  });

  const text = await res.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = { detail: text };
  }

  if (!res.ok) {
    const msg = data?.detail || `Request failed (${res.status})`;
    throw new Error(typeof msg === 'string' ? msg : JSON.stringify(msg));
  }
  return data;
}

export const api = {
  health: () => request('/health'),
  capabilities: () => request('/api/v1/analyze/capabilities'),
  login: (email, password) =>
    request('/api/v1/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password }),
    }),
  register: (email, username, password) =>
    request('/api/v1/auth/register', {
      method: 'POST',
      body: JSON.stringify({ email, username, password }),
    }),
  analyze: (payload) =>
    request('/api/v1/analyze', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  analyzeImage: (formData) =>
    request('/api/v1/analyze/image', {
      method: 'POST',
      body: formData,
    }),
  analyzeBulk: (items) =>
    request('/api/v1/analyze/bulk', {
      method: 'POST',
      body: JSON.stringify({ items }),
    }),
  listReports: (params = {}) => {
    const qs = new URLSearchParams();
    if (params.category) qs.set('category', params.category);
    if (params.status) qs.set('status', params.status);
    const suffix = qs.toString() ? `?${qs.toString()}` : '';
    return request(`/api/v1/reports${suffix}`);
  },
  submitReport: (payload) =>
    request('/api/v1/reports', {
      method: 'POST',
      body: JSON.stringify(payload),
    }),
  voteReport: (id, vote) =>
    request(`/api/v1/reports/${id}/vote`, {
      method: 'POST',
      body: JSON.stringify({ vote }),
    }),
  disputeReport: (id, reason, evidence) =>
    request(`/api/v1/reports/${id}/dispute`, {
      method: 'POST',
      body: JSON.stringify({ reason, evidence }),
    }),
  searchIndicators: (q) =>
    request(`/api/v1/indicators/search?q=${encodeURIComponent(q)}`),
  latestFeed: (includeUnverified = false) =>
    request(`/api/v1/feed/latest?include_unverified=${includeUnverified}`),
  stats: () => request('/api/v1/stats'),
  moderationQueue: () => request('/api/v1/moderation/queue'),
  moderateReport: (report_id, action, notes) =>
    request('/api/v1/moderation/review', {
      method: 'POST',
      body: JSON.stringify({ report_id, action, notes }),
    }),
  listDisputes: () => request('/api/v1/moderation/disputes'),
  resolveDispute: (dispute_id, resolution, notes) =>
    request('/api/v1/moderation/disputes/resolve', {
      method: 'POST',
      body: JSON.stringify({ dispute_id, resolution, notes }),
    }),
  auditLogs: () => request('/api/v1/admin/audit-logs?limit=40'),
  refreshFeeds: () => request('/api/v1/admin/feeds/refresh', { method: 'POST' }),
};

