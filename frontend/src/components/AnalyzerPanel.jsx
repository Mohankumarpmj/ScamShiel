import React, { useState } from 'react';
import { FileImage, Loader2, Search, Sparkles, Upload } from 'lucide-react';
import { api } from '../api/client';
import RiskGauge from './RiskGauge';

const PRESETS = [
  {
    name: 'Fake Internship + UPI',
    message:
      'Congratulations! You are selected for Infosys WFH Internship (Stipend Rs 25,000/month). Only 2 slots left! Pay Rs 499 refundable registration fee immediately via hr.onboarding@ybl at https://infosys-careers-portal.xyz/apply or call +91 9876543210.',
    url: 'https://infosys-careers-portal.xyz/apply',
    upi_id: 'hr.onboarding@ybl',
    phone_number: '+91 9876543210',
    qr_payload: '',
  },
  {
    name: 'SBI YONO KYC Phishing',
    message:
      'SBI YONO Alert: Your account will be suspended tonight. Update PAN and OTP immediately at https://sbi-yono-kyc-update.xyz/login',
    url: 'https://sbi-yono-kyc-update.xyz/login',
    upi_id: '',
    phone_number: '',
    qr_payload: '',
  },
  {
    name: 'UPI Refund QR Trap',
    message:
      'OLX Buyer approved Rs 4,500 advance payment! Scan this QR code and enter your UPI PIN to receive money directly in bank.',
    url: '',
    upi_id: 'refund.helpdesk@okicici',
    phone_number: '',
    qr_payload: 'upi://pay?pa=refund.helpdesk@okicici&pn=RefundDesk&am=4500',
  },
  {
    name: 'Legitimate Notice',
    message:
      'Placement Cell Official: Infosys campus drive registration is open on the official college portal. No fee is charged at any stage.',
    url: 'https://www.iitb.ac.in',
    upi_id: '',
    phone_number: '',
    qr_payload: '',
  },
];

export default function AnalyzerPanel({ onPrefillReport }) {
  const [url, setUrl] = useState('');
  const [upiId, setUpiId] = useState('');
  const [phoneNumber, setPhoneNumber] = useState('');
  const [message, setMessage] = useState('');
  const [qrPayload, setQrPayload] = useState('');
  const [imageFile, setImageFile] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  const applyPreset = (preset) => {
    setMessage(preset.message);
    setUrl(preset.url);
    setUpiId(preset.upi_id);
    setPhoneNumber(preset.phone_number);
    setQrPayload(preset.qr_payload);
    setImageFile(null);
    setError('');
  };

  const handleAnalyze = async (e) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      let data;
      if (imageFile) {
        const fd = new FormData();
        fd.append('file', imageFile);
        if (message.trim()) fd.append('message', message.trim());
        if (url.trim()) fd.append('url', url.trim());
        if (upiId.trim()) fd.append('upi_id', upiId.trim());
        data = await api.analyzeImage(fd);
      } else {
        data = await api.analyze({
          url: url.trim() || null,
          upi_id: upiId.trim() || null,
          phone_number: phoneNumber.trim() || null,
          message: message.trim() || null,
          qr_payload: qrPayload.trim() || null,
          source: 'web_dashboard',
        });
      }
      setResult(data);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6 shadow-xl">
        <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <h2 className="text-xl font-bold text-white">Multi-Modal Scam Analyzer</h2>
            <p className="text-sm text-slate-400">
              Correlate suspicious WhatsApp/SMS text, URLs, UPI IDs, phone numbers, and screenshot/QR uploads in one check.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            {PRESETS.map((p) => (
              <button
                key={p.name}
                type="button"
                onClick={() => applyPreset(p)}
                className="inline-flex items-center gap-1 rounded-lg border border-slate-700 bg-slate-800/80 px-2.5 py-1.5 text-xs font-medium text-slate-200 hover:border-cyan-500/50 hover:text-cyan-300"
              >
                <Sparkles className="h-3 w-3 text-cyan-400" />
                {p.name}
              </button>
            ))}
          </div>
        </div>

        <form onSubmit={handleAnalyze} className="mt-5 space-y-4">
          <div>
            <label className="mb-1.5 block text-xs font-semibold uppercase tracking-wider text-slate-400">
              Suspicious Message / Job Offer / Email Text
            </label>
            <textarea
              rows={3}
              value={message}
              onChange={(e) => setMessage(e.target.value)}
              placeholder="Paste WhatsApp, Telegram, or SMS message here — ScamShield automatically extracts embedded URLs, UPI IDs, and phone numbers..."
              className="w-full rounded-xl border border-slate-700 bg-slate-950/90 p-3 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>

          <div className="grid gap-4 md:grid-cols-2 lg:grid-cols-4">
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-400">URL / Website</label>
              <input
                type="text"
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                placeholder="https://paytm-secure-login.xyz"
                className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-400">UPI ID (VPA)</label>
              <input
                type="text"
                value={upiId}
                onChange={(e) => setUpiId(e.target.value)}
                placeholder="hr.onboarding@ybl"
                className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-400">Phone Number</label>
              <input
                type="text"
                value={phoneNumber}
                onChange={(e) => setPhoneNumber(e.target.value)}
                placeholder="+91 9876543210"
                className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block text-xs font-semibold text-slate-400">QR URI / Payload</label>
              <input
                type="text"
                value={qrPayload}
                onChange={(e) => setQrPayload(e.target.value)}
                placeholder="upi://pay?pa=scam@ybl"
                className="w-full rounded-xl border border-slate-700 bg-slate-950/90 px-3 py-2 text-sm text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="flex flex-col gap-4 rounded-xl border border-dashed border-slate-700 bg-slate-950/50 p-4 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-3">
              <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyan-500/10 text-cyan-400">
                {imageFile ? <FileImage className="h-5 w-5" /> : <Upload className="h-5 w-5" />}
              </div>
              <div>
                <div className="text-sm font-medium text-slate-200">
                  {imageFile ? imageFile.name : 'Optional: Upload Offer-Letter Screenshot or UPI QR Image'}
                </div>
                <div className="text-xs text-slate-400">
                  Runs Tesseract OCR & pyzbar QR decoding before multi-modal risk scoring (PNG/JPG up to 5 MB).
                </div>
              </div>
            </div>
            <div className="flex items-center gap-2">
              {imageFile && (
                <button
                  type="button"
                  onClick={() => setImageFile(null)}
                  className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-300 hover:bg-slate-800"
                >
                  Clear
                </button>
              )}
              <label className="cursor-pointer rounded-lg border border-slate-700 bg-slate-800 px-3 py-1.5 text-xs font-semibold text-slate-100 hover:bg-slate-700">
                Choose Image
                <input
                  type="file"
                  accept="image/png,image/jpeg,image/webp,image/bmp"
                  className="hidden"
                  onChange={(e) => setImageFile(e.target.files?.[0] || null)}
                />
              </label>
            </div>
          </div>

          {error && (
            <div className="rounded-xl border border-red-500/40 bg-red-950/40 px-4 py-2.5 text-sm text-red-300">
              {error}
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading}
              className="inline-flex items-center gap-2 rounded-xl bg-cyan-500 px-6 py-2.5 text-sm font-bold text-slate-950 shadow-lg shadow-cyan-500/20 hover:bg-cyan-400 disabled:opacity-60"
            >
              {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <Search className="h-4 w-4" />}
              {loading ? 'Analyzing...' : 'Analyze Risk Score'}
            </button>
          </div>
        </form>
      </div>

      {result && <RiskGauge result={result} onReportClick={onPrefillReport} />}
    </div>
  );
}

