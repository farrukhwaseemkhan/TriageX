import React, { useState } from 'react';
import { AlertTriangle, CheckCircle2, Lock, Upload, X } from 'lucide-react';
import { apiFetch, ApiError } from '../lib/api.ts';
import {
  CATEGORY_LABELS,
  INCIDENT_CATEGORIES,
  SEVERITY_LABELS,
  SEVERITY_LEVELS,
  type IncidentCategory,
  type SeverityLevel,
} from '../shared/types.ts';

function toBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => {
      const res = String(reader.result || '');
      const comma = res.indexOf(',');
      resolve(comma >= 0 ? res.slice(comma + 1) : res);
    };
    reader.onerror = () => reject(new Error('Could not read selected file.'));
    reader.readAsDataURL(file);
  });
}

export function ReportIncidentModal({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: (created: { id: string; displayId: string }) => void;
}) {
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [category, setCategory] = useState<IncidentCategory>('phishing');
  const [affectedAsset, setAffectedAsset] = useState('');
  const [discoveryTime, setDiscoveryTime] = useState(() => new Date().toISOString().slice(0, 16));
  const [contactInfo, setContactInfo] = useState('');
  const [suggestedSeverity, setSuggestedSeverity] = useState<SeverityLevel>('medium');
  const [isConfidential, setIsConfidential] = useState(false);
  const [involvesRegulatedData, setInvolvesRegulatedData] = useState(false);
  const [legalImpact, setLegalImpact] = useState(false);
  const [evidenceFile, setEvidenceFile] = useState<File | null>(null);
  const [idempotencyKey] = useState(() => `web-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`);

  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [createdRef, setCreatedRef] = useState<{ id: string; displayId: string } | null>(null);

  if (!open) return null;

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const isoDiscovery = new Date(discoveryTime).toISOString();
      const res = await apiFetch<{ id: string; displayId: string }>('/api/incidents', {
        method: 'POST',
        body: JSON.stringify({
          title,
          description,
          category,
          affectedAsset,
          discoveryTime: isoDiscovery,
          contactInfo: contactInfo || undefined,
          suggestedSeverity,
          isConfidential,
          involvesRegulatedData,
          legalImpact,
          idempotencyKey,
        }),
      });

      if (evidenceFile) {
        const b64 = await toBase64(evidenceFile);
        await apiFetch(`/api/incidents/${res.id}/evidence`, {
          method: 'POST',
          body: JSON.stringify({
            fileName: evidenceFile.name,
            mimeType: evidenceFile.type,
            contentBase64: b64,
            restricted: isConfidential,
          }),
        });
      }

      setCreatedRef(res);
      onCreated(res);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Could not submit incident report.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/60 backdrop-blur-sm p-4 overflow-y-auto" role="dialog" aria-modal="true" aria-labelledby="report-modal-title">
      <div className="glass-surface w-full max-w-2xl rounded-2xl p-6 sm:p-7 shadow-2xl my-auto">
        <div className="flex items-start justify-between gap-4 pb-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 id="report-modal-title" className="font-display text-xl font-semibold text-slate-900 dark:text-slate-100">
              Report a Cybersecurity Incident
            </h2>
            <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
              Fields marked with <span className="text-rose-600">*</span> are required. Never include passwords, bank card numbers, or CNIC numbers.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close report form"
            className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {createdRef ? (
          <div className="py-8 text-center space-y-4">
            <CheckCircle2 className="w-12 h-12 text-emerald-600 mx-auto" />
            <div>
              <h3 className="font-display text-xl font-semibold">Report Recorded</h3>
              <p className="mt-1 text-sm text-slate-600 dark:text-slate-400">
                Your reference ID is <span className="font-mono font-semibold text-slate-900 dark:text-white">{createdRef.displayId}</span>.
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                setCreatedRef(null);
                onClose();
              }}
              className="rounded-lg bg-blue-700 hover:bg-blue-800 text-white px-5 py-2.5 text-sm font-medium"
            >
              Done
            </button>
          </div>
        ) : (
          <form onSubmit={handleSubmit} className="mt-5 space-y-4 max-h-[75vh] overflow-y-auto pr-1">
            <div>
              <label htmlFor="inc-title" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Incident title <span className="text-rose-600">*</span>
              </label>
              <input
                id="inc-title"
                type="text"
                required
                minLength={5}
                maxLength={120}
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Brief summary (5–120 characters)"
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="inc-cat" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Category <span className="text-rose-600">*</span>
                </label>
                <select
                  id="inc-cat"
                  value={category}
                  onChange={(e) => setCategory(e.target.value as IncidentCategory)}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                >
                  {INCIDENT_CATEGORIES.map((c) => (
                    <option key={c} value={c}>{CATEGORY_LABELS[c]}</option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="inc-sev" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Suggested severity (analyst confirms)
                </label>
                <select
                  id="inc-sev"
                  value={suggestedSeverity}
                  onChange={(e) => setSuggestedSeverity(e.target.value as SeverityLevel)}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                >
                  {SEVERITY_LEVELS.map((s) => (
                    <option key={s} value={s}>{SEVERITY_LABELS[s]}</option>
                  ))}
                </select>
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
              <div>
                <label htmlFor="inc-asset" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Affected system or asset <span className="text-rose-600">*</span>
                </label>
                <input
                  id="inc-asset"
                  type="text"
                  required
                  value={affectedAsset}
                  onChange={(e) => setAffectedAsset(e.target.value)}
                  placeholder="e.g. payroll-sso.indusgrid.internal"
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                />
              </div>

              <div>
                <label htmlFor="inc-time" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Discovery date &amp; time <span className="text-rose-600">*</span>
                </label>
                <input
                  id="inc-time"
                  type="datetime-local"
                  required
                  value={discoveryTime}
                  onChange={(e) => setDiscoveryTime(e.target.value)}
                  className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
                />
              </div>
            </div>

            <div>
              <label htmlFor="inc-desc" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                What happened? <span className="text-rose-600">*</span>
              </label>
              <textarea
                id="inc-desc"
                rows={4}
                required
                minLength={20}
                maxLength={5000}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
                placeholder="Describe what you observed, affected accounts/devices, and any immediate actions taken (min 20 characters)."
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
            </div>

            <div>
              <label htmlFor="inc-contact" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Preferred contact channel (optional)
              </label>
              <input
                id="inc-contact"
                type="text"
                value={contactInfo}
                onChange={(e) => setContactInfo(e.target.value)}
                placeholder="Phone extension or alternate work email"
                className="mt-1 w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-sm"
              />
            </div>

            <div className="rounded-xl border border-slate-200 dark:border-slate-800 p-3.5 space-y-2.5 bg-slate-50/70 dark:bg-slate-900/50">
              <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={isConfidential}
                  onChange={(e) => setIsConfidential(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-blue-700"
                />
                <span>
                  <strong className="inline-flex items-center gap-1"><Lock className="w-3 h-3" /> Mark as Confidential</strong> — For fraud, harassment, or cyber-bullying. Your identity will be hidden from everyone except the assigned Security Analyst and Security Manager / CISO.
                </span>
              </label>

              <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={involvesRegulatedData}
                  onChange={(e) => setInvolvesRegulatedData(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-blue-700"
                />
                <span>May involve personal, financial, or regulated customer records (refers to CISO &amp; Management).</span>
              </label>

              <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={legalImpact}
                  onChange={(e) => setLegalImpact(e.target.checked)}
                  className="mt-0.5 rounded border-slate-300 text-blue-700"
                />
                <span>Potential legal or regulatory impact (e.g., statutory victim notice assessment).</span>
              </label>
            </div>

            <div>
              <label htmlFor="inc-evidence" className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Attach supporting evidence (optional · PDF, PNG, JPG, TXT, LOG, CSV, EML, PCAP, ZIP · max 10 MB)
              </label>
              <label className="mt-1.5 flex items-center justify-between gap-3 rounded-lg border border-dashed border-slate-300 dark:border-slate-700 px-4 py-2.5 text-xs text-slate-600 dark:text-slate-400 cursor-pointer hover:bg-slate-50 dark:hover:bg-slate-900">
                <span className="inline-flex items-center gap-2 truncate">
                  <Upload className="w-4 h-4 shrink-0" />
                  <span className="truncate">{evidenceFile ? evidenceFile.name : 'Choose a file to hash and attach'}</span>
                </span>
                <input
                  id="inc-evidence"
                  type="file"
                  className="sr-only"
                  onChange={(e) => setEvidenceFile(e.target.files?.[0] ?? null)}
                />
              </label>
            </div>

            {error && (
              <div role="alert" className="flex items-center gap-2 rounded-lg border border-rose-200 dark:border-rose-800 bg-rose-50 dark:bg-rose-950/60 px-3 py-2 text-xs text-rose-700 dark:text-rose-300">
                <AlertTriangle className="w-4 h-4 shrink-0" />
                <span>{error}</span>
              </div>
            )}

            <div className="flex items-center justify-end gap-3 pt-2 border-t border-slate-200 dark:border-slate-800">
              <button
                type="button"
                onClick={onClose}
                className="px-4 py-2 rounded-lg border border-slate-300 dark:border-slate-700 text-sm font-medium"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={submitting}
                className="px-5 py-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white text-sm font-medium disabled:opacity-50"
              >
                {submitting ? 'Submitting...' : 'Submit Report'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
