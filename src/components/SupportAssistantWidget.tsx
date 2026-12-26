import React, { useEffect, useMemo, useRef, useState } from 'react';
import { LifeBuoy, Mic, MicOff, Send, ThumbsDown, ThumbsUp, Trash2, Volume2, VolumeX, X } from 'lucide-react';
import { apiFetch, ApiError } from '../lib/api.ts';
import { VoiceAssistantController } from '../lib/voice.ts';
import type { SupportMessage } from '../shared/types.ts';

const QUICK_PROMPTS = [
  'How do I report an incident?',
  'Why is Resolved blocked?',
  'What evidence files are allowed?',
  'How do I enable two-step verification?',
];

interface GuidedDraftPreview {
  title: string;
  description: string;
  affectedAsset: string;
  discoveryTimeNote: string;
  reportedAttackVector: string;
  suggestedCategory: string;
  suggestedSeverity: string;
  missingFields: string[];
}

export function SupportAssistantWidget({
  currentScreen,
  isAuthenticated,
  onOpenReport,
}: {
  currentScreen: string;
  isAuthenticated: boolean;
  onOpenReport?: () => void;
}) {
  const voice = useMemo(() => new VoiceAssistantController(), []);
  const [open, setOpen] = useState(false);
  const [messages, setMessages] = useState<SupportMessage[]>([]);
  const [input, setInput] = useState('');
  const [sending, setSending] = useState(false);
  const [listening, setListening] = useState(false);
  const [spokenReplies, setSpokenReplies] = useState(false);
  const [voiceNotice, setVoiceNotice] = useState<string | null>(null);
  const [draftPreview, setDraftPreview] = useState<GuidedDraftPreview | null>(null);

  const [handoffOpen, setHandoffOpen] = useState(false);
  const [handoffSummary, setHandoffSummary] = useState('');
  const [handoffEmail, setHandoffEmail] = useState('');
  const [handoffStatus, setHandoffStatus] = useState<string | null>(null);
  const endRef = useRef<HTMLDivElement>(null);
  const widgetRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    voice.setSpeechEnabled(spokenReplies);
  }, [spokenReplies, voice]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    const onMouseDown = (e: MouseEvent) => {
      if (widgetRef.current && !widgetRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    document.addEventListener('keydown', onKeyDown);
    document.addEventListener('mousedown', onMouseDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
      document.removeEventListener('mousedown', onMouseDown);
    };
  }, [open]);

  useEffect(() => {
    return () => {
      voice.stopListening();
      voice.cancelSpeech();
    };
  }, [voice]);

  useEffect(() => {
    if (!open) return;
    apiFetch<{ messages: SupportMessage[] }>('/api/support/history')
      .then((res) => setMessages(res.messages))
      .catch(() => {});
  }, [open, isAuthenticated]);

  useEffect(() => {
    endRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [messages, draftPreview, open]);

  async function sendMessage(text: string) {
    const trimmed = text.trim();
    if (!trimmed || sending) return;
    setInput('');
    setVoiceNotice(null);
    setSending(true);
    const optimistic: SupportMessage = {
      id: `opt-${Date.now()}`,
      role: 'user',
      body: trimmed,
      helpful: null,
      createdAt: new Date().toISOString(),
    };
    setMessages((prev) => [...prev, optimistic]);

    try {
      const res = await apiFetch<{ message: SupportMessage }>('/api/support/chat', {
        method: 'POST',
        body: JSON.stringify({ message: trimmed, currentScreen }),
      });
      setMessages((prev) => [...prev, res.message]);
      if (spokenReplies) {
        voice.speak(res.message.body, 'en-US');
      }
    } catch (err) {
      setMessages((prev) => [
        ...prev,
        {
          id: `err-${Date.now()}`,
          role: 'assistant',
          body: err instanceof ApiError ? err.message : 'Unable to reach support desk right now.',
          helpful: null,
          createdAt: new Date().toISOString(),
        },
      ]);
    } finally {
      setSending(false);
    }
  }

  async function handleExtractGuidedDraft() {
    const statement = input.trim();
    if (statement.length < 10) {
      setVoiceNotice('Describe what happened (at least 10 characters) to prepare a draft review.');
      return;
    }
    setVoiceNotice(null);
    try {
      const res = await apiFetch<{ draft: GuidedDraftPreview }>('/api/support/extract-report', {
        method: 'POST',
        body: JSON.stringify({ statement }),
      });
      setDraftPreview(res.draft);
    } catch (err) {
      setVoiceNotice(err instanceof ApiError ? err.message : 'Could not prepare a draft right now.');
    }
  }

  function handleToggleMic() {
    setVoiceNotice(null);
    if (listening) {
      voice.stopListening();
      setListening(false);
      return;
    }
    voice.startListening({
      locale: 'en-US',
      onTranscript: (text) => setInput((prev) => (prev ? `${prev} ${text}` : text)),
      onStateChange: setListening,
      onError: (msg) => setVoiceNotice(msg),
    });
  }

  async function handleFeedback(messageId: string, helpful: boolean) {
    setMessages((prev) => prev.map((m) => (m.id === messageId ? { ...m, helpful } : m)));
    try {
      await apiFetch('/api/support/feedback', {
        method: 'POST',
        body: JSON.stringify({ messageId, helpful }),
      });
    } catch {
      // ignore
    }
  }

  async function handleClearHistory() {
    try {
      await apiFetch('/api/support/history', { method: 'DELETE' });
      setMessages([]);
      setDraftPreview(null);
    } catch {
      // ignore
    }
  }

  async function submitHandoff(e: React.FormEvent) {
    e.preventDefault();
    setHandoffStatus(null);
    try {
      const res = await apiFetch<{ message: string }>('/api/support/handoff', {
        method: 'POST',
        body: JSON.stringify({ summary: handoffSummary, email: handoffEmail }),
      });
      setHandoffStatus(res.message);
      setHandoffSummary('');
      setHandoffOpen(false);
    } catch (err) {
      setHandoffStatus(err instanceof ApiError ? err.message : 'Could not send request.');
    }
  }

  return (
    <div
      ref={widgetRef}
      className={`fixed end-4 md:end-5 z-40 ${
        isAuthenticated ? 'bottom-[calc(4.75rem+env(safe-area-inset-bottom))] md:bottom-5' : 'bottom-5'
      }`}
    >
      {open ? (
        <div
          className="popup-surface bg-white dark:bg-slate-900 w-[min(92vw,390px)] h-[540px] rounded-2xl shadow-2xl flex flex-col overflow-hidden"
          role="dialog"
          aria-label="24/7 Support Desk"
        >
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2 bg-slate-50 dark:bg-slate-900">
            <div>
              <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
                Nadia · Support Desk
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400">
                24/7 automated assistant
              </p>
            </div>
            <div className="flex items-center gap-1">
              <button
                type="button"
                onClick={() => setSpokenReplies((s) => !s)}
                aria-label={spokenReplies ? 'Mute spoken replies' : 'Enable spoken replies'}
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                {spokenReplies ? <Volume2 className="w-4 h-4 text-blue-600" /> : <VolumeX className="w-4 h-4" />}
              </button>
              <button
                type="button"
                onClick={handleClearHistory}
                aria-label="Clear support chat history"
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <Trash2 className="w-4 h-4" />
              </button>
              <button
                type="button"
                onClick={() => setOpen(false)}
                aria-label="Close support desk"
                className="p-1.5 rounded-lg text-slate-500 hover:bg-slate-100 dark:hover:bg-slate-800"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="flex-1 overflow-y-auto p-4 space-y-3 text-xs">
            {messages.length === 0 && (
              <div className="space-y-3">
                <p className="text-slate-600 dark:text-slate-300 leading-relaxed">
                  Hi, I&apos;m Nadia. Type or speak your question, or describe an incident to prepare a review draft. Voice never approves, closes, or submits actions automatically.
                </p>
                <div className="flex flex-wrap gap-1.5">
                  {QUICK_PROMPTS.map((q) => (
                    <button
                      key={q}
                      type="button"
                      onClick={() => sendMessage(q)}
                      className="text-start px-2.5 py-1.5 rounded-lg border border-slate-200 dark:border-slate-700 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-300"
                    >
                      {q}
                    </button>
                  ))}
                </div>
              </div>
            )}

            {messages.map((m) => (
              <div key={m.id} className={`flex flex-col ${m.role === 'user' ? 'items-end' : 'items-start'}`}>
                <div
                  className={`max-w-[85%] rounded-xl px-3.5 py-2.5 leading-relaxed whitespace-pre-wrap ${
                    m.role === 'user'
                      ? 'bg-blue-700 text-white'
                      : 'bg-slate-100 dark:bg-slate-800 text-slate-800 dark:text-slate-200'
                  }`}
                >
                  {m.body}
                </div>
                {m.role === 'assistant' && !m.id.startsWith('err-') && (
                  <div className="mt-1 flex items-center gap-2 text-[11px] text-slate-500">
                    <span>Did this help?</span>
                    <button
                      type="button"
                      aria-label="Helpful"
                      onClick={() => handleFeedback(m.id, true)}
                      className={m.helpful === true ? 'text-emerald-600' : 'hover:text-slate-800'}
                    >
                      <ThumbsUp className="w-3 h-3" />
                    </button>
                    <button
                      type="button"
                      aria-label="Not helpful"
                      onClick={() => {
                        handleFeedback(m.id, false);
                        setHandoffOpen(true);
                      }}
                      className={m.helpful === false ? 'text-rose-600' : 'hover:text-slate-800'}
                    >
                      <ThumbsDown className="w-3 h-3" />
                    </button>
                    {m.toolAction === 'open_report' && onOpenReport && (
                      <button type="button" onClick={onOpenReport} className="text-blue-700 dark:text-blue-400 underline">
                        Open report form
                      </button>
                    )}
                    {m.toolAction === 'offer_handoff' && (
                      <button type="button" onClick={() => setHandoffOpen(true)} className="text-blue-700 dark:text-blue-400 underline">
                        Ask an administrator
                      </button>
                    )}
                  </div>
                )}
              </div>
            ))}

            {draftPreview && (
              <div className="rounded-xl border border-blue-200 dark:border-blue-800 bg-blue-50/70 dark:bg-blue-950/40 p-3 space-y-1.5 text-[11px]">
                <div className="flex items-center justify-between font-semibold text-blue-900 dark:text-blue-200">
                  <span>Review Draft (Not submitted yet)</span>
                  <button type="button" onClick={() => setDraftPreview(null)} className="text-slate-500">Dismiss</button>
                </div>
                <p><strong>Category (suggested):</strong> {draftPreview.suggestedCategory}</p>
                <p><strong>Severity (suggested):</strong> {draftPreview.suggestedSeverity}</p>
                <p><strong>Asset:</strong> {draftPreview.affectedAsset}</p>
                <p><strong>When noticed:</strong> {draftPreview.discoveryTimeNote}</p>
                <p><strong>Vector (as reported):</strong> {draftPreview.reportedAttackVector}</p>
                {onOpenReport && (
                  <button
                    type="button"
                    onClick={() => {
                      setDraftPreview(null);
                      onOpenReport();
                    }}
                    className="mt-1.5 w-full rounded-lg bg-blue-700 hover:bg-blue-800 text-white py-1.5 font-medium"
                  >
                    Open Report Form to Review &amp; Submit
                  </button>
                )}
              </div>
            )}

            {sending && <div className="text-xs text-slate-400">Nadia is typing...</div>}
            {voiceNotice && <div className="text-[11px] text-amber-700 dark:text-amber-300">{voiceNotice}</div>}
            <div ref={endRef} />
          </div>

          {handoffStatus && (
            <div className="px-4 py-2 bg-emerald-50 dark:bg-emerald-950/60 text-xs text-emerald-800 dark:text-emerald-300 border-t border-emerald-200 dark:border-emerald-900">
              {handoffStatus}
            </div>
          )}

          {handoffOpen ? (
            <form onSubmit={submitHandoff} className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-2 bg-slate-50 dark:bg-slate-900">
              <div className="flex items-center justify-between text-xs font-medium">
                <span>Send to System Administrator</span>
                <button type="button" onClick={() => setHandoffOpen(false)} className="text-slate-500">Cancel</button>
              </div>
              {!isAuthenticated && (
                <input
                  type="email"
                  required
                  value={handoffEmail}
                  onChange={(e) => setHandoffEmail(e.target.value)}
                  placeholder="Your email address"
                  className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-xs"
                />
              )}
              <textarea
                rows={2}
                required
                value={handoffSummary}
                onChange={(e) => setHandoffSummary(e.target.value)}
                placeholder="Briefly describe what you need help with (no passwords or sensitive details)..."
                className="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 px-2.5 py-1.5 text-xs"
              />
              <button type="submit" className="w-full rounded-lg bg-blue-700 text-white py-1.5 text-xs font-medium">
                Send Support Request
              </button>
            </form>
          ) : (
            <div className="p-3 border-t border-slate-200 dark:border-slate-800 space-y-1.5">
              {isAuthenticated && input.trim().length >= 10 && (
                <button
                  type="button"
                  onClick={() => void handleExtractGuidedDraft()}
                  className="w-full text-[11px] font-medium text-blue-700 dark:text-blue-400 hover:underline text-start"
                >
                  Prepare guided incident report draft from this message
                </button>
              )}
              <form
                onSubmit={(e) => {
                  e.preventDefault();
                  void sendMessage(input);
                }}
                className="flex items-center gap-2"
              >
                <button
                  type="button"
                  onClick={handleToggleMic}
                  aria-label={listening ? 'Stop listening' : 'Speak your message'}
                  className={`p-2 rounded-lg border transition-colors ${
                    listening
                      ? 'border-rose-500 bg-rose-50 dark:bg-rose-950/60 text-rose-700 dark:text-rose-300'
                      : 'border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`}
                >
                  {listening ? <MicOff className="w-4 h-4" /> : <Mic className="w-4 h-4" />}
                </button>
                <input
                  type="text"
                  value={input}
                  onChange={(e) => setInput(e.target.value)}
                  placeholder={listening ? 'Listening...' : 'Ask a question...'}
                  className="flex-1 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
                <button
                  type="submit"
                  disabled={sending || !input.trim()}
                  aria-label="Send support message"
                  className="p-2 rounded-lg bg-blue-700 hover:bg-blue-800 text-white disabled:opacity-50"
                >
                  <Send className="w-4 h-4" />
                </button>
              </form>
            </div>
          )}
        </div>
      ) : (
        <button
          type="button"
          onClick={() => setOpen(true)}
          aria-label="Open 24/7 Support Desk"
          className="inline-flex items-center gap-2 rounded-full bg-blue-700 hover:bg-blue-800 text-white px-4 py-3 text-xs font-medium shadow-lg transition-transform active:scale-95"
        >
          <LifeBuoy className="w-4 h-4" />
          <span>Support Desk</span>
        </button>
      )}
    </div>
  );
}
