export type VoiceLocale = 'en-US';

interface BrowserSpeechRecognition {
  lang: string;
  interimResults: boolean;
  maxAlternatives: number;
  onresult: ((ev: any) => void) | null;
  onerror: ((ev: any) => void) | null;
  onend: (() => void) | null;
  start(): void;
  stop(): void;
}

/**
 * Browser-native English voice input/output controller.
 * Gracefully degrades when speech recognition is unsupported. Voice input never
 * executes approvals, closures, or deletions without an explicit tap or typed confirmation.
 */
export class VoiceAssistantController {
  private recognition: BrowserSpeechRecognition | null = null;
  private listening = false;
  private speechEnabled = true;

  public isRecognitionSupported(): boolean {
    if (typeof window === 'undefined') return false;
    const w = window as any;
    return Boolean(w.SpeechRecognition || w.webkitSpeechRecognition);
  }

  public isSynthesisSupported(): boolean {
    return typeof window !== 'undefined' && typeof window.speechSynthesis !== 'undefined';
  }

  public isListening(): boolean {
    return this.listening;
  }

  public setSpeechEnabled(enabled: boolean): void {
    this.speechEnabled = enabled;
    if (!enabled) this.cancelSpeech();
  }

  public startListening(params: {
    locale?: VoiceLocale;
    onTranscript: (text: string) => void;
    onStateChange: (listening: boolean) => void;
    onError?: (message: string) => void;
  }): boolean {
    if (!this.isRecognitionSupported()) {
      params.onError?.('Voice input is not supported in this browser. Please type your message instead.');
      return false;
    }
    this.stopListening();

    const w = window as any;
    const Ctor = w.SpeechRecognition || w.webkitSpeechRecognition;
    const rec: BrowserSpeechRecognition = new Ctor();
    rec.lang = params.locale ?? 'en-US';
    rec.interimResults = false;
    rec.maxAlternatives = 1;

    rec.onresult = (event: any) => {
      const transcript = String(event?.results?.[0]?.[0]?.transcript ?? '').trim();
      if (transcript) {
        params.onTranscript(transcript);
      }
    };
    rec.onerror = () => {
      this.listening = false;
      params.onStateChange(false);
      params.onError?.('Could not capture voice audio. Please type your message or try again.');
    };
    rec.onend = () => {
      this.listening = false;
      params.onStateChange(false);
    };

    try {
      this.recognition = rec;
      this.listening = true;
      params.onStateChange(true);
      rec.start();
      return true;
    } catch {
      this.listening = false;
      params.onStateChange(false);
      params.onError?.('Voice input could not start. Please type your message instead.');
      return false;
    }
  }

  public stopListening(): void {
    if (this.recognition) {
      try {
        this.recognition.stop();
      } catch {
        // ignore
      }
      this.recognition = null;
    }
    this.listening = false;
  }

  public speak(text: string, locale: VoiceLocale = 'en-US'): void {
    if (!this.speechEnabled || !this.isSynthesisSupported()) return;
    try {
      window.speechSynthesis.cancel();
      const utterance = new SpeechSynthesisUtterance(text.slice(0, 600));
      utterance.lang = locale;
      utterance.rate = 1;
      window.speechSynthesis.speak(utterance);
    } catch {
      // ignore synthesis failure gracefully
    }
  }

  public cancelSpeech(): void {
    if (!this.isSynthesisSupported()) return;
    try {
      window.speechSynthesis.cancel();
    } catch {
      // ignore
    }
  }
}
