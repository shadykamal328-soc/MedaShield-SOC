"use client";

const SOUND_KEY = "sentraiq.attackSoundEnabled";
const LIVE_ATTACK_EVENTS = new Set(["alert", "threat", "prediction", "splunk_alert", "blocked_alert", "manual_block", "victim_response"]);

let audioContext: AudioContext | null = null;

function browserAudioContext(): AudioContext | null {
  if (typeof window === "undefined") return null;
  const AudioContextCtor = window.AudioContext || (window as unknown as { webkitAudioContext?: typeof AudioContext }).webkitAudioContext;
  if (!AudioContextCtor) return null;
  if (!audioContext) audioContext = new AudioContextCtor();
  return audioContext;
}

function eventName(payload: Record<string, unknown>): string {
  return String(payload.event || payload.event_type || payload.type || "").toLowerCase();
}

function eventBody(payload: Record<string, unknown>): Record<string, unknown> {
  const data = payload.data;
  if (data && typeof data === "object" && !Array.isArray(data)) return data as Record<string, unknown>;
  const alert = payload.alert;
  if (alert && typeof alert === "object" && !Array.isArray(alert)) return alert as Record<string, unknown>;
  return payload;
}

function normalizedAttackType(record: Record<string, unknown>): string {
  return String(record.attack_type || record.event_type || record.event || record.type || record.status || "").toLowerCase();
}

export function isAttackSoundEnabled(): boolean {
  if (typeof window === "undefined") return false;
  return window.localStorage.getItem(SOUND_KEY) === "1";
}

export function setAttackSoundEnabled(enabled: boolean): void {
  if (typeof window === "undefined") return;
  window.localStorage.setItem(SOUND_KEY, enabled ? "1" : "0");
}

export function shouldPlayAttackSound(payload: Record<string, unknown>): boolean {
  const event = eventName(payload);
  if (!LIVE_ATTACK_EVENTS.has(event)) return false;
  const body = eventBody(payload);
  const attack = normalizedAttackType(body);
  if (attack.includes("normal") || attack.includes("benign")) return false;
  return true;
}

export function playAttackTone(): void {
  if (!isAttackSoundEnabled()) return;
  const context = browserAudioContext();
  if (!context) return;

  void context.resume().then(() => {
    const start = context.currentTime;
    const gain = context.createGain();
    const primary = context.createOscillator();
    const secondary = context.createOscillator();

    primary.type = "sine";
    secondary.type = "triangle";
    primary.frequency.setValueAtTime(740, start);
    primary.frequency.exponentialRampToValueAtTime(980, start + 0.12);
    secondary.frequency.setValueAtTime(370, start);
    secondary.frequency.exponentialRampToValueAtTime(490, start + 0.12);

    gain.gain.setValueAtTime(0.0001, start);
    gain.gain.exponentialRampToValueAtTime(0.18, start + 0.018);
    gain.gain.exponentialRampToValueAtTime(0.0001, start + 0.22);

    primary.connect(gain);
    secondary.connect(gain);
    gain.connect(context.destination);

    primary.start(start);
    secondary.start(start);
    primary.stop(start + 0.24);
    secondary.stop(start + 0.24);
  }).catch(() => {
    // Browsers may still reject audio until the next explicit operator gesture.
  });
}
