import { HttpContextToken } from '@angular/common/http';
import { Injectable, signal } from '@angular/core';

export const LOG_LABEL = new HttpContextToken<string>(() => '');

export const HIDDEN = '[приховано]';
const SECRET_FIELDS = /^(key|iv|privatekey|private_key|secret|client_secret|access_token|refresh_token|id_token|token)$/i;

export interface HttpLogEntry {
  id: number;
  label: string;
  startedAt: Date;
  method: string;
  url: string;
  requestHeaders: Record<string, string>;
  requestBody: unknown;
  status: number;
  statusText: string;
  durationMs: number;
  responseHeaders: Record<string, string>;
  responseBody: unknown;
  ok: boolean;
}

export function maskHeaders(headers: Record<string, string>): Record<string, string> {
  return Object.fromEntries(
    Object.entries(headers).map(([name, value]) =>
      name.toLowerCase() === 'authorization' ? [name, `Bearer ${HIDDEN}`] : [name, value],
    ),
  );
}

export function maskSecrets(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(maskSecrets);
  }
  if (value && typeof value === 'object') {
    return Object.fromEntries(
      Object.entries(value).map(([name, item]) =>
        SECRET_FIELDS.test(name) ? [name, HIDDEN] : [name, maskSecrets(item)],
      ),
    );
  }
  return value;
}

@Injectable({ providedIn: 'root' })
export class HttpLogService {
  private nextId = 1;
  readonly entries = signal<HttpLogEntry[]>([]);

  add(entry: Omit<HttpLogEntry, 'id'>): void {
    const safe: HttpLogEntry = {
      ...entry,
      id: this.nextId++,
      requestHeaders: maskHeaders(entry.requestHeaders),
      requestBody: maskSecrets(entry.requestBody),
      responseHeaders: maskHeaders(entry.responseHeaders),
      responseBody: maskSecrets(entry.responseBody),
    };
    this.entries.update((entries) => [...entries, safe]);
  }

  clear(): void {
    this.entries.set([]);
  }
}
