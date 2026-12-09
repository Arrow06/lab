import { DatePipe } from '@angular/common';
import { HttpErrorResponse } from '@angular/common/http';
import { Component, OnInit, inject, signal } from '@angular/core';

import { AuthService } from '../auth.service';
import { HttpLogPanel } from '../http-log-panel/http-log-panel';
import { ExchangeResult, SecureChannelService, SessionInfo } from '../secure-channel.service';

function describeError(error: unknown): string {
  if (error instanceof HttpErrorResponse) {
    const detail = typeof error.error === 'object' && error.error?.detail ? error.error.detail : error.message;
    return `HTTP ${error.status}: ${detail}`;
  }
  return error instanceof Error ? error.message : String(error);
}

@Component({
  selector: 'app-chat',
  imports: [DatePipe, HttpLogPanel],
  templateUrl: './chat.html',
  styleUrl: './chat.css',
})
export class ChatPage implements OnInit {
  protected readonly auth = inject(AuthService);
  protected readonly channel = inject(SecureChannelService);

  protected readonly draft = signal('');
  protected readonly sending = signal(false);
  protected readonly exchanges = signal<ExchangeResult[]>([]);
  protected readonly sessions = signal<SessionInfo[]>([]);
  protected readonly sessionsLoadedAt = signal<Date | null>(null);
  protected readonly error = signal<string | null>(null);

  ngOnInit(): void {
    void this.refreshSessions();
  }

  protected async send(): Promise<void> {
    const text = this.draft().trim();
    if (!text || this.sending()) {
      return;
    }
    this.sending.set(true);
    this.error.set(null);
    try {
      const result = await this.channel.send(text);
      this.exchanges.update((items) => [result, ...items]);
      this.draft.set('');
      await this.refreshSessions();
    } catch (error) {
      this.error.set(describeError(error));
    } finally {
      this.sending.set(false);
    }
  }

  protected async refreshSessions(): Promise<void> {
    try {
      this.sessions.set(await this.channel.listSessions());
      this.sessionsLoadedAt.set(new Date());
    } catch (error) {
      this.error.set(describeError(error));
    }
  }

  protected logout(): void {
    this.channel.reset();
    void this.auth.logout();
  }
}
