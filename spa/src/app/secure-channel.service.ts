import { HttpClient, HttpContext, HttpErrorResponse } from '@angular/common/http';
import { Injectable, inject, signal } from '@angular/core';
import { firstValueFrom } from 'rxjs';

import { appSettings } from './app-settings';
import {
  AesKeyMaterial,
  aesDecrypt,
  aesEncrypt,
  generateAesKey,
  randomSessionId,
  rsaEncrypt,
  sha256Hex,
} from './crypto';
import { LOG_LABEL } from './http-log.service';

export const SESSION_EXPIRED_STATUS = 440;

export interface ChannelSession {
  sessionId: number;
  rsaId: number;
  aes: AesKeyMaterial;
  expiredAt: Date;
}

export interface ExchangeResult {
  text: string;
  sessionId: number;
  encryptedRequest: string;
  requestHash: string;
  encryptedResponse: string;
  responseHash: string;
  reply: string;
  renewedAfterExpiration: boolean;
}

export interface SessionInfo {
  sessionId: number;
  status: 'valid' | 'invalid';
  expiredAt: string;
}

interface PublicKeyResponse {
  id: number;
  publicKey: string;
}

interface SessionConfirmation {
  sessionId: number;
  status: string;
  expiredAt: string;
}

interface EncryptedMessage {
  encryptedMessage: string;
  hash: string;
}

function labelled(label: string): HttpContext {
  return new HttpContext().set(LOG_LABEL, label);
}

@Injectable({ providedIn: 'root' })
export class SecureChannelService {
  private readonly http = inject(HttpClient);
  private readonly api = appSettings.apiUrl;

  readonly session = signal<ChannelSession | null>(null);

  async send(text: string): Promise<ExchangeResult> {
    const session = this.session() ?? (await this.openSession());
    try {
      return await this.exchange(session, text, 'Надсилання повідомлення', false);
    } catch (error) {
      if (error instanceof HttpErrorResponse && error.status === SESSION_EXPIRED_STATUS) {
        const renewed = await this.openSession();
        return this.exchange(renewed, text, 'Повторне надсилання після 440', true);
      }
      throw error;
    }
  }

  listSessions(): Promise<SessionInfo[]> {
    return firstValueFrom(
      this.http.get<SessionInfo[]>(`${this.api}/api/sessions`, {
        context: labelled('Перегляд сесій'),
      }),
    );
  }

  reset(): void {
    this.session.set(null);
  }

  private async openSession(): Promise<ChannelSession> {
    const keyResponse = await firstValueFrom(
      this.http.get<PublicKeyResponse>(`${this.api}/api/crypto-keys/rsa-public-key`, {
        observe: 'response',
        context: labelled('Отримання публічного ключа'),
      }),
    );
    const rsaId = Number(keyResponse.headers.get('x-rsa-id'));
    if (!keyResponse.body || !Number.isInteger(rsaId)) {
      throw new Error('Сервер не повернув публічний ключ або заголовок x-rsa-id');
    }

    const aes = await generateAesKey();
    const sessionId = randomSessionId();
    const encryptedData = await rsaEncrypt(
      keyResponse.body.publicKey,
      JSON.stringify({ sessionId, key: aes.keyBase64, iv: aes.ivBase64 }),
    );

    const confirmation = await firstValueFrom(
      this.http.post<SessionConfirmation>(
        `${this.api}/api/sessions`,
        { encryptedData },
        {
          headers: { 'x-rsa-id': String(rsaId) },
          context: labelled('Створення криптографічної сесії'),
        },
      ),
    );
    if (confirmation.status !== 'confirmed' || confirmation.sessionId !== sessionId) {
      throw new Error('Сервер не підтвердив створення сесії');
    }

    const session: ChannelSession = {
      sessionId,
      rsaId,
      aes,
      expiredAt: new Date(confirmation.expiredAt),
    };
    this.session.set(session);
    return session;
  }

  private async exchange(
    session: ChannelSession,
    text: string,
    label: string,
    renewedAfterExpiration: boolean,
  ): Promise<ExchangeResult> {
    const encryptedRequest = await aesEncrypt(session.aes, text);
    const requestHash = await sha256Hex(text);
    const response = await firstValueFrom(
      this.http.post<EncryptedMessage>(
        `${this.api}/api/messages`,
        { encryptedMessage: encryptedRequest, hash: requestHash },
        {
          headers: { 'x-session-id': String(session.sessionId) },
          context: labelled(label),
        },
      ),
    );
    const reply = await aesDecrypt(session.aes, response.encryptedMessage);
    if ((await sha256Hex(reply)) !== response.hash) {
      throw new Error('Порушено цілісність відповіді: хеш не збігається');
    }
    return {
      text,
      sessionId: session.sessionId,
      encryptedRequest,
      requestHash,
      encryptedResponse: response.encryptedMessage,
      responseHash: response.hash,
      reply,
      renewedAfterExpiration,
    };
  }
}
