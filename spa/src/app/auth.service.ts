import { Injectable, signal } from '@angular/core';
import Keycloak from 'keycloak-js';

import { appSettings } from './app-settings';

const RETURN_PATH_KEY = 'returnPath';

@Injectable({ providedIn: 'root' })
export class AuthService {
  private readonly keycloak = new Keycloak(appSettings.keycloak);

  readonly authenticated = signal(false);
  readonly userName = signal<string | null>(null);
  readonly error = signal<string | null>(null);

  async init(): Promise<void> {
    try {
      const authenticated = await this.keycloak.init({
        onLoad: 'check-sso',
        pkceMethod: 'S256',
        checkLoginIframe: false,
        redirectUri: this.homeUri,
      });
      this.keycloak.onAuthLogout = () => this.update(false);
      this.update(authenticated);
    } catch {
      this.error.set('Keycloak недоступний. Перевірте, що його запущено на ' + appSettings.keycloak.url);
      this.update(false);
    }
  }

  login(): Promise<void> {
    return this.keycloak.login({ redirectUri: this.homeUri });
  }

  register(): Promise<void> {
    return this.keycloak.register({ redirectUri: this.homeUri });
  }

  logout(): Promise<void> {
    return this.keycloak.logout({ redirectUri: this.homeUri });
  }

  async accessToken(): Promise<string> {
    await this.keycloak.updateToken(30);
    if (!this.keycloak.token) {
      throw new Error('Access token is not available');
    }
    return this.keycloak.token;
  }

  rememberReturnPath(path: string): void {
    sessionStorage.setItem(RETURN_PATH_KEY, path);
  }

  takeReturnPath(): string | null {
    const path = sessionStorage.getItem(RETURN_PATH_KEY);
    sessionStorage.removeItem(RETURN_PATH_KEY);
    return path;
  }

  private get homeUri(): string {
    return `${window.location.origin}/`;
  }

  private update(authenticated: boolean): void {
    const idToken = this.keycloak.idTokenParsed;
    this.authenticated.set(authenticated);
    this.userName.set(
      authenticated ? (idToken?.['name'] ?? idToken?.['preferred_username'] ?? null) : null,
    );
  }
}
