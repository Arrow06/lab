import {
  HttpErrorResponse,
  HttpHeaders,
  HttpInterceptorFn,
  HttpRequest,
  HttpResponse,
} from '@angular/common/http';
import { inject } from '@angular/core';
import { from, switchMap, tap } from 'rxjs';

import { appSettings } from './app-settings';
import { AuthService } from './auth.service';
import { HttpLogService, LOG_LABEL } from './http-log.service';

function isApiRequest(request: HttpRequest<unknown>): boolean {
  return request.url.startsWith(appSettings.apiUrl);
}

function headersToRecord(headers: HttpHeaders): Record<string, string> {
  return Object.fromEntries(headers.keys().map((name) => [name, headers.getAll(name)?.join(', ') ?? '']));
}

export const authInterceptor: HttpInterceptorFn = (request, next) => {
  if (!isApiRequest(request)) {
    return next(request);
  }
  const auth = inject(AuthService);
  return from(auth.accessToken()).pipe(
    switchMap((token) => next(request.clone({ setHeaders: { Authorization: `Bearer ${token}` } }))),
  );
};

export const httpLogInterceptor: HttpInterceptorFn = (request, next) => {
  if (!isApiRequest(request)) {
    return next(request);
  }
  const log = inject(HttpLogService);
  const startedAt = new Date();
  const started = performance.now();
  const requestHeaders = headersToRecord(request.headers);
  const contentType = request.detectContentTypeHeader();
  if (contentType && !request.headers.has('Content-Type')) {
    requestHeaders['Content-Type'] = contentType;
  }
  const base = {
    label: request.context.get(LOG_LABEL),
    startedAt,
    method: request.method,
    url: request.urlWithParams,
    requestHeaders,
    requestBody: request.body,
  };
  const elapsed = () => Math.round(performance.now() - started);

  return next(request).pipe(
    tap({
      next: (event) => {
        if (event instanceof HttpResponse) {
          log.add({
            ...base,
            status: event.status,
            statusText: event.statusText,
            durationMs: elapsed(),
            responseHeaders: headersToRecord(event.headers),
            responseBody: event.body,
            ok: true,
          });
        }
      },
      error: (error: unknown) => {
        if (error instanceof HttpErrorResponse) {
          log.add({
            ...base,
            status: error.status,
            statusText: error.status === 0 ? 'Network error' : error.statusText,
            durationMs: elapsed(),
            responseHeaders: headersToRecord(error.headers),
            responseBody: error.error,
            ok: false,
          });
        }
      },
    }),
  );
};
