import { HIDDEN, HttpLogService, maskHeaders, maskSecrets } from './http-log.service';

describe('HTTP log masking', () => {
  it('hides the bearer token', () => {
    expect(maskHeaders({ Authorization: 'Bearer eyJhbGciOi.secret', 'x-rsa-id': '3' })).toEqual({
      Authorization: `Bearer ${HIDDEN}`,
      'x-rsa-id': '3',
    });
  });

  it('hides symmetric and private keys in nested bodies', () => {
    const body = { sessionId: 1, key: 'AAA', iv: 'BBB', nested: [{ privateKey: 'CCC', value: 'ok' }] };
    expect(maskSecrets(body)).toEqual({
      sessionId: 1,
      key: HIDDEN,
      iv: HIDDEN,
      nested: [{ privateKey: HIDDEN, value: 'ok' }],
    });
  });

  it('keeps encrypted payloads visible', () => {
    expect(maskSecrets({ encryptedMessage: 'Zm9v', hash: 'abc' })).toEqual({
      encryptedMessage: 'Zm9v',
      hash: 'abc',
    });
  });

  it('stores entries in sending order with masked data', () => {
    const service = new HttpLogService();
    const entry = {
      label: '',
      startedAt: new Date(),
      method: 'GET',
      url: 'http://localhost:8000/api/sessions',
      requestHeaders: { Authorization: 'Bearer token' },
      requestBody: null,
      status: 200,
      statusText: 'OK',
      durationMs: 5,
      responseHeaders: {},
      responseBody: [],
      ok: true,
    };
    service.add(entry);
    service.add({ ...entry, status: 440, ok: false });
    expect(service.entries().map((e) => [e.id, e.status])).toEqual([
      [1, 200],
      [2, 440],
    ]);
    expect(service.entries()[0].requestHeaders['Authorization']).toBe(`Bearer ${HIDDEN}`);
  });
});
