import { describe, it, expect, vi, beforeEach } from 'vitest';
import { get } from 'svelte/store';

import {
  api,
  BACKGROUND_REQUEST_HEADER,
  isBackgroundRequest,
  markUserActivity,
  PASSWORD_CHANGE_REQUIRED,
  trackUserActivity,
  USER_ACTIVITY_WINDOW_MS,
} from './api';
import { auth } from './auth';

function answer(status: number, body: unknown) {
  const fetchMock = vi.fn().mockResolvedValue({
    ok: status >= 200 && status < 300,
    status,
    statusText: String(status),
    json: () => Promise.resolve(body),
  });
  vi.stubGlobal('fetch', fetchMock);
  return fetchMock;
}

function sentHeaders(fetchMock: ReturnType<typeof vi.fn>): Record<string, string> {
  const init = fetchMock.mock.calls[0][1] as RequestInit;
  return init.headers as Record<string, string>;
}

beforeEach(() => {
  vi.restoreAllMocks();
  auth.set({ status: 'authenticated', username: 'admin', role: 'super_admin' });
});

describe('the session ending', () => {
  it('a 401 goes back to sign-in and says the session expired', async () => {
    answer(401, { error: { code: 'unauthorized', message: 'unauthorized: invalid or expired session' } });
    const res = await api.listRoutes();
    expect(res.error?.status).toBe(401);
    expect(get(auth)).toEqual({ status: 'unauthenticated', reason: 'expired' });
  });

  it('a 401 with no session held, as on a first visit, does not call anything expired', async () => {
    auth.set({ status: 'unauthenticated' });
    answer(401, { error: { code: 'unauthorized', message: 'unauthorized: no session' } });
    const res = await api.getMe();
    expect(res.error?.status).toBe(401);
    expect(get(auth)).toEqual({ status: 'unauthenticated' });
  });

  it('a 401 on a session still owing its password change says it expired', async () => {
    auth.set({ status: 'must_change_password' });
    answer(401, { error: { code: 'unauthorized', message: 'unauthorized: invalid or expired session' } });
    await api.getMe();
    expect(get(auth)).toEqual({ status: 'unauthenticated', reason: 'expired' });
  });

  it('a 401 on the binary upload ends the session the same way', async () => {
    answer(401, { error: { code: 'unauthorized', message: 'unauthorized: invalid or expired session' } });
    const binary = new File([new Uint8Array([0x7f, 0x45])], 'lorica');
    const res = await api.uploadUpgradeBinary(binary, 'ab'.repeat(64));
    expect(res.error).toEqual({
      code: 'unauthorized',
      message: 'Session expired. Please sign in again.',
      status: 401,
    });
    expect(get(auth)).toEqual({ status: 'unauthenticated', reason: 'expired' });
  });

  it('a wrong current password (400) keeps the session and shows the refusal', async () => {
    answer(400, { error: { code: 'bad_request', message: 'bad request: current password is incorrect' } });
    const res = await api.changePassword('wrong', 'Another-password-42!');
    expect(res.error?.message).toContain('current password is incorrect');
    expect(get(auth).status).toBe('authenticated');
  });
});

describe('a 403', () => {
  it('owing a password change sends the user to the change screen', async () => {
    answer(403, { error: { code: PASSWORD_CHANGE_REQUIRED, message: 'this account must change its password first' } });
    const res = await api.listRoutes();
    expect(res.error?.code).toBe(PASSWORD_CHANGE_REQUIRED);
    expect(get(auth)).toEqual({ status: 'must_change_password' });
  });

  it('for a role keeps the server reason in the one message the page shows', async () => {
    answer(403, { error: { code: 'forbidden', message: 'forbidden: requires operator role' } });
    const res = await api.listRoutes();
    expect(res.error?.status).toBe(403);
    expect(res.error?.message).toBe('Your role does not allow this action: it requires operator role.');
    expect(get(auth).status).toBe('authenticated');
  });

  it('for another reason keeps that reason', async () => {
    answer(403, { error: { code: 'forbidden', message: 'forbidden: export denied by the ACL' } });
    const res = await api.listRoutes();
    expect(res.error?.message).toBe('export denied by the ACL');
  });
});

describe('background requests do not renew the session', () => {
  it('a request with no recent user action carries the marker', async () => {
    markUserActivity(Date.now() - USER_ACTIVITY_WINDOW_MS - 1);
    const fetchMock = answer(200, { data: { routes: [] } });
    await api.listRoutes();
    expect(sentHeaders(fetchMock)[BACKGROUND_REQUEST_HEADER]).toBe('1');
  });

  it('a request right after a click or a key press does not', async () => {
    const stop = trackUserActivity(window);
    window.dispatchEvent(new KeyboardEvent('keydown', { key: 'a' }));
    expect(isBackgroundRequest()).toBe(false);
    const fetchMock = answer(200, { data: { routes: [] } });
    await api.listRoutes();
    expect(sentHeaders(fetchMock)[BACKGROUND_REQUEST_HEADER]).toBeUndefined();
    stop();
  });

  it('the window closes after USER_ACTIVITY_WINDOW_MS', () => {
    const now = 1_000_000;
    markUserActivity(now);
    expect(isBackgroundRequest(now + USER_ACTIVITY_WINDOW_MS)).toBe(false);
    expect(isBackgroundRequest(now + USER_ACTIVITY_WINDOW_MS + 1)).toBe(true);
  });
});
