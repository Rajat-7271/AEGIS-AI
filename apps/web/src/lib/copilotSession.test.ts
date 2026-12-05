import { afterEach, expect, it, vi } from 'vitest';
import { AUTH_REFRESH_KEY, AUTH_TOKEN_KEY, copilotApi } from './api';

afterEach(() => {
  window.localStorage.clear();
  vi.unstubAllGlobals();
});

it.each(['history', 'chat', 'stream'])('preserves a valid session after an Agents 401 in %s', async (operation) => {
  localStorage.setItem(AUTH_TOKEN_KEY, 'current-token');
  localStorage.setItem(AUTH_REFRESH_KEY, 'refresh-token');
  const upstream = vi.fn().mockResolvedValueOnce(new Response(null, { status: 401 }))
    .mockResolvedValueOnce(new Response(null, { status: 200 }));
  vi.stubGlobal('fetch', upstream);

  if (operation === 'stream') {
    expect((await copilotApi.streamChat({ message: 'Hello' })).status).toBe(401);
  } else {
    const request = operation === 'chat' ? copilotApi.chat({ message: 'Hello' }) : copilotApi.listConversations();
    await expect(request).rejects.toMatchObject({ status: 401 });
  }

  expect(localStorage.getItem(AUTH_TOKEN_KEY)).toBe('current-token');
  expect(localStorage.getItem(AUTH_REFRESH_KEY)).toBe('refresh-token');
  expect(upstream).toHaveBeenNthCalledWith(2, expect.stringMatching(/\/api\/v1\/auth\/me$/),
    expect.objectContaining({ headers: expect.objectContaining({ Authorization: 'Bearer current-token' }) }));
});
