// The demo /me said "admin", so the console sent each admin read and each bulk
// preview, and the demo refused each one with 403 `demo_mode` (cloud review 1,
// D2). These helpers send an admin read for an admin only, and a refused POST
// for a role other than the demo role.
import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('./api', async (orig) => {
  const real = await orig<typeof import('./api')>();
  return { ...real, getMe: vi.fn() };
});

import { ApiError, getMe } from './api';
import { adminRead, seesAdminControls, sendUnlessDemo } from './adminRead';

function as(role: string) {
  vi.mocked(getMe).mockResolvedValue({ username: 'anonymous', role, status: '', signed_in: false });
}

beforeEach(() => {
  vi.mocked(getMe).mockReset();
});

describe('adminRead', () => {
  it('sends the read for an admin', async () => {
    as('admin');
    const read = vi.fn().mockResolvedValue('rows');
    await expect(adminRead(read)).resolves.toBe('rows');
    expect(read).toHaveBeenCalledTimes(1);
  });

  it('sends no read for the demo visitor and rejects as the demo does', async () => {
    as('demo');
    const read = vi.fn();
    const err = await adminRead(read).catch((e: unknown) => e);
    expect(read).not.toHaveBeenCalled();
    expect(err).toBeInstanceOf(ApiError);
    expect([(err as ApiError).status, (err as ApiError).reason]).toEqual([403, 'demo_mode']);
  });

  it('sends no read for an analyst and rejects as the server does', async () => {
    as('analyst');
    const read = vi.fn();
    const err = (await adminRead(read).catch((e: unknown) => e)) as ApiError;
    expect(read).not.toHaveBeenCalled();
    expect([err.status, err.reason]).toEqual([403, 'admin_required']);
  });

  it('sends the read when the role is not known', async () => {
    vi.mocked(getMe).mockRejectedValue(new Error('offline'));
    const read = vi.fn().mockResolvedValue('rows');
    await expect(adminRead(read)).resolves.toBe('rows');
  });
});

describe('sendUnlessDemo', () => {
  it('sends no POST for the demo visitor', async () => {
    as('demo');
    const send = vi.fn();
    const err = (await sendUnlessDemo(send).catch((e: unknown) => e)) as ApiError;
    expect(send).not.toHaveBeenCalled();
    expect(err.reason).toBe('demo_mode');
  });

  it('sends the POST for an analyst', async () => {
    as('analyst');
    const send = vi.fn().mockResolvedValue({ token: 't' });
    await expect(sendUnlessDemo(send)).resolves.toEqual({ token: 't' });
  });
});

describe('seesAdminControls', () => {
  it('shows the admin controls to an admin and to the demo visitor only', () => {
    expect(['admin', 'demo', 'analyst', 'token'].map(seesAdminControls)).toEqual([true, true, false, false]);
  });
});
