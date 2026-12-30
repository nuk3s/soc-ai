// The backups row of Diagnostics (dogfood 2, SS-19). The hint repeated the
// command that stands under it with its Copy button.
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

const COMMAND = 'mkdir -p /data/backups && cd /data/backups && soc-ai backup';
const REFRESH = 'soc-ai blocklists refresh';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getApiKeys: vi.fn().mockResolvedValue([]),
  getPreflightDetail: vi.fn(),
}));

import { getPreflightDetail } from '../lib/api';
import { DoctorList } from './DoctorList';

async function backups(hint: string) {
  vi.mocked(getPreflightDetail).mockResolvedValue({
    checked_at: '2026-11-22T00:00:00+00:00',
    rows: [{ name: 'backups', status: 'WARN', detail: 'no backup archive in /data/backups.', hint }],
  });
  render(<DoctorList />);
  return screen.findByTestId('doctor-row-backups');
}

describe('a row with a command to copy', () => {
  it('shows the command one time', async () => {
    const row = await backups(`Run \`${COMMAND}\` from a nightly host cron job. In Docker, run it in the soc-ai container.`);
    expect(row.textContent!.split(COMMAND)).toHaveLength(2);
    expect(screen.getByTestId('doctor-fix-command').textContent).toBe(COMMAND);
    expect(screen.getByTestId('doctor-fix').textContent).toBe(
      'Run the command below from a nightly host cron job. In Docker, run it in the soc-ai container.',
    );
  });

  it('keeps the words of a sentence that tells what a command does', async () => {
    await backups(`ABUSE_CH_AUTH_KEY is not set, so \`${REFRESH}\` skips this feed. Or run \`${REFRESH}\` later.`);
    expect(screen.getByTestId('doctor-fix').textContent).toBe(
      `ABUSE_CH_AUTH_KEY is not set, so ${REFRESH} skips this feed. Or run the command below later.`,
    );
  });

  // NEGATIVE CONTROL. A command with no chip stays in the hint.
  it('keeps a command that has no Copy button', async () => {
    await backups('Run `ss -ltn` to list them.');
    expect(screen.queryByTestId('doctor-fix-command')).toBeNull();
    expect(screen.getByTestId('doctor-fix').textContent).toBe('Run ss -ltn to list them.');
  });
});
