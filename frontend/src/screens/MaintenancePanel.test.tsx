// The cron jobs must be visible in-product (user requirement, 2026-07-16):
// the panel renders the observed backup archives + blocklist freshness, and
// says what it finds when the dirs are empty.
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

const STATE = vi.hoisted(() => ({
  data: {
    backups: [
      {
        name: 'soc-ai-backup-20260716-0215.tar.gz',
        size_bytes: 48 * 1024 * 1024,
        modified: '2026-07-16T02:15:00+00:00',
      },
    ],
    backups_dir: '/var/lib/soc-ai/data/backups',
    blocklists_dir: '/var/lib/soc-ai/blocklists',
    blocklists_refreshed: '2026-07-16T02:45:00+00:00',
    blocklist_files: 4,
  },
}));

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getMaintenance: vi.fn(() => Promise.resolve(STATE.data)),
}));

import { MaintenancePanel } from './MaintenancePanel';

describe('MaintenancePanel', () => {
  it('lists backup archives and blocklist freshness', async () => {
    render(<MaintenancePanel />);
    expect(await screen.findByText('soc-ai-backup-20260716-0215.tar.gz')).toBeTruthy();
    expect(screen.getByText('48.0 MiB')).toBeTruthy();
    expect(screen.getByText(/feed files/)).toBeTruthy();
  });

  // Panel 1.6.2, I03: the text stated the cron jobs and the retention of one
  // host as a fact of each install.
  it('states no schedule and no retention of a host job', async () => {
    const { container } = render(<MaintenancePanel />);
    await screen.findByText('soc-ai-backup-20260716-0215.tar.gz');
    expect(container.textContent).not.toMatch(/nightly|daily|14 days|cron/i);
    expect(container.textContent).toContain('soc-ai does not start these jobs and cannot see their schedule.');
  });

  it('says what it finds when both directories are empty', async () => {
    STATE.data = {
      backups: [],
      backups_dir: '/var/lib/soc-ai/data/backups',
      blocklists_dir: '/var/lib/soc-ai/blocklists',
      blocklists_refreshed: null as unknown as string,
      blocklist_files: 0,
    };
    render(<MaintenancePanel />);
    // The panel reads one directory. It says what it found there and does not
    // claim that a job elsewhere did not run (the doctor row "backups" reads
    // the same directory, dogfood 2026-10-19, R5-D14).
    expect(await screen.findByText(/soc-ai finds no backup archive in this directory/i)).toBeTruthy();
    expect(screen.getByText(/The archives are in \/var\/lib\/soc-ai\/data\/backups\./)).toBeTruthy();
    expect(screen.getByText('soc-ai finds no blocklist file.')).toBeTruthy();
  });
});
