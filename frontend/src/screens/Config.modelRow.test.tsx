// The model row of Settings at 1100 px (review 2026-12-06, shell-w4). The row
// holds a select, a fitness line and the model battery. Its control took a
// right-aligned column beside the help, and at 1100 px the select floated
// alone and the fitness sentence broke into a narrow block. The control of
// that row now takes the whole width under the help and reads from the left.
// Any other setting keeps its control at the right of the row.
import { render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';

vi.mock('./AgentToolsPanel', () => ({ AgentToolsPanel: () => null }));
vi.mock('./ApiKeysPanel', () => ({ ApiKeysPanel: () => null }));
vi.mock('./DataSourcesPanel', () => ({ DataSourcesPanel: () => null }));
vi.mock('./EgressPolicyPanel', () => ({ EgressPolicyPanel: () => null }));
vi.mock('./NotificationsPanel', () => ({ NotificationsPanel: () => null }));
vi.mock('./RedactionPreviewPanel', () => ({ RedactionPreviewPanel: () => null }));
vi.mock('./DetectionTuningPanel', () => ({ DetectionTuningPanel: () => null }));
vi.mock('./MaintenancePanel', () => ({ MaintenancePanel: () => null }));
vi.mock('./RunbooksPanel', () => ({ RunbooksPanel: () => null }));
vi.mock('./AboutPanel', () => ({ AboutPanel: () => null }));

// Hoisted with the mock factories that read it (vi.mock is lifted to the top).
const MODEL = vi.hoisted(() => 'analyst-model-x');

const GROUPS = vi.hoisted(() => [
  {
    title: 'Agent',
    parent: 'Models & Reasoning',
    items: [
      {
        key: 'analyst_model',
        label: 'Analyst model',
        help: 'The model that triages alerts.',
        source: 'db',
        apply: 'hot-apply',
        type: 'text',
        value: 'analyst-model-x',
        // analyst_model IS one of the real curated day1 keys — day1: true
        // keeps this group's Advanced fold empty so the fitness chip under
        // test renders on mount, same as before the tier split existed.
        day1: true,
      },
      {
        key: 'oracle_model',
        label: 'Oracle model',
        help: 'The model of the Oracle.',
        source: 'env',
        apply: 'hot-apply',
        type: 'text',
        value: 'oracle-x',
        day1: true,
      },
    ],
  },
]);

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getConfig: vi.fn(() => Promise.resolve({ groups: GROUPS, tokens: [], users: [], dangerHost: '' })),
  listUsers: vi.fn().mockResolvedValue({ users: [] }),
  listDangerSettings: vi.fn().mockResolvedValue([]),
  // Empty gateway list → the free-text analyst-model branch, which renders the
  // same chip as the dropdown branch (one control, one chip under test).
  getGatewayModels: vi.fn().mockResolvedValue({ ok: true, models: [] }),
  getInternalIdentifiers: vi.fn().mockResolvedValue({
    groups: [],
    last_scan: { running: false, last_scan: null, last_summary: null, note: null },
  }),
  getModelBattery: vi.fn().mockResolvedValue({
    running: false,
    model: MODEL,
    current_config: null,
    completed: 0,
    total: 4,
    result: null,
    stored_at: null,
  }),
  getModelFitness: vi.fn().mockResolvedValue({ grade: 'unknown', model: 'analyst-model-x', legs: [], detail: 'not measured: no check' }),
}));

import { Config } from './Config';

describe('the model row of Settings', () => {
  it('puts the model control under the help at full width, read from the left', async () => {
    render(
      <MemoryRouter initialEntries={['/config']}>
        <Config />
      </MemoryRouter>,
    );
    const model = await screen.findByTestId('control-analyst_model');
    expect(model.classList.contains('w-full')).toBe(true);
    expect(model.classList.contains('ml-auto')).toBe(false);
    expect(screen.getByTestId('fitness-line').classList.contains('items-start')).toBe(true);
    expect(screen.getByTestId('fitness-line').classList.contains('items-end')).toBe(false);
    expect(screen.getByTestId('battery-actions').classList.contains('-ml-3')).toBe(false);
  });

  it('keeps the control of any other setting at the right of its row', async () => {
    render(
      <MemoryRouter initialEntries={['/config']}>
        <Config />
      </MemoryRouter>,
    );
    const other = await screen.findByTestId('control-oracle_model');
    expect(other.classList.contains('ml-auto')).toBe(true);
    expect(other.classList.contains('w-full')).toBe(false);
  });
});
