// A.L13 of the 1.6.2 panel: a fold button said its state two times, "Toggle
// TLS" beside aria-expanded. The name is the heading, and aria-expanded gives
// the state.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { useState } from 'react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';

// The heading and its button show before the first read ends, so each read waits.
vi.mock('../lib/api', async (importOriginal) => {
  const real = await importOriginal<Record<string, unknown>>();
  return Object.fromEntries(
    Object.entries(real).map(([name, value]) => [
      name,
      typeof value === 'function' && /^(get|list)[A-Z]/.test(name) ? () => new Promise(() => {}) : value,
    ]),
  );
});

import { PANELS } from '../lib/configLayout';
import { AboutPanel } from './AboutPanel';
import { AgentToolsPanel } from './AgentToolsPanel';
import { ApiKeysPanel } from './ApiKeysPanel';
import { DataSourcesPanel } from './DataSourcesPanel';
import { DetectionTuningPanel } from './DetectionTuningPanel';
import { EgressPolicyPanel } from './EgressPolicyPanel';
import { MaintenancePanel } from './MaintenancePanel';
import { NotificationsPanel } from './NotificationsPanel';
import { RedactionPreviewPanel } from './RedactionPreviewPanel';
import { RunbooksPanel } from './RunbooksPanel';
import { TlsPanel } from './TlsPanel';

afterEach(cleanup);

const FOLDS: [string, React.ComponentType<{ collapsed?: boolean; onToggleCollapse?: () => void }>][] = [
  ['about', AboutPanel],
  ['agent-tools', AgentToolsPanel],
  ['api-keys', ApiKeysPanel],
  ['data-sources', DataSourcesPanel],
  ['detection-tuning', DetectionTuningPanel],
  ['egress-policy', EgressPolicyPanel],
  ['maintenance', MaintenancePanel],
  ['notifications-webhook', NotificationsPanel],
  ['redaction-preview', RedactionPreviewPanel],
  ['runbooks', RunbooksPanel],
  ['tls', TlsPanel],
];

describe('the fold button of a Settings panel', () => {
  it.each(FOLDS)('%s: has the name of its heading, and aria-expanded gives the state', (id, Panel) => {
    const { label } = PANELS.find((p) => p.id === id)!;
    function Host() {
      const [collapsed, setCollapsed] = useState(true);
      return <Panel collapsed={collapsed} onToggleCollapse={() => setCollapsed((c) => !c)} />;
    }
    render(
      <MemoryRouter>
        <Host />
      </MemoryRouter>,
    );
    expect(screen.getByText(label)).toBeVisible();
    fireEvent.click(screen.getByRole('button', { name: label, expanded: false }));
    expect(screen.getByRole('button', { name: label, expanded: true })).toBeVisible();
    expect(screen.queryByRole('button', { name: /^(Toggle|Expand|Collapse)\b/ })).toBeNull();
  });
});
