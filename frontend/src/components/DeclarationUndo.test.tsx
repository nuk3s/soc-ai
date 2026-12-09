// Lead item L-O1: after the analyst gave a declared role back to soc-ai, the
// receipt had no who and no when.
import { render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';

vi.mock('../shell/Session', () => ({
  useSession: () => ({ status: 'ready', me: { username: 'casey', role: 'admin', status: '' }, refresh: () => {} }),
}));

import type { DossierField } from '../lib/types';
import { DeclarationUndo, type DeclarationChange } from './DeclarationUndo';

const field = (over: Partial<DossierField>): DossierField =>
  ({
    field: 'role',
    value: 'server',
    value_json: null,
    overridden: false,
    operator_actor: null,
    operator_set_at: null,
    operator_note: null,
    ...over,
  }) as DossierField;

const change = (before: Partial<DossierField>, after: Partial<DossierField>): DeclarationChange => ({
  ip: '192.0.2.10',
  field: 'role',
  before: field(before),
  after: field(after),
});

describe('DeclarationUndo', () => {
  it('names who gave the role back to soc-ai, and when, in UTC', () => {
    render(
      <DeclarationUndo
        change={change({ overridden: true, value: 'workstation', operator_actor: 'ana' }, { overridden: false })}
        onUndone={() => {}}
      />,
    );
    const note = screen.getByTestId('declaration-undo');
    expect(note).toHaveTextContent('casey gave the role back to soc-ai.');
    expect(note).toHaveTextContent(/\d{4}-\d\d-\d\d \d\d:\d\d UTC/);
    expect(screen.getByTestId('declaration-undo-button')).toHaveTextContent('Undo: put back the role workstation');
  });

  it('names the author and the time that the record holds for a declaration', () => {
    // NEGATIVE CONTROL: the record wins over the session.
    render(
      <DeclarationUndo
        change={change(
          { overridden: false },
          { overridden: true, value: 'domain_controller', operator_actor: 'ana', operator_set_at: '2026-12-06T10:00:00Z' },
        )}
        onUndone={() => {}}
      />,
    );
    const note = screen.getByTestId('declaration-undo');
    expect(note).toHaveTextContent('ana');
    expect(note).not.toHaveTextContent('casey');
    expect(note).toHaveTextContent('2026-12-06 10:00 UTC');
  });
});
