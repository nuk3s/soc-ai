// A document id in the headline (review 2026-12-05, shell-f9). The id is a
// control that opens the document. It was a chip of 0.72 em of the 15 px
// headline, 10.8 px, with a border and padding, which broke the line height
// of the answer sentence. It is now a DataToken at the meta size.
import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { Investigation as Inv } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getChatThread: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  getMe: vi.fn().mockResolvedValue({ username: 'analyst' }),
  getAbout: vi.fn().mockResolvedValue({}),
}));

import { DOCUMENT_TITLE } from '../components/DocumentDrawer';
import { Investigation } from './Investigation';

const DOC = 'v08vkqEB6RQ6BUvoLzu6';

const fixture = (): Inv =>
  ({
    id: 'INV-1',
    groupId: 'doc-1',
    name: 'Inbound TCP probe from a listed address',
    kind: 'alert',
    host: '192.0.2.5',
    ip: '198.51.100.7',
    verdict: 'false_positive',
    conf: 0.8,
    rationale: `The record ${DOC} shows a probe that the target refused.`,
    summary: [{ t: 'text', v: `The record ${DOC} shows a probe that the target refused.` }],
    citations: [{ text: DOC, kind: 'id', target: DOC }],
    status: 'complete',
    elapsedLabel: '7m',
    actions: [],
    timeline: [],
    nodes: [],
    edges: [],
    seedChat: [],
  }) as unknown as Inv;

describe('a document id in the headline', () => {
  it('is a data token at the meta size, with no border and no vertical padding', () => {
    render(
      <MemoryRouter>
        <Investigation inv={fixture()} layout="page" />
      </MemoryRouter>,
    );
    const headline = screen.getByTestId('verdict-headline');
    const chip = within(headline).getByRole('button', { name: DOC });
    expect(chip).toHaveAttribute('title', DOCUMENT_TITLE);
    const cls = chip.className.split(/\s+/);
    expect(cls).toContain('text-meta');
    expect(cls).toContain('py-0');
    expect(cls).toContain('font-mono');
    // NEGATIVE CONTROL: the sizes and the frame that broke the line.
    expect(cls.some((c) => c.startsWith('text-[') || c === 'border' || c === 'py-px')).toBe(false);
  });
});
