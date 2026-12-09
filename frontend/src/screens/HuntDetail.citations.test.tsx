// Dogfood 2026-10-06 K4: finding citations showed tool names,
// "t_origin_chain(10.99.0.40)", as document chips that opened nothing.
import { render, screen } from '@testing-library/react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import type { AboutInfo, HuntDetailData } from '../lib/types';

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getHunt: vi.fn(),
  getHunts: vi.fn().mockResolvedValue([]),
  getLead: vi.fn(),
  getHuntChat: vi.fn().mockResolvedValue({ messages: [], pending: false }),
  postHuntChat: vi.fn(),
  getAbout: vi.fn(),
}));

import { getAbout, getHunt } from '../lib/api';
import { HuntDetail, citationWords } from './HuntDetail';

const about: AboutInfo = {
  version: '1.0.0',
  repo_url: 'https://example.test/soc-ai',
  license: 'MIT',
  update_check_enabled: false,
  general_chat_enabled: true,
  sigma_authoring_enabled: false,
};

describe('finding citations in words', () => {
  it('names a tool citation in words', () => {
    // Seam X6: one form for a tool with its argument, the noun, a colon and
    // the argument, in the call form as in the colon form.
    expect(citationWords('t_origin_chain(10.99.0.40)')).toBe('Origin chain: 10.99.0.40');
    expect(citationWords('t_decode_payload(doc_id="abc123")')).toBe('Decoded payload: abc123');
    expect(citationWords('t_host_dossier(10.1.10.11)')).toBe('Host record: 10.1.10.11');
    expect(citationWords('t_host_dossier(10.1.10.11)')).toBe(citationWords('t_host_dossier:10.1.10.11'));
    expect(citationWords('t_new_tool(x)')).toBe('New tool: x');
    // Negative control: a document id stays a document id.
    expect(citationWords('tel-doc-000001')).toBeNull();
    expect(citationWords('AZK3x9_tq7')).toBeNull();
  });

  it('names the space form and a bare known tool in words (AB5)', () => {
    // Dogfood 2026-11-17: the chips printed "t_query_events_oql BPFDoor
    // groupby" and "t_first_seen".
    expect(citationWords('t_query_events_oql BPFDoor groupby')).toBe('Event search: BPFDoor groupby');
    expect(citationWords('t_prevalence 192.0.2.10 198.51.100.4')).toBe('Prevalence check: 192.0.2.10 198.51.100.4');
    expect(citationWords('t_first_seen')).toBe('First sighting');
    // NEGATIVE CONTROL: a document id that starts with "t_" and names no
    // tool stays a document id.
    expect(citationWords('t_iok6EB6RQ6BUvoCeug')).toBeNull();
    expect(citationWords('t_abcdef')).toBeNull();
  });

  // hunt-f11: the colon form showed as a raw document control.
  it('names the colon form of a known tool in words', () => {
    expect(citationWords('t_host_dossier:192.0.2.254')).toBe('Host record: 192.0.2.254');
    expect(citationWords('t_query_events_oql:destination.ip:192.0.2.50 OR source.ip:192.0.2.50')).toBe(
      'Event search: destination.ip:192.0.2.50 OR source.ip:192.0.2.50',
    );
    // NEGATIVE CONTROL: an id with a colon that names no tool stays an id.
    expect(citationWords('t_abcdef:123')).toBeNull();
  });

  // Round 3, H3: the Lead 2 hunt showed "t_query_cases: 10.1.10.254" and
  // "t_query_events_oql: event.dataset:zeek.conn | groupby source.ip | 4320m"
  // raw. A colon and a space never sit in a document id.
  it('names the colon and space form of every tool in words', () => {
    expect(citationWords('t_query_cases: 10.1.10.254')).toBe('Case search: 10.1.10.254');
    expect(citationWords('t_query_events_oql: event.dataset:zeek.conn | groupby source.ip | 4320m')).toBe(
      'Event search: event.dataset:zeek.conn | groupby source.ip | 4320m',
    );
    // An unknown tool reads its name in words, with no "t_".
    expect(citationWords('t_new_probe: 192.0.2.7')).toBe('New probe: 192.0.2.7');
    // NEGATIVE CONTROL: an id with no space after the colon names no tool.
    expect(citationWords('t_new_probe:192.0.2.7')).toBeNull();
    expect(citationWords('so-case:wBSfiKABrLbNECWiREmQ')).toBeNull();
  });

  it('renders the words and keeps the document chip for a document', async () => {
    vi.mocked(getAbout).mockResolvedValue(about);
    const hunt: HuntDetailData = {
      id: 'H-16',
      objective: 'hunt for id',
      kind: 'chat',
      status: 'complete',
      narrative: '',
      findings: [
        {
          title: 'HTTP service executes id command as root',
          detail: 'd',
          severity: 'medium',
          category: 'threat',
          hosts: [],
          citations: ['t_origin_chain(10.99.0.40)', 'tel-doc-000001'],
        },
      ],
      affectedHosts: [],
      mitreTechniques: [],
      // hunt-f11: the rationale of an action read "t_enrich_ip reported".
      recommendedActions: [{ title: 'Load blocklist feeds', rationale: 't_enrich_ip reported no feed loaded.' }],
      confidence: 0.7,
      startedBy: 'analyst',
      elapsedLabel: '6m',
      elapsedSec: 360,
      ts: '2026-10-06T00:00:00Z',
      timeline: [],
      diff: null,
      outcome: 'threat_found',
    };
    vi.mocked(getHunt).mockResolvedValue(hunt);
    render(
      <MemoryRouter initialEntries={['/hunts/H-16']}>
        <Routes>
          <Route path="/hunts/:id" element={<HuntDetail />} />
        </Routes>
      </MemoryRouter>,
    );
    const words = await screen.findByTestId('citation-words');
    expect(words.textContent).toBe('Origin chain: 10.99.0.40');
    // L-H1: the tool word is sans, and only the argument is mono.
    expect(words.className).toContain('font-sans');
    expect(words.querySelector('.font-mono')?.textContent).toBe('10.99.0.40');
    expect(screen.queryByText('t_origin_chain(10.99.0.40)')).toBeNull();
    expect(screen.getByText('tel-doc-000001')).toBeInTheDocument();
    const action = await screen.findByText('Load blocklist feeds');
    const rationale = action.nextElementSibling as HTMLElement;
    expect(rationale.textContent).not.toContain('t_enrich_ip');
    expect(rationale.querySelector('[data-testid="tool-words"]')).not.toBeNull();
  });
});
