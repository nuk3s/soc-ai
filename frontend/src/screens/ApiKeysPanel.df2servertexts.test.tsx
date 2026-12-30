// SS2-18: the row "crawl4ai API token" said "Set the key". The row takes a
// token, so its button, its field and its result line say "token". The search
// word "maxmind" led to the API keys panel, which has no MaxMind row now.
import { cleanup, fireEvent, render, screen } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { ApiKeyField } from '../lib/api';
import { PANELS } from '../lib/configLayout';

const getApiKeysMock = vi.hoisted(() => vi.fn());
const clearApiKeyMock = vi.hoisted(() => vi.fn());
const saveApiKeyMock = vi.hoisted(() => vi.fn());

vi.mock('../lib/api', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../lib/api')>()),
  getApiKeys: getApiKeysMock,
  clearApiKey: clearApiKeyMock,
  saveApiKey: saveApiKeyMock,
}));

import { ApiKeysPanel } from './ApiKeysPanel';

const CRAWL: ApiKeyField = {
  key: 'crawl4ai_token',
  label: 'crawl4ai API token',
  help: 'This is the bearer token.',
  isSet: false,
  source: 'unset',
};
const SHODAN: ApiKeyField = { ...CRAWL, key: 'shodan_api_key', label: 'Shodan API key', help: 'A key.' };

function open() {
  render(
    <MemoryRouter>
      <ApiKeysPanel />
    </MemoryRouter>,
  );
}

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
});

describe('the words of a row of API keys', () => {
  it('says token on the crawl4ai row and key on the other rows', async () => {
    getApiKeysMock.mockResolvedValue([SHODAN, CRAWL]);
    saveApiKeyMock.mockResolvedValue({ ok: true, isSet: true });
    open();
    fireEvent.click(await screen.findByRole('button', { name: 'Set the token' }));
    // The Shodan row keeps its word.
    expect(screen.getByRole('button', { name: 'Set the key' })).toBeInTheDocument();
    fireEvent.change(screen.getByPlaceholderText('Paste the token here'), { target: { value: 'x' } });
    fireEvent.click(screen.getByRole('button', { name: 'Save' }));
    expect(await screen.findByText('soc-ai saved the token. The token applies live.')).toBeInTheDocument();
    expect(saveApiKeyMock).toHaveBeenCalledWith('crawl4ai_token', 'x');
  });

  it('says token after a clear of the crawl4ai row', async () => {
    getApiKeysMock.mockResolvedValue([{ ...CRAWL, isSet: true, source: 'db' }]);
    clearApiKeyMock.mockResolvedValue({ ok: true, isSet: false });
    open();
    fireEvent.click(await screen.findByRole('button', { name: 'Clear' }));
    fireEvent.click(screen.getByRole('button', { name: 'Confirm clear' }));
    expect(await screen.findByText('soc-ai cleared the token.')).toBeInTheDocument();
  });
});

it('leads the search word maxmind to Data sources only', () => {
  const hits = PANELS.filter((p) => p.keywords?.includes('maxmind')).map((p) => p.id);
  expect(hits).toEqual(['data-sources']);
});
