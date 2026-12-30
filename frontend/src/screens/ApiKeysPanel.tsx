import { useState } from 'react';
import { HelpText } from '../components/HelpText';
import { CollapseChevron } from '../components/Panel';
import { ErrorState, LoadingState } from '../components/States';
import { type ApiKeyField, clearApiKey, getApiKeys, saveApiKey } from '../lib/api';
import { useAsync } from '../lib/useAsync';
import { Button } from '../components/ui/Button';

/** The API keys that apply only after a restart. misp_api_key is the one
 * hot=False key in soc_ai/store/config_overrides.py: the MISP client is built
 * at startup. GET /config/api-keys sends no apply field, so the panel names it
 * here. */
const RESTART_KEYS: ReadonlySet<string> = new Set(['misp_api_key']);

/** The word that a row uses for its value. crawl4ai takes a token. */
const valueNoun = (key: string): string => (key === 'crawl4ai_token' ? 'token' : 'key');

/**
 * API keys — write-only entry for the provider keys: the enrichment feeds, the
 * online lookups and the crawl4ai page read. Values are Fernet-encrypted at
 * rest and never returned to the client. Most apply live; the MISP key applies
 * at the next restart. Sits next to Data sources in the config console.
 */
export function ApiKeysPanel({
  collapsed = false,
  onToggleCollapse,
}: {
  collapsed?: boolean;
  onToggleCollapse?: () => void;
} = {}) {
  const [reload, setReload] = useState(0);
  const { data, loading, error } = useAsync(getApiKeys, [reload]);
  const [editKey, setEditKey] = useState<string | null>(null);
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ key: string; text: string; ok: boolean } | null>(null);
  // Arms an inline two-step confirm for a row's Clear (matches every other
  // destructive action in the app) — a cleared key cannot be read back, so a
  // mis-click beside Replace would send the operator back to the provider.
  const [pendingClear, setPendingClear] = useState<string | null>(null);

  const keys: ApiKeyField[] = data ?? [];
  // The server cannot store a key without CONFIG_SECRET_KEY. Set opened a
  // field, and Save answered 400 (dogfood round 2, V2-4). The rows share one
  // secret box, so the first row with the flag speaks for all.
  const noStore = keys.find((k) => k.can_store === false);
  const storeHint = noStore ? noStore.store_hint || 'The server cannot store an API key.' : null;
  const cancel = () => {
    setEditKey(null);
    setValue('');
    setPendingClear(null);
  };

  const save = async (k: string) => {
    if (!value.trim()) return;
    setBusy(true);
    setMsg(null);
    try {
      await saveApiKey(k, value.trim());
      const text = RESTART_KEYS.has(k)
        ? 'soc-ai saved the key. Restart soc-ai to apply it.'
        : `soc-ai saved the ${valueNoun(k)}. The ${valueNoun(k)} applies live.`;
      setMsg({ key: k, text, ok: true });
      cancel();
      setReload((n) => n + 1);
    } catch (e) {
      const text = e instanceof Error ? e.message : `soc-ai could not save the ${valueNoun(k)}.`;
      setMsg({ key: k, text, ok: false });
    } finally {
      setBusy(false);
    }
  };

  const clear = async (k: string) => {
    setBusy(true);
    setMsg(null);
    try {
      await clearApiKey(k);
      setMsg({ key: k, text: `soc-ai cleared the ${valueNoun(k)}.`, ok: true });
      cancel();
      setReload((n) => n + 1);
    } catch (e) {
      const text = e instanceof Error ? e.message : `soc-ai could not clear the ${valueNoun(k)}.`;
      setMsg({ key: k, text, ok: false });
    } finally {
      setBusy(false);
      setPendingClear(null);
    }
  };

  return (
    <div id="api-keys" className="mb-6 scroll-mt-6">
      <div className="mb-1 flex items-center gap-2">
        <div className="text-lead font-semibold">API keys</div>
        {onToggleCollapse && (
          <CollapseChevron collapsed={collapsed} onToggle={onToggleCollapse} section="API keys" />
        )}
      </div>
      {!collapsed && (
      <>
      <div data-testid="api-keys-intro" className="mb-3 text-body leading-[1.5] text-dim">
        The list holds the keys for the enrichment feeds, the online lookups and the page read tool.
        soc-ai stores each key encrypted. soc-ai never shows a key again. Most keys apply live. The
        MISP key applies after a restart.{' '}
        <HelpText text="The Shodan key and the GreyNoise key also need the switch in Settings > Online enrichment." />
      </div>
      {storeHint && (
        <div data-testid="api-keys-store-hint" role="note" className="mb-3 text-meta leading-[1.5] text-warn">
          {storeHint}
        </div>
      )}
      <div className="overflow-hidden rounded-panel border border-border bg-surface-1">
        {loading && !data && <LoadingState />}
        {error && (
          <div className="p-3">
            <ErrorState error={error} />
          </div>
        )}
        {keys.map((k) => {
          const editing = editKey === k.key;
          const m = msg?.key === k.key ? msg : null;
          return (
            <div key={k.key} data-setting-key={`apikey:${k.key}`} className="border-b border-border-faint px-4 py-3 last:border-0">
              <div className="flex items-center gap-3">
                <div className="min-w-0 flex-1">
                  <div className="text-body font-medium">{k.label}</div>
                  <div className="mt-0.5 text-meta leading-[1.4] text-faint">
                    <HelpText text={k.help} />
                  </div>
                </div>
                <span
                  className="flex-none rounded-chip px-1.5 py-0.5 text-micro font-semibold"
                  style={{
                    background: k.isSet ? 'rgb(var(--success) / .15)' : 'rgb(var(--dim) / .12)',
                    color: k.isSet ? 'rgb(var(--success))' : 'rgb(var(--dim))',
                  }}
                >
                  {k.isSet ? 'Set' : 'Not set'}
                </span>
                {k.source !== 'unset' && (
                  <span className="flex-none rounded-chip border border-border px-1.5 py-0.5 text-micro font-semibold text-faint">
                    {k.source}
                  </span>
                )}
                {!editing && (
                  <Button
                    onClick={() => {
                      setEditKey(k.key);
                      setValue('');
                      setMsg(null);
                      setPendingClear(null);
                    }}
                    disabled={k.can_store === false}
                    title={k.can_store === false ? (storeHint ?? undefined) : undefined}
                  >
                    {k.isSet ? 'Replace' : `Set the ${valueNoun(k.key)}`}
                  </Button>
                )}
                {!editing && k.isSet && pendingClear === k.key && (
                  <>
                    <Button variant="danger"
                      onClick={() => {
                        void clear(k.key);
                      }}
                      disabled={busy}
                    >
                      Confirm clear
                    </Button>
                    <Button variant="quiet"
                      onClick={() => setPendingClear(null)}
                      disabled={busy}
                    >
                      Cancel
                    </Button>
                  </>
                )}
                {!editing && k.isSet && pendingClear !== k.key && (
                  <Button variant="danger"
                    onClick={() => setPendingClear(k.key)}
                    disabled={busy}
                  >
                    Clear
                  </Button>
                )}
              </div>
              {editing && (
                <div className="mt-2.5 flex flex-wrap items-center gap-2">
                  <input
                    type="password"
                    autoComplete="new-password"
                    value={value}
                    onChange={(e) => setValue(e.target.value)}
                    placeholder={`Paste the ${valueNoun(k.key)} here`}
                    className="w-[260px] rounded-control border border-border-input bg-bg px-3 py-1.5 font-mono text-body text-text outline-none focus:border-accent"
                  />
                  <Button variant="primary"
                    onClick={() => {
                      void save(k.key);
                    }}
                    disabled={busy || !value.trim()}
                  >
                    {busy ? 'Saving' : 'Save'}
                  </Button>
                  <Button variant="quiet"
                    onClick={cancel}
                  >
                    Cancel
                  </Button>
                </div>
              )}
              {m && (
                <div className="mt-1.5 text-meta" style={{ color: m.ok ? 'rgb(var(--success))' : 'rgb(var(--danger))' }}>
                  {m.text}
                </div>
              )}
            </div>
          );
        })}
      </div>
      </>
      )}
    </div>
  );
}
