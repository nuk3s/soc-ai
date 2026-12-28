import { useEffect, useState } from 'react';
import { Bell } from 'lucide-react';
import { HelpText } from '../components/HelpText';
import { CollapseChevron } from '../components/Panel';
import {
  clearNotifyWebhook,
  getNotifyWebhook,
  saveNotifyWebhook,
  testNotifyWebhook,
} from '../lib/api';
import type { NotifyWebhookStatus } from '../lib/api';
import { Button } from '../components/ui/Button';

/**
 * Notifications — the outbound-webhook secret + a "Send test" validation.
 *
 * The master toggle, per-trigger toggles, format select, and TP threshold are
 * ordinary settings rendered in the "Notifications" settings section. The text
 * links to it. This panel owns the WEBHOOK URL (a write-only, Fernet-encrypted secret)
 * and the Test button.
 *
 * EGRESS: everything here is inert until the operator both sets a webhook URL AND
 * flips the master toggle on. The Test button is the one deliberate exception — it
 * sends a canned, synthetic event (no internal data) so the destination can be
 * validated BEFORE routing is enabled. It requires a URL but not the master
 * toggle.
 */
export function NotificationsPanel({
  collapsed = false,
  onToggleCollapse,
}: {
  collapsed?: boolean;
  onToggleCollapse?: () => void;
} = {}) {
  const [status, setStatus] = useState<NotifyWebhookStatus | null>(null);
  const [editing, setEditing] = useState(false);
  const [value, setValue] = useState('');
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<{ text: string; ok: boolean } | null>(null);
  const [testResult, setTestResult] = useState<{ ok: boolean; detail: string } | null>(null);
  const [testing, setTesting] = useState(false);
  const [reload, setReload] = useState(0);
  // Arms an inline two-step confirm for Clear (matches every other destructive
  // action in the app) — the URL cannot be read back, so a mis-click beside
  // Replace would silently stop every notification until it is re-entered.
  const [pendingClear, setPendingClear] = useState(false);

  useEffect(() => {
    let active = true;
    getNotifyWebhook()
      .then((r) => {
        if (active) setStatus(r);
      })
      .catch(() => {
        if (active) setStatus(null);
      });
    return () => {
      active = false;
    };
  }, [reload]);

  const cancel = () => {
    setEditing(false);
    setValue('');
    setPendingClear(false);
  };

  const save = async () => {
    if (!value.trim()) return;
    setBusy(true);
    setMsg(null);
    try {
      await saveNotifyWebhook(value.trim());
      setMsg({ text: 'soc-ai saved the webhook URL. The URL applies live.', ok: true });
      cancel();
      setReload((n) => n + 1);
    } catch (e) {
      setMsg({ text: e instanceof Error ? e.message : 'soc-ai could not save the webhook URL.', ok: false });
    } finally {
      setBusy(false);
    }
  };

  const clear = async () => {
    setBusy(true);
    setMsg(null);
    try {
      await clearNotifyWebhook();
      setMsg({ text: 'soc-ai cleared the webhook URL.', ok: true });
      cancel();
      setTestResult(null);
      setReload((n) => n + 1);
    } catch (e) {
      setMsg({ text: e instanceof Error ? e.message : 'soc-ai could not clear the webhook URL.', ok: false });
    } finally {
      setBusy(false);
      setPendingClear(false);
    }
  };

  const sendTest = async () => {
    setTesting(true);
    setTestResult(null);
    try {
      const r = await testNotifyWebhook();
      setTestResult({ ok: r.ok, detail: r.detail });
    } catch (e) {
      setTestResult({ ok: false, detail: e instanceof Error ? e.message : 'soc-ai could not send the test message.' });
    } finally {
      setTesting(false);
    }
  };

  const isSet = !!status?.isSet;
  // Whether a save can store the URL. Read defensively: a server older than
  // the field sends nothing, and that must not lock the control.
  const store = status as (NotifyWebhookStatus & { can_store?: boolean; store_hint?: string | null }) | null;
  const canStore = store?.can_store !== false;
  const storeHint = canStore ? null : store?.store_hint ?? 'soc-ai cannot store the webhook URL.';

  return (
    <div id="notifications-webhook" className="mb-6 scroll-mt-6">
      <div className="mb-1 flex items-center gap-2">
        <Bell size={14} className="text-faint" />
        <div className="text-lead font-semibold">Notification webhook</div>
        {onToggleCollapse && (
          <CollapseChevron
            collapsed={collapsed}
            onToggle={onToggleCollapse}
            label="Toggle notification webhook"
          />
        )}
      </div>
      {!collapsed && (
        <>
          {/* The Settings page shows one section at a time, so "above" named a
              section the operator could not see (dogfood 2026-10-19, R5-D18).
              HelpText makes each "Settings > <section>" a link. */}
          <div className="mb-3 text-body leading-[1.5] text-dim">
            <HelpText text="This webhook is one of the outbound egress paths in soc-ai. Settings > Egress policy lists this path and its state." />{' '}
            soc-ai stores the URL encrypted, applies it live and never shows it again. soc-ai
            sends nothing until you set this URL <strong>and</strong>{' '}
            <HelpText text={'turn on "Notifications enabled" in Settings > Notifications.'} />
            {/* The button shows only with a URL, so its text does too. */}
            {isSet && (
              <>
                {' '}Use <strong>Send test</strong> to check the destination first. The test sends a
                synthetic message with no internal data. The test does not need "Notifications
                enabled".
              </>
            )}
          </div>
          <div className="overflow-hidden rounded-panel border border-border bg-surface-1">
            <div className="border-b border-border-faint px-4 py-3 last:border-0">
              <div className="flex items-center gap-3">
                <div className="min-w-0 flex-1">
                  <div className="text-body font-medium">Webhook URL</div>
                  <div className="mt-0.5 text-meta leading-[1.4] text-faint">
                    <HelpText text="soc-ai sends notifications to this destination. Pick the generic JSON, Slack or Matrix format in Settings > Notifications." />
                  </div>
                </div>
                <span
                  className="flex-none rounded-chip px-1.5 py-0.5 text-micro font-semibold"
                  style={{
                    background: isSet ? 'rgb(var(--success) / .15)' : 'rgb(var(--dim) / .12)',
                    color: isSet ? 'rgb(var(--success))' : 'rgb(var(--dim))',
                  }}
                >
                  {isSet ? 'Set' : 'Not set'}
                </span>
                {status && status.source !== 'unset' && (
                  <span className="flex-none rounded-chip border border-border px-1.5 py-0.5 text-micro font-semibold text-faint">
                    {status.source}
                  </span>
                )}
                {!editing && (
                  <Button
                    onClick={() => {
                      setEditing(true);
                      setValue('');
                      setMsg(null);
                      setPendingClear(false);
                    }}
                    disabled={!canStore}
                    title={storeHint ?? undefined}
                  >
                    {isSet ? 'Replace' : 'Set the URL'}
                  </Button>
                )}
                {!editing && isSet && pendingClear && (
                  <>
                    <Button variant="danger"
                      onClick={() => {
                        void clear();
                      }}
                      disabled={busy}
                    >
                      Confirm clear
                    </Button>
                    <Button variant="quiet"
                      onClick={() => setPendingClear(false)}
                      disabled={busy}
                    >
                      Cancel
                    </Button>
                  </>
                )}
                {!editing && isSet && !pendingClear && (
                  <Button variant="danger"
                    onClick={() => setPendingClear(true)}
                    disabled={busy}
                  >
                    Clear
                  </Button>
                )}
                {!editing && isSet && (
                  <Button
                    onClick={() => {
                      void sendTest();
                    }}
                    disabled={testing}
                  >
                    {testing ? 'Sending' : 'Send test'}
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
                    placeholder="https://hooks.example.com/your-hook"
                    className="w-[300px] rounded-control border border-border-input bg-bg px-3 py-1.5 font-mono text-body text-text outline-none focus:border-accent"
                  />
                  <Button variant="primary"
                    onClick={() => {
                      void save();
                    }}
                    disabled={busy || !value.trim()}
                  >
                    {busy ? 'Saving' : 'Save'}
                  </Button>
                  <Button variant="quiet"
                    onClick={() => {
                      cancel();
                      setMsg(null);
                    }}
                  >
                    Cancel
                  </Button>
                </div>
              )}
              {storeHint && (
                <div data-testid="webhook-store-hint" className="mt-1.5 text-meta text-warn">
                  {storeHint}
                </div>
              )}
              {msg && (
                <div className="mt-1.5 text-meta" style={{ color: msg.ok ? 'rgb(var(--success))' : 'rgb(var(--danger))' }}>
                  {msg.text}
                </div>
              )}
              {testResult && (
                <div
                  className="mt-1.5 text-meta"
                  style={{ color: testResult.ok ? 'rgb(var(--success))' : 'rgb(var(--danger))' }}
                >
                  {testResult.ok ? '✓ ' : '✗ '}
                  {testResult.detail}
                </div>
              )}
            </div>
          </div>
        </>
      )}
    </div>
  );
}
