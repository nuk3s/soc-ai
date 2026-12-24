import { useEffect, useState } from 'react';
import { Button } from '../components/ui/Button';
import { useLocation, useNavigate } from 'react-router-dom';
import { getAuthStatus, login, takePostLoginRedirect } from '../lib/api';
import { announceSignIn } from '../lib/sessionReceipts';
import { loginReasonLine, markSignedIn } from '../lib/loginReason';
import { DemoBanner, useDemoStatus } from '../lib/demo';
import { ScopeMark, Wordmark } from '../components/Logo';
import { PressError } from '../components/PressError';

export function Login() {
  const navigate = useNavigate();
  // Why the page shows: a session that ended, a sign out, or a deep link
  // (dogfood 2026-10-19, H1-D18).
  const reason = loginReasonLine(useLocation().search);
  // Login routes OUTSIDE AppShell, so it carries its own honesty banner —
  // demo mode does not force auth off, and the demo's FIRST screen must
  // already say the results are recorded. /demo-status is open (pre-auth).
  const demo = useDemoStatus() === true;
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [pending, setPending] = useState(false);
  const [error, setError] = useState('');
  // false = this server runs with sign-in off. Every visitor has admin access
  // then, and a full form read as a gate that did not exist (dogfood
  // 2026-10-19, R1-D20). null = not known: the form shows, as before.
  const [authRequired, setAuthRequired] = useState<boolean | null>(null);
  const [formOpen, setFormOpen] = useState(false);
  useEffect(() => {
    let live = true;
    getAuthStatus()
      .then((r) => {
        if (live) setAuthRequired(r.auth_required);
      })
      .catch(() => {
        /* unknown: keep the form */
      });
    return () => {
      live = false;
    };
  }, []);
  const showForm = authRequired !== false || formOpen;
  // The real transport of this page. A browser cannot read the TLS version,
  // so the line names the scheme only. It used to claim "TLS 1.3" with a
  // green dot over plain HTTP (dogfood 2026-10-19, H1-D3).
  const encrypted = typeof window !== 'undefined' && window.location.protocol === 'https:';

  const signIn = async (e: React.FormEvent) => {
    e.preventDefault();
    // The server answered an empty field with "username is empty. Send a
    // value. soc-ai got ''." (dogfood 2026-10-19, H1-D16).
    if (!username.trim()) {
      setError('Enter a username.');
      return;
    }
    if (!password) {
      setError('Enter your password.');
      return;
    }
    setError('');
    setPending(true);
    try {
      const signedIn = await login(username, password);
      // A later 401 then reads as an ended session, not a first visit.
      markSignedIn();
      // The receipts of Needs you belong to the analyst who signed in. The
      // name of the server wins over the typed name, and the other tabs of
      // the browser claim the receipts too.
      announceSignIn(signedIn?.username || username.trim());
      // Where they were headed when the session expired, not where we'd like
      // them to start. A 401 on /app/hosts/198.51.100.5 bounced through here
      // and landed on the home page, throwing away the link the analyst had
      // actually followed — usually one someone else had sent them. `replace`
      // because the login screen is not a place to go Back to.
      navigate(takePostLoginRedirect() ?? '/needs-you', { replace: true });
    } catch (e) {
      // login() already returns a generic message on a real 401 and surfaces
      // the server's hint (e.g. rate-limit) or a network/cert error otherwise.
      setError(e instanceof Error ? e.message : 'The username or the password is wrong.');
    } finally {
      setPending(false);
    }
  };

  const openConsole = (
    <Button
      variant="primary"
      size="md"
      type="button"
      onClick={() => navigate(takePostLoginRedirect() ?? '/needs-you', { replace: true })}
      className="w-full"
    >
      Open the console
    </Button>
  );

  return (
    // One column of the height of the window: the demo banner grows with
    // its text, and the page takes the rest (review G3).
    <div className="flex h-screen flex-col">
      {demo && <DemoBanner />}
      <div
        className="relative flex min-h-0 flex-1 items-center justify-center"
        style={{
          background:
            'radial-gradient(900px 600px at 50% -10%,rgb(var(--accent) / .10),transparent 60%),rgb(var(--bg))',
        }}
      >
        {/* faint grid texture, radial-masked */}
        <div
          className="absolute inset-0"
          style={{
            backgroundImage:
              'linear-gradient(rgb(var(--text) / .022) 1px,transparent 1px),linear-gradient(90deg,rgb(var(--text) / .022) 1px,transparent 1px)',
            backgroundSize: '34px 34px',
            maskImage: 'radial-gradient(circle at 50% 35%,black,transparent 75%)',
            WebkitMaskImage: 'radial-gradient(circle at 50% 35%,black,transparent 75%)',
          }}
        />
        <div className="relative w-[380px] animate-fadeUp-slow">
          <div className="mb-6 flex items-center gap-3">
            <ScopeMark size={34} glow />
            <Wordmark />
          </div>
          <form
            onSubmit={signIn}
            noValidate
            className="rounded-panel border border-border-2 bg-surface-card p-7 shadow-login-card"
          >
            {demo ? (
              // The demo refuses each sign-in, and no visitor is an admin.
              <>
                <h1 className="text-title font-semibold">The demo has no accounts</h1>
                <p className="mb-6 mt-1 text-body text-dim">
                  Each page of the demo opens with no sign-in.
                </p>
                {openConsole}
              </>
            ) : !showForm ? (
              <>
                <h1 className="text-title font-semibold">Sign-in is off</h1>
                <p className="mb-6 mt-1 text-body text-dim">
                  This server runs with authentication off. Every visitor has admin access. Sign in
                  with an account to create an API token or to manage users.
                </p>
                {openConsole}
                <Button size="md" onClick={() => setFormOpen(true)} className="mt-2.5 w-full">
                  Sign in with an account
                </Button>
              </>
            ) : (
            <>
            <h1 className="text-title font-semibold">Sign in to the console</h1>
            <p className="mb-6 mt-1 text-body text-dim">
              AI triage and threat hunting for Security Onion
            </p>

            {reason && (
              <div
                data-testid="login-reason"
                role="status"
                className="mb-4 rounded-control bg-surface-3 px-3 py-2 text-body text-text-2"
              >
                {reason}
              </div>
            )}

            <label className="mb-1.5 block text-meta font-medium text-dim" htmlFor="username">
              Username
            </label>
            <input
              id="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              // The first field takes the focus on load (dogfood 2026-10-19,
              // H1-D19).
              autoFocus
              required
              className="mb-3.5 w-full rounded-control border border-border-input bg-bg px-3 py-2.5 text-body text-text outline-none focus:border-accent"
            />

            <label className="mb-1.5 block text-meta font-medium text-dim" htmlFor="password">
              Password
            </label>
            <input
              id="password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              required
              className="mb-5 w-full rounded-control border border-border-input bg-bg px-3 py-2.5 text-body text-text outline-none focus:border-accent"
            />

            {error && (
              <PressError alert text={error} className="mb-4 rounded-control bg-danger/[0.08] px-3 py-2 text-body text-danger" />
            )}

            <Button
              variant="primary"
              size="md"
              type="submit"
              loading={pending}
              className="w-full"
            >
              Sign in
            </Button>
            </>
            )}

            <div
              data-testid="login-transport"
              className="mt-4 flex items-center gap-2 text-meta text-faint"
            >
              <span aria-hidden className={`h-1.5 w-1.5 rounded-full ${encrypted ? 'bg-success' : 'bg-warn'}`} />
              {encrypted ? 'HTTPS. The connection is encrypted.' : 'HTTP. The connection is not encrypted.'}
            </div>
          </form>
        </div>
      </div>
    </div>
  );
}
