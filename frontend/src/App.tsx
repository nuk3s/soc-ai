import { Suspense, useEffect, useState, type ComponentType } from 'react';
import { Navigate, Route, Routes, useLocation, useParams } from 'react-router-dom';
import { ErrorBoundary } from './components/ErrorBoundary';
import { RouteFallback } from './components/States';
import { ButtonLink } from './components/ui/Button';
import { pageFrame } from './components/ui/PageFrame';
import { PageHeader } from './components/ui/PageHeader';
import { getMe } from './lib/api';
import { useConsoleTimeZone } from './lib/clock';
import { lazyWithReload, PageFailed } from './lib/lazyWithReload';
import { AppShell } from './shell/AppShell';

// Route screens are code-split: each loads on first navigation (chunked by
// Vite), keeping the entry bundle to the shell + router. Screens use named
// exports, hence the `.then` shims. The shared Suspense fallback lives in
// AppShell (around the Outlet) so the shell stays mounted during loads; the
// boundary here covers the routes outside the shell (login).
// lazyWithReload (not bare lazy): a deploy replaces the hashed chunks, so an
// open tab's first navigation to a stale filename 404s — the wrapper reloads
// once to pick up the fresh build, and only a repeat failure shows the page form
// of a failed load (PageFailed).
const lazyScreen = (importer: () => Promise<{ default: ComponentType }>) => lazyWithReload(importer, PageFailed);
const Alerts = lazyScreen(() => import('./screens/Alerts').then((m) => ({ default: m.Alerts })));
const Backtest = lazyScreen(() => import('./screens/Backtest').then((m) => ({ default: m.Backtest })));
const CampaignDetail = lazyScreen(() => import('./screens/CampaignDetail').then((m) => ({ default: m.CampaignDetail })));
const Campaigns = lazyScreen(() => import('./screens/Campaigns').then((m) => ({ default: m.Campaigns })));
const NeedsYou = lazyScreen(() => import('./screens/NeedsYou').then((m) => ({ default: m.NeedsYou })));
const Config = lazyScreen(() => import('./screens/Config').then((m) => ({ default: m.Config })));
const Entity = lazyScreen(() => import('./screens/Entity').then((m) => ({ default: m.Entity })));
const HostDetail = lazyScreen(() => import('./screens/HostDetail').then((m) => ({ default: m.HostDetail })));
const Hosts = lazyScreen(() => import('./screens/Hosts').then((m) => ({ default: m.Hosts })));
const HuntDetail = lazyScreen(() => import('./screens/HuntDetail').then((m) => ({ default: m.HuntDetail })));
const Hunts = lazyScreen(() => import('./screens/Hunts').then((m) => ({ default: m.Hunts })));
const Investigations = lazyScreen(() => import('./screens/Investigations').then((m) => ({ default: m.Investigations })));
const InvestigationPage = lazyScreen(() => import('./screens/InvestigationPage').then((m) => ({ default: m.InvestigationPage })));
const LeadDetail = lazyScreen(() => import('./screens/LeadDetail').then((m) => ({ default: m.LeadDetail })));
const Login = lazyScreen(() => import('./screens/Login').then((m) => ({ default: m.Login })));
const Notifications = lazyScreen(() => import('./screens/Notifications').then((m) => ({ default: m.Notifications })));
const Operate = lazyScreen(() => import('./screens/Operate').then((m) => ({ default: m.Operate })));
const Runbooks = lazyScreen(() => import('./screens/Runbooks').then((m) => ({ default: m.Runbooks })));
const RuleDecision = lazyScreen(() => import('./screens/RuleDecision').then((m) => ({ default: m.RuleDecision })));

/**
 * The /entity/:value route.
 *
 * The route used to send every private address to the host page before
 * anything was read. An address an investigation named that no machine holds
 * then opened "the network sweep has never seen this address", and the
 * investigations that named it were one more click away (dogfood 2026-10-06,
 * S2). The entity page now asks which machine holds the value: a machine
 * opens its page, and any other value stays on the entity page.
 *
 * The key is keyed on the value, so a link to a second entity remounts the
 * page with no state left over from the first.
 */
function EntityRoute() {
  const { value = '' } = useParams();
  return <Entity key={value} />;
}

/**
 * An address that is no page. It redirected to the home page and said
 * nothing, so a mistyped or stale link read as a link to the home page
 * (dogfood 2026-10-06). The page says so, names the address and offers the
 * home page. It renders inside the shell, so the sidebar and the search stay.
 *
 * It stands in the frame of a list page with a PageHeader, so its title
 * stands at the y and the x of every other page title. It had no title and
 * a centered card (review 2026-12-06, round 4, shell-w13).
 */
function UnknownRoute() {
  const { pathname } = useLocation();
  return (
    <div data-testid="unknown-route" className={pageFrame('list')}>
      <PageHeader
        title="No page at this address"
        sentence={
          <>
            The console has no page at <span className="font-mono text-text-2">{pathname}</span>. The link is
            wrong or out of date.
          </>
        }
      />
      <ButtonLink to={HOME_PAGE}>Open Needs you</ButtonLink>
    </div>
  );
}

/**
 * The home page of the console: the queue. The console opened on a Dashboard
 * that said no threat waited while 18 true positives waited in the queue
 * (usability study 2026-11-22, A1, A8 and B2). The owner accepted the queue
 * as the home page on 2026-11-22.
 */
export const HOME_PAGE = '/needs-you';

/**
 * The bare root. With auth on, `/me` is a 401 and the login screen is the
 * right place to land. With auth off (the lab default) `/me` answers with
 * the anonymous admin, and sending that reader to a login form they cannot
 * use is a dead end: the first thing the range tester saw was a password
 * prompt on an instance that has no passwords.
 */
function RootRoute() {
  const [to, setTo] = useState<string | null>(null);
  useEffect(() => {
    let live = true;
    getMe().then(
      () => live && setTo(HOME_PAGE),
      () => live && setTo('/login'),
    );
    return () => {
      live = false;
    };
  }, []);
  if (to === null) return <RouteFallback />;
  return <Navigate to={to} replace />;
}

export function App() {
  // The local zone of the console (round 4, C4). A change of the second
  // clock renders the routes again, so each tooltip that a page builds with
  // timeTitle or localTitle states the new zone with no reload. A route
  // keeps its state: only its elements are new.
  useConsoleTimeZone();
  return (
    <Suspense fallback={<RouteFallback />}>
      {/* Boundary above the routes: a crash in Login (or any route render)
          shows the error card instead of unmounting the whole tree. In-shell
          routes are additionally covered by the boundary around the Outlet in
          AppShell, which catches first and keeps the shell mounted. */}
      <ErrorBoundary>
        <Routes>
          <Route path="/login" element={<Login />} />
          <Route element={<AppShell />}>
            {/* The Dashboard is gone. A stored link opens the home page. Its
                charts are on Alerts, and its operator panels are on Status. */}
            <Route path="/dashboard" element={<Navigate to={HOME_PAGE} replace />} />
            <Route path="/alerts" element={<Alerts />} />
            <Route path="/investigations" element={<Investigations />} />
            <Route path="/investigation/:id" element={<InvestigationPage />} />
            <Route path="/notifications" element={<Notifications />} />
            <Route path="/needs-you" element={<NeedsYou />} />
            <Route path="/needs-you/rule/:ruleKey" element={<RuleDecision />} />
            <Route path="/hunts" element={<Hunts />} />
            <Route path="/hunts/:id" element={<HuntDetail />} />
            <Route path="/leads/:id" element={<LeadDetail />} />
            <Route path="/campaigns" element={<Campaigns />} />
            <Route path="/campaigns/:id" element={<CampaignDetail />} />
            <Route path="/entity/:value" element={<EntityRoute />} />
            <Route path="/hosts" element={<Hosts />} />
            <Route path="/hosts/:key" element={<HostDetail />} />
            <Route path="/operate" element={<Operate />} />
            <Route path="/backtest" element={<Backtest />} />
            <Route path="/runbooks" element={<Runbooks />} />
            <Route path="/config" element={<Config />} />
            <Route path="*" element={<UnknownRoute />} />
          </Route>
          <Route path="/" element={<RootRoute />} />
        </Routes>
      </ErrorBoundary>
    </Suspense>
  );
}
