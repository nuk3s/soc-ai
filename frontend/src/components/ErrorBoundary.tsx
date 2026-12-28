import { AlertTriangle } from 'lucide-react';
import { Component, useState } from 'react';
import type { ErrorInfo, ReactNode } from 'react';
import { notePageError } from '../lib/lastError';
import { Button } from './ui/Button';
import { pageFrame } from './ui/PageFrame';
import { PageHeader } from './ui/PageHeader';

interface Props {
  children: ReactNode;
}

interface State {
  error: Error | null;
  componentStack: string | null;
}

/** The plain words of the crash card. The technical text folds behind
 *  "Details" (outside review 2, A2). */
export const CRASH_HEADING = 'This page could not load';
export const CRASH_SENTENCE = 'An error stopped the console when it showed this page.';
export const CRASH_NEXT = 'Go back to Needs you, or reload the page.';
export const CRASH_RELOAD_NOTE = 'A reload helps after an upgrade of soc-ai.';
export const CRASH_HOME_LINK = 'Go to Needs you';

/** The words of a part of the console that did not load (lib/lazyWithReload). */
export const PART_SENTENCE = 'The console could not load this part. soc-ai does not answer, is busy or has a new version.';
/** The words of a whole page that did not load. soc-ai can also be busy or
 *  have a new version, so the heading claims no outage (term T-42). */
export const PAGE_HEADING = 'This page did not load';
export const PAGE_SENTENCE = 'soc-ai does not answer, is busy or has a new version.';
export const PART_LOAD = 'Load the page again';
/** After a press that found no server: the console stays on the screen. */
export const PART_NO_ANSWER = 'soc-ai did not answer. Try again in a minute.';

/** The press of "Load the page again". `noAnswer` is true after a press that
 *  found no server. `onLoad` gives false when soc-ai did not answer and the
 *  page stays. */
function useLoadPress(onLoad: () => Promise<boolean>): { noAnswer: boolean; press: () => void } {
  const [noAnswer, setNoAnswer] = useState(false);
  const press = () => {
    setNoAnswer(false);
    void onLoad().then((went) => setNoAnswer(!went));
  };
  return { noAnswer, press };
}

/** The state of a whole page that did not load, in the frame of "No page at
 *  this address". The line of PartNotLoaded on an empty page had no heading,
 *  and its button stood between two sentences (dogfood 2026-12-25, SS-18). */
export function PageNotLoaded({ onLoad }: { onLoad: () => Promise<boolean> }) {
  const { noAnswer, press } = useLoadPress(onLoad);
  return (
    <div role="alert" data-testid="page-not-loaded" className={pageFrame('list')}>
      <PageHeader title={PAGE_HEADING} sentence={PAGE_SENTENCE} />
      <Button onClick={press}>{PART_LOAD}</Button>
      {noAnswer && <p className="mt-3 text-body text-text-2">{PART_NO_ANSWER}</p>}
    </div>
  );
}

/** The state of a part that did not load, in the place of that part: a graph,
 *  a text or the banner of the demo. One line that wraps, because the
 *  banner is 36 px high. `children` is the text that the part had to show.
 *  A screen has PageNotLoaded. */
export function PartNotLoaded({ onLoad, children }: { onLoad: () => Promise<boolean>; children?: ReactNode }) {
  const { noAnswer, press } = useLoadPress(onLoad);
  return (
    <>
      {children && <span className="whitespace-pre-wrap">{children}</span>}
      <span
        role="alert"
        data-testid="part-not-loaded"
        className="flex flex-wrap items-center justify-center gap-2 p-1 text-center text-body text-text-2"
      >
        {PART_SENTENCE}
        <Button onClick={press}>{PART_LOAD}</Button>
        {noAnswer && <span>{PART_NO_ANSWER}</span>}
      </span>
    </>
  );
}

/**
 * Last-resort render boundary. Without one, ANY render/lazy-import error
 * unmounts the entire React tree — a blank page until a hard refresh (bitten
 * for real by a deploy invalidating chunks under an open tab). One instance
 * wraps each Suspense boundary's children so a crashing route shows a card in
 * place while the shell (sidebar/topbar) stays mounted.
 *
 * The card states the failure in plain words and gives two ways out. Reload
 * fixes a dead chunk after a deploy. A data error fails again on a reload, so
 * the card also links to Needs you. The link is a full page load: it clears a
 * stale chunk too, and the boundary above the routes is not keyed by the
 * route. The error text, the route and the component stack fold behind
 * "Details" for the operator who reports the fault.
 */
export class ErrorBoundary extends Component<Props, State> {
  state: State = { error: null, componentStack: null };

  static getDerivedStateFromError(error: Error): Partial<State> {
    return { error };
  }

  componentDidCatch(error: Error, info: ErrorInfo): void {
    notePageError(error);
    this.setState({ componentStack: info.componentStack ?? null });
  }

  render(): ReactNode {
    const { error, componentStack } = this.state;
    if (!error) return this.props.children;
    const home = `${import.meta.env.BASE_URL}needs-you`;
    const details = [
      `Page: ${window.location.pathname}`,
      `${error.name}: ${error.message}`,
      componentStack ? componentStack.trim() : '',
    ]
      .filter(Boolean)
      .join('\n');
    return (
      <div className="flex min-h-[50vh] items-center justify-center px-4">
        <div
          data-testid="route-error"
          role="alert"
          className="flex max-w-[520px] flex-col items-center gap-2 rounded-panel border border-[rgba(240,68,56,.3)] bg-[rgba(240,68,56,.05)] px-6 py-8 text-center"
        >
          <span className="text-danger">
            <AlertTriangle size={20} />
          </span>
          <div className="text-body font-semibold text-text">{CRASH_HEADING}</div>
          <p className="text-body text-text-2">
            {CRASH_SENTENCE} {CRASH_NEXT}
          </p>
          <p className="text-meta text-faint">{CRASH_RELOAD_NOTE}</p>
          <div className="mt-1 flex items-center gap-3">
            <a
              data-testid="route-error-home"
              href={home}
              className="rounded-control border border-border-strong bg-surface-3 px-3 py-1.5 text-meta font-semibold text-text hover:border-accent"
            >
              {CRASH_HOME_LINK}
            </a>
            <button
              onClick={() => window.location.reload()}
              className="rounded-control border border-border-strong bg-surface-3 px-3 py-1.5 text-meta font-semibold text-text hover:border-accent"
            >
              Reload
            </button>
          </div>
          <details data-testid="route-error-details" className="mt-2 w-full text-left text-meta text-faint">
            <summary className="cursor-pointer text-center">Details</summary>
            <pre className="mt-2 max-h-48 overflow-auto whitespace-pre-wrap break-words font-mono text-micro">
              {details}
            </pre>
          </details>
        </div>
      </div>
    );
  }
}
