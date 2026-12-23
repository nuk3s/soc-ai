/**
 * The last error of this tab, for "Copy test report" in the Help menu.
 *
 * api.ts notes each failed call here, and the error boundary notes a page
 * that stopped. The record has no field for the text of a message, because
 * that text can hold an address, a host name or a user name. The path stays
 * in the memory of the tab. The report states only its route pattern.
 */
export type LastError =
  | {
      type: 'request';
      method: string;
      /** The path of the call below /api/v1, with its query. */
      path: string;
      /** The HTTP status. Null when no answer came. */
      status: number | null;
      /** The error code of the API, or the class of a call with no answer. */
      code?: string;
      at: Date;
    }
  | { type: 'page'; name: string; at: Date };

let last: LastError | null = null;

export function noteFailedCall(method: string | undefined, path: string, status: number | null, code?: string): void {
  last = { type: 'request', method: method ?? 'GET', path, status, code, at: new Date() };
}

export function notePageError(error: Error): void {
  last = { type: 'page', name: error.name, at: new Date() };
}

export function lastError(): LastError | null {
  return last;
}

/** For the tests: a new tab has no last error. */
export function clearLastError(): void {
  last = null;
}
