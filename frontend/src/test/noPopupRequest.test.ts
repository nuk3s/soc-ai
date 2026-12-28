import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { expect, it } from 'vitest';

// A click on a link with target="_blank" opens a page in happy-dom, and that
// page loaded its address with a real request. The fetch stub of setup.ts does
// not see it. So the test of the intro card asked for the public docs site.
it('opens a new page and requests nothing', async () => {
  const asked: string[] = [];
  const server = createServer((req, res) => {
    asked.push(req.url ?? '');
    res.end('<p>page</p>');
  });
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done));
  try {
    const { port } = server.address() as AddressInfo;
    const link = document.createElement('a');
    link.href = `http://127.0.0.1:${port}/guide`;
    link.target = '_blank';
    document.body.append(link);
    link.click();
    link.remove();
    // The request of a page that loads reaches the server in a few milliseconds.
    await new Promise((done) => setTimeout(done, 500));
    expect(asked).toEqual([]);
  } finally {
    server.closeAllConnections();
    await new Promise((done) => server.close(done));
  }
});
