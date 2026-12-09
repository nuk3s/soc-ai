import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { BrowserRouter } from 'react-router-dom';
import { App } from './App';
import { ShellProvider } from './shell/ShellContext';
import './index.css';

// Served under /app, so the router shares that basename (BASE_URL is '/app/').
const basename = import.meta.env.BASE_URL.replace(/\/$/, '');

// React Router 7 wraps each location update in React.startTransition by
// default. The console was built on the synchronous updates of React Router 6:
// a page writes its implied search params in an effect that reads the current
// location, and the scroll restore of a list reads the list as Back shows it.
// `useTransitions={false}` keeps the updates synchronous. src/test/setup.ts
// gives every MemoryRouter of the tests the same setting.
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <BrowserRouter basename={basename} useTransitions={false}>
      <ShellProvider>
        <App />
      </ShellProvider>
    </BrowserRouter>
  </StrictMode>
);
