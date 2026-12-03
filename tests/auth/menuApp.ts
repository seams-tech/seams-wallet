import { createElement } from 'react';
import { createRoot } from 'react-dom/client';
import type { MenuResult, SeamsAuth } from '../../packages/auth/src/client/index';
import { SeamsAuthMenu, SeamsAuthProvider } from '../../packages/auth/src/react/index';

// A React app page with the auth menu as a card in the page. The test reads its results.

export function mountMenuApp(auth: SeamsAuth, element: HTMLElement): MenuResult[] {
  const results: MenuResult[] = [];
  createRoot(element).render(
    createElement(
      SeamsAuthProvider,
      { auth },
      createElement(SeamsAuthMenu, {
        intent: 'create',
        className: 'menu-slot',
        onResult: (result) => results.push(result),
      }),
    ),
  );
  return results;
}
