import { sveltekit } from '@sveltejs/kit/vite';
import adapter from '@sveltejs/adapter-static';
import { defineConfig } from 'vite';

// During development, proxy the API and sign-in pages to a local Latchkey.
const target = process.env.LATCHKEY_URL ?? 'http://localhost:9000';

export default defineConfig({
  plugins: [
    sveltekit({
      // Single-page app served under /console/ (same origin as the API).
      adapter: adapter({ fallback: 'index.html' }),
      paths: { base: '/console' }
    })
  ],
  server: { proxy: { '/api': target, '/login': target, '/logout': target, '/account': target, '/static': target } }
});
