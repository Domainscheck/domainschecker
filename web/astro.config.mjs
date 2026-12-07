import { defineConfig } from 'astro/config';
import react from '@astrojs/react';
import sitemap from '@astrojs/sitemap';
import tailwindcss from '@tailwindcss/vite';

const BUILD_DATE = new Date().toISOString();

export default defineConfig({
  site: 'https://domainschecker.net',
  output: 'static',
  trailingSlash: 'never',
  integrations: [
    react(),
    sitemap({
      filter: (page) => !page.endsWith('/404') && !page.endsWith('/404/'),
      serialize(item) {
        return {
          ...item,
          lastmod: BUILD_DATE,
        };
      },
    }),
  ],
  vite: {
    plugins: [tailwindcss()],
  },
});
