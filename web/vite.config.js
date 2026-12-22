import {defineConfig} from 'vite';

// Keep every asset in its own file: the preview's Content Security Policy does
// not allow data: URLs.
export default defineConfig({build: {assetsInlineLimit: 0}});
