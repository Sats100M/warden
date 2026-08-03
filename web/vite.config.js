import { defineConfig } from 'vite'

export default defineConfig({
  // Relative base so the build works from a GitHub Pages project subpath
  // (user.github.io/warden/) as well as from a domain root.
  base: './',
  server: { port: 5173, open: false },
  build: {
    outDir: 'dist',
    assetsInlineLimit: 4096,
    cssCodeSplit: false,
  },
})
