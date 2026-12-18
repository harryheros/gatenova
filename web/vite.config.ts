import { writeFileSync } from 'node:fs'
import { defineConfig } from 'vite'
import { svelte } from '@sveltejs/vite-plugin-svelte'

let isDistBuild = false
const keepGitkeep = {
  name: 'keep-gitkeep',
  configResolved(cfg: { command: string; build: { outDir: string } }) {
    isDistBuild = cfg.command === 'build' && cfg.build.outDir === 'dist'
  },
  closeBundle() {
    if (isDistBuild) writeFileSync('dist/.gitkeep', '')
  },
}

export default defineConfig({
  plugins: [svelte(), keepGitkeep],
  base: './',
  build: { target: 'es2022', assetsInlineLimit: 8192, chunkSizeWarningLimit: 600 },
  server: { proxy: { '/api': 'http://127.0.0.1:8080' } },
})
