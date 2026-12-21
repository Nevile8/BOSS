import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

// En desarrollo, /api se envía al backend (FastAPI en el puerto 8000).
export default defineConfig({
  plugins: [react()],
  server: {
    port: 5173,
    proxy: { '/api': { target: process.env.BOSS_API_URL ?? 'http://localhost:8000', changeOrigin: false } },
  },
})
