export default {
  server: {
    host: '127.0.0.1', port: 5174, strictPort: true,
    headers: { 'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'" },
    proxy: { '/api': 'http://127.0.0.1:18001', '/ws': { target: 'ws://127.0.0.1:18001', ws: true } },
  },
};
