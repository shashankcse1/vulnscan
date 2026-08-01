# VulnScan UI

Component-based React team dashboard (Vite). Production build is emitted into
`../vulnscan-server/src/main/resources/static` and served by Spring Boot at `/`.

```bash
npm install
npm run build          # → server static/
npm run dev            # http://localhost:5173 with API proxy to :8080
```

Docker multi-stage builds this module before packaging the server JAR.
