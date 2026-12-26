import cookieParser from 'cookie-parser';
import crypto from 'node:crypto';
import dotenv from 'dotenv';
import express, { type Express, type NextFunction, type Request, type Response } from 'express';
import fs from 'node:fs';
import path from 'node:path';
import zlib from 'node:zlib';
import { createServer as createViteServer } from 'vite';
import { closeDatabase, getDatabaseHealthSummary } from './server/db.ts';
import { defaultGeminiGateway } from './server/gemini.ts';
import { createApiRouter } from './server/routes.ts';
import { EnvironmentConfigValidator } from './server/services/AppServices.ts';

dotenv.config();

/**
 * OOP HTTP server host for TriageX (Signal in. Containment out.).
 * Configures hardened security headers, removes technology fingerprints,
 * mounts API routes, and serves the React application cleanly.
 */
export class CimsHttpServer {
  private readonly app: Express;
  private readonly port: number;
  private readonly envValidator: EnvironmentConfigValidator;

  constructor(port = 3000) {
    this.app = express();
    this.port = port;
    this.envValidator = new EnvironmentConfigValidator();
    this.configureSecurity();
    this.configureMiddleware();
    this.configureRoutes();
    this.configureErrorHandler();
  }

  private configureSecurity(): void {
    // Hide technology fingerprint header
    this.app.disable('x-powered-by');

    // Unit 12: Trust proxy headers ONLY when explicitly configured via TRUST_PROXY env var
    const rawTrustProxy = (process.env.TRUST_PROXY ?? '').trim();
    if (rawTrustProxy) {
      if (rawTrustProxy === 'true') {
        this.app.set('trust proxy', true);
      } else if (/^\d+$/.test(rawTrustProxy)) {
        this.app.set('trust proxy', Number(rawTrustProxy));
      } else {
        this.app.set('trust proxy', rawTrustProxy);
      }
    } else {
      this.app.set('trust proxy', false);
    }

    const extraAncestors = (process.env.FRAME_ANCESTORS ?? '').trim();
    const frameAncestors = [
      "'self'",
      'https://aistudio.google.com',
      'https://*.google.com',
      'https://*.googleusercontent.com',
      ...(extraAncestors ? extraAncestors.split(/\s+/).filter(Boolean) : []),
    ].join(' ');

    this.app.use((req: Request, res: Response, next: NextFunction) => {
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
      res.setHeader('Permissions-Policy', 'camera=(), microphone=(self), geolocation=()');
      res.setHeader('Cross-Origin-Opener-Policy', 'same-origin-allow-popups');
      res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');

      if (req.secure || (rawTrustProxy && req.headers['x-forwarded-proto'] === 'https')) {
        res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
      }

      // Unit 12: Frame protection via CSP frame-ancestors (allows AI Studio preview iframe hosts)
      if (process.env.NODE_ENV === 'production') {
        res.setHeader(
          'Content-Security-Policy',
          [
            "default-src 'self'",
            "script-src 'self' https://apis.google.com https://accounts.google.com",
            "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
            "font-src 'self' https://fonts.gstatic.com data:",
            "img-src 'self' data: blob: https://*.googleusercontent.com",
            "connect-src 'self' https://identitytoolkit.googleapis.com https://securetoken.googleapis.com https://firestore.googleapis.com https://accounts.google.com",
            "frame-src https://accounts.google.com https://*.firebaseapp.com",
            `frame-ancestors ${frameAncestors}`,
            "object-src 'none'",
            "base-uri 'self'",
          ].join('; ')
        );
      } else {
        res.setHeader('Content-Security-Policy', `frame-ancestors ${frameAncestors}; object-src 'none'; base-uri 'self'`);
      }
      next();
    });
  }

  private configureMiddleware(): void {
    this.app.use(cookieParser());

    // S13: Block direct probes for secrets, VCS metadata, local DBs, backups, backend source, repo configs, and internal docs before static/SPA fallback.
    this.app.use((req: Request, res: Response, next: NextFunction) => {
      let decodedPath = req.path;
      try {
        decodedPath = decodeURIComponent(req.path);
      } catch {
        return res.status(400).end();
      }
      const lower = decodedPath.toLowerCase().replace(/\/+/g, '/');
      const isProd = process.env.NODE_ENV === 'production';
      const isDevViteBlueprintImport =
        !isProd &&
        lower === '/firebase-blueprint.json' &&
        Object.prototype.hasOwnProperty.call(req.query, 'import');
      const blocked =
        /^\/\.env($|[./_-])/.test(lower) ||
        /^\/\.git($|\/)/.test(lower) ||
        /^\/\.github($|\/)/.test(lower) ||
        /^\/\.aistudio($|\/)/.test(lower) ||
        /^\/\.session_secret($|\/)/.test(lower) ||
        /^\/\.dockerignore$/.test(lower) ||
        /^\/\.gitignore$/.test(lower) ||
        /^\/data($|\/)/.test(lower) ||
        /^\/storage($|\/)/.test(lower) ||
        /^\/backups?($|\/)/.test(lower) ||
        /^\/docs($|\/)/.test(lower) ||
        /^\/server($|\/|\.ts$)/.test(lower) ||
        (isProd && (/^\/src($|\/)/.test(lower) || /^\/@vite($|\/)/.test(lower) || /^\/@fs($|\/)/.test(lower))) ||
        /^\/(package\.json|package-lock\.json|bun\.lockb?|tsconfig\.json|vite\.config\.ts|eslint\.config\.js|dockerfile)$/.test(lower) ||
        (!isDevViteBlueprintImport &&
          /^\/(firestore\.rules(\.test\.ts)?|firebase-blueprint\.json|security_spec\.md|system_study\.md|progress\.md|stack\.md|metadata\.json)$/.test(lower)) ||
        /^\/assets\/aistudio($|\/)/.test(lower) ||
        /\.(db|db-wal|db-shm|sqlite|sqlite3|bak)(\.[a-z0-9_-]+)?$/.test(lower);
      if (blocked) {
        return res.status(404).end();
      }
      next();
    });

    // S14: Serve robots.txt without exposing administrative paths.
    this.app.get('/robots.txt', (_req: Request, res: Response) => {
      res.type('text/plain').send('User-agent: *\nDisallow: /api/\n');
    });

    // X4: Serve favicon.ico using our TriageX shield PNG emblem instead of falling through to the SPA HTML page.
    this.app.get('/favicon.ico', (_req: Request, res: Response) => {
      const distPng = path.resolve(process.cwd(), 'dist', 'favicon.png');
      const publicPng = path.resolve(process.cwd(), 'public', 'favicon.png');
      const target = fs.existsSync(distPng) ? distPng : publicPng;
      if (fs.existsSync(target)) {
        res.setHeader('Cache-Control', 'public, max-age=86400');
        return res.type('image/png').sendFile(target);
      }
      const fallbackSvg = path.resolve(process.cwd(), 'public', 'favicon.svg');
      if (fs.existsSync(fallbackSvg)) {
        res.setHeader('Cache-Control', 'public, max-age=86400');
        return res.type('image/svg+xml').sendFile(fallbackSvg);
      }
      return res.status(204).end();
    });

    // CF8: Ensure API responses are never cached by shared proxies/CDNs (prevents cross-user leaks).
    this.app.use('/api', (_req: Request, res: Response, next: NextFunction) => {
      res.setHeader('Cache-Control', 'private, no-store');
      res.setHeader('Pragma', 'no-cache');
      next();
    });

    // S15 & S16: Keep default JSON body limit tight (1mb), allow 15mb only on upload routes, and capture rawBody on webhooks.
    const rawBodyCapture = (req: Request & { rawBody?: string }, _res: Response, buf: Buffer) => {
      if (buf && buf.length > 0) {
        req.rawBody = buf.toString('utf8');
      }
    };
    const ingestJsonParser = express.json({ limit: '128kb', verify: rawBodyCapture });
    const uploadJsonParser = express.json({ limit: '15mb' });
    const defaultJsonParser = express.json({ limit: '1mb' });

    this.app.use((req: Request, res: Response, next: NextFunction) => {
      if (req.path.startsWith('/api/v1/ingest/')) {
        return ingestJsonParser(req, res, next);
      }
      if (/\/(evidence|avatar|avatars)(\/|$)/.test(req.path)) {
        return uploadJsonParser(req, res, next);
      }
      return defaultJsonParser(req, res, next);
    });

    // Unit 11: Lightweight gzip response compression for JSON API payloads >= 1KB
    this.app.use('/api', (req: Request, res: Response, next: NextFunction) => {
      const acceptEncoding = String(req.headers['accept-encoding'] ?? '');
      if (!acceptEncoding.includes('gzip') || req.method === 'HEAD') {
        return next();
      }
      const origJson = res.json.bind(res);
      res.json = ((body: unknown) => {
        if (res.headersSent) return origJson(body);
        const raw = Buffer.from(JSON.stringify(body), 'utf8');
        if (raw.length < 1024) {
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          return res.send(raw);
        }
        zlib.gzip(raw, (err, compressed) => {
          if (err || res.headersSent) {
            if (!res.headersSent) {
              res.setHeader('Content-Type', 'application/json; charset=utf-8');
              res.send(raw);
            }
            return;
          }
          res.setHeader('Content-Type', 'application/json; charset=utf-8');
          res.setHeader('Content-Encoding', 'gzip');
          res.setHeader('Vary', 'Accept-Encoding');
          res.setHeader('Content-Length', String(compressed.length));
          res.end(compressed);
        });
        return res;
      }) as typeof res.json;
      next();
    });
  }

  private configureRoutes(): void {
    // Public health check exposes only operational readiness (no internal model names or secrets)
    this.app.get('/api/health', (_req: Request, res: Response) => {
      try {
        const dbHealth = getDatabaseHealthSummary();
        const assistant = defaultGeminiGateway.getPublicStatus();
        return res.json({
          status: 'ok',
          db: dbHealth.ok ? 'connected' : 'unavailable',
          tables: dbHealth.tableCount,
          assistant: {
            available: assistant.available,
            state: assistant.circuitState,
          },
          time: new Date().toISOString(),
        });
      } catch {
        return res.status(503).json({
          status: 'degraded',
          db: 'unavailable',
          time: new Date().toISOString(),
        });
      }
    });

    this.app.use('/api', createApiRouter());

    // Return JSON 404 for unknown API routes instead of falling through to the SPA HTML page
    this.app.use('/api', (_req: Request, res: Response) => {
      return res.status(404).json({ error: 'API endpoint not found.' });
    });
  }

  private configureErrorHandler(): void {
    // Safe plain-language errors with reference IDs; preserve 4xx body parser statuses and never leak stack traces
    this.app.use((err: Error & { status?: number; statusCode?: number; type?: string }, _req: Request, res: Response, _next: NextFunction) => {
      const status = Number(err.status ?? err.statusCode ?? 0);
      if (err.type === 'entity.parse.failed' || (err instanceof SyntaxError && status === 400)) {
        return res.status(400).json({ error: 'Invalid JSON request body.' });
      }
      if (err.type === 'entity.too.large' || status === 413) {
        return res.status(413).json({ error: 'Request payload is too large.' });
      }
      if (status >= 400 && status < 500) {
        return res.status(status).json({ error: 'Invalid request.' });
      }
      const refId = crypto.randomBytes(4).toString('hex').toUpperCase();
      console.error(`[CIMS Error ref=${refId}]`, err.message);
      return res.status(500).json({
        error: 'Something went wrong. Please try again.',
        referenceId: refId,
      });
    });
  }

  private async attachFrontend(): Promise<void> {
    if (process.env.NODE_ENV !== 'production') {
      const vite = await createViteServer({
        server: { middlewareMode: true },
        appType: 'spa',
      });
      this.app.use(vite.middlewares);
    } else {
      const distDir = path.resolve(process.cwd(), 'dist');
      const compressibleExt = new Set(['.js', '.mjs', '.css', '.svg', '.json', '.txt', '.html', '.xml']);

      // X3 / T3: Pre-compress & cache hashed build artifacts safely without adding new dependencies.
      this.app.use((req: Request, res: Response, next: NextFunction) => {
        if (req.method !== 'GET' && req.method !== 'HEAD') return next();
        if (req.path.startsWith('/api/')) return next();
        let relPath = req.path;
        try {
          relPath = decodeURIComponent(req.path);
        } catch {
          return res.status(400).end();
        }
        if (relPath === '/' || relPath === '/index.html') return next();

        const resolved = path.resolve(distDir, '.' + relPath);
        if (!resolved.startsWith(distDir + path.sep)) return next();
        if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) return next();

        const ext = path.extname(resolved).toLowerCase();
        const isHashedAsset = relPath.startsWith('/assets/') && /-[A-Za-z0-9_-]{6,}\.[a-z0-9]+$/i.test(relPath);
        if (isHashedAsset) {
          res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
        } else if (ext === '.html') {
          res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
        } else {
          res.setHeader('Cache-Control', 'public, max-age=86400');
        }

        const acceptEncoding = String(req.headers['accept-encoding'] ?? '');
        if (!compressibleExt.has(ext) || !acceptEncoding.includes('gzip') || req.method === 'HEAD') {
          return res.sendFile(resolved);
        }

        const raw = fs.readFileSync(resolved);
        if (raw.length < 1024) {
          return res.type(ext).send(raw);
        }
        zlib.gzip(raw, (err, compressed) => {
          if (err || res.headersSent) {
            if (!res.headersSent) res.sendFile(resolved);
            return;
          }
          res.type(ext);
          res.setHeader('Content-Encoding', 'gzip');
          res.setHeader('Vary', 'Accept-Encoding');
          res.setHeader('Content-Length', String(compressed.length));
          res.end(compressed);
        });
      });

      this.app.use(
        express.static(distDir, {
          index: false,
          maxAge: '1d',
          setHeaders: (res, filePath) => {
            if (filePath.endsWith('.html')) {
              res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
            }
          },
        })
      );

      this.app.get('*', (_req: Request, res: Response) => {
        const indexHtml = path.join(distDir, 'index.html');
        if (fs.existsSync(indexHtml)) {
          res.setHeader('Cache-Control', 'no-cache, no-store, must-revalidate');
          res.setHeader('Pragma', 'no-cache');
          res.sendFile(indexHtml);
        } else {
          res.status(404).send('Not found.');
        }
      });
    }
  }

  public async start(): Promise<void> {
    const envReport = this.envValidator.validate();
    if (envReport.errors.length > 0) {
      for (const errMsg of envReport.errors) {
        console.error('[TriageX Config Error]', errMsg);
      }
      console.error('Refusing to start in production mode until required environment variables are configured.');
      process.exit(1);
    }
    for (const warning of envReport.warnings) {
      console.warn('[CIMS Startup Warning]', warning);
    }
    await this.attachFrontend();
    const httpServer = this.app.listen(this.port, '0.0.0.0', () => {
      console.log(`TriageX server listening on http://0.0.0.0:${this.port} (${envReport.nodeEnv})`);
    });

    const shutdown = (signal: string) => {
      console.log(`Received ${signal}; flushing database and shutting down.`);
      httpServer.close(() => {
        closeDatabase();
        process.exit(0);
      });
      setTimeout(() => {
        closeDatabase();
        process.exit(0);
      }, 3000).unref();
    };
    process.once('SIGTERM', () => shutdown('SIGTERM'));
    process.once('SIGINT', () => shutdown('SIGINT'));
  }
}

const rawPort = Number(process.env.PORT ?? process.env.CIMS_PORT ?? 3000);
const resolvedPort = Number.isInteger(rawPort) && rawPort > 0 && rawPort <= 65535 ? rawPort : 3000;
const server = new CimsHttpServer(resolvedPort);
void server.start();
