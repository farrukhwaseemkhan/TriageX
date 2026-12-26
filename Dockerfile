# syntax=docker/dockerfile:1

FROM node:24-alpine AS builder
WORKDIR /app

COPY package.json package-lock.json ./
RUN npm ci

COPY tsconfig.json vite.config.ts index.html server.ts firebase-blueprint.json firebase-applet-config.json ./
COPY src ./src
COPY server ./server
COPY public ./public

RUN npm run lint && npm run build

FROM node:24-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000
ENV CIMS_DATA_DIR=/app/data
ENV CIMS_EVIDENCE_DIR=/app/storage/evidence
ENV ENABLE_DEMO_OUTBOX=false

# Install production runtime dependencies only (tsx is in dependencies)
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

# Copy built frontend and server source
COPY --from=builder /app/dist ./dist
COPY --from=builder /app/server.ts ./server.ts
COPY --from=builder /app/server ./server
COPY --from=builder /app/src/shared ./src/shared
COPY --from=builder /app/firebase-applet-config.json ./firebase-applet-config.json

# Ensure persistent volume mount points exist and are owned by non-root user
RUN mkdir -p /app/data/avatars /app/data/backups /app/storage/evidence && chown -R node:node /app

VOLUME ["/app/data", "/app/storage/evidence"]

USER node
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD wget -qO- http://127.0.0.1:${PORT}/api/health | grep -q '"status":"ok"' || exit 1

CMD ["npm", "start"]
