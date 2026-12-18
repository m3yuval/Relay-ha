FROM node:22-bookworm-slim

RUN apt-get update \
  && apt-get install -y --no-install-recommends tini ca-certificates \
  && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/relay

COPY app/package.json app/package-lock.json ./
RUN npm ci

COPY app/tsconfig.json ./
COPY app/src ./src
COPY app/scripts ./scripts
RUN npm run build \
  && npm prune --omit=dev \
  && rm -rf src scripts tsconfig.json

COPY app/src/ui/logo.png app/src/ui/favicon.png ./dist/ui/
COPY run.sh /run.sh
RUN chmod +x /run.sh

ENV NODE_ENV=production \
  DATA_DIR=/data \
  PORT=8787 \
  HOST=0.0.0.0

EXPOSE 8787
VOLUME /data

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:8787/healthz').then((r)=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

ENTRYPOINT ["/usr/bin/tini", "--"]
CMD ["/run.sh"]
