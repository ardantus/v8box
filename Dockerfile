FROM node:24.24.0-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git openssh-client ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --no-audit --no-fund --ignore-scripts
COPY scripts/container-entrypoint.sh /usr/local/bin/v8box-entrypoint
RUN chmod 755 /usr/local/bin/v8box-entrypoint && sha256sum package-lock.json | cut -d ' ' -f1 > node_modules/.v8box-lock
EXPOSE 8000
ENTRYPOINT ["/usr/local/bin/v8box-entrypoint"]
CMD ["npm", "start"]
