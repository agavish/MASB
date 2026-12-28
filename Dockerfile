FROM node:22-alpine

WORKDIR /app

# Install production runtime dependencies only (hono)
COPY package.json package-lock.json ./
RUN npm ci --omit=dev

# Copy application source & compiled threat-intel rulepack
COPY src ./src
COPY dist ./dist

# Run as non-root user
USER node

ENV PORT=8080
ENV HOST=0.0.0.0
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD wget -qO- http://127.0.0.1:8080/api/health >/dev/null || exit 1

CMD ["node", "--experimental-strip-types", "src/adapters/node.ts"]
