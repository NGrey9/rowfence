FROM node:24-alpine

LABEL io.modelcontextprotocol.server.name="io.github.NGrey9/rowfence" \
      org.opencontainers.image.title="RowFence MCP Server" \
      org.opencontainers.image.description="Local PostgreSQL & Supabase RLS policy auditor, multi-tenant access matrix simulator, zero-downtime migration gate & pgTAP test generator." \
      org.opencontainers.image.url="https://ngrey9.github.io/rowfence/" \
      org.opencontainers.image.source="https://github.com/NGrey9/rowfence" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app
COPY package.json tsconfig.json server.json ./
COPY src ./src
COPY profiles ./profiles
COPY fixtures ./fixtures

RUN addgroup -S rowfence && adduser -S rowfence -G rowfence \
  && chown -R rowfence:rowfence /app

USER rowfence
ENV NODE_ENV=production

CMD ["node", "src/mcp-server.ts"]
