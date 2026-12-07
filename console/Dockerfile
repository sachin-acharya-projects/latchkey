# syntax=docker/dockerfile:1
# Latchkey admin console: static files, separate from the runtime (ADR-0005 amendment 2).
FROM node:24-alpine AS build
WORKDIR /src
RUN corepack enable
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY . .
RUN pnpm run build

FROM caddy:2-alpine
COPY --from=build /src/build /srv/console
COPY Caddyfile /etc/caddy/Caddyfile
USER 1000:1000
EXPOSE 8080
