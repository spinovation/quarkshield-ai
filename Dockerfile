# ========================================================
# Stage 0: OpenSSL FIPS provider 3.5.9 (FIPS 140-3, CMVP certificate #5586)
# ========================================================
# Built the way the module's security policy requires: from the official source
# archive, with "enable-fips", on Debian 12 with gcc 12.2 (a tested environment in the
# policy; Alpine is not one, which is why every stage moved off it). Only fips.so and
# the openssl command are taken from this stage. Do not patch the source or change the
# configure options: the certificate covers this build only.
FROM debian:12-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS fips-provider
ARG OPENSSL_VERSION=3.5.9
ARG OPENSSL_SHA256=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
RUN apt-get update \
 && apt-get install -y --no-install-recommends gcc make perl libc6-dev ca-certificates curl \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
RUN curl -fsSLO "https://www.openssl.org/source/openssl-${OPENSSL_VERSION}.tar.gz" \
 && echo "${OPENSSL_SHA256}  openssl-${OPENSSL_VERSION}.tar.gz" | sha256sum -c - \
 && tar xzf "openssl-${OPENSSL_VERSION}.tar.gz"
WORKDIR /src/openssl-${OPENSSL_VERSION}
# The rpath lets /opt/ossl/bin/openssl find its own libraries without LD_LIBRARY_PATH,
# so git and curl in the final image keep using the system libraries.
RUN ./Configure enable-fips --prefix=/opt/ossl --openssldir=/opt/ossl/ssl --libdir=lib '-Wl,-rpath,/opt/ossl/lib' \
 && make -j"$(nproc)" >/dev/null \
 && make install_sw install_fips >/dev/null \
 && /opt/ossl/bin/openssl version \
 && test -f /opt/ossl/lib/ossl-modules/fips.so

# ========================================================
# Stage 1: Build Frontend UI Console (React + Vite)
# ========================================================
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS ui-builder
WORKDIR /app/ui

# Install dependencies
COPY ui/package*.json ./
RUN npm ci --no-audit --no-fund

# Copy source and compile
COPY ui/ ./
RUN npm run build

# ========================================================
# Stage 2: Build Backend Server (TypeScript + Express)
# ========================================================
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS server-builder
WORKDIR /app/server

# Install dependencies
COPY server/package*.json ./
RUN npm ci --no-audit --no-fund

# Copy source and compile
COPY server/ ./
RUN npm run build

# ========================================================
# Stage 3: Production Runner Image
# ========================================================
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS runner
RUN apt-get update \
 && apt-get install -y --no-install-recommends bash curl ca-certificates git \
 && rm -rf /var/lib/apt/lists/*
# The validated provider and the openssl command built with it. Node keeps its own
# libcrypto and loads fips.so from here (see docker-entrypoint.sh).
COPY --from=fips-provider /opt/ossl /opt/ossl
COPY fips/openssl-fips.cnf /app/fips/openssl-fips.cnf
COPY fips/openssl-default.cnf /app/fips/openssl-default.cnf
# The origin TLS key is generated at CONTAINER START (into a volume-backed dir), not
# baked into the image: a key in an image layer is shared by every container built
# from it and by anyone who can pull the image.
RUN mkdir -p /app/certs && chown -R node:node /app

WORKDIR /app
ENV NODE_ENV=production
ENV PORT=5050
ENV HTTPS_PORT=5443
ENV SSL_CERT_PATH=/app/certs/cert.pem
ENV SSL_KEY_PATH=/app/certs/key.pem
# FIPS 140-3 mode is on unless QS_FIPS_MODE=off is set at run time (rollback switch).
ENV QS_FIPS_MODE=on
ENV OPENSSL_MODULES=/opt/ossl/lib/ossl-modules

# Install production server dependencies
COPY server/package*.json ./server/
RUN cd server && npm ci --omit=dev --no-audit --no-fund

# Copy compiled server code & database schema
COPY --from=server-builder /app/server/dist ./server/dist
COPY --from=server-builder /app/server/src/models/schema.sql ./server/dist/models/schema.sql

# Copy compiled frontend UI bundle
COPY --from=ui-builder /app/ui/dist ./ui/dist
# The UI build copies ui/public/downloads into dist. Downloads are served only from
# agent/binaries, so drop that copy: the UI's static handler then has nothing under
# /downloads to serve, whatever path it is asked for.
RUN rm -rf ./ui/dist/downloads

# Copy pre-compiled cross-platform scanner agent binaries
COPY agent/binaries ./agent/binaries

# Copy enterprise & super admin documentation
COPY docs ./docs

COPY --chown=node:node docker-entrypoint.sh /app/docker-entrypoint.sh
RUN chmod +x /app/docker-entrypoint.sh && chown -R node:node /app

EXPOSE 5050
# Run unprivileged.
USER node

ENTRYPOINT ["/app/docker-entrypoint.sh"]
CMD ["node", "server/dist/index.js"]
