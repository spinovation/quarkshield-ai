/**
 * Deployable hybrid post-quantum TLS configuration, shared by the proxy template
 * endpoint and the Copilot so both give the same, working answer.
 *
 * QuarkShield generates this text; it does not run the proxy.
 */

/** Hybrid first, then classical groups so older clients can still connect. */
export const HYBRID_TLS_GROUPS = 'X25519MLKEM768:X25519:prime256v1:secp384r1';

export interface NginxOptions {
  port: number;
  upstream: string;
  serverName?: string;
  certPath?: string;
  keyPath?: string;
  /** Extra directives placed inside the server block, already indented. */
  extra?: string;
}

export const nginxHybridServer = ({
  port, upstream, serverName = '_',
  certPath = '/etc/quarkshield/certs/gateway.crt',
  keyPath = '/etc/quarkshield/certs/gateway.key',
  extra = '',
}: NginxOptions): string => `# Requires nginx built with OpenSSL 3.5 or later. Check with: nginx -V
# Older OpenSSL does not know X25519MLKEM768, and nginx will refuse to start.
# Always run "nginx -t" before reloading.
server {
    listen ${port} ssl;
    listen [::]:${port} ssl;
    server_name ${serverName};

    # Your existing RSA or ECDSA certificate. Hybrid key exchange does not need a new one.
    ssl_certificate     ${certPath};
    ssl_certificate_key ${keyPath};

    # Hybrid key exchange exists only in TLS 1.3. Add TLSv1.2 if older clients need it.
    ssl_protocols TLSv1.3;

    # TLS 1.3 suites are set here. ssl_ciphers covers TLS 1.2 and earlier only.
    ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256;

    # Hybrid ML-KEM-768 (NIST FIPS 203) first, classical fallback after it
    ssl_ecdh_curve ${HYBRID_TLS_GROUPS};
${extra}
    location / {
        proxy_pass ${upstream};
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto https;
        # The group this connection actually negotiated
        proxy_set_header X-TLS-Group $ssl_curve;
    }
}
`;

/** Compose file running the stock nginx image with the config above inlined. */
export const dockerComposeHybridProxy = (port: number): string => {
  // Compose interpolates "$", so nginx variables must be escaped as "$$".
  const conf = nginxHybridServer({ port, upstream: 'http://legacy-app:8080' })
    .trimEnd().split('\n').map(l => (l ? `      ${l.replace(/\$/g, '$$$$')}` : '')).join('\n');
  return `# Requires Docker Compose 2.23.1 or later (inline config content).
# Put gateway.crt and gateway.key in ./certs before starting.
services:
  # Your existing application, reachable only inside this network
  legacy-app:
    image: my-company/legacy-backend:latest
    restart: unless-stopped
    expose:
      - "8080"

  # Official nginx image, not a QuarkShield image. Confirm it reports OpenSSL 3.5+:
  #   docker run --rm nginx:stable-trixie nginx -V
  pqc-proxy:
    image: nginx:stable-trixie
    restart: unless-stopped
    ports:
      - "${port}:${port}"
    volumes:
      - ./certs:/etc/quarkshield/certs:ro
    configs:
      - source: pqc_proxy_conf
        target: /etc/nginx/conf.d/default.conf
    depends_on:
      - legacy-app

configs:
  pqc_proxy_conf:
    content: |
${conf}
`;
};
