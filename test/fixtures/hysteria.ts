import { execFile } from 'node:child_process';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { parseVpnConfig } from '../../src/config/private.js';

export async function hysteriaConfig(directory: string, obfs: 'salamander' | 'none' = 'salamander') {
  const certFile = join(directory, 'hy2.pem');
  await promisify(execFile)('openssl', ['req', '-new', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
    '-nodes', '-days', '1', '-subj', '/CN=panel.test', '-addext', 'subjectAltName=DNS:panel.test,IP:192.0.2.1',
    '-keyout', join(directory, 'hy2.key'), '-out', certFile]);
  return parseVpnConfig({
    version: 1, panels: { '3x-main': { type: '3x-ui', url: 'https://panel.test/custom/', apiToken: 'test-api-token-not-for-output' } },
    connections: { '3x-hy2': { type: 'hysteria2', panel: '3x-main', inbound: { port: 443, obfs, certFile } } },
    dns: { server: '1.1.1.1', serverName: 'cloudflare-dns.com' },
    routing: { rulesUrl: 'https://example.com/rules/vpn_rules.json' },
  });
}
