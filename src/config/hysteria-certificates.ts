import { createHash, X509Certificate } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { isIP } from 'node:net';
import { resolve } from 'node:path';
import { PACKAGE_ROOT } from './index.js';
import type { ConnectionConfig, VpnConfig } from './private.js';
import { UserError } from '../shared/errors.js';
import { isHostname } from '../conversion/network.js';

export interface HysteriaCertificate {
  x509: X509Certificate;
  fingerprint: string;
  publicKeyPin: string;
}

/** Keyed by configured connection name. A standalone URI can also identify its PEM by fingerprint. */
export type HysteriaCertificates = ReadonlyMap<string, HysteriaCertificate>;

export function certificateMatchesHost(cert: X509Certificate, host: string): boolean {
  return Boolean(isIP(host) ? cert.checkIP(host) : isHostname(host) && cert.checkHost(host));
}

export async function loadHysteriaCertificatesForMap(config: VpnConfig, connections: Record<string, string>): Promise<HysteriaCertificates> {
  if (!Object.values(connections).some(uri => /^(?:hy2|hysteria2):\/\//i.test(uri.trim()))) return new Map();
  return loadHysteriaCertificates(config);
}

export async function loadHysteriaCertificates(config: VpnConfig,
  selected: [string, ConnectionConfig][] = Object.entries(config.connections ?? {})): Promise<HysteriaCertificates> {
  const certificates = new Map<string, HysteriaCertificate>();
  const byPath = new Map<string, HysteriaCertificate>();
  for (const [name, connection] of selected) {
    if (connection.type !== 'hysteria2') continue;
    const panel = config.panels?.[connection.panel];
    if (panel?.type !== '3x-ui') throw new UserError(`Для ${name} нужна панель 3x-ui.`);
    if (!connection.inbound.certFile && /[/\\]/.test(connection.panel)) {
      throw new UserError(`Для ${name} укажите inbound.certFile.`);
    }
    const path = connection.inbound.certFile ?? resolve(PACKAGE_ROOT, 'configs/certs', connection.panel + '.pem');
    let cert = byPath.get(path);
    if (!cert) {
      try {
        const x509 = new X509Certificate(await readFile(path));
        cert = {
          x509, fingerprint: x509.fingerprint256.replaceAll(':', '').toLowerCase(),
          publicKeyPin: createHash('sha256').update(x509.publicKey.export({ type: 'spki', format: 'der' })).digest('base64'),
        };
      } catch { throw new UserError(`Не удалось прочитать публичный PEM для ${name}. Проверьте inbound.certFile.`); }
      byPath.set(path, cert);
    }
    const host = new URL(panel.url).hostname.replace(/^\[|\]$/g, '');
    const now = Date.now();
    if (!certificateMatchesHost(cert.x509, host) || now < Date.parse(cert.x509.validFrom) || now >= Date.parse(cert.x509.validTo)) {
      throw new UserError(`Сертификат ${name} не соответствует адресу панели или сроку действия.`);
    }
    certificates.set(name, cert);
  }
  return certificates;
}
