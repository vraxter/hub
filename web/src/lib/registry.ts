import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

export interface Permissions {
  network_mode: string;
  allowed_domains?: string[];
  allowed_cidrs?: string[];
  allowed_ports?: number[];
  allow_tcp_probe?: boolean;
  max_fuel: number;
  max_memory_pages: number;
  timeout_ns: number;
  max_disk_bytes: number;
  max_files: number;
  max_file_bytes: number;
  max_stdout_bytes: number;
  max_stderr_bytes: number;
  secret_headers?: string[];
}

export interface SkillEntry {
  name: string;
  version: string;
  trust_tier: 'corporate' | 'ephemeral';
  mode: 'read-only' | 'mutating';
  category: string;
  description?: string;
  tags?: string[];
  author_pubkey: string;
  bundle_sha256: string;
  bundle_size_bytes: number;
  uri: string;
  permissions: Permissions;
}

export interface RegistryIndex {
  schema_version: number;
  generated_at: string;
  sequence: number;
  skills: SkillEntry[];
}

export interface HubData {
  index: RegistryIndex;
  hubPubKeyHex: string;
  hubFingerprint: string;
  indexSigHex: string;
  categories: string[];
}

export function loadHubData(): HubData {
  const registryRoot = path.resolve(process.cwd(), '..', 'registry');
  const indexRaw = fs.readFileSync(path.join(registryRoot, 'index.json'), 'utf8');
  const indexSigHex = fs.readFileSync(path.join(registryRoot, 'index.json.sig'), 'utf8').trim();
  const hubPubKeyHex = fs.readFileSync(path.join(registryRoot, 'keys', 'hub-root.pub'), 'utf8').trim();

  const pubBytes = Buffer.from(hubPubKeyHex, 'hex');
  const digest = crypto.createHash('sha256').update(pubBytes).digest('hex');
  const hubFingerprint = `sha256:${digest.slice(0, 32)}`;

  const index = JSON.parse(indexRaw) as RegistryIndex;
  const categories = Array.from(new Set(index.skills.map((s) => s.category))).sort();

  return {
    index,
    hubPubKeyHex,
    hubFingerprint,
    indexSigHex,
    categories,
  };
}

export function formatBytes(n: number): string {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${n} B`;
}

export function formatNumber(n: number): string {
  return n.toLocaleString('en-US');
}

export function formatTimeout(ns: number): string {
  const ms = ns / 1_000_000;
  if (ms >= 1000) return `${(ms / 1000).toFixed(1)}s`;
  return `${Math.round(ms)}ms`;
}
