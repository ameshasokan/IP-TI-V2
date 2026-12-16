const runtimeEnvOverrides: Record<string, string> = {};
const adminKeyOverrides: Record<string, string> = {};

export function setRuntimeEnv(env: Record<string, unknown> | undefined | null): void {
  if (!env || typeof env !== 'object') return;
  for (const [key, value] of Object.entries(env)) {
    if (typeof value === 'string') {
      runtimeEnvOverrides[key] = value;
    }
  }
}

export function setRuntimeKeyOverride(name: string, value: string): void {
  const cleaned = value.trim();
  if (!cleaned) {
    delete adminKeyOverrides[name];
    return;
  }
  adminKeyOverrides[name] = cleaned;
}

export function clearRuntimeKeyOverride(name: string): void {
  delete adminKeyOverrides[name];
}

export function getRuntimeEnv(name: string): string {
  const adminVal = adminKeyOverrides[name];
  if (typeof adminVal === 'string' && adminVal.trim()) {
    return adminVal.trim();
  }
  const override = runtimeEnvOverrides[name];
  if (typeof override === 'string' && override.trim()) {
    return override.trim();
  }
  if (typeof process !== 'undefined' && process.env && typeof process.env[name] === 'string') {
    return process.env[name]!.trim();
  }
  return '';
}

export function getRuntimeKeyOrigin(name: string): 'runtime_override' | 'env' | 'none' {
  const adminVal = adminKeyOverrides[name];
  if (typeof adminVal === 'string' && adminVal.trim()) {
    return 'runtime_override';
  }
  const override = runtimeEnvOverrides[name];
  if (typeof override === 'string' && override.trim()) {
    return 'env';
  }
  if (typeof process !== 'undefined' && process.env && typeof process.env[name] === 'string' && process.env[name]!.trim()) {
    return 'env';
  }
  return 'none';
}

export function maskSecretValue(value: string): string | null {
  const trimmed = value.trim();
  if (!trimmed) return null;
  if (trimmed.length <= 8) return '••••••••';
  return `••••${trimmed.slice(-4)}`;
}

export function encodeBase64Utf8(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}
