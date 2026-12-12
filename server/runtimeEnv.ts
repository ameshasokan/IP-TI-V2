const runtimeEnvOverrides: Record<string, string> = {};

export function setRuntimeEnv(env: Record<string, unknown> | undefined | null): void {
  if (!env || typeof env !== 'object') return;
  for (const [key, value] of Object.entries(env)) {
    if (typeof value === 'string') {
      runtimeEnvOverrides[key] = value;
    }
  }
}

export function getRuntimeEnv(name: string): string {
  const override = runtimeEnvOverrides[name];
  if (typeof override === 'string' && override.trim()) {
    return override.trim();
  }
  if (typeof process !== 'undefined' && process.env && typeof process.env[name] === 'string') {
    return process.env[name]!.trim();
  }
  return '';
}

export function encodeBase64Utf8(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}
