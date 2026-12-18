import { execFile } from 'node:child_process';
import { createHash } from 'node:crypto';
import { chmod, mkdir, mkdtemp, readFile, rename, rm, writeFile } from 'node:fs/promises';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
import { promisify } from 'node:util';

const exec = promisify(execFile);
const release = '2026.12.2';
const assets: Readonly<Record<string, readonly [string, string]>> = {
  'darwin-x64': ['cloudflared-darwin-amd64.tgz', 'f64432dc7b116f78f70853900cc2bb2fd8bc2d9b38acd704b23dcdce2cacfa97'],
  'darwin-arm64': ['cloudflared-darwin-arm64.tgz', '9a01239dc2fbdb1af4b7ea7230db612069ae2e6a2ca4466ee70e18b04b7156e3'],
  'linux-x64': ['cloudflared-linux-amd64', '758796d8fdea3c095a6899865e50a7a80b99d12d63a6e0e881ac14dcb1da51c2'],
  'linux-arm64': ['cloudflared-linux-arm64', '4dcab96c353485a9b7f3919c2762f2875560553469460c821a696b6f16e2d947'],
  'win32-x64': ['cloudflared-windows-amd64.exe', '6957105acaf646bd45a85f651057bde93738a7124dc41d6324f8abfe530a7264'],
};

export async function findCloudflared(work: string, signal: AbortSignal): Promise<string> {
  try {
    await exec('cloudflared', ['--version'], { timeout: 5000, signal, windowsHide: true });
    return 'cloudflared';
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
  }

  const asset = assets[process.platform + '-' + process.arch];
  if (!asset) throw new Error('Automatic download is unavailable for this OS and CPU. Install cloudflared.');
  const [name, hash] = asset;
  const cache = join(resolve(process.env.TOFU_CACHE_DIR ?? join(homedir(), '.cache', 'cf-tofu')), release);
  await mkdir(cache, { recursive: true, mode: 0o700 });
  const file = join(cache, name);

  let data: Buffer | undefined = await readFile(file).catch((error: NodeJS.ErrnoException) => {
    if (error.code !== 'ENOENT') throw error;
    return undefined;
  });
  if (!data || digest(data) !== hash) {
    console.error('Downloading cloudflared ' + release + '…');
    data = await download(name, hash, signal);
    const stage = await mkdtemp(join(cache, 'download-'));
    try {
      const staged = join(stage, name);
      await writeFile(staged, data, { mode: 0o700 });
      await rename(staged, file);
    } finally {
      await rm(stage, { recursive: true, force: true });
    }
  }

  if (!name.endsWith('.tgz')) {
    await chmod(file, 0o700);
    return file;
  }

  // Extract only the known executable from the verified archive.
  const archive = join(work, name);
  await writeFile(archive, data, { mode: 0o600 });
  const { stdout: names } = await exec('/usr/bin/tar', ['-tzf', archive], { signal });
  const member = names.split('\n').find(entry => entry === 'cloudflared' || entry === './cloudflared');
  if (!member) throw new Error('The verified archive has no cloudflared executable.');
  const { stdout } = await exec('/usr/bin/tar', ['-xOzf', archive, member], {
    encoding: 'buffer', maxBuffer: 96 * 1024 * 1024, signal,
  });
  const binary = join(work, 'cloudflared');
  await writeFile(binary, stdout, { mode: 0o700 });
  return binary;
}

async function download(name: string, hash: string, signal: AbortSignal): Promise<Buffer> {
  const root = new URL('https://github.com/cloudflare/cloudflared/releases/download/');
  const url = new URL(release + '/' + name, root);
  const response = await fetch(url, { signal: AbortSignal.any([signal, AbortSignal.timeout(120_000)]) });
  if (!response.ok) throw new Error('Cloudflare download returned HTTP ' + response.status + '.');
  const data = Buffer.from(await response.arrayBuffer());
  if (digest(data) !== hash) throw new Error('cloudflared download failed its SHA-256 check.');
  return data;
}

function digest(data: Buffer): string {
  return createHash('sha256').update(data).digest('hex');
}
