/**
 * 通过 DNS-over-HTTPS 解析主机名。
 *
 * Edge 运行时没有 node:dns，改用 Cloudflare 的 DoH JSON API
 *（https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/）。
 * 只取 A(1)/AAAA(28) 记录；CNAME 链由解析器在 Answer 中一并返回。
 */

/**
 * DoH 解析结果缓存。
 *
 * 一次搜索里，searchSource 与 fetchUpstream（逐跳重定向校验）会对同一主机各查一次；
 * 50 个源并行时就是上百次 DoH，互相排队挤爆单源 10s 死线。
 * 60s TTL + 并发去重把重复查询压成一次。
 *
 * 安全说明：缓存只影响「校验用」的解析结果，实际出网请求仍按主机名由运行时重新解析，
 * 不会把连接钉死在旧 IP 上；只缓存非空结果，解析失败/空结果下次重新查。
 * 60s 与常见 DNS TTL 同量级，不会实质扩大 DNS 重绑定窗口。
 */
const DNS_CACHE_TTL_MS = 60_000;
const DNS_CACHE_MAX = 500;
const dnsCache = new Map<string, { ips: string[]; expiresAt: number }>();
const dnsInflight = new Map<string, Promise<string[]>>();

function getCachedIPs(hostname: string): string[] | undefined {
  const entry = dnsCache.get(hostname);
  if (!entry) return undefined;
  if (Date.now() > entry.expiresAt) {
    dnsCache.delete(hostname);
    return undefined;
  }
  return entry.ips;
}

function putCachedIPs(hostname: string, ips: string[]): void {
  if (ips.length === 0) return;
  if (dnsCache.size >= DNS_CACHE_MAX) {
    const now = Date.now();
    for (const [k, v] of dnsCache) if (now > v.expiresAt) dnsCache.delete(k);
    if (dnsCache.size >= DNS_CACHE_MAX) dnsCache.clear();
  }
  dnsCache.set(hostname, { ips, expiresAt: Date.now() + DNS_CACHE_TTL_MS });
}

async function resolveHostIPs(hostname: string): Promise<string[]> {
  const cached = getCachedIPs(hostname);
  if (cached) return cached;
  const inflight = dnsInflight.get(hostname);
  if (inflight) return inflight;
  const promise = resolveHostIPsUncached(hostname)
    .then((ips) => {
      putCachedIPs(hostname, ips);
      return ips;
    })
    .finally(() => {
      if (dnsInflight.get(hostname) === promise) dnsInflight.delete(hostname);
    });
  dnsInflight.set(hostname, promise);
  return promise;
}

async function resolveHostIPsUncached(hostname: string): Promise<string[]> {
  const ips: string[] = [];
  await Promise.allSettled(
    (['A', 'AAAA'] as const).map(async (type) => {
      const res = await fetch(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(hostname)}&type=${type}`,
        { headers: { accept: 'application/dns-json' }, signal: AbortSignal.timeout(5000) }
      );
      if (!res.ok) return;
      const data = (await res.json()) as { Answer?: { type?: number; data?: string }[] };
      for (const a of data.Answer ?? []) {
        if ((a.type === 1 || a.type === 28) && typeof a.data === 'string') ips.push(a.data);
      }
    })
  );
  return ips;
}

/** 判断 IP 是否为私有/回环/链路本地/保留地址（SSRF 防护） */
export function isPrivateIP(ip: string): boolean {
  if (/^(127\.|0\.0\.0\.0$|::1$|fe80:|fc|fd)/i.test(ip)) return true;
  if (ip.startsWith('10.')) return true;
  if (ip.startsWith('192.168.')) return true;
  if (/^172\.(1[6-9]|2\d|3[01])\./.test(ip)) return true;
  if (ip.startsWith('169.254.')) return true; // 链路本地（含云元数据 169.254.169.254）
  if (ip.startsWith('100.64.')) return true; // CGNAT
  if (ip.startsWith('192.0.0.')) return true; // 协议分配块
  return false;
}

const BLOCKED_HOSTNAMES = new Set(['localhost', '127.0.0.1', '0.0.0.0', '::1']);

/** URL 字面量校验：协议白名单 + 主机名/字面量 IP 黑名单 */
export function isValidProxyUrl(urlString: string): boolean {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    if (BLOCKED_HOSTNAMES.has(parsed.hostname)) return false;
    const host = parsed.hostname;
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
      if (isPrivateIP(host)) return false;
    }
    return true;
  } catch {
    return false;
  }
}

/** DNS 解析后校验目标主机名是否解析到内网/保留地址 */
export async function isBlockedByDNS(urlString: string): Promise<boolean> {
  try {
    const { hostname } = new URL(urlString);
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname) || hostname.includes(':')) {
      return isPrivateIP(hostname);
    }
    const ips = await resolveHostIPs(hostname);
    return ips.some((ip) => isPrivateIP(ip));
  } catch {
    return false; // 解析失败不阻断，交给后续请求处理
  }
}

export type UpstreamVerdict = { ok: true } | { ok: false; reason: string };

/**
 * 出网请求的统一校验入口：字面量校验 + DNS 解析校验。
 *
 * 任何由用户输入驱动的服务端请求（采集站搜索/详情、代理转发）都必须先过这一关，
 * 否则服务器会变成内网探测跳板（/api/search 曾直接用用户传的 source.url 发请求）。
 */
export async function checkUpstreamAllowed(urlString: string): Promise<UpstreamVerdict> {
  if (!isValidProxyUrl(urlString)) {
    return { ok: false, reason: '目标地址不在允许范围内（仅支持公网 http/https）' };
  }
  if (await isBlockedByDNS(urlString)) {
    return { ok: false, reason: '目标地址解析到私有/保留网络' };
  }
  return { ok: true };
}

/** 直播场景是否放行内网地址（自建 IPTV）；由部署者显式开启 */
export function allowLivePrivate(): boolean {
  return process.env.LIVE_ALLOW_PRIVATE === '1';
}

/**
 * 直播地址专用校验：协议必须 http(s)，默认仍拒绝内网，但部署者可用
 * LIVE_ALLOW_PRIVATE=1 显式放行（自建 IPTV 常位于内网）。
 *
 * 与点播侧 checkUpstreamAllowed 的区别只在这一处开关：
 * 订阅/播放列表若沿用点播那把尺子，会静默过滤掉内网自建源。
 */
export async function checkLiveUrlAllowed(urlString: string): Promise<UpstreamVerdict> {
  try {
    const parsed = new URL(urlString);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return { ok: false, reason: '直播地址仅支持 http/https 协议' };
    }
  } catch {
    return { ok: false, reason: '无效的直播地址' };
  }
  if (allowLivePrivate()) return { ok: true };
  return checkUpstreamAllowed(urlString);
}
