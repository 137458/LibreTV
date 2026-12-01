import { afterEach, describe, expect, it, vi } from 'vitest';
import { isBlockedByDNS, isPrivateIP, isValidProxyUrl } from './ssrf';

describe('isPrivateIP', () => {
  it.each([
    ['127.0.0.1', true],
    ['10.1.2.3', true],
    ['192.168.1.1', true],
    ['172.16.0.1', true],
    ['172.31.255.255', true],
    ['172.32.0.1', false],
    ['169.254.169.254', true],
    ['100.64.0.1', true],
    ['::1', true],
    ['fe80::1', true],
    ['fd00::1', true],
    ['8.8.8.8', false],
    ['1.2.3.4', false],
  ])('%s → %s', (ip, expected) => {
    expect(isPrivateIP(ip)).toBe(expected);
  });
});

describe('isValidProxyUrl', () => {
  it('放行公网 http(s)', () => {
    expect(isValidProxyUrl('https://cdn.example.com/a.m3u8')).toBe(true);
    expect(isValidProxyUrl('http://1.2.3.4/x.ts')).toBe(true);
  });

  it('拦截内网与保留地址', () => {
    expect(isValidProxyUrl('http://localhost/x')).toBe(false);
    expect(isValidProxyUrl('http://127.0.0.1/x')).toBe(false);
    expect(isValidProxyUrl('http://192.168.1.1/x')).toBe(false);
    expect(isValidProxyUrl('http://169.254.169.254/latest/meta-data')).toBe(false);
  });

  it('拦截非 http 协议', () => {
    expect(isValidProxyUrl('file:///etc/passwd')).toBe(false);
    expect(isValidProxyUrl('ftp://x.com/a')).toBe(false);
    expect(isValidProxyUrl('not a url')).toBe(false);
  });
});

describe('isBlockedByDNS / DoH 缓存', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  /** DoH mock：按 type 参数返回对应记录，data 固定为给定 IP */
  function mockDoh(ip: string) {
    return vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(String(input));
      const typeNum = url.searchParams.get('type') === 'AAAA' ? 28 : 1;
      return new Response(JSON.stringify({ Answer: [{ type: typeNum, data: ip }] }), {
        status: 200,
        headers: { 'content-type': 'application/dns-json' },
      });
    });
  }

  it('同一主机第二次校验走缓存，不再发 DoH', async () => {
    const fetchMock = mockDoh('8.8.8.8');
    vi.stubGlobal('fetch', fetchMock);
    expect(await isBlockedByDNS('https://cached.example.com/x')).toBe(false);
    expect(await isBlockedByDNS('https://cached.example.com/y')).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(2); // 仅首轮 A + AAAA 各一次
  });

  it('并发校验同一主机只发一轮 DoH', async () => {
    const fetchMock = mockDoh('8.8.8.8');
    vi.stubGlobal('fetch', fetchMock);
    const [a, b] = await Promise.all([
      isBlockedByDNS('https://inflight.example.com/x'),
      isBlockedByDNS('https://inflight.example.com/x'),
    ]);
    expect(a).toBe(false);
    expect(b).toBe(false);
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });

  it('解析到私有 IP 仍被拦截，缓存不影响判定', async () => {
    const fetchMock = mockDoh('192.168.1.1');
    vi.stubGlobal('fetch', fetchMock);
    expect(await isBlockedByDNS('https://bad.example.com/x')).toBe(true);
  });
});
