import type { NextConfig } from 'next';
import fs from 'node:fs';
import path from 'node:path';

/** 版本号以 package.json 为单一来源，构建时注入 process.env.APP_VERSION（/api/status 使用） */
function readAppVersion(): string {
  try {
    const pkg = JSON.parse(fs.readFileSync(path.join(process.cwd(), 'package.json'), 'utf8')) as {
      version?: string;
    };
    return pkg.version || '0.0.0';
  } catch {
    return '0.0.0';
  }
}

const nextConfig: NextConfig = {
  // standalone 输出仅供 Docker 镜像构建使用（DOCKER_BUILD=1）；
  // 本地 next start 在 standalone 模式下不受支持，故按环境切换
  output: process.env.DOCKER_BUILD === '1' ? 'standalone' : undefined,
  reactStrictMode: true,
  env: { APP_VERSION: readAppVersion() },
  // 采集站/豆瓣等上游地址在运行时由用户配置，构建期无法枚举，关闭图片优化改用 <img>
  images: { unoptimized: true },
  webpack: (config, { nextRuntime }) => {
    // Edge（Cloudflare Workers）下没有 __dirname：next/server 内嵌的
    // ua-parser-js 在模块顶层引用 __dirname，Worker 启动即抛
    // ReferenceError: __dirname is not defined，全部 API 路由 500。
    // 让 webpack 把 Edge 构建中的 __dirname 替换成 '/'。
    if (nextRuntime === 'edge') {
      config.node = { ...config.node, __dirname: 'mock' };
    }
    return config;
  },
};

export default nextConfig;
