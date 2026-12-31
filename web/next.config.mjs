/** @type {import('next').NextConfig} */
const dev = process.env.NODE_ENV === "development";

const nextConfig = {
  output: "export",
  trailingSlash: true,
  images: { unoptimized: true },
  reactStrictMode: true,
  // 仅 next dev 需要代理；静态导出后由 FastAPI 同源提供 /api
  ...(dev
    ? {
        async rewrites() {
          return [{ source: "/api/:path*", destination: "http://127.0.0.1:8787/api/:path*" }];
        },
      }
    : {}),
};

export default nextConfig;
