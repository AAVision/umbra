/** @type {import('next').NextConfig} */
const nextConfig = {
  // Static export so Tauri can serve the built frontend from ../out
  output: "export",
  images: { unoptimized: true },
  // Tauri serves files without a trailing-slash web server; this keeps routing simple.
  trailingSlash: true,
};

export default nextConfig;
