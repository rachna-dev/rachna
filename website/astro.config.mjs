import { defineConfig } from "astro/config";

// GitHub Pages for rachna-dev/rachna; override with --site for another host.
export default defineConfig({
  site: "https://rachna-dev.github.io/rachna/",
  base: "/rachna/",
  trailingSlash: "always",
});
