# rachna website

The project site, built with [Astro](https://astro.build). Static output —
deploy `dist/` anywhere (the config targets GitHub Pages at
`https://rachna-dev.github.io/rachna/`; override with `--site`).

```sh
cd website
npm install
npm run dev      # local preview with hot reload
npm run build    # writes dist/
npm run preview  # serve the built site
```

Pages:

- `src/pages/index.astro` — landing: quickstart, features, how it works, platform status, install
- `src/pages/examples.astro` — the three bundled examples and full `rachna.nix` samples
- `src/pages/docs.astro` — install, commands, config reference, scenarios, honest "not built yet" list

Content mirrors the top-level `README.md`; keep them in sync when behavior
changes.
