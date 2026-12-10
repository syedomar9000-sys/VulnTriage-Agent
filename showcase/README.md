# VulnTriage Agent showcase

The public landing page for VulnTriage Agent. The combined FastAPI server serves this page at `/` and the signed-in dashboard at `/app/`. See the [project README](../README.md) for the combined setup.

## Edit the project details

Update `src/content.ts` to change the project name or copy and to set an optional site URL and builder profile links. The Vite build also generates `dist/share-card.svg`. If this showcase is hosted separately, set `VITE_DASHBOARD_URL` to the dashboard's full URL before building.

The concept dashboard intentionally contains illustrative sample counts and findings. It is labelled as a concept preview and must not be presented as real scan output.

## Run locally

```bash
npm ci
npm run dev
```

Run these commands from the `showcase/` directory. Create a production build with `npm run build`; check it locally with `npm run preview`.

## Deploy to Vercel

1. Push the repository to GitHub.
2. In Vercel, import the repository with the project root as **Root Directory** so the shared theme is available during the build.
3. Set the install command to `npm --prefix showcase ci`, the build command to `npm --prefix showcase run build`, and the output directory to `showcase/dist`.
4. Before deployment, set `siteUrl` in `src/content.ts` and `VITE_DASHBOARD_URL` in the build environment using your hosted URLs.
5. Deploy. The page and `share-card.svg` are static assets; no server or environment variables are required.
