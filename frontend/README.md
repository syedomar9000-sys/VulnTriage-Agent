# DevSecOps security dashboard

A React, Vite, TypeScript, and Tailwind CSS dashboard for VulnTriage Agent. Open `/app/` to sign in, scan a repository, or open a saved report. The public introduction is at `/` on the combined FastAPI server.

Finding details show risk, data flow, and remediation. Supported fixes have a validation preview, an approval step, and a patch download. Overview includes the final JSON report download.

## Run locally

```bash
npm ci
npm run dev
```

Run these commands from `frontend/` with the FastAPI server listening on `127.0.0.1:8000`. Vite serves `/app/` and forwards `/api` requests to the backend. For the combined production build, follow the [project setup](../README.md).

## Sample report

The sample report is in `src/data/sample-report.json`. It shares its TypeScript schema with live scan reports in `src/types/report.ts`.

Select **View an example report** in the signed-in dashboard to see the sample. Live findings without a supported patch show manual remediation guidance.
