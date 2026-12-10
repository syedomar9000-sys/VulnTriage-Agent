import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { fileURLToPath } from 'node:url'
import { defineConfig, type Plugin } from 'vite'
import { siteContent } from './src/content.js'

function escapeXml(value: string) {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;')
}

function socialCard(): string {
  const projectName = escapeXml(siteContent.projectName)
  const headlineFirst = escapeXml(siteContent.shareHeadlineLines[0])
  const headlineSecond = escapeXml(siteContent.shareHeadlineLines[1])
  const attribution = escapeXml(siteContent.builder.name ? `An independent project by ${siteContent.builder.name}` : 'Static analysis and patch review')
  const hostname = siteContent.siteUrl ? new URL(siteContent.siteUrl).hostname : 'VulnTriage'

  return `<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="630" viewBox="0 0 1200 630" role="img" aria-labelledby="title description">
  <title id="title">${projectName}</title>
  <desc id="description">${headlineFirst} ${headlineSecond}</desc>
  <defs>
    <linearGradient id="background" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#081421"/><stop offset="1" stop-color="#0e2634"/></linearGradient>
    <linearGradient id="accent" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#3ce3d0"/><stop offset="1" stop-color="#6cfff0"/></linearGradient>
    <radialGradient id="glow"><stop stop-color="#27cbb8" stop-opacity=".19"/><stop offset="1" stop-color="#27cbb8" stop-opacity="0"/></radialGradient>
  </defs>
  <rect width="1200" height="630" fill="url(#background)"/>
  <circle cx="1020" cy="140" r="340" fill="url(#glow)"/>
  <path d="M0 512h1200" stroke="#1b3744" stroke-width="1"/>
  <rect x="82" y="77" width="49" height="49" rx="14" fill="#143d45" stroke="#2aa99d"/>
  <path d="M106.5 88l14 5v10c0 11-7.5 17-14 20-6.5-3-14-9-14-20V93l14-5z" fill="none" stroke="url(#accent)" stroke-width="2.5" stroke-linejoin="round"/>
  <path d="M100 103l4 4 9-10" fill="none" stroke="url(#accent)" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
  <text x="151" y="108" fill="#d8e6e9" font-family="Inter,Segoe UI,Arial,sans-serif" font-size="21" font-weight="650">${projectName}</text>
  <rect x="82" y="181" width="154" height="31" rx="15.5" fill="#17342f" stroke="#28594f"/>
  <circle cx="101" cy="196.5" r="4" fill="#58dfbd"/>
  <text x="114" y="201" fill="#9ae7d2" font-family="Inter,Segoe UI,Arial,sans-serif" font-size="13" font-weight="600">${escapeXml(siteContent.statusLabel)}</text>
  <text x="82" y="294" fill="#f3f8f8" font-family="Inter,Segoe UI,Arial,sans-serif" font-size="56" font-weight="730" letter-spacing="-2">${projectName}</text>
  <text x="82" y="354" fill="#c6d6d9" font-family="Inter,Segoe UI,Arial,sans-serif" font-size="25" font-weight="450">${headlineFirst}</text>
  <text x="82" y="391" fill="#c6d6d9" font-family="Inter,Segoe UI,Arial,sans-serif" font-size="25" font-weight="450">${headlineSecond}</text>
  <text x="82" y="432" fill="#8fa9ae" font-family="Inter,Segoe UI,Arial,sans-serif" font-size="18">${escapeXml(siteContent.socialTagline)}</text>
  <rect x="82" y="469" width="10" height="10" rx="5" fill="#49d9c6"/>
  <text x="105" y="479" fill="#92a8ae" font-family="Inter,Segoe UI,Arial,sans-serif" font-size="15">${attribution}</text>
  <g transform="translate(878 180)">
    <rect width="238" height="208" rx="16" fill="#0b1824" stroke="#29414b"/>
    <circle cx="23" cy="23" r="4" fill="#ed827a"/><circle cx="38" cy="23" r="4" fill="#e1bd6a"/><circle cx="53" cy="23" r="4" fill="#61c69a"/>
    <text x="22" y="68" fill="#6f8991" font-family="monospace" font-size="14">01</text>
    <text x="55" y="68" fill="#adc3c5" font-family="monospace" font-size="14">def scan(project):</text>
    <text x="22" y="104" fill="#6f8991" font-family="monospace" font-size="14">02</text>
    <text x="55" y="104" fill="#adc3c5" font-family="monospace" font-size="14">  trace_input()</text>
    <rect x="44" y="119" width="173" height="29" rx="5" fill="#17423f" fill-opacity=".82"/>
    <text x="22" y="139" fill="#68dcca" font-family="monospace" font-size="14">03</text>
    <text x="55" y="139" fill="#92f0df" font-family="monospace" font-size="14">  eval(value)</text>
    <text x="22" y="176" fill="#6f8991" font-family="monospace" font-size="14">04</text>
    <text x="55" y="176" fill="#adc3c5" font-family="monospace" font-size="14">  explain_risk()</text>
  </g>
  <text x="82" y="574" fill="#6f8991" font-family="Inter,Segoe UI,Arial,sans-serif" font-size="13" letter-spacing="2">${escapeXml(siteContent.shareImageFooter)}</text>
  <text x="1116" y="574" fill="#6f8991" font-family="monospace" font-size="13" text-anchor="end">${escapeXml(hostname.toUpperCase())}</text>
</svg>`
}

function showcaseMetadata(): Plugin {
  const card = socialCard()
  const siteUrl = escapeXml(siteContent.siteUrl.replace(/\/$/, ''))

  return {
    name: 'showcase-metadata',
    transformIndexHtml(html) {
      return html
        .replaceAll('__PROJECT_NAME__', escapeXml(siteContent.projectName))
        .replaceAll('__TITLE_SUFFIX__', escapeXml(siteContent.hero.titleSuffix))
        .replaceAll('__META_DESCRIPTION__', escapeXml(siteContent.metaDescription))
        .replaceAll('__SITE_LINKS__', siteUrl ? `<link rel="canonical" href="${siteUrl}" /><meta property="og:url" content="${siteUrl}" />` : '')
        .replaceAll('__SHARE_CARD_URL__', `${siteUrl}/share-card.svg`)
        .replaceAll('__THEME_COLOR__', escapeXml(siteContent.themeColor))
    },
    configureServer(server) {
      server.middlewares.use('/share-card.svg', (_request, response) => {
        response.statusCode = 200
        response.setHeader('Content-Type', 'image/svg+xml; charset=utf-8')
        response.setHeader('Cache-Control', 'no-cache')
        response.end(card)
      })
    },
    generateBundle() {
      this.emitFile({ type: 'asset', fileName: 'share-card.svg', source: card })
    },
  }
}

export default defineConfig({
  plugins: [react(), tailwindcss(), showcaseMetadata()],
  server: { fs: { allow: [fileURLToPath(new URL('.', import.meta.url)), fileURLToPath(new URL('../shared', import.meta.url))] } },
})
