# The Great Wall of MCP — Brand & Visual Identity Kit

**Tagline:** *Sub-millisecond Edge Firewall for AI Agents & MCP.*  
**Short Name:** `Great Wall of MCP` · **Package / Slug:** `great-wall-of-mcp`

---

## 1. Brand Assets

| Asset | File | Intended Use |
| :--- | :--- | :--- |
| **GitHub README Cover (16:9)** | [`brand/cover.jpg`](brand/cover.jpg) | GitHub repository README hero, OpenGraph social preview (`1280×640` crop) |
| **Primary Emblem Logo (1:1)** | [`brand/logo.jpg`](brand/logo.jpg) | Organization avatar, slide decks, documentation hero |
| **Horizontal Vector Lockup** | [`brand/logo.svg`](brand/logo.svg) | Light/dark docs header, CLI banners, website navbar |
| **App Icon (1:1)** | [`brand/icon.jpg`](brand/icon.jpg) | Marketplace listings (Cloudflare/Vercel), desktop/PWA icon |
| **Minimal Vector Icon** | [`brand/icon.svg`](brand/icon.svg) | In-app sidebar emblem, compact badges |
| **Vector Favicon** | [`brand/favicon.svg`](brand/favicon.svg) | Browser tab favicon (`<link rel="icon" type="image/svg+xml">`) |
| **Design Tokens** | [`brand/tokens.css`](brand/tokens.css) | Shared CSS variables for Admin Panel & docs |

---

## 2. Color Palette

| Token | Hex | Role |
| :--- | :--- | :--- |
| **Obsidian Canvas** | `#09090B` | Primary dark background (zero visual noise) |
| **Fortress Slate** | `#111116` | Elevated cards, sidebar, and icon base tile |
| **Battlement Border** | `#272730` | Hairline structural borders (`1px`) |
| **Imperial Gold** | `#F59E0B` | Primary brand accent, fortress crest, Dry-Run highlights |
| **Edge Cyan** | `#06B6D4` | Active circuit telemetry, healthy edge signals, focus rings |
| **Emerald Allow** | `#10B981` | Verified safe traffic, Readiness Check passed, `LIVE` status |
| **Crimson Block** | `#EF4444` | Blocked threats, CISA KEV badges, Emergency Lockdown |
| **Chalk White** | `#F4F4F5` | High-contrast primary headings and body copy |
| **Ash Gray** | `#A1A1AA` | Secondary metadata, timestamps, subtle labels |

---

## 3. Typography
* **UI & Display:** `Inter`, `-apple-system`, `BlinkMacSystemFont`, `"Segoe UI"`, sans-serif (tight tracking `-0.02em` on headings, bold uppercase `+0.04em` on KPI labels).
* **Technical / Forensics:** `JetBrains Mono`, `SFMono-Regular`, `Menlo`, `Consolas`, monospace — used strictly for CVE IDs, SHA-256 digests, latency (`0.02ms`), domains, and JSON-RPC payloads.

---

## 4. Voice & Usage Guidelines
* **Tone:** Direct, calm, architectural, zero hype. Explain *why* a call was blocked in one crisp sentence with the exact CVE, campaign, or rule ID.
* **Clear Space:** Keep at least `25%` padding around the hexagonal battlement emblem. Never place the gold emblem on low-contrast light yellow/gray backgrounds.
* **Do Not:** Use generic padlocks, skull icons, or neon matrix clutter—the identity is **precision obsidian masonry meets sub-millisecond edge circuitry**.
