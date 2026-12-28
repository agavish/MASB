# MASB — Brand & Design System

**MASB** (*MCP Access Security Broker*) is built with a **Swiss-industrial hardware aesthetic** — inspired by Braun, Teenage Engineering, and aerospace technical monographs. Zero neon cyber-slop, zero 3D glassmorphism, zero fluff.

> **Tagline:** *Trust no tool. The zero-config airlock between your AI agents and MCP servers.*

---

## 1. Visual Identity & Emblem

The MASB mark is a **faceted geometric shield constructed from neural-network nodes and tension lines** — representing an LLM's attention graph enclosed inside a hard security boundary, anchored by a single **International Safety Orange (`#FF4D00`)** broker core.

| Asset | File | Purpose |
| :--- | :--- | :--- |
| **GitHub Cover (16:9)** | [`brand/cover.jpg`](brand/cover.jpg) | README hero &amp; release notes |
| **Social Preview (`og:image`, 1280×640)** | [`brand/og-social-1280x640.png`](brand/og-social-1280x640.png) / [`brand/og-social.jpg`](brand/og-social.jpg) | GitHub Social Preview, X/LinkedIn/Slack Open Graph card |
| **Protected by MASB Badge** | [`brand/protected-by-masb.svg`](brand/protected-by-masb.svg) | Embeddable trust badge (`/badge.svg`) |
| **Horizontal Logo** | [`brand/logo.jpg`](brand/logo.jpg) / [`brand/logo.svg`](brand/logo.svg) | Docs header, dark-mode wordmark |
| **App Icon (1:1)** | [`brand/icon.jpg`](brand/icon.jpg) / [`brand/icon.svg`](brand/icon.svg) | GitHub org avatar, CLI/Docker icon |
| **Favicon** | [`brand/favicon.svg`](brand/favicon.svg) | Browser tab icon (`/favicon.svg`) |
| **Architecture Diagram** | [`brand/how-it-works.svg`](brand/how-it-works.svg) | Zero-latency edge airlock diagram |

---

## 2. Color Tokens

| Role | Name | Hex | Usage |
| :--- | :--- | :--- | :--- |
| **Canvas** | Matte Carbon | `#09090B` | Primary dark surface with blueprint crosshair texture |
| **Surface** | Anodized Plate | `#111114` | Cards, panels, modals, sidebar |
| **Hairline** | Technical Rule | `#27272A` | 1px architectural borders & blueprint grid |
| **Primary Ink** | Bone White | `#F4F4F0` | Headings, wordmark, shield geometry |
| **Muted Ink** | Graphite | `#8C8C96` | Monospace metadata, secondary labels |
| **Brand Accent** | International Safety Orange | `#FF4D00` | Core node, primary actions, active edge |
| **Verified Safe** | Phosphor Mint | `#00E599` | Live allow signals, clean readiness checks |
| **Dry Run / Warn** | Signal Amber | `#F59E0B` | Dry-run shadow hits, medium-risk badges |
| **Critical / Block** | Alert Crimson | `#EF4444` | Blocked CVEs, active campaigns, critical risk |

---

## 3. Typography & Motion
- **Display & UI:** `Inter` / system grotesque, tight negative tracking (`-0.03em`) on display headings.
- **Telemetry, URLs, CVEs, Scores:** `JetBrains Mono` / `SF Mono` with `font-variant-numeric: tabular-nums`.
- **Motion:** GPU-composited `transform` and `opacity` only (`cubic-bezier(0.22, 1, 0.36, 1)`), respecting `prefers-reduced-motion: reduce`.
