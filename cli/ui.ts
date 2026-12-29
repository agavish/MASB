/**
 * MASB Swiss-Editorial Terminal UI
 * Matte Carbon / Signal Orange (#FF4D00) / Phosphor Emerald (#00E599) / Bone (#F4F4F0)
 * Automatically degrades to plain ASCII when !isTTY, NO_COLOR is set, or --json is active.
 */

export function supportsColor(forcePlain = false): boolean {
  if (forcePlain || process.env.NO_COLOR !== undefined || process.env.TERM === 'dumb') return false;
  return Boolean(process.stdout.isTTY);
}

const esc = (code: string) => (text: string, plain = false) => (supportsColor(plain) ? `\x1b[${code}m${text}\x1b[0m` : text);

export const c = {
  orange: esc('38;2;255;77;0'),
  orangeBold: esc('1;38;2;255;77;0'),
  mint: esc('38;2;0;229;153'),
  mintBold: esc('1;38;2;0;229;153'),
  red: esc('38;2;239;68;68'),
  redBold: esc('1;38;2;239;68;68'),
  amber: esc('38;2;245;158;11'),
  bone: esc('38;2;244;244;240'),
  boneBold: esc('1;38;2;244;244;240'),
  muted: esc('38;2;140;140;150'),
  dim: esc('38;2;92;92;104'),
  bold: esc('1'),
};

export function swissBanner(subtitle: string, meta?: string): string {
  const width = 66;
  const bar = '─'.repeat(width);
  const tag = c.orangeBold('MASB');
  const sep = c.dim(' // ');
  const sub = c.boneBold(subtitle.toUpperCase());
  const right = meta ? `  ${c.dim('[')}${c.muted(meta)}${c.dim(']')}` : '';
  return [
    '',
    `  ${c.dim('┌' + bar + '┐')}`,
    `  ${c.dim('│')} ${c.orange('◆')} ${tag}${sep}${sub}${right}`,
    `  ${c.dim('└' + bar + '┘')}`,
  ].join('\n');
}

export function swissRule(label?: string): string {
  if (!label) return `  ${c.dim('─'.repeat(68))}`;
  const clean = ` ${label.toUpperCase()} `;
  const rem = Math.max(4, 64 - clean.length);
  return `\n  ${c.dim('──')}${c.muted(clean)}${c.dim('─'.repeat(rem))}`;
}

export function swissKv(label: string, value: string, labelWidth = 18): string {
  return `  ${c.muted(label.padEnd(labelWidth))} ${value}`;
}

export function swissBadge(level: 'ok' | 'warn' | 'block' | 'info', text: string): string {
  const up = text.toUpperCase();
  if (level === 'ok') return c.mintBold(`[${up}]`);
  if (level === 'block') return c.redBold(`[${up}]`);
  if (level === 'warn') return c.amber(`[${up}]`);
  return c.orangeBold(`[${up}]`);
}

export function swissProgressBar(ratio: number, width = 20): string {
  const clamped = Math.max(0, Math.min(1, ratio));
  const filled = Math.round(clamped * width);
  const empty = width - filled;
  const fillStr = c.mint('█'.repeat(filled));
  const emptyStr = c.dim('░'.repeat(empty));
  return `${fillStr}${emptyStr}`;
}

export interface SwissSpinner {
  update(label: string): void;
  succeed(message?: string): void;
  fail(message?: string): void;
  warn(message?: string): void;
  stop(): void;
}

const SWISS_FRAMES = ['◰', '◳', '◲', '◱'];

export function startSpinner(initialLabel: string, plain = false): SwissSpinner {
  const interactive = supportsColor(plain);
  const startedAt = Date.now();
  let label = initialLabel;
  let frame = 0;
  let timer: ReturnType<typeof setInterval> | null = null;
  let stopped = false;

  const elapsed = () => `${((Date.now() - startedAt) / 1000).toFixed(1)}s`;

  const renderFrame = () => {
    if (!interactive || stopped) return;
    const glyph = c.orangeBold(SWISS_FRAMES[frame++ % SWISS_FRAMES.length]!);
    process.stdout.write(`\r  ${glyph} ${c.bone(label)} ${c.dim(elapsed())}\x1b[K`);
  };

  if (interactive) {
    renderFrame();
    timer = setInterval(renderFrame, 90);
    if (typeof timer.unref === 'function') timer.unref();
  }

  const finish = (glyph: string, msg?: string) => {
    if (stopped) return;
    stopped = true;
    if (timer) clearInterval(timer);
    const text = msg ?? label;
    if (interactive) {
      process.stdout.write(`\r  ${glyph} ${text} ${c.dim(elapsed())}\x1b[K\n`);
    } else {
      console.log(`  ${glyph} ${text}`);
    }
  };

  return {
    update(nextLabel: string) {
      label = nextLabel;
      renderFrame();
    },
    succeed(msg?: string) {
      finish(c.mintBold('✓', plain), msg ? c.bone(msg, plain) : c.bone(label, plain));
    },
    warn(msg?: string) {
      finish(c.amber('!', plain), msg ? c.bone(msg, plain) : c.bone(label, plain));
    },
    fail(msg?: string) {
      finish(c.redBold('✗', plain), msg ? c.red(msg, plain) : c.red(label, plain));
    },
    stop() {
      if (stopped) return;
      stopped = true;
      if (timer) clearInterval(timer);
      if (interactive) process.stdout.write('\r\x1b[K');
    },
  };
}
