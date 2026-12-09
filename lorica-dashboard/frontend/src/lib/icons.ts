/**
 * The dashboard's icons, one glyph per name, drawn by `Icon.svelte` as
 * stroked 24x24 shapes. Shapes, not SVG markup: no icon goes through
 * `{@html}`. A glyph is drawn in currentColor, so a button colours it.
 */

export type IconShape =
  | { tag: 'path'; d: string }
  | { tag: 'circle'; cx: string; cy: string; r: string }
  | { tag: 'line'; x1: string; y1: string; x2: string; y2: string }
  | { tag: 'polyline'; points: string }
  | { tag: 'polygon'; points: string }
  | { tag: 'rect'; x: string; y: string; width: string; height: string; rx?: string; ry?: string };

const GLYPHS = {
  'activity': [
    { tag: 'polyline', points: '22 12 18 12 15 21 9 3 6 12 2 12' },
  ],
  'aperture': [
    { tag: 'circle', cx: '12', cy: '12', r: '10' },
    { tag: 'line', x1: '14.31', y1: '8', x2: '20.05', y2: '17.94' },
    { tag: 'line', x1: '9.69', y1: '8', x2: '21.17', y2: '8' },
    { tag: 'line', x1: '7.38', y1: '12', x2: '13.12', y2: '2.06' },
    { tag: 'line', x1: '9.69', y1: '16', x2: '3.95', y2: '6.06' },
    { tag: 'line', x1: '14.31', y1: '16', x2: '2.83', y2: '16' },
    { tag: 'line', x1: '16.62', y1: '12', x2: '10.88', y2: '21.94' },
  ],
  'check': [
    { tag: 'polyline', points: '20 6 9 17 4 12' },
  ],
  'chevron-down': [
    { tag: 'polyline', points: '6 9 12 15 18 9' },
  ],
  'chevron-right': [
    { tag: 'polyline', points: '9 6 15 12 9 18' },
  ],
  'chevron-up': [
    { tag: 'polyline', points: '18 15 12 9 6 15' },
  ],
  'clock': [
    { tag: 'circle', cx: '12', cy: '12', r: '10' },
    { tag: 'polyline', points: '12 6 12 12 16 14' },
  ],
  'cluster': [
    { tag: 'circle', cx: '12', cy: '5', r: '2' },
    { tag: 'circle', cx: '5', cy: '19', r: '2' },
    { tag: 'circle', cx: '19', cy: '19', r: '2' },
    { tag: 'path', d: 'M12 7v4M12 11l-6 6M12 11l6 6' },
  ],
  'copy': [
    { tag: 'rect', x: '9', y: '9', width: '13', height: '13', rx: '2' },
    { tag: 'path', d: 'M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1' },
  ],
  'corner-up-left': [
    { tag: 'polyline', points: '9 14 4 9 9 4' },
    { tag: 'path', d: 'M20 20v-7a4 4 0 0 0-4-4H4' },
  ],
  'cpu': [
    { tag: 'rect', x: '4', y: '4', width: '16', height: '16', rx: '2' },
    { tag: 'rect', x: '9', y: '9', width: '6', height: '6' },
    { tag: 'path', d: 'M15 2v2' },
    { tag: 'path', d: 'M15 20v2' },
    { tag: 'path', d: 'M2 15h2' },
    { tag: 'path', d: 'M2 9h2' },
    { tag: 'path', d: 'M20 15h2' },
    { tag: 'path', d: 'M20 9h2' },
    { tag: 'path', d: 'M9 2v2' },
    { tag: 'path', d: 'M9 20v2' },
  ],
  'download': [
    { tag: 'path', d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4' },
    { tag: 'polyline', points: '7 10 12 15 17 10' },
    { tag: 'line', x1: '12', y1: '15', x2: '12', y2: '3' },
  ],
  'edit': [
    { tag: 'path', d: 'M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7' },
    { tag: 'path', d: 'M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z' },
  ],
  'eye': [
    { tag: 'path', d: 'M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z' },
    { tag: 'circle', cx: '12', cy: '12', r: '3' },
  ],
  'eye-off': [
    { tag: 'path', d: 'M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24' },
    { tag: 'line', x1: '1', y1: '1', x2: '23', y2: '23' },
  ],
  'globe': [
    { tag: 'circle', cx: '12', cy: '12', r: '10' },
    { tag: 'line', x1: '2', y1: '12', x2: '22', y2: '12' },
    { tag: 'path', d: 'M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10 15.3 15.3 0 0 1 4-10z' },
  ],
  'grid': [
    { tag: 'rect', x: '3', y: '3', width: '7', height: '7' },
    { tag: 'rect', x: '14', y: '3', width: '7', height: '7' },
    { tag: 'rect', x: '3', y: '14', width: '7', height: '7' },
    { tag: 'rect', x: '14', y: '14', width: '7', height: '7' },
  ],
  'key': [
    { tag: 'path', d: 'M21 2l-2 2m-7.61 7.61a5.5 5.5 0 1 1-7.778 7.778 5.5 5.5 0 0 1 7.777-7.777zm0 0L15.5 7.5m0 0l3 3L22 7l-3-3m-3.5 3.5L19 4' },
  ],
  'list': [
    { tag: 'line', x1: '8', y1: '6', x2: '21', y2: '6' },
    { tag: 'line', x1: '8', y1: '12', x2: '21', y2: '12' },
    { tag: 'line', x1: '8', y1: '18', x2: '21', y2: '18' },
    { tag: 'line', x1: '3', y1: '6', x2: '3.01', y2: '6' },
    { tag: 'line', x1: '3', y1: '12', x2: '3.01', y2: '12' },
    { tag: 'line', x1: '3', y1: '18', x2: '3.01', y2: '18' },
  ],
  'lock': [
    { tag: 'rect', x: '3', y: '11', width: '18', height: '11', rx: '2' },
    { tag: 'path', d: 'M7 11V7a5 5 0 0 1 10 0v4' },
  ],
  'log-out': [
    { tag: 'path', d: 'M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4' },
    { tag: 'polyline', points: '16 17 21 12 16 7' },
    { tag: 'line', x1: '21', y1: '12', x2: '9', y2: '12' },
  ],
  'minus': [
    { tag: 'line', x1: '5', y1: '12', x2: '19', y2: '12' },
  ],
  'play': [
    { tag: 'polygon', points: '5 3 19 12 5 21 5 3' },
  ],
  'plus': [
    { tag: 'line', x1: '12', y1: '5', x2: '12', y2: '19' },
    { tag: 'line', x1: '5', y1: '12', x2: '19', y2: '12' },
  ],
  'power': [
    { tag: 'path', d: 'M18.36 6.64a9 9 0 1 1-12.73 0' },
    { tag: 'line', x1: '12', y1: '2', x2: '12', y2: '12' },
  ],
  'radio': [
    { tag: 'circle', cx: '12', cy: '12', r: '2' },
    { tag: 'path', d: 'M16.24 7.76a6 6 0 0 1 0 8.49m-8.48-.01a6 6 0 0 1 0-8.49m11.31-2.82a10 10 0 0 1 0 14.14m-14.14 0a10 10 0 0 1 0-14.14' },
  ],
  'rotate-cw': [
    { tag: 'polyline', points: '23 4 23 10 17 10' },
    { tag: 'polyline', points: '1 20 1 14 7 14' },
    { tag: 'path', d: 'M3.51 9a9 9 0 0 1 14.85-3.36L23 10M1 14l4.64 4.36A9 9 0 0 0 20.49 15' },
  ],
  'route': [
    { tag: 'circle', cx: '6', cy: '19', r: '3' },
    { tag: 'path', d: 'M9 19h8.5a3.5 3.5 0 0 0 0-7h-11a3.5 3.5 0 0 1 0-7H15' },
    { tag: 'circle', cx: '18', cy: '5', r: '3' },
  ],
  'send': [
    { tag: 'line', x1: '22', y1: '2', x2: '11', y2: '13' },
    { tag: 'polygon', points: '22 2 15 22 11 13 2 9 22 2' },
  ],
  'server': [
    { tag: 'rect', x: '2', y: '2', width: '20', height: '8', rx: '2' },
    { tag: 'rect', x: '2', y: '14', width: '20', height: '8', rx: '2' },
    { tag: 'line', x1: '6', y1: '6', x2: '6.01', y2: '6' },
    { tag: 'line', x1: '6', y1: '18', x2: '6.01', y2: '18' },
  ],
  'settings': [
    { tag: 'circle', cx: '12', cy: '12', r: '3' },
    { tag: 'path', d: 'M19.4 15a1.65 1.65 0 0 0 .33 1.82l.06.06a2 2 0 0 1-2.83 2.83l-.06-.06a1.65 1.65 0 0 0-1.82-.33 1.65 1.65 0 0 0-1 1.51V21a2 2 0 0 1-4 0v-.09A1.65 1.65 0 0 0 9 19.4a1.65 1.65 0 0 0-1.82.33l-.06.06a2 2 0 0 1-2.83-2.83l.06-.06A1.65 1.65 0 0 0 4.68 15a1.65 1.65 0 0 0-1.51-1H3a2 2 0 0 1 0-4h.09A1.65 1.65 0 0 0 4.6 9a1.65 1.65 0 0 0-.33-1.82l-.06-.06a2 2 0 0 1 2.83-2.83l.06.06A1.65 1.65 0 0 0 9 4.68a1.65 1.65 0 0 0 1-1.51V3a2 2 0 0 1 4 0v.09a1.65 1.65 0 0 0 1 1.51 1.65 1.65 0 0 0 1.82-.33l.06-.06a2 2 0 0 1 2.83 2.83l-.06.06A1.65 1.65 0 0 0 19.4 9a1.65 1.65 0 0 0 1.51 1H21a2 2 0 0 1 0 4h-.09a1.65 1.65 0 0 0-1.51 1z' },
  ],
  'shield': [
    { tag: 'path', d: 'M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z' },
  ],
  'slash': [
    { tag: 'circle', cx: '12', cy: '12', r: '10' },
    { tag: 'line', x1: '4.93', y1: '4.93', x2: '19.07', y2: '19.07' },
  ],
  'stream': [
    { tag: 'path', d: 'M3 8h14' },
    { tag: 'path', d: 'M14 5l3 3-3 3' },
    { tag: 'path', d: 'M21 16H7' },
    { tag: 'path', d: 'M10 13l-3 3 3 3' },
  ],
  'tool': [
    { tag: 'path', d: 'M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z' },
  ],
  'trash': [
    { tag: 'polyline', points: '3 6 5 6 21 6' },
    { tag: 'path', d: 'M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2' },
    { tag: 'line', x1: '10', y1: '11', x2: '10', y2: '17' },
    { tag: 'line', x1: '14', y1: '11', x2: '14', y2: '17' },
  ],
  'unlock': [
    { tag: 'rect', x: '3', y: '11', width: '18', height: '11', rx: '2', ry: '2' },
    { tag: 'path', d: 'M7 11V7a5 5 0 0 1 9.9-1' },
  ],
  'upload': [
    { tag: 'path', d: 'M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4' },
    { tag: 'polyline', points: '17 8 12 3 7 8' },
    { tag: 'line', x1: '12', y1: '3', x2: '12', y2: '15' },
  ],
  'x': [
    { tag: 'line', x1: '18', y1: '6', x2: '6', y2: '18' },
    { tag: 'line', x1: '6', y1: '6', x2: '18', y2: '18' },
  ],
  'zap': [
    { tag: 'polygon', points: '13 2 3 14 12 14 11 22 21 10 12 10 13 2' },
  ],
} satisfies Record<string, readonly IconShape[]>;

export type IconName = keyof typeof GLYPHS;

export const ICONS: Record<IconName, readonly IconShape[]> = GLYPHS;
