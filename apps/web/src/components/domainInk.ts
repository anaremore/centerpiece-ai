import type { Domain } from "../api.ts";

/**
 * Issue #93: the mineral / archival inks that mark a domain (a card's header glyph, a starter, a
 * chat row's squircle). Editorial colour only: `--local`, `--cloud` and `--ask` stay reserved for
 * where data may go, so no domain ever borrows them.
 */
export type Ink = "accent" | "lamp" | "plum" | "indigo" | "rose" | "ochre" | "neutral";

/** A thread's or record's domain → its ink. General (`public`) and the rarer domains stay neutral. */
export const DOMAIN_INK: Record<Domain, Ink> = {
  calendar: "accent",
  tasks: "accent",
  finance: "ochre",
  health: "rose",
  smart_home: "lamp",
  media: "plum",
  notes: "plum",
  audio: "plum",
  email: "indigo",
  vision: "indigo",
  activity: "neutral",
  public: "neutral",
};

/** A response card's (or starter's) kind → its ink. An unknown kind is neutral. */
const KIND_INK: Record<string, Ink> = {
  calendar: "accent",
  tasks: "accent",
  finance: "ochre",
  health: "rose",
  smart_home: "lamp",
  media: "plum",
  notes: "plum",
  email: "indigo",
  web_images: "indigo",
  web_search: "indigo",
  images: "indigo",
  vault_photos: "indigo",
  weather: "ochre",
};

export function kindInk(kind: string): Ink {
  return Object.hasOwn(KIND_INK, kind) ? (KIND_INK[kind] as Ink) : "neutral";
}

/**
 * A low-chroma tinted well: the ink at 12% behind the glyph in full ink. Whole class strings, so
 * Tailwind's scanner sees every one.
 */
export const INK_WELL: Record<Ink, string> = {
  accent: "bg-accent/12 text-accent",
  lamp: "bg-lamp/12 text-lamp",
  plum: "bg-ink-plum/12 text-ink-plum",
  indigo: "bg-ink-indigo/12 text-ink-indigo",
  rose: "bg-ink-rose/12 text-ink-rose",
  ochre: "bg-ink-ochre/12 text-ink-ochre",
  neutral: "bg-raised text-muted",
};

/** The glyph's colour alone (a starter's label line). */
export const INK_TEXT: Record<Ink, string> = {
  accent: "text-accent",
  lamp: "text-lamp",
  plum: "text-ink-plum",
  indigo: "text-ink-indigo",
  rose: "text-ink-rose",
  ochre: "text-ink-ochre",
  neutral: "text-muted",
};

/** A MicroBar's fill. */
export const INK_FILL: Record<Ink, string> = {
  accent: "fill-accent",
  lamp: "fill-lamp",
  plum: "fill-ink-plum",
  indigo: "fill-ink-indigo",
  rose: "fill-ink-rose",
  ochre: "fill-ink-ochre",
  neutral: "fill-muted",
};
