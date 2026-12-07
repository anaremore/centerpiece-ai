import type { ComponentProps, ReactNode } from "react";
import type { Domain, Trust } from "../api";
import { DOMAINS } from "../api";
import { domainLabel } from "../labels";
import { trustBadge, trustLabel } from "./badgeModel";

export type Tone = "neutral" | "local" | "cloud" | "ask" | "danger";

export const toneText: Record<Tone, string> = {
  neutral: "text-muted",
  local: "text-local",
  cloud: "text-cloud",
  ask: "text-ask",
  danger: "text-danger",
};

export function Badge({
  tone = "neutral",
  className = "",
  children,
}: {
  tone?: Tone;
  className?: string;
  children: ReactNode;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md bg-raised px-1.5 py-0.5 text-xs font-medium whitespace-nowrap tabular-nums ring-1 ring-line ring-inset ${toneText[tone]} ${className}`}
    >
      {children}
    </span>
  );
}

export function DomainBadge({ domain }: { domain: Domain }) {
  return <Badge>{domainLabel[domain]}</Badge>;
}

export { trustLabel };

/** Issue #82: no badge for the user's own content; see `trustBadge`. */
export function TrustBadge({ trust, escalate = false }: { trust: Trust; escalate?: boolean }) {
  const badge = trustBadge(trust, escalate);
  if (!badge) return null;
  return (
    <Badge tone={badge.tone}>
      <span aria-hidden>↗</span>
      {badge.label}
    </Badge>
  );
}

const buttonLook = {
  primary: "bg-text text-bg shadow-xs hover:opacity-90",
  secondary: "border border-line bg-panel shadow-xs hover:border-line-strong hover:bg-raised",
  ghost: "text-muted hover:bg-raised hover:text-text",
  danger: "border border-danger/50 text-danger hover:bg-danger/10",
};

export function Button({
  look = "secondary",
  className = "",
  ...props
}: ComponentProps<"button"> & { look?: keyof typeof buttonLook }) {
  return (
    <button
      type="button"
      className={`inline-flex min-h-11 md:min-h-9 items-center justify-center gap-2 rounded-lg px-3 font-medium whitespace-nowrap transition-[color,background-color,border-color,opacity] duration-150 disabled:cursor-not-allowed disabled:opacity-50 ${buttonLook[look]} ${className}`}
      {...props}
    />
  );
}

const fieldLook =
  "min-h-11 md:min-h-9 min-w-0 rounded-lg border border-line bg-panel px-3 text-text tabular-nums transition-colors placeholder:text-muted hover:border-line-strong focus:border-line-strong disabled:opacity-50";

/** A borderless pill for controls inside a composer bar: quiet until hovered. */
const ghostFieldLook =
  "min-h-8 min-w-0 rounded-lg border border-transparent bg-transparent px-2 text-xs font-medium text-muted transition-colors hover:bg-raised hover:text-text disabled:opacity-50";

export function Input({ className = "", ...props }: ComponentProps<"input">) {
  return <input className={`${fieldLook} ${className}`} {...props} />;
}

export function Select({
  className = "",
  look = "field",
  ...props
}: ComponentProps<"select"> & { look?: "field" | "ghost" }) {
  const base = look === "ghost" ? ghostFieldLook : `${fieldLook} px-2`;
  return <select className={`${base} ${className}`} {...props} />;
}

export function DomainSelect({
  value,
  onChange,
  label,
}: {
  value: Domain;
  onChange: (domain: Domain) => void;
  label: string;
}) {
  return (
    <Select
      aria-label={label}
      title={label}
      value={value}
      onChange={(event) => onChange(event.target.value as Domain)}
    >
      {DOMAINS.map((domain) => (
        <option key={domain} value={domain}>
          {domainLabel[domain]}
        </option>
      ))}
    </Select>
  );
}

export function ErrorNote({ children }: { children: ReactNode }) {
  if (!children) return null;
  return (
    <p role="alert" className="rounded-lg bg-danger/10 px-3 py-2 text-danger">
      {children}
    </p>
  );
}
