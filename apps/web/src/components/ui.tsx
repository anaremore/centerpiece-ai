import type { ComponentProps, ReactNode } from "react";
import type { Domain, Trust } from "../api";
import { DOMAINS } from "../api";
import { domainLabel } from "../labels";

export type Tone = "neutral" | "local" | "cloud" | "ask" | "danger";

export const toneText: Record<Tone, string> = {
  neutral: "text-muted",
  local: "text-local",
  cloud: "text-cloud",
  ask: "text-ask",
  danger: "text-danger",
};

export function Badge({ tone = "neutral", children }: { tone?: Tone; children: ReactNode }) {
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-md bg-raised px-1.5 py-0.5 text-xs font-medium whitespace-nowrap ${toneText[tone]}`}
    >
      {children}
    </span>
  );
}

export function DomainBadge({ domain }: { domain: Domain }) {
  return <Badge>{domainLabel[domain]}</Badge>;
}

export function TrustBadge({ trust }: { trust: Trust }) {
  return trust === "trusted_user" ? (
    <Badge>From you</Badge>
  ) : (
    <Badge tone="ask">External source</Badge>
  );
}

const buttonLook = {
  primary: "bg-text text-bg hover:opacity-90",
  secondary: "border border-line bg-panel hover:bg-raised",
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
      className={`inline-flex min-h-9 items-center justify-center gap-2 rounded-lg px-3 font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-50 ${buttonLook[look]} ${className}`}
      {...props}
    />
  );
}

const fieldLook =
  "min-h-9 min-w-0 rounded-lg border border-line bg-panel px-3 text-text placeholder:text-muted disabled:opacity-50";

export function Input({ className = "", ...props }: ComponentProps<"input">) {
  return <input className={`${fieldLook} ${className}`} {...props} />;
}

export function Select({ className = "", ...props }: ComponentProps<"select">) {
  return <select className={`${fieldLook} px-2 ${className}`} {...props} />;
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
