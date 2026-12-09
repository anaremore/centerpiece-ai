import { Search, X } from "lucide-react";
import { Input, Select } from "./ui";

export interface Filter {
  id: string;
  label: string;
  /** The empty string stands for "no filter". */
  value: string;
  options: { value: string; label: string }[];
  onChange: (value: string) => void;
}

/** Search and choices that narrow down what is shown next to it. */
export function FilterBar({
  search,
  filters = [],
}: {
  search?: {
    label: string;
    value: string;
    onChange: (value: string) => void;
    maxLength?: number;
  };
  filters?: Filter[];
}) {
  return (
    <div role="search" className="flex flex-wrap gap-2">
      {search && (
        <div className="relative min-w-40 grow">
          <label className="block">
            <span className="sr-only">{search.label}</span>
            <Search
              aria-hidden
              className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted"
            />
            <Input
              type="search"
              className={`w-full pl-9 ${search.value ? "pr-9" : ""}`}
              placeholder={search.label}
              maxLength={search.maxLength}
              value={search.value}
              onChange={(event) => search.onChange(event.target.value)}
            />
          </label>
          {search.value && (
            <button
              type="button"
              aria-label={`Clear ${search.label.replace(/…$/, "")}`}
              onClick={() => search.onChange("")}
              className="absolute top-1/2 right-1.5 inline-flex size-7 -translate-y-1/2 items-center justify-center rounded-md text-muted transition-colors hover:bg-raised hover:text-text"
            >
              <X aria-hidden className="size-4" />
            </button>
          )}
        </div>
      )}
      {filters.map((filter) => (
        <Select
          key={filter.id}
          aria-label={filter.label}
          value={filter.value}
          onChange={(event) => filter.onChange(event.target.value)}
        >
          <option value="">{filter.label}: all</option>
          {filter.options.map((option) => (
            <option key={option.value} value={option.value}>
              {option.label}
            </option>
          ))}
        </Select>
      ))}
    </div>
  );
}
