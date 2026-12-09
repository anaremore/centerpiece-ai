import { Check, CloudSun } from "lucide-react";
import { useEffect, useState } from "react";
import {
  api,
  type TemperatureUnit,
  type WeatherGeocodeResult,
  type WeatherLocation,
} from "../../api";
import { Badge, Button, ErrorNote, Input } from "../../components/ui";
import { useAction } from "../../hooks";
import { useRemote } from "../../relay/remote";
import { formatCoord, MAX_WEATHER_LABEL_CHARS, validateWeatherInput } from "../weatherModel";

/**
 * Quiet optional Weather card in Settings → Connections (Issue #109).
 * Loopback-only: never shown on paired devices, never uses GPS or IP geolocation.
 */
export function WeatherSettingsCard({
  saved,
  onSaved,
}: {
  saved?: WeatherLocation | null;
  onSaved: () => void;
}) {
  if (useRemote().mode === "remote") return null;
  return <WeatherSettingsCardLocal saved={saved} onSaved={onSaved} />;
}

function WeatherSettingsCardLocal({
  saved,
  onSaved,
}: {
  saved?: WeatherLocation | null;
  onSaved: () => void;
}) {
  const [currentSaved, setCurrentSaved] = useState<WeatherLocation | null>(saved ?? null);
  const [query, setQuery] = useState("");
  const [candidates, setCandidates] = useState<WeatherGeocodeResult[]>([]);
  const [searchedEmpty, setSearchedEmpty] = useState(false);
  const [showManual, setShowManual] = useState(false);

  const [label, setLabel] = useState(saved?.label ?? "");
  const [lat, setLat] = useState(saved ? formatCoord(saved.latitude) : "");
  const [lon, setLon] = useState(saved ? formatCoord(saved.longitude) : "");
  const [units, setUnits] = useState<TemperatureUnit>(saved?.units ?? "fahrenheit");
  const [problem, setProblem] = useState<string>();

  const search = useAction();
  const save = useAction();
  const clear = useAction();
  const busy = search.busy || save.busy || clear.busy;

  useEffect(() => {
    if (saved !== undefined) {
      setCurrentSaved(saved ?? null);
    }
    if (saved) {
      setLabel(saved.label);
      setLat(formatCoord(saved.latitude));
      setLon(formatCoord(saved.longitude));
      setUnits(saved.units);
    }
  }, [saved]);

  function pickCandidate(candidate: WeatherGeocodeResult) {
    setLabel(candidate.label);
    setLat(formatCoord(candidate.latitude));
    setLon(formatCoord(candidate.longitude));
    setCandidates([]);
    setSearchedEmpty(false);
    setProblem(undefined);
  }

  function handleSave() {
    const check = validateWeatherInput(label, lat, lon, units);
    if (!check.ok) {
      setProblem(check.error);
      return;
    }
    setProblem(undefined);
    void save.run(async () => {
      await api.saveSettings({ weather_location: check.value });
      setCurrentSaved(check.value);
      setCandidates([]);
      onSaved();
    });
  }

  function handleClear() {
    setProblem(undefined);
    void clear.run(async () => {
      await api.saveSettings({ weather_location: null });
      setCurrentSaved(null);
      setLabel("");
      setLat("");
      setLon("");
      setQuery("");
      setCandidates([]);
      setSearchedEmpty(false);
      onSaved();
    });
  }

  const configured = Boolean(currentSaved);
  const hasDraft = label.trim() !== "" && lat.trim() !== "" && lon.trim() !== "";

  return (
    <div className="flex flex-col gap-2.5 rounded-lg border border-line bg-panel p-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="flex items-center gap-1.5 font-medium">
          <CloudSun aria-hidden className="size-4 text-muted" /> Weather (optional)
        </p>
        <Badge tone={configured ? "local" : "neutral"}>
          {configured ? "Configured" : "Not configured"}
        </Badge>
      </div>
      <p className="text-muted">
        Zero-key local forecasts via Open-Meteo for chat and morning briefings. Never uses GPS or
        IP geolocation — only the location you save here, stored encrypted on this machine.
      </p>

      {currentSaved && (
        <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-raised px-2.5 py-2 text-xs ring-1 ring-line ring-inset">
          <p role="status" className="min-w-0 truncate text-text">
            <Check aria-hidden className="mr-1 inline size-3.5" />
            {currentSaved.label} · {currentSaved.units === "celsius" ? "°C" : "°F"}
            <span className="ml-1.5 text-muted tabular-nums">
              ({formatCoord(currentSaved.latitude)}, {formatCoord(currentSaved.longitude)})
            </span>
          </p>
          <Button look="ghost" disabled={busy} onClick={handleClear}>
            Clear
          </Button>
        </div>
      )}

      <form
        className="flex flex-wrap gap-2"
        onSubmit={(event) => {
          event.preventDefault();
          const trimmed = query.trim();
          if (!trimmed) return;
          setProblem(undefined);
          setSearchedEmpty(false);
          void search.run(async () => {
            const res = await api.geocodeWeather(trimmed);
            setCandidates(res.results);
            setSearchedEmpty(res.results.length === 0);
          });
        }}
      >
        <Input
          className="min-w-0 flex-1"
          aria-label="Search city for weather"
          autoComplete="off"
          maxLength={MAX_WEATHER_LABEL_CHARS}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          placeholder="Search city (e.g. Austin, Seattle, Tokyo)"
        />
        <Button type="submit" look="ghost" disabled={busy || query.trim() === ""}>
          {search.busy ? "Searching…" : "Search"}
        </Button>
      </form>

      {candidates.length > 0 && (
        <ul className="flex flex-col gap-1" aria-label="City matches">
          {candidates.map((c, idx) => (
            <li key={`${c.label}-${idx}`}>
              <button
                type="button"
                className="flex w-full items-center justify-between gap-2 rounded-md bg-raised px-2.5 py-1.5 text-left text-xs text-text ring-1 ring-line ring-inset transition-colors hover:bg-float focus-visible:outline-2 focus-visible:outline-accent"
                onClick={() => pickCandidate(c)}
              >
                <span className="min-w-0 truncate font-medium">{c.label}</span>
                <span className="shrink-0 text-muted tabular-nums">
                  {formatCoord(c.latitude)}, {formatCoord(c.longitude)}
                </span>
              </button>
            </li>
          ))}
        </ul>
      )}
      {searchedEmpty && <p className="text-xs text-muted">No matching cities found.</p>}

      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1" role="group" aria-label="Temperature units">
          <Button
            type="button"
            look={units === "fahrenheit" ? "primary" : "ghost"}
            disabled={busy}
            aria-pressed={units === "fahrenheit"}
            onClick={() => setUnits("fahrenheit")}
          >
            °F
          </Button>
          <Button
            type="button"
            look={units === "celsius" ? "primary" : "ghost"}
            disabled={busy}
            aria-pressed={units === "celsius"}
            onClick={() => setUnits("celsius")}
          >
            °C
          </Button>
        </div>
        <button
          type="button"
          className="text-xs text-muted underline-offset-2 hover:text-text hover:underline"
          onClick={() => setShowManual((v) => !v)}
        >
          {showManual ? "Hide coordinates" : "Enter coordinates manually"}
        </button>
      </div>

      {showManual && (
        <div className="grid grid-cols-1 gap-2 sm:grid-cols-3">
          <Input
            aria-label="Weather location label"
            maxLength={MAX_WEATHER_LABEL_CHARS}
            value={label}
            onChange={(event) => {
              setLabel(event.target.value);
              setProblem(undefined);
            }}
            placeholder="Label (e.g. Austin, TX)"
          />
          <Input
            aria-label="Weather latitude"
            inputMode="decimal"
            value={lat}
            onChange={(event) => {
              setLat(event.target.value);
              setProblem(undefined);
            }}
            placeholder="Latitude (-90 to 90)"
          />
          <Input
            aria-label="Weather longitude"
            inputMode="decimal"
            value={lon}
            onChange={(event) => {
              setLon(event.target.value);
              setProblem(undefined);
            }}
            placeholder="Longitude (-180 to 180)"
          />
        </div>
      )}

      {hasDraft && (
        <div className="flex flex-wrap items-center justify-between gap-2 border-t border-line pt-2">
          <p className="min-w-0 truncate text-xs text-muted tabular-nums">
            Selected: <span className="text-text">{label.trim()}</span> ({lat.trim()}, {lon.trim()}) ·{" "}
            {units === "celsius" ? "°C" : "°F"}
          </p>
          <Button type="button" disabled={busy} onClick={handleSave}>
            {save.busy ? "Saving…" : "Save"}
          </Button>
        </div>
      )}

      <ErrorNote>{problem ?? search.error ?? save.error ?? clear.error}</ErrorNote>
    </div>
  );
}
