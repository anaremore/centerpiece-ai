import { useState } from "react";
import { Button, ErrorNote } from "../components/ui";
import { hardening } from "../hardeningClient";
import { useAction } from "../hooks";

/**
 * Google Photos Picker (Issue #13d): the user picks photos in Google's own page, then this imports
 * just those. Only on this machine; the daemon checks the link, and so does `hardening`.
 */
export function GooglePhotosImport({ slug }: { slug: string }) {
  const action = useAction();
  const [session, setSession] = useState<{ id: string; uri: string }>();
  const [note, setNote] = useState<string>();

  const start = () =>
    void action.run(async () => {
      setNote(undefined);
      const started = await hardening.startGooglePhotosSession(slug);
      setSession({ id: started.session_id, uri: started.picker_uri });
      window.open(started.picker_uri, "_blank", "noopener,noreferrer");
    });

  const finish = (id: string) =>
    void action.run(async () => {
      const result = await hardening.importGooglePhotosSession(slug, id);
      if (result.status === "pending") {
        setNote("Nothing picked yet. Choose photos in the Google Photos tab, then finish.");
        return;
      }
      setSession(undefined);
      const count = `Imported ${result.imported} ${result.imported === 1 ? "photo" : "photos"}`;
      setNote(result.duplicates > 0 ? `${count} (${result.duplicates} already here)` : count);
    });

  return (
    <div className="flex w-full flex-col gap-1">
      <div className="flex flex-wrap items-center gap-2">
        {session ? (
          <>
            <Button look="primary" disabled={action.busy} onClick={() => finish(session.id)}>
              Finish import
            </Button>
            <a className="underline" href={session.uri} target="_blank" rel="noopener noreferrer">
              Open Google Photos
            </a>
          </>
        ) : (
          <Button disabled={action.busy} onClick={start}>
            Import from Google Photos
          </Button>
        )}
        {note && (
          <span role="status" className="text-muted">
            {note}
          </span>
        )}
      </div>
      <ErrorNote>{action.error}</ErrorNote>
    </div>
  );
}
