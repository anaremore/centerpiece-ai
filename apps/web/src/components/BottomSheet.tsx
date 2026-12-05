import { type ReactNode, useEffect, useId, useRef } from "react";

/**
 * A confirmation for high-stakes actions, built on the native `<dialog>`: the browser traps
 * focus, makes the page inert and closes it on Esc. Below `md` it is a sheet along the bottom
 * edge, in thumb reach and clear of the home indicator; from `md` up, a centred dialog.
 *
 * `actions` stack full width on phones with the first one (put Cancel there) at the bottom, a
 * 12px gap from the next, and sit in a right-aligned row on wider screens. The first action also
 * takes focus on open, so Enter never confirms by accident.
 */
export function BottomSheet({
  open,
  onClose,
  title,
  description,
  children,
  actions,
}: {
  open: boolean;
  onClose: () => void;
  title: string;
  description?: ReactNode;
  children?: ReactNode;
  actions: ReactNode;
}) {
  const dialog = useRef<HTMLDialogElement>(null);
  /** Whether the current press started on the backdrop: a drag out of the sheet is no dismissal. */
  const pressedBackdrop = useRef(false);
  const titleId = useId();
  const descriptionId = useId();

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    if (open && !element.open) element.showModal();
    else if (!open && element.open) element.close();
  }, [open]);

  return (
    <dialog
      ref={dialog}
      aria-labelledby={titleId}
      aria-describedby={description ? descriptionId : undefined}
      onClose={() => open && onClose()}
      // A press on the backdrop lands on the dialog itself, outside its padded content.
      onPointerDown={(event) => {
        pressedBackdrop.current = event.target === event.currentTarget;
      }}
      onClick={(event) => {
        const onBackdrop = pressedBackdrop.current && event.target === event.currentTarget;
        pressedBackdrop.current = false;
        if (onBackdrop) onClose();
      }}
      className="fixed inset-x-0 bottom-0 m-0 mt-auto w-full max-w-none rounded-t-2xl border-t border-line-strong bg-panel p-0 text-text shadow-2xl backdrop:bg-black/40 backdrop:backdrop-blur-[2px] md:m-auto md:w-[calc(100%-2rem)] md:max-w-md md:rounded-2xl md:border"
    >
      <div className="flex flex-col gap-4 px-4 pt-5 pb-[calc(1rem+env(safe-area-inset-bottom))] md:p-5">
        <div aria-hidden className="mx-auto -mt-2 h-1 w-10 rounded-full bg-line-strong md:hidden" />
        <div className="flex flex-col gap-1.5">
          <h2 id={titleId} className="text-base font-semibold text-balance">
            {title}
          </h2>
          {description && (
            <div id={descriptionId} className="text-muted text-pretty">
              {description}
            </div>
          )}
        </div>
        {children}
        <div className="flex flex-col-reverse gap-3 md:flex-row md:justify-end md:gap-2 max-md:*:w-full">
          {actions}
        </div>
      </div>
    </dialog>
  );
}
