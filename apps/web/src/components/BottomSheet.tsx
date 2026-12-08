import { type PointerEvent, type ReactNode, useEffect, useId, useRef } from "react";
import { sheetDismisses, sheetOffset, Velocity } from "./dragModel";

/**
 * A confirmation for high-stakes actions, built on the native `<dialog>`: the browser traps
 * focus, makes the page inert and closes it on Esc. Below `md` it is a sheet along the bottom
 * edge, in thumb reach and clear of the home indicator; from `md` up, a centred dialog.
 *
 * `actions` stack full width on phones with the first one (put Cancel there) at the bottom, a
 * 12px gap from the next, and sit in a right-aligned row on wider screens. The first action also
 * takes focus on open, so Enter never confirms by accident.
 *
 * Issue #94: on a phone the handle drags: the sheet follows the finger down, rubber-bands up, and
 * closes when let go past 96px or on a downward flick. The offset is written straight to the
 * element, so a drag never re-renders; the snap back is instant under reduced motion.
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
  /** The drag in progress on the handle, if any. */
  const drag = useRef<{ id: number; startY: number; dy: number; velocity: Velocity }>(undefined);

  const settle = (element: HTMLDialogElement, dismiss: boolean) => {
    if (dismiss) {
      onClose();
      // If onClose declined dismissal (e.g. delete in flight), snap the open sheet back cleanly.
      element.style.transition = "transform 200ms cubic-bezier(0.2, 0.8, 0.2, 1)";
      element.style.transform = "";
      return;
    }
    element.style.transition = "transform 200ms cubic-bezier(0.2, 0.8, 0.2, 1)";
    element.style.transform = "";
  };
  const onHandleDown = (event: PointerEvent<HTMLDivElement>) => {
    if (event.pointerType === "mouse" && event.button !== 0) return;
    event.currentTarget.setPointerCapture?.(event.pointerId);
    const velocity = new Velocity();
    velocity.add({ x: event.clientX, y: event.clientY, t: event.timeStamp });
    drag.current = { id: event.pointerId, startY: event.clientY, dy: 0, velocity };
    if (dialog.current) dialog.current.style.transition = "none";
  };
  const onHandleMove = (event: PointerEvent<HTMLDivElement>) => {
    const current = drag.current;
    const element = dialog.current;
    if (!current || current.id !== event.pointerId || !element) return;
    current.dy = event.clientY - current.startY;
    current.velocity.add({ x: event.clientX, y: event.clientY, t: event.timeStamp });
    element.style.transform = `translateY(${sheetOffset(current.dy)}px)`;
  };
  const onHandleEnd = (event: PointerEvent<HTMLDivElement>, cancelled: boolean) => {
    const current = drag.current;
    const element = dialog.current;
    if (!current || current.id !== event.pointerId) return;
    drag.current = undefined;
    if (!element) return;
    const { vy } = current.velocity.at(event.timeStamp);
    settle(element, !cancelled && sheetDismisses(current.dy, vy));
  };

  useEffect(() => {
    const element = dialog.current;
    if (!element) return;
    if (open && !element.open) {
      // A sheet dragged away last time opens where it belongs, with the usual entry.
      element.style.transform = "";
      element.style.transition = "";
      element.showModal();
    } else if (!open && element.open) element.close();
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
      <div className="flex flex-col gap-4 px-4 pt-5 pb-[calc(1rem+var(--safe-bottom))] md:p-5">
        {/* The visible handle is 4px; the strip around it takes the drag (44px tall). */}
        <div
          aria-hidden
          onPointerDown={onHandleDown}
          onPointerMove={onHandleMove}
          onPointerUp={(event) => onHandleEnd(event, false)}
          onPointerCancel={(event) => onHandleEnd(event, true)}
          className="-mx-4 -mt-5 -mb-7 flex h-11 cursor-grab touch-none items-center justify-center active:cursor-grabbing md:hidden"
        >
          <div className="h-1 w-10 rounded-full bg-line-strong" />
        </div>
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
