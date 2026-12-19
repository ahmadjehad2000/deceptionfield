import { useEffect, useId, useRef, useState } from "react";

/** Read-only text with a Copy button that says whether it worked; the text is selected as a fallback. */
export function CopyBox({ label, value, rows = 3, focusOnMount = false }: { label: string; value: string; rows?: number; focusOnMount?: boolean }) {
  const id = useId();
  const box = useRef<HTMLTextAreaElement>(null);
  const [note, setNote] = useState("");
  useEffect(() => {
    if (focusOnMount) box.current?.focus();
  }, [focusOnMount]);
  async function copy() {
    try {
      if (!navigator.clipboard) throw new Error("no clipboard");
      await navigator.clipboard.writeText(value);
      setNote("Copied");
    } catch {
      box.current?.select();
      setNote("Copy failed, select the text and copy it yourself");
    }
  }
  return (
    <div className="token">
      <label htmlFor={id}>{label}</label>
      <textarea id={id} ref={box} readOnly rows={rows} wrap="off" value={value} spellCheck={false} onFocus={(e) => e.currentTarget.select()} />
      <button type="button" onClick={copy}>Copy</button>
      <p role="status" className="muted">{note}</p>
    </div>
  );
}
