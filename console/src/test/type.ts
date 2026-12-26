import { fireEvent } from "@testing-library/react";

/** Types as a person does: one character at a time, each into what the field shows after the last one. A field that
 * reads its text again at every key loses a comma or a new line here; a single change event (a paste) hides that. */
export function type(field: HTMLElement, text: string) {
  const input = field as HTMLInputElement | HTMLTextAreaElement;
  for (const char of text) fireEvent.change(input, { target: { value: input.value + char } });
}
