// Augment Svelte HTML dialog attributes for the standard `closedby` attribute.
declare global {
  namespace svelteHTML {
    interface HTMLAttributes<T> {
      closedby?: T extends HTMLDialogElement ? 'any' | 'closerequest' | 'none' : never;
    }
  }
}

export {};
