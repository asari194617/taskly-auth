import { createElement, useSyncExternalStore, type ComponentType } from "react";

export type Locale = "ja" | "en";

export function getLocale(): Locale {
  return document.documentElement.lang === "en" ? "en" : "ja";
}

export function tr(ja: string, en: string): string {
  return getLocale() === "ja" ? ja : en;
}

function subscribe(listener: () => void): () => void {
  window.addEventListener("languagechange", listener);
  return () => window.removeEventListener("languagechange", listener);
}

export function useLocale(): Locale {
  return useSyncExternalStore(subscribe, getLocale, () => "ja");
}

export function LocaleRoot({ component: Component }: { component: ComponentType }) {
  useLocale();
  return createElement(Component);
}
