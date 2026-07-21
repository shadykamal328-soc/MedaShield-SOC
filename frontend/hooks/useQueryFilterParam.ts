"use client";

import { useEffect, useState } from "react";

const SEARCH_NAV_EVENT = "sentraiq:global-search:navigate";

export function notifyQueryNavigation(href: string): void {
  if (typeof window === "undefined") return;
  window.dispatchEvent(new CustomEvent(SEARCH_NAV_EVENT, { detail: { href } }));
}

export function useQueryFilterParam(param = "q"): string {
  const [value, setValue] = useState("");

  useEffect(() => {
    function readCurrentUrl() {
      setValue(new URLSearchParams(window.location.search).get(param) || "");
    }

    function readFromSearchNavigation(event: Event) {
      const href = (event as CustomEvent<{ href?: string }>).detail?.href;
      if (!href) {
        readCurrentUrl();
        return;
      }
      const next = new URL(href, window.location.origin);
      if (next.pathname === window.location.pathname) {
        setValue(next.searchParams.get(param) || "");
      }
    }

    readCurrentUrl();
    window.addEventListener("popstate", readCurrentUrl);
    window.addEventListener(SEARCH_NAV_EVENT, readFromSearchNavigation);
    return () => {
      window.removeEventListener("popstate", readCurrentUrl);
      window.removeEventListener(SEARCH_NAV_EVENT, readFromSearchNavigation);
    };
  }, [param]);

  return value;
}
