"use client";

import { useEffect } from "react";

export function HydrationMarker() {
  useEffect(() => {
    document.documentElement.dataset.clientHydrated = "true";
  }, []);

  return null;
}
