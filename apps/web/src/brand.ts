import { createContext, useContext, useEffect, useState } from "react";
import { api, type Brand } from "./api";

const built: Brand = {
  display_name: import.meta.env.VITE_APP_NAME,
  daemon_name: import.meta.env.VITE_DAEMON_NAME,
  tagline: import.meta.env.VITE_TAGLINE,
};

export const BrandContext = createContext(built);

export function useBrand(): Brand {
  return useContext(BrandContext);
}

/** The names this app was built with, replaced by the daemon's own once it answers. */
export function useDaemonBrand(): Brand {
  const [brand, setBrand] = useState(built);
  useEffect(() => {
    let current = true;
    api.brand().then(
      (next) => current && setBrand(next),
      () => {}, // Other requests report an unreachable daemon.
    );
    return () => {
      current = false;
    };
  }, []);
  useEffect(() => {
    document.title = brand.display_name;
  }, [brand]);
  return brand;
}
