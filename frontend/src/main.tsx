import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import { MutationCache, QueryClient, QueryClientProvider } from "@tanstack/react-query";
import App from "./App";
import { ThemeProvider } from "./lib/theme";
import { Toaster, toast } from "./components/Toast";
import "./index.css";

// mutations opt in to feedback toasts with meta: { toast: "Preferences saved" } (errors toast with the server's message)
const mutationCache = new MutationCache({
  onSuccess: (_d, _v, _c, m) => { if (typeof m.meta?.toast === "string") toast(m.meta.toast); },
  onError: (e, _v, _c, m) => { if (typeof m.meta?.toast === "string") toast(`Not saved: ${(e as Error).message}`, "error"); },
});
const qc = new QueryClient({ mutationCache, defaultOptions: { queries: { retry: 1, refetchOnWindowFocus: false, staleTime: 10_000 } } });

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <ThemeProvider>
      <QueryClientProvider client={qc}>
        <BrowserRouter><App /></BrowserRouter>
        <Toaster />
      </QueryClientProvider>
    </ThemeProvider>
  </React.StrictMode>,
);
