/** Sentinel sign-in: one account for Grid, NMS, SIM and RUM. Branding on the left, the sign-in card on the right
 *  (card first on small screens). Authentication itself is LoginForm → POST /api/auth/login; App reloads /auth/me. */
import { useEffect } from "react";
import { AuthFooter, AuthHeader } from "../components/auth/AuthChrome";
import { LoginForm } from "../components/auth/LoginForm";
import { PlatformIllustration, WaveField } from "../components/branding/PlatformIllustration";
import { ProductCard } from "../components/branding/ProductCard";
import { ALL_PRODUCTS } from "../lib/products";

export function Login({ onLogin }: { onLogin: () => void }) {
  useEffect(() => { document.title = "Sign in · Sentinel"; }, []);
  return (
    <div className="relative min-h-full w-full overflow-x-hidden bg-bg text-slate-100">
      <div aria-hidden className="pointer-events-none absolute inset-0 bg-[radial-gradient(60rem_36rem_at_0%_0%,rgb(37_99_235/0.07),transparent_70%)]" />
      <WaveField className="pointer-events-none absolute bottom-0 left-0 hidden h-[44vh] w-[70vw] lg:block" />

      <div className="relative mx-auto flex min-h-screen max-w-[1360px] flex-col px-5 py-5 sm:px-10 sm:py-7 lg:px-16">
        <AuthHeader />

        <main className="grid flex-1 items-center gap-10 py-8 lg:grid-cols-[minmax(0,55fr)_minmax(0,45fr)] lg:gap-10 lg:py-6 xl:gap-14">
          <section className="order-2 lg:order-1" aria-labelledby="platform-heading">
            <p className="text-[13px] font-semibold uppercase tracking-[0.16em] text-brand-400">Sentinel platform</p>
            <h2 id="platform-heading" className="mt-3 max-w-[680px] text-[28px] font-bold leading-[1.18] tracking-[-0.025em] text-slate-100 sm:text-[32px] xl:text-[35px] 2xl:text-[38px]">
              Security, network and infrastructure operations in one platform.
            </h2>
            <p className="mt-4 max-w-[540px] text-[16px] leading-relaxed text-muted sm:text-[17px]">
              Four products, one sign-in. Access the complete Sentinel workspace with a unified experience.
            </p>
            <ul className="mt-7 grid max-w-[720px] gap-4 sm:auto-rows-fr sm:grid-cols-2" aria-label="Sentinel products">
              {ALL_PRODUCTS.map((p) => <li key={p} className="flex"><ProductCard product={p} /></li>)}
            </ul>
            {/* decorative: only where the screen is tall enough to show it without pushing the footer off screen */}
            <PlatformIllustration className="mt-2 hidden h-auto w-full max-w-[440px] [@media(min-width:1024px)_and_(min-height:860px)]:block 2xl:max-w-[520px]" />
          </section>

          <div className="order-1 flex justify-center lg:order-2 lg:justify-end">
            <LoginForm onLogin={onLogin} />
          </div>
        </main>

        <AuthFooter />
      </div>
    </div>
  );
}
