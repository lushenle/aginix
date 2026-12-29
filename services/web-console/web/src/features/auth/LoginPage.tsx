import { useEffect, useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate } from "react-router-dom";
import { KeyRound, Loader2, ShieldCheck } from "lucide-react";
import { LanguageSwitcher, useI18n } from "../../i18n";
import { ApiError, sanitizeRelativeNextPath } from "../../lib/api";
import { resolveLandingRoute } from "../../app/routes";
import { useAuth } from "./AuthContext";

export function LoginPage() {
  const { identity, authConfig, isLoading, signInWithDevSession } = useAuth();
  const { t } = useI18n();
  const navigate = useNavigate();
  const location = useLocation();

  const [devToken, setDevToken] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [redirectingTarget, setRedirectingTarget] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    const handlePageShow = () => {
      setRedirectingTarget(null);
    };
    window.addEventListener("pageshow", handlePageShow);
    return () => window.removeEventListener("pageshow", handlePageShow);
  }, []);

  const params = new URLSearchParams(location.search);
  const nextPath = sanitizeRelativeNextPath(params.get("next"));

  if (!isLoading && identity) {
    return <Navigate to={resolveLandingRoute(nextPath, identity.permissions)} replace />;
  }

  const githubEnabled =
    authConfig.github_enabled ?? authConfig.github_oauth_enabled ?? true;
  const oidcProviders = authConfig.oidc_providers ?? [];
  const redirecting = redirectingTarget !== null;

  const handleGitHubSignIn = () => {
    if (redirecting || submitting) {
      return;
    }
    setErrorMsg(null);
    setRedirectingTarget("github");
    const encoded = encodeURIComponent(nextPath);
    window.location.assign(`/auth/github/start?next=${encoded}`);
  };

  const handleOidcSignIn = (providerId: string) => {
    if (redirecting || submitting) {
      return;
    }
    setErrorMsg(null);
    setRedirectingTarget(`oidc:${providerId}`);
    const encoded = encodeURIComponent(nextPath);
    window.location.assign(`/auth/oidc/${encodeURIComponent(providerId)}/start?next=${encoded}`);
  };

  const handleDevSubmit = async (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const trimmed = devToken.trim();
    if (!trimmed) {
      setErrorMsg(t("login.errorEmptyToken"));
      return;
    }
    setErrorMsg(null);
    setSubmitting(true);
    try {
      const proj = await signInWithDevSession(trimmed);
      setDevToken("");
      navigate(resolveLandingRoute(nextPath, proj.permissions), { replace: true });
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setErrorMsg(t("login.errorUnauthorized"));
      } else if (err instanceof ApiError) {
        setErrorMsg(t("login.errorGeneric", { code: err.code }));
      } else {
        setErrorMsg(t("login.errorGeneric", { code: "network_error" }));
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-slate-50 px-4 py-12">
      <div className="mb-6 flex w-full max-w-md items-center justify-between">
        <div className="flex items-center gap-2 text-slate-900">
          <ShieldCheck className="h-6 w-6 text-indigo-600" />
          <span className="text-lg font-semibold tracking-tight">{t("app.brand")}</span>
        </div>
        <LanguageSwitcher />
      </div>

      <div className="w-full max-w-md rounded-2xl border border-slate-200 bg-white p-8 shadow-sm">
        <h1 className="text-xl font-semibold text-slate-900">{t("login.title")}</h1>
        <p className="mt-2 text-sm leading-6 text-slate-600">{t("login.subtitle")}</p>

        <div className="mt-6 space-y-2.5">
          {oidcProviders.map((provider) => {
            const isThisRedirecting = redirectingTarget === `oidc:${provider.provider_id}`;
            return (
              <button
                key={provider.provider_id}
                type="button"
                disabled={redirecting || submitting}
                onClick={() => handleOidcSignIn(provider.provider_id)}
                className="flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-indigo-600 px-4 py-2.5 text-sm font-medium text-white shadow-xs transition duration-150 hover:bg-indigo-500 hover:shadow-md active:scale-[0.99] active:bg-indigo-700 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {isThisRedirecting && <Loader2 className="h-4 w-4 animate-spin" />}
                <span>
                  {isThisRedirecting
                    ? t("login.oidcRedirecting", { provider: provider.display_name })
                    : t("login.oidcButton", { provider: provider.display_name })}
                </span>
              </button>
            );
          })}

          {githubEnabled !== false && (
            <button
              type="button"
              disabled={redirecting || submitting}
              onClick={handleGitHubSignIn}
              className="flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl bg-slate-900 px-4 py-2.5 text-sm font-medium text-white shadow-xs transition duration-150 hover:bg-slate-700 hover:shadow-md active:scale-[0.99] active:bg-slate-950 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:bg-slate-900 disabled:hover:shadow-xs"
            >
              {redirectingTarget === "github" && <Loader2 className="h-4 w-4 animate-spin" />}
              <span>
                {redirectingTarget === "github"
                  ? t("login.githubRedirecting")
                  : t("login.githubButton")}
              </span>
            </button>
          )}

          {oidcProviders.length === 0 && githubEnabled === false && !authConfig.dev_session_login_enabled && (
            <p role="alert" className="rounded-xl border border-amber-200 bg-amber-50 p-3 text-xs text-amber-900">
              {t("login.noAuthProviders")}
            </p>
          )}
        </div>

        {authConfig.dev_session_login_enabled && (
          <form
            onSubmit={handleDevSubmit}
            className="mt-8 border-t border-slate-200 pt-6"
            noValidate
          >
            <div className="flex items-center gap-1.5 text-sm font-medium text-slate-800">
              <KeyRound className="h-4 w-4 text-amber-600" />
              <span>{t("login.devSectionTitle")}</span>
            </div>
            <p className="mt-1 text-xs leading-5 text-slate-500">{t("login.devSectionHint")}</p>

            <label
              htmlFor="dev-session-token"
              className="mt-4 block text-xs font-medium text-slate-700"
            >
              {t("login.devTokenLabel")}
            </label>
            <input
              id="dev-session-token"
              type="password"
              autoComplete="off"
              value={devToken}
              onChange={(e) => {
                setDevToken(e.target.value);
                if (errorMsg) {
                  setErrorMsg(null);
                }
              }}
              placeholder={t("login.devTokenPlaceholder")}
              className="mt-1.5 block w-full rounded-lg border border-slate-300 px-3 py-2 text-sm text-slate-900 placeholder:text-slate-400 focus:border-indigo-500 focus:outline-none focus:ring-2 focus:ring-indigo-500/20"
            />

            {errorMsg && (
              <p role="alert" className="mt-2 text-xs font-medium text-rose-600">
                {errorMsg}
              </p>
            )}

            <button
              type="submit"
              disabled={submitting || redirecting}
              className="mt-4 flex w-full cursor-pointer items-center justify-center gap-2 rounded-xl border border-slate-300 bg-white px-4 py-2.5 text-sm font-medium text-slate-800 shadow-2xs transition duration-150 hover:border-indigo-400 hover:bg-indigo-50/70 hover:text-indigo-700 hover:shadow-xs active:scale-[0.99] active:bg-indigo-100/70 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-indigo-500 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-60 disabled:hover:border-slate-300 disabled:hover:bg-white disabled:hover:text-slate-800"
            >
              {submitting && <Loader2 className="h-4 w-4 animate-spin" />}
              <span>{submitting ? t("login.devSubmitting") : t("login.devSubmit")}</span>
            </button>
          </form>
        )}
      </div>
    </div>
  );
}
