/**
 * The flag `/auth/oidc/start` puts on the product's login page when a sign-in cannot begin
 * (1.0.29). Shared by the server entry and the react entry, so it must stay free of Node imports.
 */

/** Query parameter the start route adds to the login page: `?vibe_auth_error=<code>`. */
export const LOGIN_ERROR_PARAM = "vibe_auth_error";

/** The identity provider did not answer, so single sign-on is unavailable right now. */
export const LOGIN_ERROR_IDP_UNREACHABLE = "idp_unreachable";

export type LoginErrorCode = typeof LOGIN_ERROR_IDP_UNREACHABLE;

/**
 * The login-page error in a query string (e.g. `window.location.search`), or null. Unknown codes
 * are returned as they are, so a product can show a generic message for a code added later.
 */
export function loginErrorFromSearch(search: string | URLSearchParams): string | null {
  const q = typeof search === "string" ? new URLSearchParams(search) : search;
  const v = q.get(LOGIN_ERROR_PARAM);
  return v && /^[a-z_]{1,64}$/.test(v) ? v : null;
}
