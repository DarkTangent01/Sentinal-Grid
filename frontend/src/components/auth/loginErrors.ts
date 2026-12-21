/** What the sign-in form says when POST /auth/login fails. Backend detail strings are never shown as-is: they can
 *  change, and a user only needs to know what to do next. */
import { ApiError } from "../../lib/api";

export function loginErrorMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 401) return "Incorrect username or password, or the account is temporarily locked after repeated failures.";
    if (err.status === 429) return "Too many sign-in attempts from this address. Wait a minute, then try again.";
    if (err.status === 422 || err.status === 400) return "Enter a valid username and password.";
    if (err.status >= 500) return "Sentinel could not complete the sign-in right now. Try again in a moment.";
    return "Sign-in failed. Try again.";
  }
  // fetch() rejects with a TypeError when the request never reached the server (offline, DNS, proxy down)
  return "Sentinel can't be reached. Check your network connection and try again.";
}

export type FieldErrors = { username?: string; password?: string };

export function validateLogin(username: string, password: string): FieldErrors {
  const e: FieldErrors = {};
  if (!username.trim()) e.username = "Enter your username.";
  else if (username.length > 64) e.username = "Usernames are at most 64 characters.";
  if (!password) e.password = "Enter your password.";
  else if (password.length > 256) e.password = "Passwords are at most 256 characters.";
  return e;
}
