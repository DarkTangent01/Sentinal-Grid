import { describe, expect, it } from "vitest";
import { ApiError } from "../../lib/api";
import { loginErrorMessage, validateLogin } from "./loginErrors";

describe("sign-in errors", () => {
  it("maps API failures to messages that never echo backend detail", () => {
    const m = (s: number) => loginErrorMessage(new ApiError(s, "internal detail: db timeout at host x"));
    expect(m(401)).toMatch(/Incorrect username or password/);
    expect(m(429)).toMatch(/Too many sign-in attempts/);
    expect(m(503)).toMatch(/could not complete/);
    for (const s of [400, 401, 403, 422, 429, 500, 502]) expect(m(s)).not.toMatch(/internal|db timeout/);
  });
  it("treats a rejected fetch as a network problem", () => {
    expect(loginErrorMessage(new TypeError("Failed to fetch"))).toMatch(/can't be reached/);
  });
  it("validates required fields and the backend length limits", () => {
    expect(validateLogin("", "")).toEqual({ username: "Enter your username.", password: "Enter your password." });
    expect(validateLogin("   ", "x").username).toBeTruthy();
    expect(validateLogin("a".repeat(65), "x").username).toMatch(/64/);
    expect(validateLogin("admin", "p")).toEqual({});
  });
});
