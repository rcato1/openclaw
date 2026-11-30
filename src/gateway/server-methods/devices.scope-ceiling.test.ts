import { describe, expect, it } from "vitest";
import { findMissingScopes } from "./devices.js";

describe("device pairing scope ceiling", () => {
  it("allows requested scopes that the caller already holds", () => {
    expect(
      findMissingScopes(
        ["operator.pairing", "operator.read"],
        ["operator.pairing", "operator.read", "operator.write"],
      ),
    ).toEqual([]);
  });

  it("flags operator.admin when caller is pairing-only", () => {
    expect(findMissingScopes(["operator.admin"], ["operator.pairing"])).toEqual(["operator.admin"]);
  });

  it("treats empty/missing requested scopes as no elevation", () => {
    expect(findMissingScopes(undefined, ["operator.pairing"])).toEqual([]);
    expect(findMissingScopes([], ["operator.pairing"])).toEqual([]);
  });
});
