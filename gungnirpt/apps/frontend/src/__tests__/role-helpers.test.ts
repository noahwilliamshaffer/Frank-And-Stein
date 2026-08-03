/**
 * Tiny vanilla test of the role-helper pure function. Run with
 *   npx tsx --test src/__tests__/role-helpers.test.ts
 * once the dev deps are installed. Doesn't require a runtime DOM.
 *
 * (c) 2026 Noah Shaffer / LockridgeSecurity. MIT License.
 */

import { strict as assert } from "node:assert";
import { describe, it } from "node:test";

import { roleAtLeast } from "../lib/auth-store";

describe("roleAtLeast", () => {
  it("returns false for undefined actual role", () => {
    assert.equal(roleAtLeast(undefined, "viewer"), false);
  });

  it("admin satisfies every minimum", () => {
    for (const m of ["viewer", "pentester", "team_lead", "admin"] as const) {
      assert.equal(roleAtLeast("admin", m), true);
    }
  });

  it("viewer does not satisfy pentester or above", () => {
    assert.equal(roleAtLeast("viewer", "viewer"), true);
    assert.equal(roleAtLeast("viewer", "pentester"), false);
    assert.equal(roleAtLeast("viewer", "team_lead"), false);
    assert.equal(roleAtLeast("viewer", "admin"), false);
  });

  it("pentester satisfies viewer and pentester but not lead or admin", () => {
    assert.equal(roleAtLeast("pentester", "viewer"), true);
    assert.equal(roleAtLeast("pentester", "pentester"), true);
    assert.equal(roleAtLeast("pentester", "team_lead"), false);
    assert.equal(roleAtLeast("pentester", "admin"), false);
  });

  it("team_lead satisfies everything except admin", () => {
    assert.equal(roleAtLeast("team_lead", "team_lead"), true);
    assert.equal(roleAtLeast("team_lead", "admin"), false);
  });
});
