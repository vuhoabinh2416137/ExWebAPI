import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const mongoose = require("mongoose");
const jwt = require("jsonwebtoken");

const httpUtils = require("../utils/http");
const rbacUtils = require("../utils/rbac");
const { authenticate, requirePermission } = require("../middleware/auth");
const Permission = require("../models/Permission");
const Role = require("../models/Role");
const User = require("../models/User");

function createRes() {
  const res = { statusCode: 200, body: null };
  res.status = (code) => {
    res.statusCode = code;
    return res;
  };
  res.json = (payload) => {
    res.body = payload;
    return res;
  };
  return res;
}

function createReq(headers = {}) {
  const normalized = Object.fromEntries(
    Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v])
  );
  return {
    get(name) {
      return normalized[String(name).toLowerCase()];
    },
  };
}

describe("utils/http.js", () => {
  it("fail() sends unified error envelope with and without details", () => {
    const res1 = createRes();
    httpUtils.fail(res1, 401, "UNAUTHENTICATED", "Missing token");
    assert.equal(res1.statusCode, 401);
    assert.deepEqual(res1.body, {
      error: { code: "UNAUTHENTICATED", message: "Missing token" },
    });

    const res2 = createRes();
    const details = [httpUtils.detail("email", "INVALID_VALUE", "Bad email")];
    httpUtils.fail(res2, 400, "VALIDATION_ERROR", "Invalid body", details);
    assert.equal(res2.statusCode, 400);
    assert.deepEqual(res2.body, {
      error: { code: "VALIDATION_ERROR", message: "Invalid body", details },
    });

    const res3 = createRes();
    httpUtils.fail(res3, 400, "VALIDATION_ERROR", "No details", []);
    assert.equal("details" in res3.body.error, false);
  });

  it("notAllowedFields() detects mass-assignment fields and ignores non-objects", () => {
    assert.deepEqual(httpUtils.notAllowedFields(null, ["email"]), []);
    assert.deepEqual(httpUtils.notAllowedFields(["a"], ["email"]), []);
    assert.deepEqual(httpUtils.notAllowedFields({ email: "a@b.c" }, ["email"]), []);

    const errs = httpUtils.notAllowedFields(
      { email: "a@b.c", roles: ["123"], isAdmin: true },
      ["email", "fullName"]
    );
    assert.equal(errs.length, 2);
    assert.equal(errs[0].field, "roles");
    assert.equal(errs[0].issue, "FIELD_NOT_ALLOWED");
    assert.equal(errs[1].field, "isAdmin");
    assert.equal(errs[1].issue, "FIELD_NOT_ALLOWED");
  });

  it("isObjectId() validates canonical 24-hex ObjectIds only", () => {
    const valid = new mongoose.Types.ObjectId();
    assert.equal(httpUtils.isObjectId(valid), true);
    assert.equal(httpUtils.isObjectId(String(valid)), true);
    assert.equal(httpUtils.isObjectId("abc"), false);
    assert.equal(httpUtils.isObjectId("123456789012"), false);
    assert.equal(httpUtils.isObjectId(""), false);
    assert.equal(httpUtils.isObjectId(null), false);
    assert.equal(httpUtils.isObjectId(12345), false);
  });

  it("parsePaging() applies defaults and validates page and limit bounds", () => {
    const d1 = [];
    assert.deepEqual(httpUtils.parsePaging({}, d1), { page: 1, limit: 10 });
    assert.equal(d1.length, 0);

    const d2 = [];
    assert.deepEqual(httpUtils.parsePaging({ page: "2", limit: "100" }, d2), {
      page: 2,
      limit: 100,
    });
    assert.equal(d2.length, 0);

    const d3 = [];
    httpUtils.parsePaging({ page: "0", limit: "500" }, d3);
    assert.equal(d3.length, 2);
    assert.equal(d3[0].field, "page");
    assert.equal(d3[0].issue, "INVALID_VALUE");
    assert.equal(d3[1].field, "limit");
    assert.equal(d3[1].issue, "OUT_OF_RANGE");

    const d4 = [];
    httpUtils.parsePaging({ page: "1.5", limit: "0" }, d4);
    assert.equal(d4.length, 2);
  });

  it("parseSort() parses allowed fields and rejects disallowed fields", () => {
    const d1 = [];
    const sort = httpUtils.parseSort("-createdAt, fullName", ["fullName", "createdAt"], d1);
    assert.deepEqual(sort, { createdAt: -1, fullName: 1 });
    assert.equal(d1.length, 0);

    const d2 = [];
    const sort2 = httpUtils.parseSort("password,-fullName", ["fullName", "createdAt"], d2);
    assert.deepEqual(sort2, { fullName: -1 });
    assert.equal(d2.length, 1);
    assert.equal(d2[0].field, "sort");
    assert.equal(d2[0].issue, "FIELD_NOT_SORTABLE");
  });

  it("escapeRegex() escapes all regex metacharacters safely", () => {
    const escaped = httpUtils.escapeRegex("((a+b)*)?[c]{1}$^.|\\");
    const re = new RegExp(escaped);
    assert.equal(re.test("((a+b)*)?[c]{1}$^.|\\"), true);
    assert.equal(httpUtils.escapeRegex("((("), "\\(\\(\\(");
  });

  it("pageMeta() computes totalPages with minimum of 1", () => {
    assert.deepEqual(httpUtils.pageMeta(1, 10, 0), {
      page: 1,
      limit: 10,
      totalItems: 0,
      totalPages: 1,
    });
    assert.deepEqual(httpUtils.pageMeta(2, 3, 7), {
      page: 2,
      limit: 3,
      totalItems: 7,
      totalPages: 3,
    });
  });

  it("userView(), roleView(), roleSummary(), permissionView() strip internal fields", () => {
    const roleId = new mongoose.Types.ObjectId();
    const userId = new mongoose.Types.ObjectId();
    const now = new Date("2026-10-21T08:00:00.000Z");

    const uv = httpUtils.userView({
      _id: userId,
      __v: 0,
      passwordHash: "secret-hash",
      email: "user@sis.hust.edu.vn",
      fullName: "Test User",
      status: "active",
      roles: [{ _id: roleId, code: "member", name: "Thành viên", permissions: [] }, null],
      createdAt: now,
      updatedAt: now,
    });

    assert.equal(uv.id, String(userId));
    assert.equal("_id" in uv, false);
    assert.equal("__v" in uv, false);
    assert.equal("passwordHash" in uv, false);
    assert.equal(uv.phone, null);
    assert.equal(uv.lastLoginAt, null);
    assert.deepEqual(uv.roles, [{ id: String(roleId), code: "member", name: "Thành viên" }]);

    const rv = httpUtils.roleView(
      {
        _id: roleId,
        __v: 0,
        code: "tro-giang",
        name: "Trợ giảng",
        permissions: ["users:read"],
        createdAt: now,
        updatedAt: now,
      },
      2
    );
    assert.equal(rv.id, String(roleId));
    assert.equal("_id" in rv, false);
    assert.equal(rv.description, null);
    assert.equal(rv.isSystem, false);
    assert.equal(rv.userCount, 2);

    const pv = httpUtils.permissionView({
      _id: new mongoose.Types.ObjectId(),
      code: "users:read",
      resource: "users",
      action: "read",
    });
    assert.deepEqual(pv, {
      code: "users:read",
      resource: "users",
      action: "read",
      description: "",
    });
  });
});

describe("utils/rbac.js", () => {
  it("missingPermissions() deduplicates and returns permissions missing from caller", () => {
    const myPerms = new Set(["users:read", "users:create", "roles:read"]);
    assert.deepEqual(
      rbacUtils.missingPermissions(["users:read", "users:delete", "users:delete", "roles:update"], myPerms),
      ["users:delete", "roles:update"]
    );
    assert.deepEqual(rbacUtils.missingPermissions(["users:read", "roles:read"], myPerms), []);
  });

  it("isLastSuperAdmin() handles status, missing role, last active, and multiple super-admins", async (t) => {
    const saId = new mongoose.Types.ObjectId();
    const otherRoleId = new mongoose.Types.ObjectId();
    const userId = new mongoose.Types.ObjectId();

    t.mock.method(Role, "findOne", async () => ({ _id: saId, code: "super-admin" }));

    assert.equal(
      await rbacUtils.isLastSuperAdmin({ _id: userId, status: "locked", roles: [saId] }),
      false
    );
    assert.equal(
      await rbacUtils.isLastSuperAdmin({ _id: userId, status: "active", roles: [otherRoleId] }),
      false
    );

    t.mock.method(User, "countDocuments", async () => 0);
    assert.equal(
      await rbacUtils.isLastSuperAdmin({ _id: userId, status: "active", roles: [{ _id: saId }] }),
      true
    );

    t.mock.method(User, "countDocuments", async () => 1);
    assert.equal(
      await rbacUtils.isLastSuperAdmin({ _id: userId, status: "active", roles: [String(saId)] }),
      false
    );
  });

  it("isRemovingLastSuperAdmin() only triggers for super-admin role when user is last active", async (t) => {
    const saId = new mongoose.Types.ObjectId();
    const memberId = new mongoose.Types.ObjectId();
    const userId = new mongoose.Types.ObjectId();

    t.mock.method(Role, "findOne", async () => ({ _id: saId, code: "super-admin" }));
    t.mock.method(User, "countDocuments", async () => 0);

    assert.equal(
      await rbacUtils.isRemovingLastSuperAdmin(
        { _id: userId, status: "active", roles: [saId] },
        { _id: memberId }
      ),
      false
    );
    assert.equal(
      await rbacUtils.isRemovingLastSuperAdmin(
        { _id: userId, status: "active", roles: [saId] },
        { _id: saId }
      ),
      true
    );
  });

  it("checkPermissionList() validates types and unknown permission codes", async (t) => {
    const badType = await rbacUtils.checkPermissionList("users:read");
    assert.equal(badType.status, 400);
    assert.equal(badType.code, "VALIDATION_ERROR");

    const badElem = await rbacUtils.checkPermissionList(["users:read", 123]);
    assert.equal(badElem.status, 400);
    assert.equal(badElem.code, "VALIDATION_ERROR");

    t.mock.method(Permission, "find", async () => [{ code: "users:read" }]);

    const unknown = await rbacUtils.checkPermissionList(["users:read", "users:fly"]);
    assert.equal(unknown.status, 400);
    assert.equal(unknown.code, "PERMISSION_NOT_FOUND");
    assert.equal(unknown.details.length, 1);
    assert.equal(unknown.details[0].field, "permissions");
    assert.equal(unknown.details[0].issue, "NOT_FOUND");

    const ok = await rbacUtils.checkPermissionList(["users:read", "users:read"]);
    assert.equal(ok, null);
  });
});

describe("middleware/auth.js", () => {
  it("authenticate() rejects missing, malformed, and expired tokens", async (t) => {
    const prevSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "unit-test-secret-key";
    t.after(() => {
      if (prevSecret === undefined) delete process.env.JWT_SECRET;
      else process.env.JWT_SECRET = prevSecret;
    });

    const resMissing = createRes();
    let nextCalled = false;
    await authenticate(createReq(), resMissing, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(resMissing.statusCode, 401);
    assert.equal(resMissing.body.error.code, "UNAUTHENTICATED");

    const resInvalid = createRes();
    await authenticate(createReq({ Authorization: "Bearer invalid.jwt.token" }), resInvalid, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(resInvalid.statusCode, 401);
    assert.equal(resInvalid.body.error.code, "INVALID_TOKEN");

    const expiredToken = jwt.sign({ sub: "507f1f77bcf86cd799439011" }, process.env.JWT_SECRET, {
      expiresIn: -10,
    });
    const resExpired = createRes();
    await authenticate(createReq({ Authorization: `Bearer ${expiredToken}` }), resExpired, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, false);
    assert.equal(resExpired.statusCode, 401);
    assert.equal(resExpired.body.error.code, "TOKEN_EXPIRED");
  });

  it("authenticate() checks DB user status and computes union of role permissions", async (t) => {
    const prevSecret = process.env.JWT_SECRET;
    process.env.JWT_SECRET = "unit-test-secret-key";
    t.after(() => {
      if (prevSecret === undefined) delete process.env.JWT_SECRET;
      else process.env.JWT_SECRET = prevSecret;
    });

    const uid = String(new mongoose.Types.ObjectId());
    const token = jwt.sign({ sub: uid }, process.env.JWT_SECRET, { expiresIn: 600 });

    // 1. CastError from User.findById
    t.mock.method(User, "findById", () => ({
      populate: async () => {
        const err = new Error("CastError");
        err.name = "CastError";
        throw err;
      },
    }));
    const resCast = createRes();
    await authenticate(createReq({ Authorization: `Bearer ${token}` }), resCast, () => {});
    assert.equal(resCast.statusCode, 401);
    assert.equal(resCast.body.error.code, "INVALID_TOKEN");

    // 2. Locked user rejected
    t.mock.method(User, "findById", () => ({
      populate: async () => ({ _id: uid, status: "locked", roles: [] }),
    }));
    const resLocked = createRes();
    await authenticate(createReq({ Authorization: `Bearer ${token}` }), resLocked, () => {});
    assert.equal(resLocked.statusCode, 401);
    assert.equal(resLocked.body.error.code, "INVALID_TOKEN");

    // 3. Active user with multiple roles gets union of permissions
    const activeUser = {
      _id: uid,
      status: "active",
      roles: [
        { code: "auditor", permissions: ["users:read", "roles:read"] },
        { code: "custom", permissions: ["roles:read", "permissions:read"] },
      ],
    };
    t.mock.method(User, "findById", () => ({
      populate: async () => activeUser,
    }));
    const reqOk = createReq({ Authorization: `Bearer ${token}` });
    const resOk = createRes();
    let nextCalled = false;
    await authenticate(reqOk, resOk, () => {
      nextCalled = true;
    });
    assert.equal(nextCalled, true);
    assert.equal(reqOk.user, activeUser);
    assert.deepEqual([...reqOk.permissions].sort(), [
      "permissions:read",
      "roles:read",
      "users:read",
    ]);
  });

  it("requirePermission() enforces permissions and returns 403 FORBIDDEN when missing", () => {
    const mw = requirePermission("users:read", "users:update");

    const resMissing = createRes();
    let next1 = false;
    mw({ permissions: new Set(["users:read"]) }, resMissing, () => {
      next1 = true;
    });
    assert.equal(next1, false);
    assert.equal(resMissing.statusCode, 403);
    assert.equal(resMissing.body.error.code, "FORBIDDEN");

    const resOk = createRes();
    let next2 = false;
    mw({ permissions: new Set(["users:read", "users:update", "roles:read"]) }, resOk, () => {
      next2 = true;
    });
    assert.equal(next2, true);
  });
});
