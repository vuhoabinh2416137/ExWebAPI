import assert from "node:assert/strict";

const BASE_URL = (process.env.BASE_URL || "http://localhost:3001/api/v1").replace(/\/+$/, "");

const CREDENTIALS = {
  superAdmin: {
    email: process.env.SUPER_ADMIN_EMAIL || "binh.vh2416137@sis.hust.edu.vn",
    password: process.env.SUPER_ADMIN_PASSWORD || "Admin@2026",
  },
  userManager: {
    email: process.env.USER_MANAGER_EMAIL || "usermanager@sis.hust.edu.vn",
    password: process.env.USER_MANAGER_PASSWORD || "Test@2026",
  },
  auditor: {
    email: process.env.AUDITOR_EMAIL || "auditor@sis.hust.edu.vn",
    password: process.env.AUDITOR_PASSWORD || "Test@2026",
  },
  member: {
    email: process.env.MEMBER_EMAIL || "member@sis.hust.edu.vn",
    password: process.env.MEMBER_PASSWORD || "Test@2026",
  },
};

async function apiRequest(path, { method = "GET", token, headers = {}, body, rawBody } = {}) {
  const reqHeaders = { ...headers };
  if (token) reqHeaders.Authorization = `Bearer ${token}`;

  let payload = rawBody;
  if (body !== undefined) {
    reqHeaders["Content-Type"] = reqHeaders["Content-Type"] || "application/json";
    payload = JSON.stringify(body);
  }

  const res = await fetch(`${BASE_URL}${path}`, {
    method,
    headers: reqHeaders,
    body: payload,
  });

  const text = await res.text();
  let json = null;
  if (text) {
    try {
      json = JSON.parse(text);
    } catch {
      json = null;
    }
  }
  return { status: res.status, headers: res.headers, json, text };
}

async function login(email, password) {
  const res = await apiRequest("/auth/tokens", {
    method: "POST",
    body: { grantType: "password", email, password },
  });
  assert.equal(res.status, 200, `Login failed for ${email}: HTTP ${res.status} ${res.text}`);
  assert.equal(res.json?.tokenType, "Bearer");
  assert.ok(res.json?.accessToken, `Missing accessToken for ${email}`);
  return res.json.accessToken;
}

async function main() {
  console.log(`Running Ex3 RBAC live verification against ${BASE_URL}\n`);

  const superAdminToken = await login(CREDENTIALS.superAdmin.email, CREDENTIALS.superAdmin.password);
  const userManagerToken = await login(CREDENTIALS.userManager.email, CREDENTIALS.userManager.password);
  const auditorToken = await login(CREDENTIALS.auditor.email, CREDENTIALS.auditor.password);
  const memberToken = await login(CREDENTIALS.member.email, CREDENTIALS.member.password);

  const userManagerMeRes = await apiRequest("/me", { token: userManagerToken });
  assert.equal(userManagerMeRes.status, 200, "Failed to fetch user-manager /me");
  const userManagerId = userManagerMeRes.json.id;

  const rolesRes = await apiRequest("/roles?limit=100", { token: superAdminToken });
  assert.equal(rolesRes.status, 200, "Failed to fetch roles");
  const roleByCode = Object.fromEntries((rolesRes.json.data || []).map((r) => [r.code, r]));
  for (const code of ["super-admin", "user-manager", "auditor", "member", "tro-giang"]) {
    assert.ok(roleByCode[code], `Missing seeded role '${code}'`);
  }

  const state = {
    createdUserId: null,
    createdUserEmail: `qa.live.${Date.now()}@sis.hust.edu.vn`,
    createdUserPassword: "Init@2026",
  };

  const results = [];

  async function runCase(id, description, fn) {
    const start = Date.now();
    try {
      await fn();
      results.push({ id, description, status: "PASS", ms: Date.now() - start, error: "" });
    } catch (err) {
      results.push({
        id,
        description,
        status: "FAIL",
        ms: Date.now() - start,
        error: err?.message || String(err),
      });
    }
  }

  await runCase("T01", "GET /users without token -> 401 UNAUTHENTICATED", async () => {
    const r = await apiRequest("/users");
    assert.equal(r.status, 401);
    assert.equal(r.json?.error?.code, "UNAUTHENTICATED");
  });

  await runCase("T02", "GET /users with member token -> 403 FORBIDDEN", async () => {
    const r = await apiRequest("/users", { token: memberToken });
    assert.equal(r.status, 403);
    assert.equal(r.json?.error?.code, "FORBIDDEN");
  });

  await runCase("T03", "GET /users?page=2&limit=3&sort=fullName -> 200 valid meta", async () => {
    const r = await apiRequest("/users?page=2&limit=3&sort=fullName", { token: auditorToken });
    assert.equal(r.status, 200);
    assert.ok(Array.isArray(r.json?.data));
    assert.equal(r.json?.meta?.page, 2);
    assert.equal(r.json?.meta?.limit, 3);
    assert.equal(typeof r.json?.meta?.totalItems, "number");
    assert.equal(
      r.json?.meta?.totalPages,
      Math.max(1, Math.ceil(r.json.meta.totalItems / 3))
    );
    for (const u of r.json.data) {
      assert.equal("passwordHash" in u, false);
    }
  });

  await runCase("T04", "GET /users?q=nguyen&status=active -> 200 matching records", async () => {
    const r = await apiRequest("/users?q=nguyen&status=active", { token: auditorToken });
    assert.equal(r.status, 200);
    assert.ok(Array.isArray(r.json?.data) && r.json.data.length > 0);
    for (const u of r.json.data) {
      assert.equal(u.status, "active");
      const hay = `${u.fullName} ${u.email}`.toLowerCase();
      assert.ok(hay.includes("nguyen"), `Unexpected record: ${hay}`);
    }
  });

  await runCase("T05", "GET /users?limit=500 -> 400 INVALID_QUERY_PARAMETER", async () => {
    const r = await apiRequest("/users?limit=500", { token: auditorToken });
    assert.equal(r.status, 400);
    assert.equal(r.json?.error?.code, "INVALID_QUERY_PARAMETER");
    assert.ok(r.json?.error?.details?.some((d) => d.field === "limit"));
  });

  await runCase("T06", "POST /users valid -> 201, Location header, no passwordHash", async () => {
    const r = await apiRequest("/users", {
      method: "POST",
      token: userManagerToken,
      body: {
        email: state.createdUserEmail,
        fullName: "Live QA User",
        phone: "+84901234567",
        password: state.createdUserPassword,
      },
    });
    assert.equal(r.status, 201);
    const location = r.headers.get("location");
    assert.ok(location && location.includes("/users/"), `Missing Location header: ${location}`);
    assert.ok(r.json?.id);
    assert.equal("passwordHash" in r.json, false);
    assert.equal("_id" in r.json, false);
    assert.equal("__v" in r.json, false);
    state.createdUserId = r.json.id;
  });

  await runCase("T07", "POST /users duplicate email -> 409 EMAIL_ALREADY_EXISTS", async () => {
    const r = await apiRequest("/users", {
      method: "POST",
      token: userManagerToken,
      body: {
        email: state.createdUserEmail,
        fullName: "Duplicate QA User",
        password: "Init@2026",
      },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json?.error?.code, "EMAIL_ALREADY_EXISTS");
  });

  await runCase("T08", "POST /users password 123 -> 400 WEAK_PASSWORD", async () => {
    const r = await apiRequest("/users", {
      method: "POST",
      token: userManagerToken,
      body: {
        email: `qa.weak.${Date.now()}@sis.hust.edu.vn`,
        fullName: "Weak Password User",
        password: "123",
      },
    });
    assert.equal(r.status, 400);
    assert.equal(r.json?.error?.code, "VALIDATION_ERROR");
    assert.ok(
      r.json?.error?.details?.some((d) => d.field === "password" && d.issue === "WEAK_PASSWORD")
    );
  });

  await runCase("T09", "POST /users with super-admin roleIds -> 403 PRIVILEGE_ESCALATION", async () => {
    const r = await apiRequest("/users", {
      method: "POST",
      token: userManagerToken,
      body: {
        email: `qa.esc.${Date.now()}@sis.hust.edu.vn`,
        fullName: "Escalation User",
        password: "Init@2026",
        roleIds: [roleByCode["super-admin"].id],
      },
    });
    assert.equal(r.status, 403);
    assert.equal(r.json?.error?.code, "PRIVILEGE_ESCALATION");
  });

  await runCase("T10", "PATCH /users/:id phone -> 200 other fields preserved", async () => {
    assert.ok(state.createdUserId, "Requires createdUserId from T06");
    const r = await apiRequest(`/users/${state.createdUserId}`, {
      method: "PATCH",
      token: userManagerToken,
      body: { phone: "+84911222333" },
    });
    assert.equal(r.status, 200);
    assert.equal(r.json?.phone, "+84911222333");
    assert.equal(r.json?.email, state.createdUserEmail);
    assert.equal(r.json?.fullName, "Live QA User");
    assert.equal(r.json?.status, "active");
  });

  await runCase("T11", "PATCH /users/:id { roles } -> 400 FIELD_NOT_ALLOWED", async () => {
    assert.ok(state.createdUserId, "Requires createdUserId from T06");
    const r = await apiRequest(`/users/${state.createdUserId}`, {
      method: "PATCH",
      token: userManagerToken,
      body: { roles: [roleByCode.auditor.id] },
    });
    assert.equal(r.status, 400);
    assert.equal(r.json?.error?.code, "VALIDATION_ERROR");
    assert.ok(
      r.json?.error?.details?.some((d) => d.field === "roles" && d.issue === "FIELD_NOT_ALLOWED")
    );
  });

  await runCase("T12", "PATCH /users/<self> { status: locked } -> 403 SELF_ACTION_FORBIDDEN", async () => {
    const r = await apiRequest(`/users/${userManagerId}`, {
      method: "PATCH",
      token: userManagerToken,
      body: { status: "locked" },
    });
    assert.equal(r.status, 403);
    assert.equal(r.json?.error?.code, "SELF_ACTION_FORBIDDEN");
  });

  await runCase("T13", "PUT /users/:id/roles/<auditor> twice -> 204, 204, no duplicate", async () => {
    assert.ok(state.createdUserId, "Requires createdUserId from T06");
    const path = `/users/${state.createdUserId}/roles/${roleByCode.auditor.id}`;
    const r1 = await apiRequest(path, { method: "PUT", token: userManagerToken });
    assert.equal(r1.status, 204);
    const r2 = await apiRequest(path, { method: "PUT", token: userManagerToken });
    assert.equal(r2.status, 204);

    const rolesCheck = await apiRequest(`/users/${state.createdUserId}/roles`, {
      token: userManagerToken,
    });
    assert.equal(rolesCheck.status, 200);
    const matches = (rolesCheck.json?.data || []).filter((x) => x.id === roleByCode.auditor.id);
    assert.equal(matches.length, 1);
  });

  await runCase("T14", "PUT /users/:id/roles/<super-admin> -> 403 PRIVILEGE_ESCALATION", async () => {
    assert.ok(state.createdUserId, "Requires createdUserId from T06");
    const r = await apiRequest(
      `/users/${state.createdUserId}/roles/${roleByCode["super-admin"].id}`,
      { method: "PUT", token: userManagerToken }
    );
    assert.equal(r.status, 403);
    assert.equal(r.json?.error?.code, "PRIVILEGE_ESCALATION");
  });

  await runCase("T15", "Remove user-manager role -> 403 immediately with old token (BR-07)", async () => {
    const tempEmail = `qa.t15.${Date.now()}@sis.hust.edu.vn`;
    let tempId = null;
    try {
      const createRes = await apiRequest("/users", {
        method: "POST",
        token: superAdminToken,
        body: {
          email: tempEmail,
          fullName: "Temp User A",
          password: "Init@2026",
          roleIds: [roleByCode["user-manager"].id],
        },
      });
      assert.equal(createRes.status, 201);
      tempId = createRes.json.id;

      const tokenA = await login(tempEmail, "Init@2026");
      const beforeRes = await apiRequest("/users", { token: tokenA });
      assert.equal(beforeRes.status, 200);

      const revokeRes = await apiRequest(
        `/users/${tempId}/roles/${roleByCode["user-manager"].id}`,
        { method: "DELETE", token: superAdminToken }
      );
      assert.equal(revokeRes.status, 204);

      const afterRes = await apiRequest("/users", { token: tokenA });
      assert.equal(afterRes.status, 403);
      assert.equal(afterRes.json?.error?.code, "FORBIDDEN");
    } finally {
      if (tempId) {
        await apiRequest(`/users/${tempId}`, { method: "DELETE", token: superAdminToken });
      }
    }
  });

  await runCase("T16", "DELETE /users/:id as user-manager -> 403 FORBIDDEN", async () => {
    assert.ok(state.createdUserId, "Requires createdUserId from T06");
    const r = await apiRequest(`/users/${state.createdUserId}`, {
      method: "DELETE",
      token: userManagerToken,
    });
    assert.equal(r.status, 403);
    assert.equal(r.json?.error?.code, "FORBIDDEN");
  });

  await runCase("T17", "DELETE /users/:id as super-admin -> 204, GET -> 404, login -> 401", async () => {
    assert.ok(state.createdUserId, "Requires createdUserId from T06");
    const delRes = await apiRequest(`/users/${state.createdUserId}`, {
      method: "DELETE",
      token: superAdminToken,
    });
    assert.equal(delRes.status, 204);

    const getRes = await apiRequest(`/users/${state.createdUserId}`, { token: superAdminToken });
    assert.equal(getRes.status, 404);
    assert.equal(getRes.json?.error?.code, "USER_NOT_FOUND");

    const loginRes = await apiRequest("/auth/tokens", {
      method: "POST",
      body: {
        grantType: "password",
        email: state.createdUserEmail,
        password: state.createdUserPassword,
      },
    });
    assert.equal(loginRes.status, 401);
    assert.equal(loginRes.json?.error?.code, "INVALID_CREDENTIALS");
  });

  await runCase("T18", "GET /users/abc as super-admin -> 404 USER_NOT_FOUND", async () => {
    const r = await apiRequest("/users/abc", { token: superAdminToken });
    assert.equal(r.status, 404);
    assert.equal(r.json?.error?.code, "USER_NOT_FOUND");
  });

  await runCase("T19", "POST /roles duplicate code -> 409 ROLE_CODE_EXISTS", async () => {
    const r = await apiRequest("/roles", {
      method: "POST",
      token: superAdminToken,
      body: {
        code: "tro-giang",
        name: "Duplicate Role",
        permissions: ["users:read"],
      },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json?.error?.code, "ROLE_CODE_EXISTS");
  });

  await runCase("T20", "PUT /roles/<member>/permissions -> 409 SYSTEM_ROLE_PROTECTED", async () => {
    const r = await apiRequest(`/roles/${roleByCode.member.id}/permissions`, {
      method: "PUT",
      token: superAdminToken,
      body: { permissions: ["users:read"] },
    });
    assert.equal(r.status, 409);
    assert.equal(r.json?.error?.code, "SYSTEM_ROLE_PROTECTED");
  });

  await runCase("T21", "DELETE /roles/<role in use> -> 409 ROLE_IN_USE", async () => {
    const r = await apiRequest(`/roles/${roleByCode["tro-giang"].id}`, {
      method: "DELETE",
      token: superAdminToken,
    });
    assert.equal(r.status, 409);
    assert.equal(r.json?.error?.code, "ROLE_IN_USE");
  });

  await runCase("T22", "PUT /roles/:id/permissions with users:fly -> 400 PERMISSION_NOT_FOUND", async () => {
    let tempRoleId = null;
    try {
      const createRole = await apiRequest("/roles", {
        method: "POST",
        token: superAdminToken,
        body: {
          code: `qa-role-${Date.now()}`,
          name: "QA Temp Role",
          permissions: ["users:read"],
        },
      });
      assert.equal(createRole.status, 201);
      tempRoleId = createRole.json.id;

      const putRes = await apiRequest(`/roles/${tempRoleId}/permissions`, {
        method: "PUT",
        token: superAdminToken,
        body: { permissions: ["users:fly"] },
      });
      assert.equal(putRes.status, 400);
      assert.equal(putRes.json?.error?.code, "PERMISSION_NOT_FOUND");
    } finally {
      if (tempRoleId) {
        await apiRequest(`/roles/${tempRoleId}`, { method: "DELETE", token: superAdminToken });
      }
    }
  });

  await runCase("T23", "GET /users with X-User-Role: admin and member token -> 403 (BR-09)", async () => {
    const r = await apiRequest("/users", {
      token: memberToken,
      headers: { "X-User-Role": "admin" },
    });
    assert.equal(r.status, 403);
    assert.equal(r.json?.error?.code, "FORBIDDEN");
  });

  await runCase("T24", "POST /users malformed JSON -> 400 MALFORMED_JSON", async () => {
    const r = await apiRequest("/users", {
      method: "POST",
      token: userManagerToken,
      headers: { "Content-Type": "application/json" },
      rawBody: '{"email": "broken@sis.hust.edu.vn",',
    });
    assert.equal(r.status, 400);
    assert.equal(r.json?.error?.code, "MALFORMED_JSON");
  });

  console.log("ID  | Status | Time  | Description");
  console.log("----+--------+-------+-------------------------------------------------------------");
  for (const row of results) {
    console.log(
      `${row.id.padEnd(3)} | ${row.status.padEnd(6)} | ${String(row.ms + "ms").padStart(5)} | ${row.description}`
    );
    if (row.error) {
      console.log(`    -> Error: ${row.error}`);
    }
  }

  const passed = results.filter((r) => r.status === "PASS").length;
  console.log(`\nSummary: ${passed}/${results.length} passed.`);
  if (passed !== results.length) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("Fatal error:", err);
  process.exitCode = 1;
});
