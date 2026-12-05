const Permission = require("../models/Permission");
const Role = require("../models/Role");
const User = require("../models/User");
const { detail } = require("./http");

const missingPermissions = (codes, myPermissions) =>
  [...new Set(codes)].filter((c) => !myPermissions.has(c));

async function isLastSuperAdmin(user) {
  if (user.status && user.status !== "active") return false;
  const sa = await Role.findOne({ code: "super-admin" });
  if (!sa || !(user.roles || []).some((r) => String(r._id || r) === String(sa._id))) {
    return false;
  }
  const others = await User.countDocuments({
    _id: { $ne: user._id },
    status: "active",
    roles: sa._id,
  });
  return others === 0;
}

async function isRemovingLastSuperAdmin(user, role) {
  const sa = await Role.findOne({ code: "super-admin" });
  if (!sa || String(role._id || role) !== String(sa._id)) {
    return false;
  }
  return isLastSuperAdmin(user);
}

async function checkPermissionList(perms) {
  if (!Array.isArray(perms) || !perms.every((p) => typeof p === "string")) {
    return {
      status: 400,
      code: "VALIDATION_ERROR",
      message: "Dữ liệu đầu vào không hợp lệ.",
      details: [detail("permissions", "INVALID_TYPE", "permissions phải là mảng mã quyền.")],
    };
  }
  const uniquePerms = [...new Set(perms)];
  const known = new Set(
    (await Permission.find({ code: { $in: uniquePerms } })).map((p) => p.code)
  );
  const unknown = uniquePerms.filter((p) => !known.has(p));
  if (unknown.length) {
    return {
      status: 400,
      code: "PERMISSION_NOT_FOUND",
      message: "Danh sách quyền chứa mã không tồn tại.",
      details: unknown.map((p) =>
        detail("permissions", "NOT_FOUND", `Quyền '${p}' không tồn tại.`)
      ),
    };
  }
  return null;
}

module.exports = {
  missingPermissions,
  isLastSuperAdmin,
  isRemovingLastSuperAdmin,
  checkPermissionList,
};
