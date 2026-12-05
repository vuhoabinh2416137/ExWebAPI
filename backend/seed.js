require("dotenv").config();
const mongoose = require("mongoose");
const bcrypt = require("bcryptjs");
const Permission = require("./models/Permission");
const Role = require("./models/Role");
const User = require("./models/User");

const PERMISSIONS = [
  ["users:read", "Xem danh sách và chi tiết người dùng"],
  ["users:create", "Tạo người dùng"],
  ["users:update", "Sửa thông tin, khóa/mở khóa người dùng"],
  ["users:delete", "Xóa người dùng"],
  ["roles:read", "Xem vai trò và quyền của vai trò"],
  ["roles:create", "Tạo vai trò"],
  ["roles:update", "Sửa vai trò, thay bộ quyền của vai trò"],
  ["roles:delete", "Xóa vai trò"],
  ["roles:assign", "Gán / gỡ vai trò cho người dùng"],
  ["permissions:read", "Xem danh mục quyền"],
].map(([code, description]) => ({
  code,
  resource: code.split(":")[0],
  action: code.split(":")[1],
  description,
}));

const ROLES = [
  {
    code: "super-admin",
    name: "Quản trị viên tối cao",
    description: "Toàn quyền quản trị hệ thống",
    isSystem: true,
    permissions: PERMISSIONS.map((p) => p.code),
  },
  {
    code: "user-manager",
    name: "Quản lý người dùng",
    description: "Quản lý người dùng và gán vai trò",
    isSystem: true,
    permissions: [
      "users:read",
      "users:create",
      "users:update",
      "roles:read",
      "roles:assign",
      "permissions:read",
    ],
  },
  {
    code: "auditor",
    name: "Kiểm toán viên",
    description: "Chỉ xem danh sách người dùng, vai trò và quyền",
    isSystem: true,
    permissions: ["users:read", "roles:read", "permissions:read"],
  },
  {
    code: "member",
    name: "Thành viên",
    description: "Người dùng thông thường",
    isSystem: true,
    permissions: [],
  },
  {
    code: "tro-giang",
    name: "Trợ giảng",
    description: "Hỗ trợ xem danh sách người dùng",
    isSystem: false,
    permissions: ["users:read", "roles:read"],
  },
];

const USERS = [
  {
    email: "binh.vh2416137@sis.hust.edu.vn",
    fullName: "Vũ Hòa Bình",
    phone: "+84912345678",
    password: "Admin@2026",
    roles: ["super-admin"],
  },
  {
    email: "usermanager@sis.hust.edu.vn",
    fullName: "Trần Thị Thành Viên",
    phone: "+84912345679",
    password: "Test@2026",
    roles: ["user-manager"],
  },
  {
    email: "auditor@sis.hust.edu.vn",
    fullName: "Nguyễn Kiểm Toán",
    phone: "+84912345680",
    password: "Test@2026",
    roles: ["auditor"],
  },
  {
    email: "giangvien@sis.hust.edu.vn",
    fullName: "Phạm Giảng Viên",
    phone: "+84912345681",
    password: "Test@2026",
    roles: ["tro-giang"],
  },
  {
    email: "trogiang@sis.hust.edu.vn",
    fullName: "Lê Trợ Giảng",
    phone: "+84912345682",
    password: "Test@2026",
    roles: ["tro-giang"],
  },
  {
    email: "an.nguyen@sis.hust.edu.vn",
    fullName: "Nguyễn Văn An",
    phone: "+84912345683",
    password: "Test@2026",
    roles: ["member"],
  },
  {
    email: "member@sis.hust.edu.vn",
    fullName: "Hoàng Thành Viên",
    phone: null,
    password: "Test@2026",
    roles: ["member"],
  },
  {
    email: "minh.nguyen@sis.hust.edu.vn",
    fullName: "Nguyễn Nhật Minh",
    phone: "+84912345684",
    password: "Test@2026",
    roles: ["member"],
  },
  {
    email: "gv.admin@sis.hust.edu.vn",
    fullName: "Giảng viên Kiểm thử Admin",
    phone: null,
    password: "GvTest@2026",
    roles: ["super-admin"],
  },
  {
    email: "gv.manager@sis.hust.edu.vn",
    fullName: "Giảng viên Quản lý",
    phone: null,
    password: "GvTest@2026",
    roles: ["user-manager"],
  },
  {
    email: "gv.auditor@sis.hust.edu.vn",
    fullName: "Giảng viên Kiểm toán",
    phone: null,
    password: "GvTest@2026",
    roles: ["auditor"],
  },
  {
    email: "gv.member@sis.hust.edu.vn",
    fullName: "Giảng viên Thành viên",
    phone: null,
    password: "GvTest@2026",
    roles: ["member"],
  },
];

async function seed() {
  try {
    await mongoose.connect(process.env.MONGODB_URI);
    await Promise.all([
      Permission.deleteMany({}),
      Role.deleteMany({}),
      User.deleteMany({}),
    ]);
    await Promise.all([Permission.init(), Role.init(), User.init()]);

    await Permission.insertMany(PERMISSIONS);
    const roles = await Role.insertMany(ROLES);
    const roleId = Object.fromEntries(roles.map((r) => [r.code, r._id]));

    const now = Date.now();
    for (let i = 0; i < USERS.length; i++) {
      const u = USERS[i];
      const ts = new Date(now - i * 60_000);
      await new User({
        email: u.email,
        fullName: u.fullName,
        phone: u.phone ?? null,
        passwordHash: await bcrypt.hash(u.password, 10),
        roles: u.roles.map((code) => roleId[code]),
        createdAt: ts,
        updatedAt: ts,
      }).save({ timestamps: false });
    }

    console.log(
      `Đã tạo ${PERMISSIONS.length} quyền, ${roles.length} role, ${USERS.length} người dùng.`
    );
  } catch (err) {
    console.error("Seed error:", err);
    process.exitCode = 1;
  } finally {
    await mongoose.disconnect();
  }
}

seed();
