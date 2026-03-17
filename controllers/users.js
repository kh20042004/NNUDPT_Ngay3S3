let userModel = require("../schemas/users");
let bcrypt = require('bcrypt');

module.exports = {
    // Hàm: Tạo người dùng mới
    // Tham số: username, password, email, role, fullName, avatarUrl, status, loginCount
    // Trả về: Người dùng vừa tạo (có mã hóa mật khẩu)
    CreateAnUser: async function (username, password, email, role,
        fullName, avatarUrl, status, loginCount
    ) {
        let newUser = new userModel({
            username: username,
            password: password,
            email: email,
            fullName: fullName,
            avatarUrl: avatarUrl,
            status: status,
            role: role,
            loginCount: loginCount
        })
        await newUser.save();
        return newUser;
    },

    // Hàm: Tìm người dùng theo tên đăng nhập
    // Tham số: username
    // Trả về: Người dùng nếu tồn tại, null nếu không
    FindUserByUsername: async function (username) {
        return await userModel.findOne({
            isDeleted: false,
            username: username
        })
    },

    // Hàm: So sánh mật khẩu để đăng nhập
    // Tham số: user (object người dùng), password (mật khẩu nhập vào)
    // Logic:
    //   - Nếu mật khẩu đúng: Reset loginCount = 0 và trả về người dùng
    //   - Nếu sai: Tăng loginCount lên 1
    //   - Nếu loginCount = 3: Khóa tài khoản 24 giờ (lockTime)
    // Trả về: Người dùng nếu đúng, false nếu sai
    CompareLogin: async function (user, password) {
        if (bcrypt.compareSync(password, user.password)) {
            // Mật khẩu đúng - Reset counter đăng nhập sai
            user.loginCount = 0;
            await user.save()
            return user;
        }
        // Mật khẩu sai - Tăng counter
        user.loginCount++;
        if (user.loginCount == 3) {
            // Khóa tài khoản trong 24 giờ
            user.lockTime = new Date(Date.now() + 24 * 60 * 60 * 1000);
            user.loginCount = 0;
        }
        await user.save()
        return false;
    },

    // Hàm: Lấy thông tin người dùng theo ID
    // Tham số: id (MongoDB ObjectId)
    // Trả về: Người dùng nếu tồn tại, false nếu lỗi hoặc không tồn tại
    GetUserById: async function (id) {
        try {
            let user = await userModel.findOne({
                _id: id,
                isDeleted: false
            })
            return user;
        } catch (error) {
            return false;
        }
    },

    // Hàm: Đổi mật khẩu người dùng
    // Tham số: id (MongoDB ObjectId), oldPassword, newPassword
    // Logic:
    //   1. Tìm người dùng theo ID
    //   2. Xác thực mật khẩu cũ bằng bcrypt.compareSync
    //   3. Nếu sai: Throw lỗi
    //   4. Nếu đúng: Mã hóa mật khẩu mới và lưu vào database
    // Trả về: Message thành công hoặc throw lỗi
    ChangePassword: async function (id, oldPassword, newPassword) {
        try {
            let user = await userModel.findOne({
                _id: id,
                isDeleted: false
            })
            if (!user) {
                throw new Error("Người dùng không tồn tại");
            }
            // Xác thực mật khẩu cũ
            if (!bcrypt.compareSync(oldPassword, user.password)) {
                throw new Error("Mật khẩu cũ không chính xác");
            }
            // Mã hóa mật khẩu mới
            const salt = bcrypt.genSaltSync(10);
            user.password = bcrypt.hashSync(newPassword, salt);
            await user.save();
            return { message: "Đổi mật khẩu thành công" };
        } catch (error) {
            throw error;
        }
    }
}