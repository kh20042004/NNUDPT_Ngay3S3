let { body, validationResult } = require('express-validator')

let options = {
    password: {
        minLength: 8,
        minLowercase: 1,
        minUppercase: 1,
        minNumbers: 1,
        minSymbols: 1
    }
}
module.exports = {
    CreateUserValidator: [
        body('email').notEmpty().withMessage("email khong duoc de trong").bail().isEmail().withMessage("email sai dinh dang"),
        body('role').notEmpty().withMessage("role khong duoc de trong").bail().isMongoId().withMessage("role phai la object ID "),
        body('username').notEmpty().withMessage("username khong duoc de trong").bail().isAlphanumeric().withMessage("username chi duoc chua chu va ki tu"),
        body('password').notEmpty().withMessage("username khong duoc de trong").bail().isStrongPassword(options.password).withMessage(`password dai it nhat ${options.password.minLength} ki tu,trong do it nhat ${options.password.minUppercase} chu hoa, ${options.password.minLowercase} chu thuong, ${options.password.minNumbers} so, ${options.password.minSymbols} ki tu`),
        body('avatarUrl').optional().isURL().withMessage("url sai dinh dang")
    ],
    CreateRoleValidator: [
        body('name').notEmpty().withMessage("name khong duoc de trong")
    ], RegisterValidator: [
        body('email').notEmpty().withMessage("email khong duoc de trong").bail().isEmail().withMessage("email sai dinh dang"),
        body('username').notEmpty().withMessage("username khong duoc de trong").bail().isAlphanumeric().withMessage("username chi duoc chua chu va ki tu"),
        body('password').notEmpty().withMessage("username khong duoc de trong").bail().isStrongPassword(options.password).withMessage(`password dai it nhat ${options.password.minLength} ki tu,trong do it nhat ${options.password.minUppercase} chu hoa, ${options.password.minLowercase} chu thuong, ${options.password.minNumbers} so, ${options.password.minSymbols} ki tu`),
    ],
    // Validator cho chức năng đổi mật khẩu
    // Kiểm tra mật khẩu cũ và mật khẩu mới có hợp lệ không
    ChangePasswordValidator: [
        body('oldPassword').notEmpty().withMessage("Mật khẩu cũ không được để trống"),
        body('newPassword').notEmpty().withMessage("Mật khẩu mới không được để trống").bail()
            .isStrongPassword(options.password).withMessage(`Mật khẩu phải dài ít nhất ${options.password.minLength} ký tự, trong đó ít nhất ${options.password.minUppercase} chữ hoa, ${options.password.minLowercase} chữ thường, ${options.password.minNumbers} số, ${options.password.minSymbols} ký tự đặc biệt`),
        body('confirmPassword').notEmpty().withMessage("Xác nhận mật khẩu không được để trống")
            .custom((value, { req }) => {
                if (value !== req.body.newPassword) {
                    throw new Error('Xác nhận mật khẩu không trùng khớp');
                }
                return true;
            })
    ],
    validationResult: function (req, res, next) {
        let result = validationResult(req);
        if (result.errors.length > 0) {
            res.status(404).send(result.errors.map(
                function (e) {
                    return {
                        [e.path]: e.msg
                    }
                }
            ));
        } else {
            next()
        }
    }
}