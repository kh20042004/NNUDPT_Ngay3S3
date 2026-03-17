var express = require("express");
var router = express.Router();
let userController = require('../controllers/users')
let { RegisterValidator, validationResult, ChangePasswordValidator } = require('../utils/validatorHandler')
let { CheckLogin } = require('../utils/authHandler')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let path = require('path')

// Đọc khóa riêu RSA để ký JWT
const privateKey = fs.readFileSync(path.join(__dirname, '../keys/private.pem'), 'utf8')

router.post('/register', RegisterValidator, validationResult, async function (req, res, next) {
    try {
        // Tạo người dùng mới với vai trò mặc định (User)
        let newItem = await userController.CreateAnUser(
            req.body.username, req.body.password, req.body.email,
            "69af870aaa71c433fa8dda8e"
        )
        res.send(newItem);
    } catch (err) {
        res.status(400).send({ message: err.message });
    }
})

// Endpoint: Đăng nhập - Tạo JWT token bằng RS256
router.post('/login', async function (req, res, next) {
    try {
        let { username, password } = req.body;
        // Tìm người dùng theo tên đăng nhập
        let result = await userController.FindUserByUsername(username);
        if (!result) {
            res.status(403).send("Sai thông tin đăng nhập");
            return;
        }
        // Kiểm tra xem tài khoản có bị khóa không (nếu đăng nhập sai 3 lần sẽ bị khóa 24h)
        if (result.lockTime > Date.now()) {
            res.status(404).send("Bạn đang bị khóa tài khoản");
            return;
        }
        // So sánh mật khẩu nhập vào với mật khẩu lưu trong database
        result = await userController.CompareLogin(result, password);
        if (!result) {
            res.status(403).send("Sai thông tin đăng nhập");
            return;
        }
        // Ký JWT token bằng khóa riêng RSA (RS256 - 2048 bits)
        let token = jwt.sign({
            id: result._id
        }, privateKey, {
            expiresIn: '1d',
            algorithm: 'RS256'
        })
        // Lưu token vào cookie
        res.cookie("LOGIN_NNPTUD_S3", token, {
            maxAge: 24 * 60 * 60 * 1000,
            httpOnly: true
        })
        res.send(token)

    } catch (err) {
        res.status(400).send({ message: err.message });
    }
})

// Endpoint: Lấy thông tin người dùng hiện tại
router.get('/me', CheckLogin, function (req, res, next) {
    let user = req.user;
    res.send(user)
})

// Endpoint: Đổi mật khẩu - Yêu cầu đăng nhập
router.post('/changepassword', CheckLogin, ChangePasswordValidator, validationResult, async function (req, res, next) {
    try {
        let userId = req.user._id;
        let { oldPassword, newPassword } = req.body;
        // Gọi hàm đổi mật khẩu từ controller
        let result = await userController.ChangePassword(userId, oldPassword, newPassword);
        res.send(result);
    } catch (err) {
        res.status(400).send({ message: err.message });
    }
})

// Endpoint: Đăng xuất - Xóa token khỏi cookie
router.post('/logout', CheckLogin, function (req, res, next) {
    res.cookie("LOGIN_NNPTUD_S3", "", {
        maxAge: 0,
        httpOnly: true
    })
    res.send("Đã đăng xuất thành công")
})

module.exports = router;