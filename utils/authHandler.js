let userController = require('../controllers/users')
let jwt = require('jsonwebtoken')
let fs = require('fs')
let path = require('path')

// Đọc các file khóa RSA cho JWT RS256 (2048 bits)
const privateKey = fs.readFileSync(path.join(__dirname, '../keys/private.pem'), 'utf8')
const publicKey = fs.readFileSync(path.join(__dirname, '../keys/public.pem'), 'utf8')

module.exports = {
    CheckLogin: async function (req, res, next) {
        // Lấy token từ header Authorization hoặc từ cookie
        let key = req.headers.authorization;
        if (!key) {
            if (req.cookies.LOGIN_NNPTUD_S3) {
                key = req.cookies.LOGIN_NNPTUD_S3;
            } else {
                res.status(404).send("bạn chưa đăng nhập")
                return;
            }
        }

        try {
            // Xác thực token JWT bằng khóa công khai RSA
            let result = jwt.verify(key, publicKey, { algorithms: ['RS256'] })
            if (result.exp * 1000 < Date.now()) {
                res.status(404).send("bạn chưa đăng nhập")
                return;
            }
            // Lấy thông tin người dùng từ DATABASE
            let user = await userController.GetUserById(result.id);
            if (!user) {
                res.status(404).send("bạn chưa đăng nhập")
                return;
            }
            req.user = user;
            next();
        } catch (error) {
            res.status(404).send("bạn chưa đăng nhập")
            return;
        }
    }
}