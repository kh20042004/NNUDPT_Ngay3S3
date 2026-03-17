/**
 * JWT Handler - Xử lý tất cả logic JWT RS256
 * Chứa 2 chức năng chính:
 * 1. Ký JWT token bằng private key RSA (2048 bits)
 * 2. Xác thực JWT token bằng public key RSA
 */

const jwt = require('jsonwebtoken')
const fs = require('fs')
const path = require('path')

// Đọc file khóa riêng RSA từ folder keys
const privateKey = fs.readFileSync(path.join(__dirname, '../keys/private.pem'), 'utf8')

// Đọc file khóa công khai RSA từ folder keys
const publicKey = fs.readFileSync(path.join(__dirname, '../keys/public.pem'), 'utf8')

module.exports = {
    /**
     * Hàm: Ký JWT token bằng RS256
     * Tham số: payload (object chứa dữ liệu cần mã hóa)
     * Trả về: Token JWT đã ký
     * Thuật toán: RS256 (RSA với SHA-256)
     * Khóa: 2048-bit RSA private key
     * Thời hạn: 1 ngày (1d)
     */
    SignJWT: function (payload) {
        try {
            // Ký token bằng khóa riêng RSA
            let token = jwt.sign(payload, privateKey, {
                expiresIn: '1d',
                algorithm: 'RS256'
            })
            return token;
        } catch (error) {
            throw new Error("Lỗi khi ký JWT: " + error.message);
        }
    },

    /**
     * Hàm: Xác thực JWT token bằng RS256
     * Tham số: token (JWT token cần xác thực)
     * Trả về: Payload (dữ liệu bên trong token) nếu hợp lệ
     * Thuật toán: RS256 (RSA với SHA-256)
     * Khóa: 2048-bit RSA public key
     * 
     * Xác thực kiểm tra:
     * - Chữ ký token có hợp lệ không
     * - Token có hết hạn không
     * - Token có bị giả mạo không
     */
    VerifyJWT: function (token) {
        try {
            // Xác thực token bằng khóa công khai RSA
            let result = jwt.verify(token, publicKey, { algorithms: ['RS256'] })
            return result;
        } catch (error) {
            throw new Error("Token không hợp lệ hoặc đã hết hạn");
        }
    }
}
