/**
 * Password Handler - Xử lý tất cả logic mã hoá và kiểm tra mật khẩu
 * Chứa 3 chức năng chính:
 * 1. Mã hoá (Hash) mật khẩu bằng bcrypt
 * 2. So sánh mật khẩu nhập vào với mật khẩu đã mã hoá
 * 3. Xác thực mật khẩu mạnh (Strong password validation)
 */

const bcrypt = require('bcrypt')

module.exports = {
    /**
     * Hàm: Mã hoá mật khẩu bằng bcrypt
     * Tham số: password (mật khẩu bản rõ cần mã hoá)
     * Trả về: Mật khẩu đã mã hoá dạng hash
     * 
     * Quá trình:
     * 1. Sinh salt (ngẫu nhiên) với 10 vòng lặp
     * 2. Kết hợp salt với password
     * 3. Hash bằng bcrypt algorithm
     * 4. Kết quả: STRING dài, không thể giải mã ngược
     * 
     * Ví dụ output:
     * $2b$10$N9qo8uLOickgx2ZMRZoMy.sZeXVVTXyLsWfZCPVJe9tHfwLk4YHCW
     */
    HashPassword: function (password) {
        try {
            // Tạo salt ngẫu nhiên với 10 vòng (độ phức tạp)
            const salt = bcrypt.genSaltSync(10);
            
            // Mã hoá mật khẩu bằng bcrypt
            const hashedPassword = bcrypt.hashSync(password, salt);
            
            return hashedPassword;
        } catch (error) {
            throw new Error("Lỗi khi mã hoá mật khẩu: " + error.message);
        }
    },

    /**
     * Hàm: So sánh mật khẩu nhập vào với mật khẩu đã mã hoá
     * Tham số: 
     *   - plainPassword: mật khẩu bản rõ (từ input người dùng)
     *   - hashedPassword: mật khẩu đã mã hoá (từ database)
     * Trả về: true nếu khớp, false nếu không khớp
     * 
     * Quá trình:
     * 1. Mã hoá plainPassword bằng salt từ hashedPassword
     * 2. So sánh kết quả với hashedPassword
     * 3. bcrypt tự động trích salt từ hash cũ để so sánh
     * 
     * Ưu điểm:
     * - An toàn hơn string compare thường
     * - Chống timing attack
     * - Salt ngẫu nhiên mỗi lần
     */
    ComparePassword: function (plainPassword, hashedPassword) {
        try {
            // So sánh password bản rõ với password đã hash
            // bcrypt.compareSync trả về true/false
            return bcrypt.compareSync(plainPassword, hashedPassword);
        } catch (error) {
            throw new Error("Lỗi khi so sánh mật khẩu: " + error.message);
        }
    },

    /**
     * Hàm: Kiểm tra mật khẩu có đạt yêu cầu "Strong Password" không
     * Tham số: password (mật khẩu cần kiểm tra)
     * Trả về: 
     *   - true nếu mật khẩu đạt yêu cầu
     *   - false nếu không đạt
     * 
     * Yêu cầu "Strong Password":
     * ✓ Dài ít nhất 8 ký tự
     * ✓ Chứa ít nhất 1 chữ hoa (A-Z)
     * ✓ Chứa ít nhất 1 chữ thường (a-z)
     * ✓ Chứa ít nhất 1 số (0-9)
     * ✓ Chứa ít nhất 1 ký tự đặc biệt (!@#$%^&*)
     * 
     * Ví dụ valid:
     * - Admin@123
     * - Test@2026
     * - MyPass#100
     */
    ValidateStrongPassword: function (password) {
        try {
            // Regex kiểm tra strong password
            // (?=.*[a-z])      - Phải có chữ thường
            // (?=.*[A-Z])      - Phải có chữ hoa
            // (?=.*\d)         - Phải có số
            // (?=.*[!@#$%^&*]) - Phải có ký tự đặc biệt
            // .{8,}            - Dài ít nhất 8 ký tự
            const strongPasswordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[!@#$%^&*])[a-zA-Z\d!@#$%^&*]{8,}$/;
            
            return strongPasswordRegex.test(password);
        } catch (error) {
            throw new Error("Lỗi khi kiểm tra strength password: " + error.message);
        }
    }
}
