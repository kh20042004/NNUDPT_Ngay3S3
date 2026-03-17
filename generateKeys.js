const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

// Tạo RSA key pair 2048-bit
const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
  modulusLength: 2048,
  publicKeyEncoding: {
    type: 'spki',
    format: 'pem'
  },
  privateKeyEncoding: {
    type: 'pkcs8',
    format: 'pem'
  }
});

// Tạo thư mục keys nếu chưa có
const keysDir = path.join(__dirname, 'keys');
if (!fs.existsSync(keysDir)) {
  fs.mkdirSync(keysDir);
  console.log('✓ Tạo thư mục keys');
}

// Lưu private key
fs.writeFileSync(path.join(keysDir, 'private.key'), privateKey);
console.log('✓ Lưu private.key thành công');

// Lưu public key
fs.writeFileSync(path.join(keysDir, 'public.key'), publicKey);
console.log('✓ Lưu public.key thành công');

console.log('\n✅ Tạo RSA 2048-bit keys hoàn tất!');
console.log(`📂 Đường dẫn: ${keysDir}`);
