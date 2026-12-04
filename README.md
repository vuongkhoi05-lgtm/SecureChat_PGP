# SecureChat PGP – Ứng dụng nhắn tin bảo mật

**MSSV:** 5280123

**Đề tài:** Xây dựng ứng dụng nhắn tin bảo mật giữa hai người dùng sử dụng mô hình mã hóa lai PGP.

## 1. Giới thiệu

SecureChat PGP là ứng dụng nhắn tin bảo mật giữa hai người dùng. Hệ thống kết hợp mã hóa đối xứng AES-128 CBC và mã hóa bất đối xứng RSA-2048 để bảo vệ nội dung trao đổi.

Ứng dụng sử dụng chữ ký số RSA-PSS, hàm băm SHA-256 và HMAC-SHA256 nhằm hỗ trợ xác minh người gửi và kiểm tra tính toàn vẹn dữ liệu.

## 2. Công nghệ sử dụng

- Python 3
- Flask
- SQLite
- AES-128 CBC tự cài đặt
- RSA-2048
- RSA-OAEP
- RSA-PSS
- SHA-256
- HMAC-SHA256
- Zlib

Thư viện bên ngoài:
- Flask
- cryptography

**Lưu ý:** Thuật toán AES được cài đặt bằng Python trong `src/aes_core.py`, không sử dụng hàm AES có sẵn của thư viện.

## 3. Cấu trúc dự án

```text
SecureChat_PGP/
├── app.py
├── main.py
├── requirements.txt
├── README.md
├── database/
│   └── chat.db
├── src/
│   ├── __init__.py
│   ├── aes_core.py
│   ├── aes_cbc.py
│   ├── integrity.py
│   ├── pgp_handler.py
│   ├── rsa_handler.py
│   ├── signature.py
│   └── utils.py
├── templates/
├── static/
├── tests/
│   ├── __init__.py
│   └── test_pgp.py
└── uploads/
```

## 4. Cài đặt và chạy chương trình

### Bước 1: Tạo môi trường ảo

```bash
python3 -m venv venv
```

### Bước 2: Kích hoạt môi trường ảo

macOS/Linux:

```bash
source venv/bin/activate
```

### Bước 3: Cài đặt thư viện

```bash
pip install -r requirements.txt
```

### Bước 4: Khởi chạy ứng dụng

```bash
python app.py
```

Mở trình duyệt tại:

```text
http://127.0.0.1:5000
```

## 5. Nguyên lý hoạt động

### Bên gửi

1. Tính SHA-256 của nội dung tin nhắn.
2. Sử dụng khóa riêng RSA của người gửi để tạo chữ ký RSA-PSS.
3. Đóng gói nội dung và chữ ký.
4. Nén dữ liệu bằng Zlib.
5. Sinh khóa AES-128 ngẫu nhiên và IV 16 byte.
6. Mã hóa dữ liệu bằng AES-128 CBC.
7. Tính HMAC-SHA256 để kiểm tra tính toàn vẹn.
8. Mã hóa khóa AES bằng khóa công khai RSA của người nhận.
9. Gửi gói dữ liệu đến người nhận.

### Bên nhận

1. Sử dụng khóa riêng RSA để giải mã khóa AES.
2. Kiểm tra HMAC-SHA256.
3. Giải mã dữ liệu bằng AES-128 CBC.
4. Giải nén dữ liệu.
5. Tách nội dung tin nhắn và chữ ký.
6. Tính lại SHA-256.
7. Xác minh chữ ký RSA-PSS bằng khóa công khai người gửi.
8. Hiển thị nội dung nếu quá trình xác minh thành công.

## 6. Kiểm thử

### Kiểm thử AES Core

```bash
python -m src.aes_core
```

### Kiểm thử AES-CBC

```bash
python -m src.aes_cbc
```

### Kiểm thử PGP

```bash
python -m unittest discover -s tests -v
```

Các trường hợp kiểm thử:

1. Tin nhắn hợp lệ: giải mã và xác minh thành công.
2. Ciphertext bị thay đổi: hệ thống từ chối dữ liệu.
3. Khóa riêng người nhận sai: không giải mã được khóa AES.
4. Khóa công khai người gửi sai: xác minh chữ ký thất bại.

## 7. Kết quả

Hệ thống đã thực hiện thành công kiểm thử AES-128 Core theo vector kiểm thử chuẩn, kiểm thử AES-128 CBC và bốn trường hợp kiểm thử tích hợp PGP.

Ứng dụng hỗ trợ đăng ký, đăng nhập, gửi và nhận tin nhắn bảo mật giữa hai người dùng.

## 8. Kết luận

Dự án xây dựng thành công mô hình nhắn tin bảo mật dựa trên phương pháp mã hóa lai PGP. Việc kết hợp AES-128 CBC và RSA-2048 giúp bảo vệ nội dung tin nhắn, trong khi SHA-256, HMAC-SHA256 và RSA-PSS hỗ trợ kiểm tra tính toàn vẹn và xác thực chữ ký số.