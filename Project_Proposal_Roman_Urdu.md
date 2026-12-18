# Project Proposal
## SecurePortal: AES aur RSA par mabni Hybrid Encryption System

### 1. Project Introduction
Aaj kal digital files aur messages ko unauthorized access se bachana bohat zaroori hai. SecurePortal aik Java-based desktop application hai jo AES aur RSA algorithms ko combine karke files aur text ko encrypt aur decrypt karti hai. Is project ka maqsad hybrid encryption ka practical demonstration dena hai.

### 2. Problem Statement
Aam tor par data ko secure tareeqe se share karne ke liye encryption zaroori hoti hai. AES fast hai lekin secret key dono parties tak safely pohanchana challenge hota hai. RSA public/private key system provide karta hai, lekin large files ko directly encrypt karna efficient nahi. SecurePortal in dono algorithms ko mila kar is challenge ka educational solution demonstrate karta hai.

### 3. Project Objectives
- AES-256-GCM aur RSA-2048 OAEP ka practical istemal samajhna.
- Files ko encrypt aur decrypt karna.
- Text messages ko encrypt aur decrypt karna.
- RSA public/private key pair generate aur manage karna.
- Simple sign-up aur sign-in interface provide karna.
- Encryption/decryption ke steps process log mein show karna.

### 4. Proposed Solution
Application pehle RSA-2048 key pair generate karti hai. File ya text encrypt karte waqt system random AES-256 secret key banata hai. AES-GCM data encrypt karta hai, jabke RSA-OAEP receiver ki public key se AES key encrypt karta hai. Encrypted package mein RSA-encrypted AES key, 12-byte IV aur AES ciphertext store hota hai. Decryption ke waqt receiver apni private key se AES key recover karta hai aur AES-GCM se original data restore karta hai.

### 5. Technologies Used
- Programming Language: Java
- GUI: Java Swing
- Symmetric Encryption: AES-256-GCM
- Asymmetric Encryption: RSA-2048 with OAEP-SHA256
- Data Encoding: Base64
- Local account storage: `users.dat` text file
- Java security libraries: `javax.crypto` aur `java.security`

### 6. Main Modules
1. **User Authentication:** Sign Up aur Sign In.
2. **RSA Key Management:** Public aur private key pair generate aur save karna.
3. **File Encryption/Decryption:** Files ko `.henc` format mein encrypt aur restore karna.
4. **Text Encryption/Decryption:** Text ko encrypt karke Base64 result dena aur wapas decrypt karna.
5. **How It Works:** Algorithms aur process ki explanation.

### 7. Scope
Project desktop computer par local processing ke liye design kiya gaya hai. Is mein file aur text encryption, decryption aur RSA key generation shamil hain. Application network-based file transfer ya cloud storage provide nahi karti.

### 8. Expected Outcome
Project ke end par user RSA keys generate kar sakega, public key se file/text encrypt kar sakega aur matching private key se original content recover kar sakega. User interface encryption ke important steps bhi display karega.

### 9. Limitations
- Application ko Java desktop environment ki zaroorat hai.
- Account records local `users.dat` file mein store hote hain.
- Login PIN 4 digits ka hai aur current password hashing implementation production use ke liye munasib nahi.
- Private key ki security aur backup user ki zimmedari hai.
- Yeh academic demonstration hai, production deployment ke liye nahi.

### 10. Conclusion
SecurePortal AES ki speed aur RSA ke public/private key mechanism ko combine karta hai. Is se student ko symmetric encryption, asymmetric encryption, key management aur authenticated encryption ka practical concept samajhne mein madad milti hai.
