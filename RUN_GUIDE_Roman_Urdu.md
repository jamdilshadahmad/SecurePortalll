# SecurePortal — Run Guide (Roman Urdu)

## 1. Zaroori cheezen
- Computer par Java JDK 11 ya us se new version install ho.
- Command Prompt / Terminal available ho.

Java check karne ke liye:
```bash
java -version
javac -version
```
Dono commands version show karein to setup ready hai.

## 2. Project compile aur run
1. `SecurePortal_Project` folder open karein.
2. Folder ke andar Command Prompt / Terminal open karein.
3. Yeh command chalayein:
```bash
javac SecurePortal.java
```
4. Phir application start karein:
```bash
java SecurePortal
```

## 3. Account banana
- Login window mein **New user? Sign Up** select karein.
- Username kam az kam 3 characters ka ho; letters, numbers aur underscore use karein.
- Valid email enter karein.
- Password exactly 4 digits ka rakhein.
- Confirm Password mein wohi PIN dobara likhein.
- **CREATE ACCOUNT** dabayein, phir Sign In karein.

## 4. RSA keys banana
- Dashboard mein **RSA Key Management** tab open karein.
- **Generate RSA-2048 Key Pair** click karein.
- Aik folder choose karein.
- Us folder mein `public.key` aur `private.key` save hongi.
- Public key share ki ja sakti hai; private key ko secret rakhein.

## 5. File encrypt karna
- **File Encryption** tab open karein.
- Pehli field mein woh file select karein jo encrypt karni hai.
- Receiver ki `public.key` select karein.
- **Encrypt File** click karein.
- Encrypted output original file ke saath `.henc` extension mein save hogi.

## 6. File decrypt karna
- Encrypted `.henc` file select karein.
- Us key pair ki matching `private.key` select karein.
- **Decrypt File** click karein.
- Decrypted file usi folder mein `decrypted_` naam ke saath save hogi.

## 7. Text encrypt/decrypt
- **Text Encryption** tab mein text likhein.
- Encryption ke liye public key browse karein aur **Encrypt** click karein.
- Result Base64 format mein milega.
- Decrypt karne ke liye Base64 result input box mein paste karein, matching private key select karein aur **Decrypt** click karein.

## 8. Project ka basic working
- Har encryption operation ke liye random AES-256 key banti hai.
- AES-GCM asal file/text ko encrypt karta hai.
- RSA-2048 OAEP receiver ki public key se AES key encrypt karta hai.
- Decryption mein private key AES key recover karti hai, phir AES-GCM original data restore aur integrity verify karta hai.

## Note
Private key kho jaye to us key se encrypted data decrypt nahi ho sakega. Private key ko safe backup mein rakhein. Yeh student demo project hai, production-grade security solution nahi.
