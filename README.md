SecurePortal – Hybrid Encryption System

Project Introduction

SecurePortal is a Java-based desktop application that provides secure file and text encryption using AES and RSA algorithms.

It combines AES-256-GCM and RSA-2048 to protect sensitive information.

Developer Information

- Name: Dilshad Ahmad
- Program: BS Information Technology
- Semester: 3rd
- University: KFUEIT

Features

1. User Sign Up and Sign In.
2. RSA-2048 Public and Private Key Generation.
3. File Encryption and Decryption.
4. Text Encryption and Decryption.
5. AES-256-GCM Encryption.
6. RSA-OAEP Key Protection.
7. Encryption Process Logs.

Technologies Used

- Java
- Java Swing
- AES-256-GCM
- RSA-2048
- Base64 Encoding

Installation Requirements

- Java JDK 11 or newer.
- Windows, Linux, or macOS.
- Java desktop environment.

How to Run the Project

Step 1: Open the project folder.

Step 2: Open Command Prompt or Terminal.

Step 3: Compile the Java file:

javac SecurePortal.java

Step 4: Run the application:

java SecurePortal

How to Use

1. Create an account using Sign Up.
2. Login to SecurePortal.
3. Generate an RSA key pair.
4. Select a public key to encrypt a file or text.
5. Use the matching private key to decrypt the encrypted data.

Project Working

- AES encrypts the original file or text.
- RSA encrypts the AES secret key.
- The private key is used to recover the AES key.
- AES-GCM decrypts and verifies the original data.

Security Note

This is an academic semester project developed for learning purposes. It is not intended for production use.

Keep your private key secure and never share it with others.

Developer Signature

Developed By: Dilshad Ahmad

Program: BS Information Technology

University: KFUEIT

Signature: Dilshad Ahmad
