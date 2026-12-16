# SPEC: GOST Cryptography Web Application (Information Security Coursework)

## 1. Overview
A web application implementing Russian GOST cryptographic algorithms (RSA-32768, Kuznechik, Streebog-512, digital signature) with a full user lifecycle: registration, 3-factor authentication, message encryption/decryption, history, and signed PDF export.

Core idea: the user enters the system, types a message, the system encrypts it (RSA or Kuznechik, user's choice), stores only the ciphertext in the database, and lets the user view history, decrypt, and download each result as a PDF with an electronic signature.

High performance is NOT required.

## 2. Roles
| Role | Access |
|---|---|
| Guest | Minimal access (rank exists in the registration model) |
| User | Encrypt/decrypt messages, view own history, download PDFs |
| Admin | View records of ALL users |

## 3. Cryptographic Requirements (items 1–4 MUST follow GOST)

### 3.1 RSA-32768
- FR-C1: Implement RSA with 32768-bit modulus.
- FR-C2: Calculate/count the number of values (20+). Deliverable: a computation of key-space values with at least 20 values presented. (Exact interpretation of "20+ values" requires confirmation with the instructor.)

### 3.2 Kuznechik (block cipher)
- FR-C3: Implement the "Kuznechik" block cipher according to GOST 34.12-2018 (128-bit block, 256-bit key).
- FR-C4: Use an appropriate mode of operation per GOST 34.13-2018.

### 3.3 Streebog-512 (hash function)
- FR-C5: Implement the Streebog hash function with 512-bit output according to GOST 34.11-2018.
- FR-C6: Use Streebog-512 for password hashing in the database.
- FR-C7: Password storage MUST use a salt; the salt scheme must be designed and documented.

### 3.4 Digital Signature (ЭЦП)
- FR-C8: Implement electronic digital signature according to GOST 34.10-2018.
- FR-C9: The system must ISSUE digital signatures (signature generation is an application feature).

## 4. Authentication & Security

### 4.1 Registration
- FR-A1: Registration form with three ranks: guest, user, admin.
- FR-A2: Input validation with regular expressions (login, password, email).

### 4.2 Multi-Factor Authentication
- FR-A3: Implement NFA with 3 factors (3FA).
- FR-A4: Provide a mail/SMTP server for 3FA (one-time codes delivered by email).

### 4.3 Password Recovery
- FR-A5: Password recovery form.
- FR-A6: Recovery codes / one-time protection codes.

## 5. User Functionality
- FR-U1: Encrypt a message using RSA-32768 OR Kuznechik (user's choice).
- FR-U2: Decrypt previously encrypted messages (product owner clarification: encrypt AND decrypt are the core functionality).
- FR-U3: View the history of encrypted messages (list view).
- FR-U4: Download each history record as a PDF containing the source and the result ("before / after").
- FR-U5: Each exported PDF MUST be signed with an electronic signature (GOST 34.10-2018) and/or include the mark "Signed with an electronic signature" in the document and in the file properties/metadata.

## 6. Admin Functionality
- FR-AD1: Admin can view the encryption records of ALL users.

## 7. Data Storage
- FR-D1: The database MUST store only the ENCRYPTED variant of messages (no plaintext persistence).
- FR-D2: Passwords are stored only as Streebog-512 hashes with salt (see FR-C6, FR-C7).

## 8. User Interface
- FR-UI1: UI type: web (preferred) or desktop. Target implementation: web application.

## 9. Deliverables Checklist
1. RSA-32768 implementation + value-count calculation (20+)
2. Kuznechik implementation (GOST 34.12-2018)
3. Streebog-512 implementation (GOST 34.11-2018) + salt design
4. Digital signature implementation (GOST 34.10-2018) + signature issuance
5. 3FA + mail server integration
6. Registration form (3 ranks, regex validation)
7. Password recovery form + one-time/recovery codes
8. Web UI: encrypt/decrypt, history, PDF export (before/after), admin panel

## 10. Notes / Assumptions
- Algorithms 1–4 MUST comply with GOST; correctness should be verified against the official test vectors from GOST 34.10-2018 / 34.11-2018 / 34.12-2018 / 34.13-2018 (Annex A).
- "20+ values" for RSA-32768 (FR-C2) is ambiguous as stated — interpretation to be confirmed.
- Guest-rank capabilities are not detailed in the requirements — to be defined minimally.