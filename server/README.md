# EnvShare Zero-Knowledge Transfer Relay Service (Phase 2)

A lightweight FastAPI relay service that acts as an untrusted blind courier for end-to-end encrypted (E2EE) environment variable transfer packages.

## Security Architecture & Guarantees

1. **Zero Knowledge**: Plaintext secret values and private keys never touch this server.
2. **Authenticated Encryption**: All payloads are encrypted using AES-256-GCM with ECDH NIST P-256 key agreement and HKDF-SHA256 key derivation.
3. **Strict Recipient Binding**: Associated Authenticated Data (AAD) cryptographically links the ciphertext to the transfer ID, sender, recipient, and expiration.
4. **Aggressive Log Redaction**: Server logs automatically redact Authorization headers, API keys, and tokens.

## Endpoints

### Public Key Directory
- `POST /keys/register`: Register/update an ECDH public key (SPKI PEM) and fingerprint.
- `GET /keys/{user_id}`: Fetch public key for a user.
- `GET /keys`: List all registered public keys.

### Transfers
- `POST /transfers`: Create a new encrypted transfer.
- `GET /transfers/{transfer_id}`: Fetch transfer metadata and ciphertext.
- `POST /transfers/{transfer_id}/accept`: Recipient accepts transfer.
- `POST /transfers/{transfer_id}/reject`: Recipient rejects transfer.
- `POST /transfers/{transfer_id}/revoke`: Sender revokes active transfer.
- `GET /transfers/inbound/{recipient_id}`: List pending transfers for recipient.
- `GET /transfers/outbound/{sender_id}`: List transfers created by sender.

## Running the Server

### Development
```bash
cd server
pip install -r requirements.txt
python -m uvicorn app.main:app --reload --port 8000
```

### Running Tests
```bash
cd server
python -m pytest test/
```
